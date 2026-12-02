#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""okrp TCP 映射发现与同时打开（阶段 5.6）。

为什么要单独一个模块：DHT 的 observe 拿到的是 **UDP** 映射地址，而 NAT 对
TCP 和 UDP 是两套独立的映射表，UDP 的公网端口不能拿来当 TCP 打洞的目标。
所以 TCP 打洞必须有一条 TCP 的映射发现通路——把包打到一台公网机器上，
让它告诉我们它在 TCP 层看到的源地址。

三个能力：

1. serve_relay(port)   公网机器上跑，收到连接就回 MY <ip> <port> 并保持连接
2. discover(...)       本机侧，连 relay 拿自己的 TCP 映射，连接要一直持有，
                       否则 NAT 映射表项会过期
3. punch(...)          同时 listen + connect 对方映射，实现 TCP 同时打开
"""

import base64
import select
import socket
import threading
import time

from okrp_common import ed25519_sign, ed25519_verify

CONNECT_TIMEOUT = 6.0
HOLE_TIMEOUT = 8.0

INPROGRESS = set([115, 11, 36, 150])   # EINPROGRESS / EWOULDBLOCK / EAGAIN


def _reuse(s):
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    except (OSError, AttributeError):
        pass


def _reuse_addr(s):
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)


def readline(sock, timeout=10.0):
    sock.settimeout(timeout)
    buf = b''
    while b'\n' not in buf:
        data = sock.recv(256)
        if not data:
            return None
        buf += data
    return buf.split(b'\n', 1)[0].decode('utf-8', 'replace').strip()


def sendline(sock, text):
    sock.sendall((text + '\n').encode())


# ------------------------------------------------------------------ relay 身份
RELAY_SIG_WINDOW = 600      # 签名有效窗口（秒）


def relay_sign(seed, name, ip, port, ts=None):
    """relay 用自身私钥签"名字 + 它看到的地址 + 时间戳"。"""
    ts = int(time.time()) if ts is None else int(ts)
    msg = ('okrp-relay|%s|%s|%d|%d' % (name, ip, int(port), ts)).encode()
    sig = ed25519_sign(seed, msg)
    return ts, base64.b64encode(sig).decode()


def relay_verify(pub, name, ip, port, ts, sig_b64, window=RELAY_SIG_WINDOW):
    """验签名：名字、地址、时间都要对得上，且时间在窗口内。

    公共 DHT 里的 peer 记录没有任何认证，任何人都能往同一个 infohash
    announce 自己的机器。只有这一步能区分真 relay 和冒名者。
    """
    try:
        ts = int(ts)
        sig = base64.b64decode(sig_b64)
    except Exception:
        return False
    if abs(time.time() - ts) > window:
        return False
    msg = ('okrp-relay|%s|%s|%d|%d' % (name, ip, int(port), ts)).encode()
    try:
        return ed25519_verify(pub, msg, sig)
    except Exception:
        return False


def parse_pub(text):
    """支持两种写法：openssh 公钥行，或裸 32 字节的 base64。"""
    text = str(text).strip()
    if not text:
        return None
    if text.startswith('ssh-ed25519'):
        from okrp_common import parse_openssh_pub
        return parse_openssh_pub(text)[1]
    raw = base64.b64decode(text.split()[0])
    if len(raw) != 32:
        raise ValueError('relay 公钥长度异常')
    return raw


# ------------------------------------------------------------------ relay
def _relay_conn(conn, addr, log, dht_addr=None, sig=None):
    try:
        conn.settimeout(300.0)
        line = 'MY %s %d' % (addr[0], addr[1])
        if dht_addr:
            line += ' DHT %s %d' % (dht_addr[0], dht_addr[1])
        if sig:
            ts, sig_b64 = sig
            line += ' SIG %d %s' % (ts, sig_b64)
        sendline(conn, line)
        if log:
            log('TCP relay 接入 %s:%d' % (addr[0], addr[1]))
        # 保持连接：这条连接活着，NAT 上的映射就一直有效。
        # 只读不处理，读到 EOF 就收工。
        while True:
            try:
                data = conn.recv(256)
            except socket.timeout:
                continue
            except OSError:
                return
            if not data:
                return
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def _outbound_ip():
    """取本机对外地址（UDP connect 不会真的发包，只让内核选路由）。"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('8.8.8.8', 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return ''


def serve_relay(port, log=None, host='0.0.0.0', dht_port=0, dht_key=None,
                publish_dev='', publish_addr='', sign_seed=None, sign_name=''):
    """公网侧：告诉每个接入者它在这里被看到的 TCP 地址，并保持连接。

    给了 dht_port 就在同一进程里再起一个 DHT 引导节点，并在应答里带上它的
    地址——这样客户端只配一个 relay 地址就够了，不用再单独指 dht_bootstrap。
    """
    dht_addr = None
    if dht_port and dht_key:
        from okrp_dht import DHTNode
        from okrp_common import load_privkey, setup_log
        seed, pub = load_privkey(dht_key)
        node = DHTNode(pub, seed, bind='0.0.0.0', port=int(dht_port),
                       log=setup_log('warn'))
        threading.Thread(target=node.serve_forever, daemon=True).start()
        dht_addr = (host, int(dht_port))
        node.start_state_saver()
        if log:
            log('DHT 引导节点同进程启动 %s:%d' % (host, int(dht_port)))
        if publish_dev:
            # relay 把自己的地址发布成一条 DHT 记录，端点只需记设备名，
            # 换 IP 不用改任何配置
            def pub_loop():
                while True:
                    addr = publish_addr or _outbound_ip()
                    if addr:
                        try:
                            node.publish(publish_dev, [addr], int(port), ttl=1800)
                            if log:
                                log('已发布 relay 记录 %s → %s:%d' % (publish_dev, addr, int(port)))
                        except Exception as e:
                            if log:
                                log('发布 relay 记录失败: %s' % e)
                        # 公共 DHT（BEP5）：不依赖我们的引导节点也能被查到，
                        # 名字→地址的解析在任何有外网 UDP 的机器上都成立
                        try:
                            from okrp_btdht import publish_name
                            ok, tok = publish_name(publish_dev, int(port), timeout=20)
                            if log:
                                log('公共 DHT 发布 %s：%d/%d 条' % (publish_dev, ok, tok))
                        except Exception as e:
                            if log:
                                log('公共 DHT 发布失败: %s' % e)
                    time.sleep(600)
            threading.Thread(target=pub_loop, daemon=True).start()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    _reuse_addr(srv)
    srv.bind((host, int(port)))
    srv.listen(64)
    if log:
        log('TCP relay 监听 %s:%d' % (host, int(port)))

    def loop():
        while True:
            try:
                conn, addr = srv.accept()
            except OSError:
                return
            sig = None
            if sign_seed and sign_name:
                try:
                    sig = relay_sign(sign_seed, sign_name, addr[0], addr[1])
                except Exception:
                    sig = None
            threading.Thread(target=_relay_conn,
                             args=(conn, addr, log, dht_addr, sig),
                             daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv


# ------------------------------------------------------------------ 发现
def discover(relay_host, relay_port, lport=0, timeout=CONNECT_TIMEOUT,
             expect_pub=None, expect_name=''):
    """连 relay，返回 (保持连接的 sock, (公网 ip, 公网 port))。

    lport 指定时会绑定该本地端口——打洞要求"发现映射的端口"和"发起连接的
    端口"是同一个，所以这里必须是固定端口。
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    _reuse(s)
    if lport:
        s.bind(('0.0.0.0', int(lport)))
    s.settimeout(timeout)
    s.connect((relay_host, int(relay_port)))
    sendline(s, 'HELLO okrp')
    line = readline(s, timeout)
    if not line or not line.startswith('MY '):
        try:
            s.close()
        except OSError:
            pass
        raise ValueError('TCP relay 没有返回映射: %r' % (line,))
    parts = line.split()
    s.settimeout(None)
    mapping = (parts[1], int(parts[2]))
    dht_addr = None
    if len(parts) >= 6 and parts[3] == 'DHT':
        dh = parts[4]
        # relay 绑 0.0.0.0 时会报成 0.0.0.0，换成它实际被访问的那个地址
        if dh in ('0.0.0.0', '::', ''):
            dh = relay_host
        dht_addr = (dh, int(parts[5]))
    if expect_pub:
        # 给了期望公钥就必须验签：没签、签名错、时间过期，一律拒绝
        ok = False
        for i in range(len(parts) - 2):
            if parts[i] == 'SIG':
                name = expect_name or ''
                ok = relay_verify(expect_pub, name, mapping[0], mapping[1],
                                  parts[i + 1], parts[i + 2])
                break
        if not ok:
            try:
                s.close()
            except OSError:
                pass
            raise ValueError('relay 身份校验失败（名字 %s）' % (expect_name or '(未指定)'))
    return s, mapping, dht_addr


# ------------------------------------------------------------------ 打洞
def _established(s):
    try:
        err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
    except OSError:
        return False
    if err != 0:
        return False
    try:
        s.getpeername()
    except OSError:
        return False
    return True


def _self_connect(s, port):
    try:
        local = s.getsockname()
        peer = s.getpeername()
    except OSError:
        return False
    return local[1] == peer[1] and local[0] == peer[0]


def punch(host, port, lport, timeout=HOLE_TIMEOUT, log=None):
    """同时 listen 与 connect，返回建立好的 socket。

    两端都这么做时，出向 SYN 与入向 SYN 在 NAT 上交叉；谁先到谁的后到都
    能成，所以这里两种成功路径都接：accept 到的、connect 转 ESTABLISHED 的。
    """
    lst = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    _reuse(lst)
    lst_ok = True
    try:
        lst.bind(('0.0.0.0', int(lport)))
        lst.listen(4)
        lst.setblocking(False)
    except OSError as e:
        if log:
            log('同时打开：listen 绑定 %s 失败: %s' % (lport, e))
        lst_ok = False

    dial = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    _reuse(dial)
    try:
        dial.bind(('0.0.0.0', int(lport)))
        dial.setblocking(False)
        rc = dial.connect_ex((host, int(port)))
    except OSError as e:
        if log:
            log('同时打开：出向绑定 %s 失败: %s' % (lport, e))
        rc = -1

    deadline = time.time() + timeout
    got = None
    while time.time() < deadline:
        if lst_ok:
            try:
                conn, addr = lst.accept()
                got = conn
                if log:
                    log('同时打开：入向 SYN 到达（%s:%d）' % (addr[0], addr[1]))
                break
            except (BlockingIOError, socket.timeout):
                pass
            except OSError:
                lst_ok = False
        if rc in INPROGRESS or rc == 0:
            if _established(dial):
                if _self_connect(dial, lport):
                    if log:
                        log('同时打开：拿到自连（%s:%d），丢弃' % (host, port))
                    rc = -1
                else:
                    got = dial
                    if log:
                        log('同时打开：出向转 ESTABLISHED')
                    break
        time.sleep(0.05)

    if lst_ok:
        try:
            lst.close()
        except OSError:
            pass
    if got is dial:
        pass
    elif got is not None:
        try:
            dial.close()
        except OSError:
            pass
    else:
        try:
            dial.close()
        except OSError:
            pass
        raise socket.timeout('同时打开超时 %s:%d（%d 秒）' % (host, int(port), int(timeout)))

    try:
        got.setblocking(True)
        got.settimeout(None)
    except OSError:
        pass
    return got


# ------------------------------------------------------------------ 高层封装
class PunchChannel(object):
    """把"发现映射 → 通告 → 取对端映射 → 同时打开"串成一条通道。

    信令复用 DHT 的 signal 存储，但存的地址是 TCP relay 观测到的 **TCP**
    映射，不是 DHT 自己 observe 出来的 UDP 映射——两者在 NAT 上是独立的
    映射表，混用会拿到一个打不通的端口。

    键的约定：一方把 (自己, 映射) 写到 `<对端设备名>:tcp` 下，另一方读
    `<自己设备名>:tcp` 并过滤掉自己写的，剩下的就是对端给的地址。
    """

    def __init__(self, seed, pub, boot, my_dev, relay, log=None,
                 dht_node=None, auto_dht=True, relay_pub=None,
                 relay_port=0, retry=1):
        from okrp_dht import DHTNode
        self.my_dev = my_dev
        self.boot = list(boot or [])
        self.log = log
        # 允许传 logging.Logger，也允许传 "一个字符串参数的函数"
        if log is None:
            self._emit = lambda _m: None
        elif hasattr(log, 'info'):
            self._emit = log.info
        else:
            self._emit = log
        # 节点先建：relay 写成设备名时要靠它来解析
        self.node = dht_node or DHTNode(pub, seed, bind='::', log=log)
        if dht_node is None:
            threading.Thread(target=self.node.serve_forever, daemon=True).start()
        # 先读路由缓存、再补引导点；缓存让重启不依赖任何固定地址
        self.node.warm_up(self.boot)

        self.relay_name = '' if ':' in str(relay) else str(relay).strip()
        self.expect_pub = parse_pub(relay_pub) if relay_pub else None
        self.relay_port_hint = int(relay_port or 0)
        # 按候选顺序试：公共 DHT 里可能混着别人的地址，验不过就换下一个
        tries = max(1, int(retry))
        last_err = None
        for _ in range(tries):
            try:
                relay_host, rport = self._resolve_relay(relay)
                self.keep, self.mapping, relay_dht = discover(
                    relay_host, int(rport), expect_pub=self.expect_pub,
                    expect_name=self.relay_name)
                break
            except Exception as e:
                last_err = e
                self._emit('relay 候选不可用：%s' % e)
                self._drop_relay_candidate()
        else:
            raise ValueError('所有 relay 候选都不可用：%s' % last_err)
        if self.expect_pub:
            self._emit('relay 身份校验通过（%s）' % (self.relay_name or '直连地址'))
        self.lport = self.keep.getsockname()[1]
        self._emit('TCP 映射发现 本地端口 %d → 公网 %s:%d'
                   % (self.lport, self.mapping[0], self.mapping[1]))
        # relay 顺带给的 DHT 引导地址：客户端只需配 relay 一个参数
        if auto_dht and not self.boot and relay_dht:
            self.boot = [relay_dht]
            self._emit('DHT 引导点取自 relay: %s:%d' % relay_dht)
            try:
                self.node.warm_up(self.boot)
            except Exception:
                pass

    def _resolve_relay(self, relay, relay_dht_hint=None):
        """relay 可以是 host:port，也可以是 DHT 里的设备名。

        写设备名时地址不落配置，换 IP 只要重新 publish 一条记录，所有端点
        下次启动自动跟到新地址。
        """
        if isinstance(relay, (list, tuple)):
            self._used_cand = None
            return str(relay[0]), int(relay[1])
        text = str(relay).replace(' ', '')
        if ':' in text:
            h, p = text.rsplit(':', 1)
            self._used_cand = None
            return h, int(p)
        recs = []
        # 有引导点、或本地缓存里已有节点，都可以查自家 DHT
        if self.boot or len(self.node.table):
            try:
                recs = self.node.lookup(text)
            except Exception:
                recs = []
        if not recs:
            # 自家 DHT 里没有（引导点没起来 / 不在同一个子网）时，
            # 退回公共 BitTorrent DHT 按名字取地址
            try:
                from okrp_btdht import resolve_name
                found = resolve_name(text, timeout=25)
            except Exception as e:
                found = []
                self._emit('公共 DHT 解析 %s 出错: %s' % (text, e))
            if found:
                # 公共 DHT 里同一个 infohash 会被别人塞无关地址，
                # 先按 relay 自己的端口过滤，再按候选顺序试，
                # 真正的身份判定在 discover() 的验签里做
                if self.relay_port_hint:
                    same = [a for a in found if a[1] == self.relay_port_hint]
                    if same:
                        found = same
                self._pub_found = [a for a in found if a not in getattr(self, '_pub_bad', [])]
                if not self._pub_found:
                    raise ValueError('公共 DHT 候选已全部失败')
                addr = self._pub_found[0]
                self._used_cand = addr
                self._emit('relay 设备 %s 经公共 DHT 解析到 %s:%d（候选 %d 个）'
                           % (text, addr[0], addr[1], len(self._pub_found)))
                return str(addr[0]), int(addr[1])
            raise ValueError('DHT 里没有 relay 设备 %r（自家与公共 DHT 均未查到）' % text)
        rec = recs[0]
        addrs = rec.get('addrs') or []
        if not addrs:
            raise ValueError('relay 设备 %r 的记录里没有地址' % text)
        self._emit('relay 设备 %s 解析到 %s:%s' % (text, addrs[0], rec.get('port')))
        return str(addrs[0]), int(rec.get('port') or 0)

    def _drop_relay_candidate(self):
        """把刚试过且失败的候选拉黑，下一轮换下一个。"""
        cand = getattr(self, '_used_cand', None)
        if cand:
            bad = getattr(self, '_pub_bad', [])
            bad.append(cand)
            self._pub_bad = bad
            self._used_cand = None

    def key_for(self, dev):
        return str(dev) + ':tcp'

    def publish(self, target_dev):
        """把自己的 TCP 映射写到对端的键下。"""
        return self.node.announce_signal(self.key_for(target_dev), self.my_dev,
                                         addrs=[self.mapping], peers=self.boot)

    def collect(self):
        """取对端写给我的地址，排除自己写的。"""
        items = self.node.fetch_signal(self.key_for(self.my_dev), peers=self.boot)
        return [x for x in items if x[0] != self.my_dev]

    def attempt(self, target_dev, timeout=6.0):
        """通告一次 + 取候选 + 同时打开。失败抛异常。"""
        self.publish(target_dev)
        cands = self.collect()
        if not cands:
            raise socket.timeout('TCP 打洞：%s 还没有通告地址' % target_dev)
        last = None
        for dev, host, port, _ts in cands:
            try:
                sock = punch(host, port, self.lport, timeout=timeout,
                             log=None)
                self._emit('TCP 打洞成功 %s:%d（本地端口 %d）'
                           % (host, int(port), self.lport))
                return sock
            except Exception as e:
                last = e
                self._emit('TCP 打洞未成 %s:%d: %s' % (host, int(port), e))
                continue
        raise socket.timeout('TCP 打洞全部候选失败（%d 条）: %s' % (len(cands), last))


# ------------------------------------------------------------------ 演示入口
def main(argv):
    import sys
    if not argv:
        print(__doc__)
        return 1
    role = argv[0]
    opts = {}
    i = 1
    while i < len(argv):
        if argv[i].startswith('--'):
            opts[argv[i][2:]] = argv[i + 1] if i + 1 < len(argv) else ''
            i += 2
        else:
            i += 1
    if role == 'relay':
        serve_relay(int(opts.get('port', 9201)), log=lambda *a: print(*a))
        try:
            while True:
                time.sleep(5)
        except KeyboardInterrupt:
            return 0
    if role == 'discover':
        rp = opts.get('relay', '127.0.0.1:9201').split(':')
        sock, m, d = discover(rp[0], int(rp[1]), int(opts.get('port', 0)))
        print('公网映射 %s:%d（本地端口 %d）DHT=%r'
              % (m[0], m[1], sock.getsockname()[1], d))
        try:
            while True:
                time.sleep(5)
        except KeyboardInterrupt:
            return 0
    print('未知角色: %s' % role)
    return 1


if __name__ == '__main__':
    import sys as _sys
    _sys.exit(main(_sys.argv[1:]))

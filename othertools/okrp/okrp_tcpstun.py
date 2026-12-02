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
import os
import select
import socket
import struct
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


# ------------------------------------------------------------------ 公共 STUN
# 锥形 NAT 的映射与目的地址无关：任何公网 TCP 服务看到的映射都一样。
# 公共 STUN 服务器（RFC 5389 TCP 模式）可以替代自建 relay，
# 打洞从此不需要任何自己的公网机器。
PUBLIC_STUN = [
    ('stun.nextcloud.com', 443),
    ('stun.hot-chilli.net', 3478),
    ('stun.l.google.com', 19302),
    ('stun1.l.google.com', 19302),
]


def _stun_request():
    tid = os.urandom(12)
    return struct.pack('>HHI', 0x0001, 0, 0x2112A442) + tid, tid


def _stun_parse(data, tid):
    if len(data) < 20 or data[8:20] != tid:
        return None
    mlen = struct.unpack('>H', data[2:4])[0]
    pos, end = 20, 20 + mlen
    while pos + 4 <= end:
        atype, alen = struct.unpack('>HH', data[pos:pos + 4])
        val = data[pos + 4:pos + 4 + alen]
        if atype == 0x0020 and alen >= 8 and val[1] == 1:
            xport = struct.unpack('>H', val[2:4])[0] ^ 0x2112
            xip = bytes(a ^ b for a, b in zip(val[4:8], struct.pack('>I', 0x2112A442)))
            return (socket.inet_ntoa(xip), xport)
        if atype == 0x0001 and alen >= 8 and val[1] == 1:
            return (socket.inet_ntoa(val[4:8]), struct.unpack('>H', val[2:4])[0])
        pos += 4 + alen + ((4 - alen % 4) % 4)
    return None


def discover_stun(lport=0, timeout=5.0, servers=None, log=None):
    """用公共 STUN（TCP）发现映射。返回 (保持连接的 sock, 映射)。

    连接保持期间每 25 秒发一次 Binding Request 保活；服务器断开时
    用同一本地端口重连——锥形 NAT 下映射不变。
    """
    last = None
    for host, port in (servers or PUBLIC_STUN):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            _reuse(s)
            if lport:
                s.bind(('0.0.0.0', int(lport)))
            s.settimeout(timeout)
            s.connect((host, port))
            req, tid = _stun_request()
            s.sendall(req)
            buf = b''
            while len(buf) < 20 or len(buf) < 20 + struct.unpack('>H', buf[2:4])[0]:
                d = s.recv(4096)
                if not d:
                    break
                buf += d
            m = _stun_parse(buf, tid)
            if not m:
                s.close()
                continue
            if log:
                log('公共 STUN %s:%d 映射 %s:%d' % (host, port, m[0], m[1]))
            _stun_keepalive(s, host, port)
            return s, m
        except Exception as e:
            last = e
            try:
                s.close()
            except Exception:
                pass
            continue
    raise ValueError('公共 STUN 全部不可用: %s' % last)


def _stun_keepalive(s, host, port):
    def loop():
        while True:
            time.sleep(25)
            try:
                req, _ = _stun_request()
                s.sendall(req)
                s.settimeout(5)
                s.recv(4096)
            except Exception:
                return
    t = threading.Thread(target=loop, name='stun-keep')
    t.daemon = True
    t.start()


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


def punch_loop(cands, lport, duration=90.0, log=None, refresh=None):
    """串行同时打开：常驻监听 + 逐个候选 bind 同端口 connect。

    关键教训：多个出向 socket 并发 bind 同一个本地端口会互相冲突，实际
    只有一个真正发出 SYN，其余候选等于没试。所以这里一次只挂一条出向
    连接，每个候选给 4 秒，失败立刻关掉换下一个；监听 socket 全程在线，
    对端的入向 SYN 随时能被接住（EIM+EIF 的 NAT 下这一条就够了）。
    """
    lst = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    _reuse(lst)
    lst_ok = True
    try:
        lst.bind(('0.0.0.0', int(lport)))
        lst.listen(8)
        lst.setblocking(False)
    except OSError as e:
        if log:
            log('同时打开：listen 绑定 %s 失败: %s' % (lport, e))
        lst_ok = False

    def accept_now():
        if not lst_ok:
            return None
        try:
            c, a = lst.accept()
            if log:
                log('同时打开：入向 SYN 到达（%s:%d）' % (a[0], a[1]))
            return c
        except (BlockingIOError, socket.timeout):
            return None
        except OSError:
            return None

    deadline = time.time() + duration
    tried = set()
    got = None
    while time.time() < deadline and got is None:
        pool = []
        for hp in (cands or []):
            k = (hp[0], int(hp[1]))
            if k not in tried:
                pool.append(k)
                tried.add(k)
        if refresh is not None:
            try:
                for hp in (refresh() or []):
                    k = (hp[0], int(hp[1]))
                    if k not in tried:
                        pool.append(k)
                        tried.add(k)
            except Exception:
                pass
        if not pool:
            # 所有候选轮过一遍，从头再来（NAT 映射可能刚失效）
            tried.clear()
            c = accept_now()
            if c is not None:
                got = c
                break
            time.sleep(1)
            continue
        for k in pool:
            if time.time() >= deadline:
                break
            d = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            _reuse(d)
            try:
                d.bind(('0.0.0.0', int(lport)))
                d.setblocking(False)
                d.connect_ex(k)
            except OSError:
                try:
                    d.close()
                except OSError:
                    pass
                continue
            inner = time.time() + 4.0
            while time.time() < inner and time.time() < deadline:
                c = accept_now()
                if c is not None:
                    got = c
                    break
                if _established(d):
                    if _self_connect(d, lport):
                        break
                    got = d
                    if log:
                        log('同时打开：出向转 ESTABLISHED %s:%d' % k)
                    break
                try:
                    if d.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) != 0:
                        break
                except OSError:
                    break
                time.sleep(0.05)
            if got is not None:
                break
            try:
                d.close()
            except OSError:
                pass

    if lst_ok:
        try:
            lst.close()
        except OSError:
            pass
    if got is None:
        raise socket.timeout('同时打开窗口内未成（试过 %d 个候选，%d 秒）'
                             % (len(tried), int(duration)))
    if got is not lst:
        try:
            got.setblocking(True)
            got.settimeout(None)
        except OSError:
            pass
    return got


def expand_ports(cands, span=32):
    """把候选展开成端口窗口，由近及远。

    实测两端都是对称 NAT：对 STUN 的映射端口和对本端的映射端口不是一个，
    所以对端通告过来的那一个端口必然打偏。但同一台 NAT 的映射端口是连续
    递增的（40530 → 40531，实测），真实端口就落在通告值附近，按窗口扫能
    命中。GNB 的 handle_ping_frame idx=0/1/2/4 也是这个思路。
    """
    out = []
    seen = set()
    for hp in cands:
        host, port = hp[0], int(hp[1])
        seq = [0]
        for d in range(1, int(span) + 1):
            seq.append(d)
            seq.append(-d)
        for d in seq:
            p = port + d
            if 1 <= p <= 65535 and (host, p) not in seen:
                seen.add((host, p))
                out.append((host, p))
    return out


def simultaneous_open(lport, cands, duration=120.0, log=None, per=2.5, span=32):
    """标准 TCP 同时打开：一条 socket 保持 SYN_SENT，等对方 SYN 撞上。

    抓包实测这一对 NAT 是对称型：映射端口随目标变化，对端通告的端口永远
    打偏（g9 发 14 个 SYN，g2 一个都没回）。所以这里不只是"同时打开"，
    还要按端口窗口扫描——对每个候选地址把端口展开成 ±span，由近及远逐个
    connect，每个只占 per 秒，一轮跑不完就继续到 deadline。

    调用前必须已经把占着 lport 的 STUN socket 关掉，否则 bind 冲突、SYN 发
    不出去——这是之前"多轮全失败"的隐藏原因。
    """
    log = log or (lambda _m: None)
    targets = expand_ports(cands, span)
    if log:
        log('同时打开 目标 %d 个（%d 条候选，窗口 ±%d）'
            % (len(targets), len(cands), int(span)))
    deadline = time.time() + duration
    while time.time() < deadline:
        for host, port in targets:
            if time.time() >= deadline:
                break
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            _reuse(s)
            try:
                s.bind(('0.0.0.0', int(lport)))
            except OSError as e:
                s.close()
                log('同时打开 bind %d 失败: %s' % (int(lport), e))
                time.sleep(0.5)
                continue
            s.setblocking(False)
            rc = s.connect_ex((host, port))
            end = min(time.time() + per, deadline)
            ok = False
            while time.time() < end:
                if rc == 0 or _established(s):
                    ok = True
                    break
                try:
                    if s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) != 0:
                        break
                except OSError:
                    break
                time.sleep(0.05)
            if ok:
                try:
                    s.setblocking(True)
                    s.settimeout(None)
                except OSError:
                    pass
                log('同时打开成功 %s:%d（本地端口 %d）' % (host, port, int(lport)))
                return s
            try:
                s.close()
            except OSError:
                pass
    raise socket.timeout('同时打开窗口 %d 秒内未成' % int(duration))


def listen_accept(lport, duration=90.0, log=None):
    """纯监听：在 lport 上等任意入向 SYN，接住就返回。

    这是零基础设施模式下最稳的一半——实测两端 NAT 都是 EIM+EIF，入向 SYN
    直接放行，只要这端有 listen 就能被对端的出向 SYN 打通。不再自己发
    SYN，避免同一本地端口 listen 与 dial 并存时的映射歧义。
    """
    lst = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    _reuse(lst)
    try:
        lst.bind(('0.0.0.0', int(lport)))
        lst.listen(8)
        lst.setblocking(False)
    except OSError as e:
        lst.close()
        raise ValueError('监听 %d 失败: %s' % (lport, e))
    deadline = time.time() + duration
    got = None
    try:
        while time.time() < deadline:
            try:
                conn, addr = lst.accept()
                got = conn
                if log:
                    log('打洞：入向 SYN 到达（%s:%d）' % (addr[0], addr[1]))
                break
            except (BlockingIOError, socket.timeout):
                time.sleep(0.05)
            except OSError:
                time.sleep(0.1)
    finally:
        try:
            lst.close()
        except OSError:
            pass
    if got is None:
        raise socket.timeout('监听 %d 秒无入向连接' % int(duration))
    return got


def dial_from(lport, cands, duration=90.0, log=None, refresh=None):
    """纯出向：用 lport 逐个候选 connect，谁先 ESTABLISHED 就返回谁。

    实测 EIM NAT 下，用 STUN 观测到的同一本地端口出向会复用同一公网映射，
    所以对端按这个映射打过来必然能进。这里一次只挂一条出向连接，失败立刻
    换下一个——并发多条会争抢同一本地端口，实际只有一条真发出 SYN。
    """
    deadline = time.time() + duration
    tried = set()
    while time.time() < deadline:
        pool = []
        for hp in (cands or []):
            k = (hp[0], int(hp[1]))
            if k not in tried:
                pool.append(k)
                tried.add(k)
        if refresh is not None:
            try:
                for hp in (refresh() or []):
                    k = (hp[0], int(hp[1]))
                    if k not in tried:
                        pool.append(k)
                        tried.add(k)
            except Exception:
                pass
        if not pool:
            time.sleep(1)
            tried.clear()
            continue
        for k in pool:
            if time.time() >= deadline:
                break
            d = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            _reuse(d)
            try:
                d.bind(('0.0.0.0', int(lport)))
                d.setblocking(False)
                d.connect_ex(k)
            except OSError as e:
                if log:
                    log('打洞：出向绑定/连接 %s:%d 失败: %s' % (k[0], k[1], e))
                try:
                    d.close()
                except OSError:
                    pass
                continue
            inner = time.time() + 4.0
            ok = False
            while time.time() < inner and time.time() < deadline:
                if _established(d):
                    if _self_connect(d, lport):
                        break
                    if log:
                        log('打洞：出向转 ESTABLISHED %s:%d' % k)
                    ok = True
                    break
                try:
                    if d.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) != 0:
                        break
                except OSError:
                    break
                time.sleep(0.05)
            if ok:
                try:
                    d.setblocking(True)
                    d.settimeout(None)
                except OSError:
                    pass
                return d
            try:
                d.close()
            except OSError:
                pass
    raise socket.timeout('出向打洞窗口内未成（试过 %d 个候选，%d 秒）'
                         % (len(tried), int(duration)))


def freq_filter(pairs):
    """按 IP 出现频率过滤候选，剔除公共 DHT 投毒。

    合法对端从同一个稳定公网 IP 反复通告（重启换端口、IP 不变），投毒/
    爬取者注入的是随机单发 IP。只保留出现次数最多的那个 IP 的候选；
    若所有 IP 都只出现一次（信令刚起步）则不过滤，避免误杀。
    """
    cnt = {}
    for h, _p in pairs:
        cnt[h] = cnt.get(h, 0) + 1
    if not cnt:
        return pairs
    mx = max(cnt.values())
    if mx < 2:
        return pairs
    keep = set(h for h, c in cnt.items() if c == mx)
    return [(h, p) for h, p in pairs if h in keep]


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
                 relay_port=0, retry=1, is_server=False, peer_dev=None,
                 udp=True):
        from okrp_dht import DHTNode
        # UDP 优先：TCP 在这对网络上映射端口随目标变，扫描无解；UDP 端口固定
        self.udp_mode = bool(udp)
        self._udp_sock = None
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
        self.bt_mode = self.relay_name in ('stun', 'public', '')
        self.is_server = bool(is_server)
        self._bt_cands = []
        self._bad_peers = set()
        self._bt_out_ih = None
        self._bt_in_ih = None
        # tracker 信令优先于 DHT：一个设备一个 swarm，秒级拿到对端
        self._tr_cands = []
        self._tr_ok = False
        # 服务端讲自己的 swarm；客户端一上来就要知道自己要连谁，
        # 否则永远不 announce，swarm 里只剩服务端一个
        self._tr_dev = self.my_dev if self.is_server else (
            str(peer_dev) if peer_dev else None)
        if self.bt_mode:
            # 零自建基础设施：公共 STUN 发现映射，公共 DHT 交换信令
            if self.udp_mode:
                from okrp_udp import discover_stun_udp
                self._udp_sock, self.mapping = discover_stun_udp(log=self._emit)
                self.keep = self._udp_sock
                self.lport = self._udp_sock.getsockname()[1]
            else:
                self.keep, self.mapping = discover_stun(log=self._emit)
            if self.is_server:
                from okrp_btdht import name_infohash
                self._bt_out_ih = name_infohash(self.my_dev + ':tcp')
                self._bt_in_ih = name_infohash(self.my_dev + ':tcp:in')
            self._bt_start()
            self._finish_init(None, auto_dht)
            return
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
        self._finish_init(relay_dht, auto_dht)

    def _finish_init(self, relay_dht, auto_dht):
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
        if self.bt_mode:
            if self._bt_out_ih is None:
                from okrp_btdht import name_infohash
                # 客户端：写进服务端的收件箱，读服务端自己的键
                self._bt_out_ih = name_infohash(str(target_dev) + ':tcp:in')
                self._bt_in_ih = name_infohash(str(target_dev) + ':tcp')
            if self._tr_dev is None:
                self._tr_dev = str(target_dev)
                self._tr_kick.set()
            self._bt_kick.set()
            return True
        return self.node.announce_signal(self.key_for(target_dev), self.my_dev,
                                         addrs=[self.mapping], peers=self.boot)

    def collect(self):
        """取对端写给我的地址，排除自己写的。"""
        if self.bt_mode:
            self._bt_kick.set()
            return list(self._tr_cands) + list(self._bt_cands)
        items = self.node.fetch_signal(self.key_for(self.my_dev), peers=self.boot)
        return [x for x in items if x[0] != self.my_dev]

    def _bt_good(self):
        """bt_mode 候选去掉已拉黑的投毒/失效地址，返回 [(host, port)]。

        tracker 的地址单独放着不去频次过滤——swarm 里本来就只有一两条。
        """
        # 只认最近的通告：候选是累积的，两小时前对端的映射端口早变了，
        # 一直留着会让服务端每轮都向一堆死端口扫 40 秒，纯空转。
        now = time.time()
        live = getattr(self, 'cand_ttl', 120.0)

        def fresh(items):
            out = []
            for _d, h, p, ts in (items or []):
                k = (h, int(p))
                if k in self._bad_peers:
                    continue
                if ts and now - ts > live:
                    continue
                out.append(k)
            return out

        tr = fresh(self._tr_cands)
        dh = fresh(self._bt_cands)
        out, seen = [], set()
        for k in tr + freq_filter(dh):
            if k not in seen:
                seen.add(k)
                out.append(k)
        return out

    def mark_bad(self, host, port):
        """握手验签失败的地址拉黑，后续打洞不再试它。"""
        self._bad_peers.add((host, int(port)))

    # ---- 公共 tracker 信令（bt_mode，优先于 DHT）
    def _start_tracker(self):
        """每 15 秒向公共 tracker announce 一次，拿同 swarm 的地址。

        announce 上报的 port 用 STUN 测得的 TCP 映射端口，所以 tracker 回显的
        address 直接就是能打洞的地址。tracker 也会回显自己，剔掉即可。
        """

        def loop():
            from okrp_btdht import name_infohash
            from okrp_tracker import swarm_peers
            while True:
                dev = self._tr_dev
                if dev:
                    try:
                        ih = name_infohash(str(dev) + ':punch')
                        peers, name = swarm_peers(ih, self.mapping[1], timeout=4.0)
                        out = []
                        for ip, port in peers:
                            if (ip, int(port)) == (self.mapping[0], int(self.mapping[1])):
                                continue
                            out.append(('bt-peer', ip, int(port), time.time()))
                        self._tr_cands = out
                        if out:
                            self._tr_ok = True
                        self._emit('公共 tracker %s 通告 %s:%d 收到 %d 条'
                                   % (name, self.mapping[0], self.mapping[1], len(out)))
                    except Exception as e:
                        self._emit('公共 tracker 不可用: %s' % e)
                self._tr_kick.wait(15)
                self._tr_kick.clear()

        t = threading.Thread(target=loop, name='tr-signal')
        t.daemon = True
        t.start()

    # ---- 公共 DHT 信令（bt_mode，tracker 的兜底）
    def _bt_start(self):
        self._bt_kick = threading.Event()
        self._tr_kick = threading.Event()
        self._start_tracker()

        def loop():
            from okrp_btdht import BTDHT
            node = BTDHT()
            n = node.bootstrap()
            self._emit('公共 DHT 引导节点 %d 个' % n)
            while True:
                try:
                    # 引导可能拿到 0 个节点（UDP 瞬时不通），节点太少就重引导，
                    # 否则路由表永远空、再也不通告
                    if len(node.nodes) < 8:
                        n = node.bootstrap()
                        self._emit('公共 DHT 重新引导节点 %d 个' % n)
                    if self._bt_out_ih is not None:
                        _, tokens = node.get_peers(self._bt_out_ih, timeout=25)
                        if tokens:
                            ok = node.announce(self._bt_out_ih, tokens, self.mapping[1])
                            self._emit('公共 DHT 通告映射 %s:%d（%d 条）'
                                       % (self.mapping[0], self.mapping[1], ok))
                    if self._bt_in_ih is not None:
                        found, _ = node.get_peers(self._bt_in_ih, timeout=25)
                        cands = []
                        for ip, port in found:
                            if (ip, port) == self.mapping:
                                continue
                            cands.append(('bt-peer', ip, int(port), time.time()))
                        if cands:
                            self._bt_cands = cands
                            self._emit('公共 DHT 收到对端映射 %d 条' % len(cands))
                except Exception as e:
                    self._emit('公共 DHT 信令出错: %s' % e)
                self._bt_kick.wait(45)
                self._bt_kick.clear()
        t = threading.Thread(target=loop, name='bt-signal')
        t.daemon = True
        t.start()

    def _rekeep(self):
        """打完洞把 STUN 保活 socket 抢回同一个本地端口。

        对称 NAT 下映射端口虽然随目标变，但同一本地端口是唯一能复用的锚，
        丢了它每轮都要重新猜，得不偿失。
        """
        try:
            self.keep.close()
        except Exception:
            pass
        try:
            self.keep, self.mapping = discover_stun(lport=self.lport, log=self._emit)
            self.lport = self.keep.getsockname()[1]
        except Exception as e:
            self._emit('重建 STUN 保活失败: %s' % e)

    def attempt_udp(self, target_dev, duration=60.0):
        """UDP 打洞：STUN 拿映射 → 通告 → 取候选 → 双向互发 → 可靠流。

        这条才通。TCP 那套映射端口随目标变，扫 200 个目标全是空；UDP 的
        映射端口是固定值，双方互发一遍就命中（实测 12 万包零丢）。
        """
        from okrp_udp import discover_stun_udp, udp_punch, UdpStream
        if getattr(self, '_udp_sock', None) is None:
            self._udp_sock, mapping = discover_stun_udp(log=self._emit)
            self.mapping = mapping
            self._emit('UDP 映射 %s:%d 本地端口 %d'
                       % (mapping[0], mapping[1], self._udp_sock.getsockname()[1]))
        mine = (self.mapping or ('', 0))[0]
        self.publish(target_dev)
        deadline = time.time() + 120
        cands = [c for c in self._bt_good() if c[0] != mine]
        while time.time() < deadline and not cands:
            time.sleep(2)
            cands = [c for c in self._bt_good() if c[0] != mine]
        if not cands:
            raise socket.timeout('UDP 打洞：%s 还没有通告地址' % target_dev)
        self._emit('UDP 打洞候选 %r' % (cands,))
        peer = udp_punch(self._udp_sock, cands, duration=duration, log=self._emit)
        sock = self._udp_sock
        self._udp_sock = None          # 交给流接管，下一轮重新发现
        return UdpStream(sock, peer, log=self._emit)

    def attempt(self, target_dev, timeout=6.0):
        """通告一次 + 取候选 + 同时打开。失败抛异常。"""
        self.publish(target_dev)
        cands = self.collect()
        if self.bt_mode:
            # 公共 DHT 一轮信令要几十秒，先等候选到位
            deadline = time.time() + 150
            cands = self._bt_good()
            while time.time() < deadline and not cands:
                time.sleep(3)
                cands = self._bt_good()
            if not cands:
                raise socket.timeout('TCP 打洞：%s 还没有通告地址' % target_dev)
            # 自己的出口地址没有意义，白占一半扫描时间
            mine = (self.mapping or ('', 0))[0]
            cands = [c for c in cands if c[0] != mine]
            if not cands:
                raise socket.timeout('TCP 打洞：%s 的候选全是本机地址' % target_dev)
            self._emit('TCP 打洞候选 %r' % (cands,))
            # NAT 是地址相关过滤：必须双方都出向 SYN 才开洞，所以这里是
            # 标准同时打开。先把 STUN 保活 socket 让出来，否则 bind 冲突
            try:
                self.keep.close()
            except OSError:
                pass
            try:
                sock = simultaneous_open(self.lport, cands, duration=120.0,
                                         log=self._emit, span=32, per=1.5)
            finally:
                # 保活 socket 让出去必须拿回来，否则下一轮 lport 由内核重分，
                # 通告出去的映射端口作废，对外彻底不可达
                self._rekeep()
            try:
                peer = sock.getpeername()
            except OSError:
                peer = ('?', 0)
            self._emit('TCP 打洞成功 对端 %s:%d（本地端口 %d）'
                       % (peer[0], peer[1], self.lport))
            return sock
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

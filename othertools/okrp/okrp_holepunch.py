#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""TCP 打洞真实链路验证工具（纯标准库）。

okrp_symnat.py 验证的是 UDP 行为，不能直接推断 TCP 打洞。这个工具用一台
公网机器做 rendezvous，让两台位于不同 NAT 后的真实主机互相打洞，把
"TCP 同时打开到底能不能成"这件事实测出来。

三个角色：

  relay（公网机器上跑，例如 VPS）
      python3 okrp_holepunch.py relay --port 9101 --probe-port 9102

  peer（NAT 后的机器各跑一个，id 不同）
      python3 okrp_holepunch.py peer --id A --relay <公网IP>:9101 \
              --probe <公网IP>:9102 --port 7791

流程：

  1. peer 用固定本地端口 P0 连 relay 的信令端口，relay 记录它看到的
     源地址 (IP, Port)，这就是这条连接在 NAT 上的映射；
  2. peer 再用同一个本地端口连 relay 的探测端口，比较两次被看到的映射
     端口是否相同：相同 → 地址无关映射（锥形，打洞可行）；不同 → 对称
     NAT（每个目的地一个新端口，对方的目标端口可能失效）；
  3. relay 把两端的映射互相告诉对方；
  4. 双方各自 bind 本地端口后同时 listen 和 connect 对方映射，入向 SYN
     与出向 SYN 在 NAT 上交叉，建立连接；
  5. 双方在连接上互发一行数据确认双向可达。

关键约束：打洞能成的前提是 NAT 对"已经建立过映射的本地端口"放行来自
同一目标的入向 SYN。锥形 NAT 满足，对称 NAT 基本不满足——这一步的结果
就是实测结论。
"""

import os
import socket
import sys
import threading
import time

CONNECT_TIMEOUT = 8.0
HOLE_TIMEOUT = 8.0


def _reuse_addr(s):
    """监听 socket 只开 SO_REUSEADDR。绝不能开 SO_REUSEPORT——那会让多个
    relay 实例同时绑上同一端口，连接被内核随机分摊，日志与状态全乱。"""
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)


def _reuse(s):
    """peer 侧需要同一本地端口被多个 socket 绑定，才开 SO_REUSEPORT。"""
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    except (OSError, AttributeError):
        pass


def _readline(sock, timeout=10.0):
    sock.settimeout(timeout)
    buf = b''
    while b'\n' not in buf:
        data = sock.recv(256)
        if not data:
            return None
        buf += data
    return buf.split(b'\n', 1)[0].decode('utf-8', 'replace').strip()


def _sendline(sock, text):
    sock.sendall((text + '\n').encode())


# ------------------------------------------------------------------ relay
class Relay(object):
    def __init__(self, port, probe_port, log=print):
        self.port = port
        self.probe_port = probe_port
        self.log = log
        self.lock = threading.Lock()
        self.peers = {}        # id -> (conn, (host, port))
        self.order = []

    def start(self):
        threading.Thread(target=self._probe_loop, daemon=True).start()
        self._sig_loop()

    def _probe_loop(self):
        """探测端口：只回答“我看到你的地址是多少”，然后关闭。

        用固定本地端口连这里，再和连信令端口的映射对比，就能判断 NAT 是否
        按目的地分配端口。
        """
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        _reuse_addr(srv)
        srv.bind(('0.0.0.0', self.probe_port))
        srv.listen(16)
        while True:
            try:
                conn, addr = srv.accept()
            except OSError:
                return
            try:
                _sendline(conn, 'PROBE %s %d' % (addr[0], addr[1]))
                time.sleep(0.3)
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def _sig_loop(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        _reuse_addr(srv)
        srv.bind(('0.0.0.0', self.port))
        srv.listen(16)
        self.log('relay 信令 %d / 探测 %d 就绪' % (self.port, self.probe_port))
        while True:
            try:
                conn, addr = srv.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn, addr), daemon=True).start()

    def _handle(self, conn, addr):
        try:
            line = _readline(conn, 15.0)
            if not line:
                conn.close()
                return
            parts = line.split()
            if len(parts) < 2 or parts[0] != 'HELLO':
                conn.close()
                return
            pid = parts[1]
            mapped = (addr[0], addr[1])
            _sendline(conn, 'MY %s %d' % mapped)
            with self.lock:
                self.peers[pid] = (conn, mapped)
                if pid not in self.order:
                    self.order.append(pid)
                ready = len(self.order) >= 2
                a, b = self.order[0], self.order[1] if len(self.order) > 1 else None
            self.log('[%s] 接入 %s:%d' % (pid, mapped[0], mapped[1]))
            if ready:
                ca, ma = self.peers[a]
                cb, mb = self.peers[b]
                _sendline(ca, 'PEER %s %d' % mb)
                _sendline(cb, 'PEER %s %d' % ma)
                self.log('已交换映射: %s=%s:%d  %s=%s:%d' % (a, ma[0], ma[1], b, mb[0], mb[1]))
            # 等结果
            while True:
                try:
                    res = _readline(conn, 120.0)
                except Exception:
                    break
                if not res:
                    break
                self.log('[%s] %s' % (pid, res))
                if res.startswith('DONE'):
                    break
        except Exception as e:
            self.log('处理异常: %s' % e)
        finally:
            try:
                conn.close()
            except OSError:
                pass
            with self.lock:
                for k, (c, _) in list(self.peers.items()):
                    if c is conn:
                        self.peers.pop(k, None)
                        if k in self.order:
                            self.order.remove(k)


# ------------------------------------------------------------------ peer
def _bind_connect(laddr_port, dst, timeout=CONNECT_TIMEOUT):
    """bind 死本地端口后连 dst（非阻塞 connect，返回 socket 与是否立即成功）。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    _reuse(s)
    s.bind(('0.0.0.0', laddr_port))
    s.setblocking(False)
    rc = s.connect_ex(dst)
    return s, rc


def _established(s):
    try:
        err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
    except OSError:
        return False, -1
    if err != 0:
        return False, err
    try:
        s.getpeername()
    except OSError:
        return False, 0
    return True, 0


def run_peer(pid, relay_host, relay_port, probe_port, lport, log=print):
    # ---- 1. 信令连接，拿到自己的映射
    p0 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    _reuse(p0)
    p0.bind(('0.0.0.0', lport))
    p0.settimeout(CONNECT_TIMEOUT)
    p0.connect((relay_host, relay_port))
    log('[%s] 信令连接 %s:%d，本地端口 %d' % (pid, relay_host, relay_port, lport))
    _sendline(p0, 'HELLO %s %d' % (pid, lport))
    mine = _readline(p0, 10.0)
    if not mine or not mine.startswith('MY '):
        log('[%s] 没拿到自己的映射: %r' % (pid, mine))
        return 2
    mp = mine.split()
    my_ip, my_port = mp[1], int(mp[2])
    log('[%s] relay 看到的映射 %s:%d' % (pid, my_ip, my_port))

    # ---- 2. 用同一个本地端口连探测端口，判断 NAT 是否按目的地换端口
    nat_type = 'unknown'
    probe_map = None
    try:
        p1, rc = _bind_connect(lport, (relay_host, probe_port))
        deadline = time.time() + CONNECT_TIMEOUT
        while time.time() < deadline:
            ok, _ = _established(p1)
            if ok:
                break
            time.sleep(0.05)
        else:
            ok = False
        if ok:
            line = _readline(p1, 5.0)
            if line and line.startswith('PROBE '):
                q = line.split()
                probe_map = (q[1], int(q[2]))
                nat_type = 'cone' if probe_map[1] == my_port else 'symmetric'
        try:
            p1.close()
        except OSError:
            pass
    except OSError as e:
        log('[%s] 探测端口连接失败（不影响打洞判定）: %s' % (pid, e))
    if probe_map:
        log('[%s] 探测映射 %s:%d → NAT 判定 %s（%s）'
            % (pid, probe_map[0], probe_map[1], nat_type,
               '同一本地端口对不同目的用同一映射' if nat_type == 'cone'
               else '同一本地端口对不同目的换端口，属对称 NAT'))
    else:
        log('[%s] NAT 类型未判定（探测端口不可用），继续尝试打洞' % pid)

    # ---- 3. 等对方映射
    line = _readline(p0, 45.0)
    if not line or not line.startswith('PEER '):
        log('[%s] 没等到对端: %r' % (pid, line))
        return 3
    q = line.split()
    peer_addr = (q[1], int(q[2]))
    log('[%s] 对端映射 %s:%d，开始打洞（本地端口 %d）' % (pid, peer_addr[0], peer_addr[1], lport))

    # ---- 4. 同时 listen + connect
    lst = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    _reuse(lst)
    try:
        lst.bind(('0.0.0.0', lport))
        lst.listen(4)
        lst_ok = True
    except OSError as e:
        log('[%s] listen 绑定 %d 失败: %s' % (pid, lport, e))
        lst_ok = False

    dial, rc = _bind_connect(lport, peer_addr)
    if rc not in (0,) and rc not in (115, 11, 36, 150):
        log('[%s] 出向 connect 立即失败 rc=%d' % (pid, rc))

    result = None
    t0 = time.time()
    accepted = None
    while time.time() - t0 < HOLE_TIMEOUT:
        if lst_ok:
            try:
                lst.settimeout(0.2)
                conn, addr = lst.accept()
                accepted = (conn, addr)
                log('[%s] 入向 SYN 到达（来自 %s:%d），accept 成功' % (pid, addr[0], addr[1]))
                break
            except socket.timeout:
                pass
            except OSError:
                lst_ok = False
        ok, err = _established(dial)
        if ok:
            result = ('dial', dial)
            log('[%s] 出向 connect 转 ESTABLISHED，同时打开成立' % pid)
            break
        time.sleep(0.05)

    if result is None and accepted is None:
        log('[%s] 打洞失败：%d 秒内既没有入向 SYN，出向也没连通（NAT 判定 %s）'
            % (pid, int(HOLE_TIMEOUT), nat_type))
        try:
            _sendline(p0, 'DONE fail nat=%s' % nat_type)
        except OSError:
            pass
        return 4

    sock = result[1] if result else accepted[0]
    # 清掉另一条
    if accepted and result:
        try:
            accepted[0].close()
        except OSError:
            pass
    if lst_ok:
        try:
            lst.close()
        except OSError:
            pass

    # ---- 5. 双向确认
    try:
        sock.setblocking(True)
        sock.settimeout(5.0)
        sock.sendall(('PING %s\n' % pid).encode())
        data = b''
        deadline = time.time() + 5.0
        while b'\n' not in data and time.time() < deadline:
            chunk = sock.recv(128)
            if not chunk:
                break
            data += chunk
        got = data.decode('utf-8', 'replace').strip()
        if got.startswith('PING'):
            log('[%s] 双向确认成功：收到 %r' % (pid, got))
            try:
                _sendline(p0, 'DONE ok nat=%s via=%s peer=%s:%d'
                          % (nat_type, 'dial' if result else 'accept',
                             peer_addr[0], peer_addr[1]))
            except OSError:
                pass
            return 0
        log('[%s] 连接已建立但没收到对端数据: %r' % (pid, got))
        try:
            _sendline(p0, 'DONE half nat=%s' % nat_type)
        except OSError:
            pass
        return 5
    except Exception as e:
        log('[%s] 双向确认异常: %s' % (pid, e))
        return 6
    finally:
        try:
            sock.close()
        except OSError:
            pass


def main(argv):
    if not argv:
        print(__doc__)
        return 1
    role = argv[0]
    opts = {}
    i = 1
    while i < len(argv):
        if argv[i].startswith('--'):
            k = argv[i][2:]
            v = argv[i + 1] if i + 1 < len(argv) else ''
            opts[k] = v
            i += 2
        else:
            i += 1
    if role == 'relay':
        r = Relay(int(opts.get('port', 9101)), int(opts.get('probe-port', 9102)))
        r.start()
        return 0
    if role == 'peer':
        rp = opts.get('relay', '127.0.0.1:9101').split(':')
        pp = opts.get('probe', '%s:9102' % rp[0]).split(':')
        return run_peer(opts.get('id', 'A'), rp[0], int(rp[1]), int(pp[1]),
                        int(opts.get('port', 7791)))
    print('未知角色: %s' % role)
    return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

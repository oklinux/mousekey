#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""okrp P2P 模块（阶段3）：TCP 同时打开（simultaneous open）打洞 + DHT 信令。

原理：
- 两端都 bind 同一个本地端口（SO_REUSEADDR），各自同时向对方该端口发起 TCP 连接；
- 两个 SYN 交叉后内核把这条连接当作 simultaneous open 完成，不依赖任何一方先有监听；
- 信令（谁在哪个地址、哪个端口）走 DHT 的短 TTL 记录，只做引导，不做流量中转；
- 握手仍然走 okrp 的 Ed25519 双向验签，因此信令被伪造最多导致连不上，不能冒充对端。
"""

import socket
import time

SIO_TIMEOUT = 15.0


def simultaneous_connect(port, peer_host, timeout=SIO_TIMEOUT, round_ms=200):
    """绑定 port 并反复向 peer_host:port 发起连接，成功返回已连接 socket。"""
    deadline = time.time() + timeout
    last_err = None
    while time.time() < deadline:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(('0.0.0.0', port))
        except OSError as e:
            last_err = e
            s.close()
            time.sleep(0.2)
            continue
        s.setblocking(False)
        try:
            rc = s.connect_ex((peer_host, port))
        except OSError as e:
            last_err = e
            s.close()
            time.sleep(0.2)
            continue
        t0 = time.time()
        while time.time() - t0 < 1.0:
            try:
                err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            except OSError:
                err = 0
            if err == 0:
                try:
                    s.getpeername()
                    s.setblocking(True)
                    s.settimeout(None)
                    return s
                except OSError:
                    pass
            time.sleep(0.05)
            if rc not in (0, 115, 11, 36):  # 非 EINPROGRESS 视为失败
                break
        s.close()
        last_err = last_err or '同时打开未完成'
        time.sleep(round_ms / 1000.0)
    raise socket.timeout('同时打开超时: %s:%d (%s)' % (peer_host, port, last_err))


def punch_connect(port, peer_host, timeout=SIO_TIMEOUT, log=None):
    """混合打洞：同一端口既被动 accept 又主动 connect，谁先成功用谁。

    - 一端有公网/端口映射时，另一端主动 connect 即可命中；
    - 两端都在宽松 NAT 后时，双方外发都会在 NAT 上开洞，任意方向的 SYN 都能穿过去；
    - 两端都对称 NAT 时大概率失败，此时按规划降级到 DHT 小流量通道。
    """
    deadline = time.time() + timeout
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        listener.bind(('0.0.0.0', port))
        listener.listen(4)
    except OSError:
        listener.close()
        raise
    listener.setblocking(False)
    out = None
    last_err = None
    try:
        while time.time() < deadline:
            if out is None:
                out = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                out.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                out.setblocking(False)
                try:
                    out.connect_ex((peer_host, port))
                except OSError as e:
                    last_err = e
                    out.close()
                    out = None
            rlist = [listener] + ([out] if out else [])
            import select
            try:
                ready, _, _ = select.select(rlist, [], [], 0.2)
            except OSError:
                ready = []
            for sk in ready:
                if sk is listener:
                    try:
                        conn, addr = listener.accept()
                    except OSError:
                        continue
                    conn.setblocking(True)
                    conn.settimeout(None)
                    if log:
                        log.info('打洞成功（被动接受）来自 %s:%d', addr[0], addr[1])
                    return conn
                else:
                    err = sk.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                    if err == 0:
                        try:
                            sk.getpeername()
                        except OSError:
                            continue
                        sk.setblocking(True)
                        sk.settimeout(None)
                        if log:
                            log.info('打洞成功（主动连接）到 %s:%d', peer_host, port)
                        return sk
                    last_err = 'connect errno %d' % err
                    sk.close()
                    out = None
        raise socket.timeout('打洞超时: %s:%d (%s)' % (peer_host, port, last_err))
    finally:
        try:
            listener.close()
        except Exception:
            pass


def external_of(dht_node, peers):
    """通过 DHT 节点观察自己的外部地址（(ip, port)）。"""
    for host, port in peers:
        try:
            return dht_node.observe((host, int(port)))
        except Exception:
            continue
    return None

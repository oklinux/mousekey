#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""okrp DHT 小流量通道（阶段4）。

用途：IPv6 直连和 IPv4 打洞都失败时，用 DHT 节点转发 okrp 的控制帧。
限制（按规划）：单包 ≤ 512 字节、速率 ≤ 64 KB/s、空闲 60 秒断开。
只允许小流量（交互式 shell、控制指令），大流量明确禁止。
"""

import socket
import threading
import time

MTU = 512
RATE = 64 * 1024          # 字节/秒
IDLE = 60                 # 秒
BUF_MAX = 4 * 1024 * 1024


class SmallEndpoint(object):
    """把 DHT 的 xfer/xferin 包装成可当 socket 用的对象（sendall/recv/settimeout/close）。"""

    def __init__(self, node, peers, dev, peer_dev, mtu=MTU, rate=RATE, idle=IDLE, log=None,
                 advertise=None):
        self.node = node
        self.peers = list(peers)
        self.dev = dev
        self.peer_dev = peer_dev
        self.mtu = mtu
        self.rate = rate
        self.idle = idle
        self.log = log
        self.advertise = advertise
        self.buf = bytearray()
        self.lock = threading.Lock()
        self.last_rx = time.time()
        self.closed = False
        self.seq = 0
        self.queue = node.subscribe(peer_dev)
        self.tokens = float(rate)
        self.token_ts = time.time()
        self.attach()

    # ---- 登记与限速
    def attach(self):
        """向引导节点登记 dev → 可达地址；登记失败则该节点无法回包，必须重试到成功。"""
        adv_host, adv_port = self.advertise or (self._local_host(), self.node.addr[1])
        last = None
        for attempt in range(5):
            ok = 0
            for host, port in self.peers:
                try:
                    r = self.node._rpc((host, int(port)), 'attach',
                                       {'id': self.node.id, 'dev': self.dev,
                                        'host': adv_host, 'port': int(adv_port)},
                                       timeout=2.0)
                    if r.get('ok'):
                        ok += 1
                except Exception as e:
                    last = e
            if ok:
                return ok
            time.sleep(0.3)
        raise OSError('DHT attach 失败: %s' % last)

    def _local_host(self):
        host = self.node.addr[0]
        if host in ('::', '0.0.0.0', ''):
            try:
                host = socket.gethostbyname(socket.gethostname())
            except Exception:
                host = '127.0.0.1'
        return host

    def _throttle(self, n):
        now = time.time()
        self.tokens = min(self.rate, self.tokens + (now - self.token_ts) * self.rate)
        self.token_ts = now
        if self.tokens < n:
            need = (n - self.tokens) / float(self.rate)
            time.sleep(need)
            self.tokens = 0
            self.token_ts = time.time()
        else:
            self.tokens -= n

    # ---- 发送
    def sendall(self, data):
        if isinstance(data, (bytes, bytearray)):
            payload = bytes(data)
        else:
            payload = bytes(data)
        chunks = [payload[i:i + self.mtu] for i in range(0, len(payload), self.mtu)] or [b'']
        for chunk in chunks:
            if self.closed:
                raise OSError('DHT 通道已关闭')
            self._throttle(len(chunk))
            self.seq += 1
            sent = False
            last_err = None
            for attempt in range(3):
                for host, port in self.peers:
                    try:
                        r = self.node._rpc((host, int(port)), 'xfer',
                                           {'id': self.node.id, 'dev': self.dev,
                                            'to': self.peer_dev, 'payload': chunk,
                                            'seq': self.seq}, timeout=2.0,
                                           sock=self.node._sock_for((host, int(port))))
                        if r.get('ok'):
                            sent = True
                            break
                    except Exception as e:
                        last_err = e
                        continue
                if sent:
                    break
            if not sent:
                raise OSError('DHT 转发失败（没有可用节点）: %s' % last_err)
        return len(payload)

    # ---- 接收
    def _fill(self):
        with self.node._store_lock:
            items = self.queue[:]
            del self.queue[:]
        for dev, payload, seq in items:
            if dev != self.peer_dev:
                continue
            with self.lock:
                if len(self.buf) < BUF_MAX:
                    self.buf.extend(payload or b'')
                self.last_rx = time.time()

    def recv(self, n=MTU):
        deadline = None
        while True:
            self._fill()
            with self.lock:
                if self.buf:
                    take = bytes(self.buf[:n])
                    del self.buf[:n]
                    return take
            if self.closed:
                return b''
            if time.time() - self.last_rx > self.idle:
                self.closed = True
                return b''
            time.sleep(0.02)
            if deadline is None:
                deadline = time.time() + 5

    def settimeout(self, v):
        pass

    def close(self):
        self.closed = True
        if getattr(self, 'own_node', False):
            try:
                self.node.close()
            except Exception:
                pass


def build_endpoint(node, peers, dev, peer_dev, log=None):
    return SmallEndpoint(node, peers, dev, peer_dev, log=log)

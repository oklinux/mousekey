#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""okrp DHT 小流量通道（阶段4）。

用途：IPv6 直连和 IPv4 打洞都失败时，用 DHT 节点转发 okrp 的控制帧。
限制（按规划）：单包 ≤ 512 字节、速率 ≤ 64 KB/s、空闲 60 秒断开。
只允许小流量（交互式 shell、控制指令），大流量明确禁止。

实现要点：
- 发送用滑动窗口（多片在途并发），避免每片一问一答把吞吐压在 20KB/s；
- 每片带单调 seq，接收侧按 seq 重排后按序交付，丢掉重复片；
- 令牌桶做全局限速，窗口再大也不会超过 rate；
- 任一片重试后仍失败即整条通道判死，上层隧道随之关闭。
"""

import collections
import socket
import threading
import time

MTU = 512
RATE = 64 * 1024          # 字节/秒
IDLE = 60                 # 秒
BUF_MAX = 4 * 1024 * 1024
WINDOW = 8                # 在途分片数
BURST = WINDOW * MTU      # 突发额度 = 一个窗口，避免短传输瞬间冲过限速
MAX_PENDING = 256         # 待发分片上限（背压），256*512 = 128KB
OOO_MAX = 512             # 乱序缓存上限


class SmallEndpoint(object):
    """把 DHT 的 xfer/xferin 包装成可当 socket 用的对象（sendall/recv/settimeout/close）。"""

    def __init__(self, node, peers, dev, peer_dev, mtu=MTU, rate=RATE, idle=IDLE, log=None,
                 advertise=None, window=WINDOW):
        self.node = node
        self.peers = list(peers)
        self.dev = dev
        self.peer_dev = peer_dev
        self.mtu = mtu
        self.rate = rate
        self.idle = idle
        self.log = log
        self.advertise = advertise
        self.window = window
        self.buf = bytearray()
        self.lock = threading.Lock()
        self.last_rx = time.time()
        self.closed = False
        self.seq = 0
        self.expect_seq = 1
        self.ooo = {}
        self.err = None
        self.queue = node.subscribe(peer_dev)
        self.next_free = time.time() + BURST / float(rate)   # 初始突发额度一个窗口
        self.token_lock = threading.Lock()
        self.pending = collections.deque()
        self.cond = threading.Condition()
        self.attach()
        self._start_senders()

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
        """预约式限速：按字节给每个分片排一个发送时刻，不占锁 sleep、不丢额度。"""
        cost = n / float(self.rate)
        with self.token_lock:
            now = time.time()
            start = max(now, self.next_free)
            self.next_free = start + cost
        delay = start - now
        if delay > 0:
            time.sleep(min(delay, 1.0))

    # ---- 发送（窗口流水）
    def _start_senders(self):
        for i in range(max(1, self.window)):
            t = threading.Thread(target=self._sender_loop, daemon=True)
            t.start()

    def _sender_loop(self):
        while True:
            with self.cond:
                while not self.pending and not self.closed:
                    self.cond.wait(0.5)
                if not self.pending:
                    if self.closed:
                        return
                    continue
                seq, chunk = self.pending.popleft()
                self.cond.notify_all()      # 唤醒被背压卡住的 sendall
            if self.closed:
                return
            try:
                self._throttle(len(chunk))
                self._send_chunk(chunk, seq)
            except Exception as e:
                self.err = e
                self.closed = True
                with self.cond:
                    self.cond.notify_all()
                return

    def _send_chunk(self, chunk, seq):
        last_err = None
        for attempt in range(3):
            for host, port in self.peers:
                try:
                    r = self.node._rpc((host, int(port)), 'xfer',
                                       {'id': self.node.id, 'dev': self.dev,
                                        'to': self.peer_dev, 'payload': chunk,
                                        'seq': seq}, timeout=2.0,
                                       sock=self.node._sock_for((host, int(port))))
                    if r.get('ok'):
                        return
                except Exception as e:
                    last_err = e
        raise OSError('DHT 转发失败（没有可用节点）: %s' % last_err)

    def sendall(self, data):
        payload = bytes(data)
        chunks = [payload[i:i + self.mtu] for i in range(0, len(payload), self.mtu)] or [b'']
        for chunk in chunks:
            with self.cond:
                while (len(self.pending) >= MAX_PENDING or self.closed) and not self.closed:
                    self.cond.wait(0.5)
                if self.closed:
                    raise OSError('DHT 通道已关闭: %s' % (self.err or '已关闭'))
                self.seq += 1
                self.pending.append((self.seq, chunk))
                self.cond.notify()
        return len(payload)

    # ---- 接收（按 seq 重排）
    def _deliver(self, payload, seq):
        """按 seq 顺序落到 buf；乱序先缓存，重复片丢弃。"""
        payload = payload or b''
        if not seq:
            seq = self.expect_seq
        with self.lock:
            if seq < self.expect_seq:
                return                                  # 重复片
            if seq > self.expect_seq:
                if len(self.ooo) < OOO_MAX:
                    self.ooo[seq] = payload
                return
            if len(self.buf) < BUF_MAX:
                self.buf.extend(payload)
            self.expect_seq += 1
            while self.expect_seq in self.ooo:
                nxt = self.ooo.pop(self.expect_seq)
                if len(self.buf) < BUF_MAX:
                    self.buf.extend(nxt)
                self.expect_seq += 1
            self.last_rx = time.time()

    def _fill(self):
        with self.node._store_lock:
            items = self.queue[:]
            del self.queue[:]
        for dev, payload, seq in items:
            if dev != self.peer_dev:
                continue
            self._deliver(payload, seq)

    def recv(self, n=MTU):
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
            time.sleep(0.005)

    def settimeout(self, v):
        pass

    def close(self):
        self.closed = True
        with self.cond:
            self.cond.notify_all()
        try:
            self.node.unsubscribe(self.peer_dev)
        except Exception:
            pass
        if getattr(self, 'own_node', False):
            try:
                self.node.close()
            except Exception:
                pass


def build_endpoint(node, peers, dev, peer_dev, log=None):
    return SmallEndpoint(node, peers, dev, peer_dev, log=log)

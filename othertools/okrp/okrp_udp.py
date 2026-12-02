#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""okrp UDP 传输层（0.6.0）。

为什么必须走 UDP：
    TCP 和 UDP 在这对网络上表现完全不同。TCP 的映射端口随目标变化，
    对 STUN 是一个端口、对端是另一个，端口窗口扫描 200 个目标全空；
    UDP 的映射端口是固定的——STUN 报出来的 10700 / 40948 就是真实端口，
    双方互发之后立刻命中，实测 12 万个包零丢失。GNB 也是 UDP + 互发。

组成：
    discover_stun_udp()   UDP 方式拿公网映射，并保持 socket 心跳
    udp_punch()           双向往候选发探测包，收到即打通，锁定四元组
    UdpStream             建在 UDP 上的可靠字节流，接口与 socket 对齐
                          （sendall / recv / settimeout / close / getpeername），
                          上层的握手、加密、多路复用原样复用，不用改。

包格式（14 字节头）：
    magic 'OKRP' | type(1) | seq(4) | ack(4)
    type: 1=PUNCH 2=DATA 3=ACK 4=FIN
"""

import os
import socket
import struct
import threading
import time

MAGIC = b'OKRP'
T_PUNCH = 1
T_DATA = 2
T_ACK = 3
T_FIN = 4

HDR = struct.Struct('>4sBII')
HDR_LEN = HDR.size          # 13

MTU = 1186                  # 1200 - 14，IPv4 下不会分片
WINDOW = 64
RTO = 0.25
MAX_RETRY = 12
BUF_MAX = 4 * 1024 * 1024
OOO_MAX = 1024
IDLE = 300

PUBLIC_STUN = [
    ('stun.nextcloud.com', 443),
    ('stun.hot-chilli.net', 3478),
]

STUN_MAGIC = 0x2112A442


def _pack(ftype, seq, ack, payload=b''):
    return HDR.pack(MAGIC, ftype, seq, ack) + payload


def _unpack(data):
    if len(data) < HDR_LEN:
        return None
    magic, ftype, seq, ack = HDR.unpack(data[:HDR_LEN])
    if magic != MAGIC:
        return None
    return ftype, seq, ack, data[HDR_LEN:]


# ---------------------------------------------------------------- STUN(UDP)
def _stun_body(sock, host, port, timeout=3.0):
    tid = os.urandom(12)
    req = struct.pack('>HHI', 0x0001, 0, STUN_MAGIC) + tid
    end = time.time() + timeout
    while time.time() < end:
        try:
            sock.sendto(req, (host, port))
            buf, _ = sock.recvfrom(2048)
        except socket.timeout:
            continue
        except OSError:
            time.sleep(0.5)
            continue
        if len(buf) < 20:
            continue
        ln = struct.unpack('>H', buf[2:4])[0]
        body = buf[20:20 + ln]
        i = 0
        while i + 4 <= len(body):
            at, al = struct.unpack('>HH', body[i:i + 4])
            val = body[i + 4:i + 4 + al]
            if at in (0x0020, 0x0001):
                fam = val[1] if len(val) > 1 else 0
                if fam == 0x01 and len(val) >= 8:
                    p = struct.unpack('>H', val[2:4])[0]
                    ip = val[4:8]
                    if at == 0x0020:
                        p ^= (STUN_MAGIC >> 16)
                        ip = bytes(a ^ b for a, b in
                                   zip(ip, struct.pack('>I', STUN_MAGIC)))
                    return socket.inet_ntoa(ip), p
            i += 4 + al + ((4 - al % 4) % 4)
    return None, None


def discover_stun_udp(lport=0, servers=None, log=None, keepalive=True):
    """UDP 方式发现公网映射。返回 (sock, (ip, port))。

    这个 socket 之后直接用于打洞和数据，绝不能换——UDP 的 NAT 映射就是
    绑在这个本地端口上的，换端口等于换洞。
    """
    log = log or (lambda _m: None)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('0.0.0.0', int(lport)))
    s.settimeout(1.5)
    last = None
    for host, port in (servers or PUBLIC_STUN):
        ip, p = _stun_body(s, host, port, timeout=6.0)
        if ip and p:
            log('UDP STUN %s:%d 映射 %s:%d' % (host, port, ip, p))
            if keepalive:
                _start_keepalive(s, host, port, log)
            return s, (ip, p)
        last = '%s:%d' % (host, port)
    try:
        s.close()
    except OSError:
        pass
    raise OSError('UDP STUN 全部不可用（最后一个 %s）' % last)


def _start_keepalive(sock, host, port, log, interval=18.0):
    def loop():
        while True:
            time.sleep(interval)
            try:
                tid = os.urandom(12)
                req = struct.pack('>HHI', 0x0001, 0, STUN_MAGIC) + tid
                sock.sendto(req, (host, port))
            except OSError:
                return
    t = threading.Thread(target=loop, name='udp-ka', daemon=True)
    t.start()


# ---------------------------------------------------------------- 打洞
def udp_punch(sock, cands, duration=60.0, log=None, gap=1.0,
              batch=4, grow=2.0, max_cands=12):
    """双向往候选地址发 PUNCH，收到任何来自候选的包即打通。

    实测这对网络 UDP 是对称型里的"端口固定"一类：STUN 报的端口就是真实
    端口，只要两端都先发一次，NAT 就会放行对方回包。所以这里不需要猜端口，
    只需要"双方都发、持续发"。

    候选分批展开，不要一次铺满：先打最可能的 batch 条，每 grow 秒多加
    batch 条，最多 max_cands 条；每轮之间 sleep gap 秒。

    老版本这里没有节流，循环是"21 条候选全发 → recvfrom 0.3 秒超时 →
    21 条再发一遍"，实测持续 75 pps，对端路由器上同时挂着 21 条永远不会
    命中的映射，纯空转。
    """
    log = log or (lambda _m: None)
    cands = [(str(h), int(p)) for h, p in cands if h and p]
    if not cands:
        raise ValueError('UDP 打洞没有候选地址')
    # 候选是累积列表，新通告的追加在末尾，所以取尾部——取头部等于永远
    # 试最旧的映射，对端端口早就变了，扫满 40 秒也不可能命中。
    cands = cands[-max_cands:]
    log('UDP 打洞 %d 条候选（分 %d 批展开）：%r'
        % (len(cands), max(1, (len(cands) + batch - 1) // batch), cands))
    probe = _pack(T_PUNCH, 0, 0, b'punch')
    sock.settimeout(0.2)
    end = time.time() + duration
    t0 = time.time()
    got = None
    while time.time() < end and got is None:
        n = batch * (1 + int((time.time() - t0) // grow))
        for hp in cands[:min(n, len(cands))]:
            try:
                sock.sendto(probe, hp)
            except OSError:
                pass
        deadline = time.time() + gap
        while time.time() < deadline:
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            pkt = _unpack(data)
            if not pkt:
                continue
            if pkt[0] == T_PUNCH or bytearray(data[:4]) == bytearray(b'OKRP'):
                try:
                    sock.sendto(probe, addr)
                except OSError:
                    pass
                got = addr
                log('UDP 打洞成功 对端 %s:%d' % (addr[0], addr[1]))
                break
    if not got:
        raise socket.timeout('UDP 打洞 %d 秒内未收到对端' % int(duration))
    try:
        sock.connect(got)
    except OSError as e:
        log('UDP connect 失败（不影响收发）: %s' % e)
    sock.settimeout(None)
    return got


# ---------------------------------------------------------------- 可靠流
class UdpStream(object):
    """建在已打通 UDP 四元组上的可靠字节流。

    上层（握手、加密、mux）只把它当普通 socket 用：sendall / recv /
    settimeout / close / getpeername，语义与 TCP 对齐。
    """

    def __init__(self, sock, peer, log=None, mtu=MTU, window=WINDOW, idle=IDLE):
        self.sock = sock
        self.peer = peer
        self.log = log or (lambda _m: None)
        self.mtu = mtu
        self.window = window
        self.idle = idle
        self.lock = threading.Lock()
        self.cond = threading.Condition(self.lock)
        self.buf = bytearray()
        self.ooo = {}
        self.expect = 1
        self.next_seq = 1
        self.base = 1                 # 最早未确认
        self.unacked = {}             # seq -> (payload, sent_at, tries)
        self.closed = False
        self.err = None
        self.last_rx = time.time()
        self.timeout = None
        self.bytes_in = 0
        self.bytes_out = 0
        self.running = True
        threading.Thread(target=self._rx_loop, name='udp-rx', daemon=True).start()
        threading.Thread(target=self._retx_loop, name='udp-retx', daemon=True).start()

    # ---- 底层
    def _send_raw(self, ftype, seq, ack, payload=b''):
        try:
            self.sock.sendto(_pack(ftype, seq, ack, payload), self.peer)
            return True
        except OSError as e:
            self.err = e
            return False

    def _ack(self):
        self._send_raw(T_ACK, 0, self.expect)

    # ---- 接收
    def _rx_loop(self):
        self.sock.settimeout(0.5)
        while self.running:
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                if time.time() - self.last_rx > self.idle:
                    self._die(OSError('UDP 流空闲超时'))
                continue
            except OSError:
                if not self.running:
                    return
                time.sleep(0.1)
                continue
            pkt = _unpack(data)
            if not pkt:
                continue
            ftype, seq, ack, payload = pkt
            self.last_rx = time.time()
            if ftype == T_ACK:
                self._on_ack(ack)
            elif ftype == T_DATA:
                self._on_data(seq, payload)
            elif ftype == T_FIN:
                self._die(None)
                return
            # 收到 PUNCH 绝对不要再回 PUNCH：对端打洞阶段会重发 PUNCH，
            # 一回应就形成两端互拍的死循环（实测 62 秒 5 万包、800 pps）。
            # 流已建立，PUNCH 只是残留包，丢掉即可。

    def _on_ack(self, ack):
        with self.cond:
            if ack > self.base:
                for s in [s for s in self.unacked if s < ack]:
                    self.unacked.pop(s, None)
                self.base = ack
                self.cond.notify_all()

    def _on_data(self, seq, payload):
        with self.cond:
            if seq < self.expect:
                self._ack()
                return
            if seq > self.expect:
                if len(self.ooo) < OOO_MAX:
                    self.ooo[seq] = payload
                self._ack()
                return
            if len(self.buf) < BUF_MAX:
                self.buf.extend(payload)
                self.bytes_in += len(payload)
            self.expect += 1
            while self.expect in self.ooo:
                nxt = self.ooo.pop(self.expect)
                if len(self.buf) < BUF_MAX:
                    self.buf.extend(nxt)
                    self.bytes_in += len(nxt)
                self.expect += 1
            self._ack()
            self.cond.notify_all()

    # ---- 重传
    def _retx_loop(self):
        while self.running:
            time.sleep(RTO / 2)
            now = time.time()
            with self.cond:
                for s, (payload, ts, tries) in list(self.unacked.items()):
                    if now - ts < RTO:
                        continue
                    if tries >= MAX_RETRY:
                        self._die(OSError('UDP 重传超限 seq=%d' % s))
                        return
                    self.unacked[s] = (payload, now, tries + 1)
                    self._send_raw(T_DATA, s, self.expect, payload)

    def _die(self, err):
        with self.cond:
            if self.closed:
                return
            self.closed = True
            self.running = False
            if err is not None:
                self.err = err
            self.cond.notify_all()

    # ---- 发送
    def sendall(self, data):
        payload = bytes(data)
        if not payload:
            return 0
        off = 0
        while off < len(payload):
            chunk = payload[off:off + self.mtu]
            off += len(chunk)
            with self.cond:
                while (self.next_seq - self.base >= self.window
                       and not self.closed):
                    self.cond.wait(0.5)
                if self.closed:
                    raise OSError('UDP 流已关闭: %s' % (self.err or '已关闭'))
                seq = self.next_seq
                self.next_seq += 1
                self.unacked[seq] = (chunk, time.time(), 0)
                self._send_raw(T_DATA, seq, self.expect, chunk)
                self.bytes_out += len(chunk)
        return len(payload)

    def send(self, data):
        try:
            return self.sendall(data)
        except OSError:
            return 0

    # ---- 接收
    def recv(self, n=65536):
        deadline = None if self.timeout is None else time.time() + self.timeout
        with self.cond:
            while not self.buf:
                if self.closed:
                    return b''
                now = time.time()
                if deadline is not None and now >= deadline:
                    raise socket.timeout('timed out')
                self.cond.wait(0.2)
            take = bytes(self.buf[:n])
            del self.buf[:n]
            return take

    def wait_data(self, timeout):
        """等第一个字节到达，不消费。

        打洞打通 ≠ 有人在用这条通道。客户端会先把洞打出来预热，等本地
        ssh 连进来才发握手；这中间可能隔着几十秒。服务端如果一接入就去
        recv 握手，12 秒就超时关流，客户端那条预热通道白打，两边进入
        "打洞→超时→再打洞"的空转。这里先挂住等数据，超时才放弃。
        """
        deadline = time.time() + timeout
        with self.cond:
            while not self.buf and not self.closed:
                left = deadline - time.time()
                if left <= 0:
                    return False
                self.cond.wait(min(left, 1.0))
            return bool(self.buf)

    def recv_into(self, buf):
        d = self.recv(len(buf))
        buf[:len(d)] = d
        return len(d)

    def settimeout(self, v):
        self.timeout = v

    def gettimeout(self):
        return self.timeout

    def getpeername(self):
        return self.peer

    def getsockname(self):
        try:
            return self.sock.getsockname()
        except OSError:
            return ('0.0.0.0', 0)

    def makefile(self, mode='rb', *a, **kw):
        return self

    def fileno(self):
        return self.sock.fileno()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    def close(self):
        try:
            self._send_raw(T_FIN, 0, self.expect)
        except Exception:
            pass
        self._die(None)
        try:
            self.sock.close()
        except OSError:
            pass

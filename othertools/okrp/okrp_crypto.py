#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""okrp 加密模块（纯标准库）：X25519 密钥交换 + HKDF-SHA256 派生 + ChaCha20 流加密 + HMAC-SHA256 完整性。

设计：
  1. 握手阶段（HELLO/HELLO_ACK）保持明文，但携带双方临时 X25519 公钥，且原有 Ed25519 签名
     已经把 xpk 一起签进去，中间人改不了。
  2. 双方用 X25519 得到共享秘密，HKDF-SHA256(salt=client_nonce||server_nonce, info=b'okrp-v1')
     派生出 4 个 32 字节密钥：c2s_enc / c2s_mac / s2c_enc / s2c_mac。
  3. 握手之后所有帧都走 T_ENC：payload = seq(8) || ChaCha20(inner) || HMAC-SHA256[:16]
     inner = 1 字节原帧类型 || 原 payload。nonce = 4 字节 0 || seq(8)，每方向独立计数。
  4. 接收侧要求 seq 严格连续（TCP 本身有序），任何跳号或重复都视为攻击并断链。
"""

import hashlib
import hmac
import struct

_P = 2 ** 255 - 19
T_ENC = 10
TAG_LEN = 16


# ------------------------------------------------------------------ X25519
def x25519(scalar, u):
    """RFC 7748 X25519；scalar/u 均为 32 字节，返回 32 字节。"""
    if len(scalar) != 32 or len(u) != 32:
        raise ValueError('x25519 参数长度必须是 32')
    k = bytearray(scalar)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k = int.from_bytes(bytes(k), 'little')
    x1 = int.from_bytes(u, 'little') & ((1 << 255) - 1)
    x2, z2, x3, z3 = 1, 0, x1, 1
    swap = 0
    for t in reversed(range(255)):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        a = (x2 + z2) % _P
        aa = a * a % _P
        b = (x2 - z2) % _P
        bb = b * b % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = d * a % _P
        cb = c * b % _P
        x3 = (da + cb) ** 2 % _P
        z3 = x1 * (da - cb) ** 2 % _P
        x2 = aa * bb % _P
        z2 = e * (aa + 121665 * e) % _P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, 'little')


def x25519_keypair():
    """生成临时密钥对，返回 (私钥 32 字节, 公钥 32 字节)。"""
    import os
    sk = os.urandom(32)
    return sk, x25519(sk, b'\x09' + b'\x00' * 31)


# ------------------------------------------------------------------ HKDF
def hkdf_sha256(ikm, salt, info, length):
    """RFC 5869 HKDF-SHA256。"""
    prk = hmac.new(salt or b'\x00' * 32, ikm, hashlib.sha256).digest()
    okm = b''
    t = b''
    i = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


# ------------------------------------------------------------------ ChaCha20
def _rotl(v, c):
    return ((v << c) & 0xffffffff) | (v >> (32 - c))


def _qr(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & 0xffffffff
    x[d] = _rotl(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & 0xffffffff
    x[b] = _rotl(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & 0xffffffff
    x[d] = _rotl(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & 0xffffffff
    x[b] = _rotl(x[b] ^ x[c], 7)


def chacha20_block(key, counter, nonce):
    """RFC 8439 §2.3 单块 keystream（64 字节）。轮函数内联展开以提升纯 Python 速度。"""
    M = 0xffffffff
    st = (list(struct.unpack('<4I', b'expand 32-byte k'))
          + list(struct.unpack('<8I', key))
          + [counter & M]
          + list(struct.unpack('<3I', nonce)))
    x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15 = st
    for _ in range(10):
        x0=(x0+x4)&M; t=x12^x0; x12=((t<<16)&M)|(t>>16)
        x8=(x8+x12)&M; t=x4^x8; x4=((t<<12)&M)|(t>>20)
        x0=(x0+x4)&M; t=x12^x0; x12=((t<<8)&M)|(t>>24)
        x8=(x8+x12)&M; t=x4^x8; x4=((t<<7)&M)|(t>>25)
        x1=(x1+x5)&M; t=x13^x1; x13=((t<<16)&M)|(t>>16)
        x9=(x9+x13)&M; t=x5^x9; x5=((t<<12)&M)|(t>>20)
        x1=(x1+x5)&M; t=x13^x1; x13=((t<<8)&M)|(t>>24)
        x9=(x9+x13)&M; t=x5^x9; x5=((t<<7)&M)|(t>>25)
        x2=(x2+x6)&M; t=x14^x2; x14=((t<<16)&M)|(t>>16)
        x10=(x10+x14)&M; t=x6^x10; x6=((t<<12)&M)|(t>>20)
        x2=(x2+x6)&M; t=x14^x2; x14=((t<<8)&M)|(t>>24)
        x10=(x10+x14)&M; t=x6^x10; x6=((t<<7)&M)|(t>>25)
        x3=(x3+x7)&M; t=x15^x3; x15=((t<<16)&M)|(t>>16)
        x11=(x11+x15)&M; t=x7^x11; x7=((t<<12)&M)|(t>>20)
        x3=(x3+x7)&M; t=x15^x3; x15=((t<<8)&M)|(t>>24)
        x11=(x11+x15)&M; t=x7^x11; x7=((t<<7)&M)|(t>>25)
        x0=(x0+x5)&M; t=x15^x0; x15=((t<<16)&M)|(t>>16)
        x10=(x10+x15)&M; t=x5^x10; x5=((t<<12)&M)|(t>>20)
        x0=(x0+x5)&M; t=x15^x0; x15=((t<<8)&M)|(t>>24)
        x10=(x10+x15)&M; t=x5^x10; x5=((t<<7)&M)|(t>>25)
        x1=(x1+x6)&M; t=x12^x1; x12=((t<<16)&M)|(t>>16)
        x11=(x11+x12)&M; t=x6^x11; x6=((t<<12)&M)|(t>>20)
        x1=(x1+x6)&M; t=x12^x1; x12=((t<<8)&M)|(t>>24)
        x11=(x11+x12)&M; t=x6^x11; x6=((t<<7)&M)|(t>>25)
        x2=(x2+x7)&M; t=x13^x2; x13=((t<<16)&M)|(t>>16)
        x8=(x8+x13)&M; t=x7^x8; x7=((t<<12)&M)|(t>>20)
        x2=(x2+x7)&M; t=x13^x2; x13=((t<<8)&M)|(t>>24)
        x8=(x8+x13)&M; t=x7^x8; x7=((t<<7)&M)|(t>>25)
        x3=(x3+x4)&M; t=x14^x3; x14=((t<<16)&M)|(t>>16)
        x9=(x9+x14)&M; t=x4^x9; x4=((t<<12)&M)|(t>>20)
        x3=(x3+x4)&M; t=x14^x3; x14=((t<<8)&M)|(t>>24)
        x9=(x9+x14)&M; t=x4^x9; x4=((t<<7)&M)|(t>>25)
    return struct.pack('<16I',
        (x0+st[0])&M, (x1+st[1])&M, (x2+st[2])&M, (x3+st[3])&M,
        (x4+st[4])&M, (x5+st[5])&M, (x6+st[6])&M, (x7+st[7])&M,
        (x8+st[8])&M, (x9+st[9])&M, (x10+st[10])&M, (x11+st[11])&M,
        (x12+st[12])&M, (x13+st[13])&M, (x14+st[14])&M, (x15+st[15])&M)


def chacha20_xor(key, counter, nonce, data):
    """ChaCha20 流加密（异或），counter 为起始块号。

    生成整段 keystream 后用大整数一次异或，比逐块 bytes 拼接快得多。
    """
    n = len(data)
    if n == 0:
        return b''
    blocks = (n + 63) // 64
    ks = b''.join(chacha20_block(key, counter + i, nonce) for i in range(blocks))[:n]
    return (int.from_bytes(data, 'big')
            ^ int.from_bytes(ks, 'big')).to_bytes(n, 'big')


# ------------------------------------------------------------------ 会话密钥
class SessionKeys(object):
    """一对连接上两个方向的对称密钥。"""

    __slots__ = ('c2s_enc', 'c2s_mac', 's2c_enc', 's2c_mac')

    def __init__(self, c2s_enc, c2s_mac, s2c_enc, s2c_mac):
        self.c2s_enc = c2s_enc
        self.c2s_mac = c2s_mac
        self.s2c_enc = s2c_enc
        self.s2c_mac = s2c_mac

    @classmethod
    def derive(cls, shared, cnonce, snonce, info=b'okrp-v1'):
        salt = cnonce + snonce
        okm = hkdf_sha256(shared, salt, info, 128)
        return cls(okm[0:32], okm[32:64], okm[64:96], okm[96:128])

    def client_side(self):
        """客户端：发送用 c2s，接收用 s2c。"""
        return Cipher(self.c2s_enc, self.c2s_mac, self.s2c_enc, self.s2c_mac)

    def server_side(self):
        """服务端：发送用 s2c，接收用 c2s。"""
        return Cipher(self.s2c_enc, self.s2c_mac, self.c2s_enc, self.c2s_mac)


# ------------------------------------------------------------------ 加密封装
class Cipher(object):
    """帧级加密：把 (type, payload) 封成 T_ENC 帧体，或反向打开。"""

    def __init__(self, send_key, send_mac, recv_key, recv_mac):
        self.send_key = send_key
        self.send_mac = send_mac
        self.recv_key = recv_key
        self.recv_mac = recv_mac
        self.s_seq = 0
        self.r_seq = 0
        self.s_bytes = 0
        self.r_bytes = 0

    def seal(self, ftype, payload=b''):
        seq = self.s_seq
        self.s_seq += 1
        seqb = struct.pack('>Q', seq)
        nonce = b'\x00\x00\x00\x00' + seqb
        inner = bytes([ftype & 0xff]) + payload
        ct = chacha20_xor(self.send_key, 0, nonce, inner)
        tag = hmac.new(self.send_mac, seqb + ct, hashlib.sha256).digest()[:TAG_LEN]
        self.s_bytes += len(payload)
        return seqb + ct + tag

    def open(self, payload):
        if len(payload) < 8 + 1 + TAG_LEN:
            raise ValueError('加密帧过短')
        seqb = payload[:8]
        nonce = b'\x00\x00\x00\x00' + seqb
        ct = payload[8:-TAG_LEN]
        tag = payload[-TAG_LEN:]
        expect = hmac.new(self.recv_mac, seqb + ct, hashlib.sha256).digest()[:TAG_LEN]
        if not hmac.compare_digest(tag, expect):
            raise ValueError('加密帧校验失败（可能被篡改或密钥不一致）')
        seq = struct.unpack('>Q', seqb)[0]
        if seq != self.r_seq:
            raise ValueError('加密帧序号异常: 期望 ' + str(self.r_seq)
                             + ' 收到 ' + str(seq) + '（重放或乱序）')
        self.r_seq += 1
        pt = chacha20_xor(self.recv_key, 0, nonce, ct)
        self.r_bytes += len(pt) - 1
        return pt[0], pt[1:]


# ------------------------------------------------------------------ 链路封装
class Link(object):
    """把 socket 和可选加密层合成一个帧收发对象。

    加密时要保证帧序号单调、写 socket 不交错，所以发送锁放在这一层，
    上层任何线程调用 send() 都是安全的。
    """

    __slots__ = ('sock', 'cipher', 'lock')

    def __init__(self, sock, cipher=None):
        import threading
        self.sock = sock
        self.cipher = cipher
        self.lock = threading.Lock()

    def send(self, ftype, payload=b''):
        from okrp_common import send_frame
        with self.lock:
            if self.cipher is None:
                send_frame(self.sock, ftype, payload)
            else:
                send_frame(self.sock, T_ENC, self.cipher.seal(ftype, payload))

    def recv(self):
        from okrp_common import recv_frame
        ftype, payload = recv_frame(self.sock)
        if ftype is None:
            return None, None
        if self.cipher is None:
            return ftype, payload
        if ftype != T_ENC:
            raise ValueError('加密会话里收到了明文帧')
        return self.cipher.open(payload)

    def settimeout(self, v):
        self.sock.settimeout(v)

    def close(self):
        self.sock.close()

    @property
    def encrypted(self):
        return self.cipher is not None

    def stats(self):
        if self.cipher is None:
            return {'enc': 0, 'in': 0, 'out': 0}
        return {'enc': 1, 'in': self.cipher.r_bytes, 'out': self.cipher.s_bytes}

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""okrp 公共模块：SSH 密钥解析、Ed25519 签名/验签、报文编解码、配置解析、日志。"""

import base64
import errno
import hashlib
import json
import logging
import os
import struct
import time

# ---------------------------------------------------------------- Ed25519
_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _inv(x):
    return pow(x, _P - 2, _P)


def _xrecover(y):
    xx = (y * y - 1) * _inv(_D * y * y + 1)
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BY = 4 * _inv(5) % _P
_BX = _xrecover(_BY)
_B = (_BX % _P, _BY % _P, 1, _BX * _BY % _P)


def _ed_add(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % _P
    b = (y1 + x1) * (y2 + x2) % _P
    c = t1 * 2 * _D * t2 % _P
    d = z1 * 2 * z2 % _P
    e = b - a
    f = d - c
    g = d + c
    h = b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _ed_mul(s, p):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _ed_add(q, p)
        p = _ed_add(p, p)
        s >>= 1
    return q


def _ed_equal(p, q):
    x1, y1, z1, _ = p
    x2, y2, z2, _ = q
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


def _ed_encode(p):
    x, y, z, _ = p
    zi = _inv(z)
    x, y = x * zi % _P, y * zi % _P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i + j] << j for j in range(8))
                 for i in range(0, 256, 8))


def _ed_decode(s):
    if len(s) != 32:
        raise ValueError('bad ed25519 point')
    y = int.from_bytes(s, 'little')
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _xrecover(y)
    if x & 1 != sign:
        x = _P - x
    p = (x, y, 1, x * y % _P)
    if not _ed_equal(_ed_mul(_L, p), (0, 1, 1, 0)):
        raise ValueError('bad ed25519 point')
    return p


def ed25519_pubkey(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], 'little')
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _ed_encode(_ed_mul(a, _B))


def ed25519_sign(seed, msg):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], 'little')
    a &= (1 << 254) - 8
    a |= 1 << 254
    pub = _ed_encode(_ed_mul(a, _B))
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), 'little') % _L
    rp = _ed_encode(_ed_mul(r, _B))
    k = int.from_bytes(hashlib.sha512(rp + pub + msg).digest(), 'little') % _L
    s = (r + k * a) % _L
    return rp + s.to_bytes(32, 'little')


def ed25519_verify(pub, msg, sig):
    if len(sig) != 64 or len(pub) != 32:
        return False
    rp = _ed_decode(sig[:32])
    a = _ed_decode(pub)
    s = int.from_bytes(sig[32:], 'little')
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), 'little') % _L
    return _ed_equal(_ed_mul(s, _B), _ed_add(rp, _ed_mul(k, a)))


# ---------------------------------------------------------------- SSH 密钥
def parse_openssh_pub(text):
    parts = text.strip().split()
    if len(parts) < 2 or parts[0] != 'ssh-ed25519':
        raise ValueError('只支持 ssh-ed25519 公钥')
    blob = base64.b64decode(parts[1])
    if blob[:4] != b'\x00\x00\x00\x0b' or blob[4:15] != b'ssh-ed25519':
        raise ValueError('公钥格式错误')
    if blob[15:19] != b'\x00\x00\x00\x20':
        raise ValueError('公钥数据长度异常')
    return blob, blob[19:19 + 32]


def fingerprint(pub_raw):
    return 'SHA256:' + base64.b64encode(
        hashlib.sha256(pub_raw).digest()).decode().rstrip('=')


def load_pubkey(path):
    with open(os.path.expanduser(path), 'rb') as f:
        return parse_openssh_pub(f.read().decode('utf-8', 'replace'))[1]


def _skip_string(buf, i):
    n = struct.unpack('>I', buf[i:i + 4])[0]
    return i + 4 + n


def load_privkey(path):
    """解析未加密的 openssh-key-v1 私钥，返回 (seed, 公钥原始 32 字节)"""
    with open(os.path.expanduser(path), 'rb') as f:
        text = f.read()
    if b'-----BEGIN OPENSSH PRIVATE KEY-----' not in text:
        raise ValueError('不是 openssh 私钥格式')
    body = text.split(b'-----BEGIN OPENSSH PRIVATE KEY-----', 1)[1]
    body = body.split(b'-----END OPENSSH PRIVATE KEY-----', 1)[0]
    raw = base64.b64decode(b''.join(body.split()))
    start = raw.find(b'openssh-key-v1\x00')
    if start < 0:
        raise ValueError('私钥格式不认识')
    i = start + 15
    def rdstr(pos):
        n = struct.unpack('>I', raw[pos:pos + 4])[0]
        return raw[pos + 4:pos + 4 + n], pos + 4 + n
    cipher, i = rdstr(i)
    if cipher != b'none':
        raise ValueError('私钥带密码，暂不支持')
    kdf, i = rdstr(i)
    if kdf != b'none':
        raise ValueError('私钥带 KDF，暂不支持')
    kdfopts, i = rdstr(i)
    n = struct.unpack('>I', raw[i:i + 4])[0]; i += 4
    if n < 1:
        raise ValueError('私钥里没有密钥')
    pubblob, i = rdstr(i)
    priv, i = rdstr(i)
    j = 8
    j = _skip_string(priv, j)   # 密钥类型字符串
    j = _skip_string(priv, j)   # 公钥字符串
    n = struct.unpack('>I', priv[j:j + 4])[0]
    content = priv[j + 4:j + 4 + n]
    seed = content[:32]
    pub = content[32:64]
    if len(seed) != 32:
        raise ValueError('私钥数据长度异常')
    return seed, pub


# ---------------------------------------------------------------- 报文
T_HELLO, T_HELLO_ACK, T_OPEN, T_OPEN_OK, T_OPEN_FAIL, T_DATA, T_CLOSE, T_PING, T_PONG = range(1, 10)
T_ENC = 10        # 加密帧（阶段5）
T_STREAM = 11     # 多路复用帧（阶段5）


def pack_frame(ftype, payload=b''):
    return struct.pack('>IB', len(payload) + 1, ftype) + payload


def send_frame(sock, ftype, payload=b''):
    sock.sendall(pack_frame(ftype, payload))


def recv_frame(sock):
    hdr = sock.recv(5)
    while len(hdr) < 5:
        d = sock.recv(5 - len(hdr))
        if not d:
            return None, None
        hdr += d
    ln, ftype = struct.unpack('>IB', hdr)
    if ln < 1 or ln > 4 * 1024 * 1024:
        raise ValueError('bad frame length %d' % ln)
    payload = b''
    while len(payload) < ln - 1:
        d = sock.recv(ln - 1 - len(payload))
        if not d:
            return None, None
        payload += d
    return ftype, payload


def jdump(obj):
    return json.dumps(obj, separators=(',', ':')).encode('utf-8')


def jload(data):
    return json.loads(data.decode('utf-8'))


# ---------------------------------------------------------------- 配置
def parse_ini_text(text):
    """返回 [(section, {key: value})]，允许同名 section 多次出现。"""
    out = []
    cur = None
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith('#') or s.startswith(';'):
            continue
        if s.startswith('[') and s.endswith(']'):
            cur = (s[1:-1], {})
            out.append(cur)
            continue
        if '=' in s or ':' in s:
            k, v = (s.split('=', 1) if '=' in s else s.split(':', 1))
            if cur is None:
                cur = ('', {})
                out.append(cur)
            cur[1][k.strip()] = v.strip()
    return out


def load_okr(path):
    with open(path, 'rb') as f:
        sections = parse_ini_text(f.read().decode('utf-8', 'replace'))
    ports = []
    proxies = []
    links = {}
    for name, kv in sections:
        if name == 'proxy':
            proxies.append({
                'name': kv.get('name', 'http'),
                'lport': int(kv.get('lport', 0) or 0),
                'bind': kv.get('bind', '127.0.0.1'),
            })
        elif name == 'port':
            ports.append({
                'name': kv.get('name', 'tunnel'),
                'fport': int(kv.get('fport', 0)),
                'lport': int(kv.get('lport', 0)),
            })
        elif name == 'link':
            links[kv.get('name', '')] = {
                'sshkey': kv.get('sshkey', ''),
                'passwordmd5': kv.get('passwordmd5', ''),
                'addr': kv.get('addr', ''),
                'dev': kv.get('dev', ''),
                'dht': kv.get('dht', ''),
                'dht_port': int(kv.get('dht_port', 0) or 0),
                'crypto': kv.get('crypto', '1'),
                'crypto_required': kv.get('crypto_required', '0'),
                'mux': kv.get('mux', '1'),
                'gnb_nets': kv.get('gnb_nets', ''),
                'mac': kv.get('mac', '1'),
                'tcp_relay': kv.get('tcp_relay', ''),
            }
    if not links:
        raise ValueError('%s 缺少 [link] 段' % path)
    return {'ports': ports, 'proxy': proxies, 'link': list(links.items())[0]}


def load_server_ini(path):
    cfg = {'log_level': 'info', 'bind_addr': '::,0.0.0.0',
           'control_port': 7000, 'ip_whitelist': '',
           'dht_enable': True, 'dht_allow_small_traffic': True,
           'dht_port': 0, 'dht_bootstrap': '', 'p2p_port': 0, 'dev': '', 'announce_host': '',
           'host_key': '', 'gnb_nets': '', 'allow_mac': '', 'tcp_relay': '',
           'crypto_enable': True, 'crypto_required': False,
           'log_format': 'text', 'status_addr': '', 'mux_enable': True}
    if not os.path.exists(path):
        return cfg
    with open(path, 'rb') as f:
        sections = parse_ini_text(f.read().decode('utf-8', 'replace'))
    for name, kv in sections:
        for k, v in kv.items():
            if k in ('control_port', 'dht_port', 'p2p_port'):
                cfg[k] = int(v)
            elif k in ('dht_enable', 'dht_allow_small_traffic', 'crypto_enable',
                       'crypto_required', 'mux_enable'):
                cfg[k] = v.lower() in ('1', 'true', 'yes', 'on')
            elif k == 'bind_addr':
                cfg[k] = v
            elif k == 'ip_whitelist':
                cfg[k] = v
            elif k == 'log_level':
                cfg[k] = v
            elif k in ('log_format', 'status_addr'):
                cfg[k] = v
            elif k in ('host_key', 'dht_bootstrap', 'dev', 'announce_host',
                       'gnb_nets', 'allow_mac', 'tcp_relay'):
                cfg[k] = v
    return cfg


class JsonFormatter(logging.Formatter):
    """结构化日志：一行一条 JSON，方便 agent 直接解析。"""

    def format(self, record):
        item = {'ts': int(record.created * 1000),
                'time': self.formatTime(record, '%Y-%m-%dT%H:%M:%S'),
                'level': record.levelname.lower(),
                'logger': record.name,
                'msg': record.getMessage()}
        extra = getattr(record, 'ev', None)
        if isinstance(extra, dict):
            item.update(extra)
        return json.dumps(item, ensure_ascii=False, separators=(',', ':'))


def setup_log(level='info', name='okrp', fmt='text'):
    lg = logging.getLogger(name)
    lg.setLevel(getattr(logging, level.upper(), logging.INFO))
    want = JsonFormatter() if str(fmt).lower() == 'json' else None
    if not lg.handlers:
        h = logging.StreamHandler()
        h.setFormatter(want or logging.Formatter('%(asctime)s %(levelname)s %(message)s',
                                                 '%H:%M:%S'))
        lg.addHandler(h)
    elif want is not None and not isinstance(lg.handlers[0].formatter, JsonFormatter):
        lg.handlers[0].setFormatter(want)
    return lg


def now():
    return int(time.time())


VERSION = '0.7.2'


def state_dir():
    """状态目录：优先 /run/okrp，不可写就退到 ~/.okrp。"""
    for d in ('/run/okrp', os.path.expanduser('~/.okrp')):
        try:
            if not os.path.isdir(d):
                os.makedirs(d, 0o700)
            if os.access(d, os.W_OK):
                return d
        except OSError:
            continue
    return os.path.expanduser('~/.okrp')


def var_dir():
    """持久目录：放需要跨重启保留的状态（DHT 路由表等）。

    /run 是 tmpfs，重启即失，运行时状态放那里没问题，但缓存必须落盘。
    """
    for d in ('/var/lib/okrp', os.path.expanduser('~/.okrp')):
        try:
            if not os.path.isdir(d):
                os.makedirs(d, 0o700)
            if os.access(d, os.W_OK):
                return d
        except OSError:
            continue
    return os.path.expanduser('~/.okrp')


def write_state_file(name, data, base=None):
    """原子写状态文件，权限 0600（内含设备名、端口、字节数等运行信息）。"""
    d = base or state_dir()
    tmp = os.path.join(d, '.%s.tmp' % name)
    try:
        with open(tmp, 'w') as f:
            json.dump(data, f, ensure_ascii=False)
        os.chmod(tmp, 0o600)
        os.replace(tmp, os.path.join(d, name))
        return True
    except Exception:
        return False


def read_state_file(name, base=None):
    d = base or state_dir()
    try:
        with open(os.path.join(d, name), 'r') as f:
            return json.load(f)
    except Exception:
        return None

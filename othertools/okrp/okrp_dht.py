#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""okrp DHT 模块（阶段2）：KRPC(bencode) + Kademlia 路由 + Ed25519 签名的设备记录。

设计要点：
- 仅标准库；UDP 双栈（优先 IPv6 通配，回退 IPv4）
- 记录内容用本机 Ed25519 私钥签名，任何节点取回后可用记录里的公钥验签，
  因此 DHT 上投毒/伪造记录无法通过校验
- 键 = sha1(b'okrp:' + 设备名)，值 = bencode 编码的设备记录
"""

import base64
import hashlib
import os
import socket
import struct
import threading
import time

from okrp_common import (ed25519_sign, ed25519_verify, setup_log, var_dir,
                          read_state_file, write_state_file)

K = 8                  # 每个桶最多节点
MAX_STORE_TTL = 3600   # 记录过期（秒）
RPC_TIMEOUT = 3.0
DHT_VERSION = 1

# ------------------------------------------------------------------ bencode
def bencode(obj):
    if isinstance(obj, bool):
        return b'i' + (b'1' if obj else b'0') + b'e'
    if isinstance(obj, int):
        return b'i' + str(obj).encode() + b'e'
    if isinstance(obj, bytes):
        return str(len(obj)).encode() + b':' + obj
    if isinstance(obj, str):
        b = obj.encode()
        return str(len(b)).encode() + b':' + b
    if isinstance(obj, (list, tuple)):
        return b'l' + b''.join(bencode(x) for x in obj) + b'e'
    if isinstance(obj, dict):
        out = [b'd']
        for k in sorted(obj.keys(), key=lambda x: x.encode() if isinstance(x, str) else x):
            out.append(bencode(k))
            out.append(bencode(obj[k]))
        out.append(b'e')
        return b''.join(out)
    raise TypeError('bencode 不支持的类型: %r' % type(obj))


def bdecode(data, pos=0):
    if pos >= len(data):
        raise ValueError('bencode 数据截断')
    c = data[pos:pos + 1]
    if c == b'i':
        end = data.index(b'e', pos)
        return int(data[pos + 1:end]), end + 1
    if c == b'l':
        val = []
        pos += 1
        while data[pos:pos + 1] != b'e':
            v, pos = bdecode(data, pos)
            val.append(v)
        return val, pos + 1
    if c == b'd':
        val = {}
        pos += 1
        while data[pos:pos + 1] != b'e':
            k, pos = bdecode(data, pos)
            v, pos = bdecode(data, pos)
            if isinstance(k, bytes):
                k = k.decode('utf-8', 'replace')
            val[k] = v
        return val, pos + 1
    if c.isdigit():
        colon = data.index(b':', pos)
        ln = int(data[pos:colon])
        return data[colon + 1:colon + 1 + ln], colon + 1 + ln
    raise ValueError('bencode 非法数据: %r' % data[pos:pos + 8])


def bdict(data):
    obj, _ = bdecode(data)
    if not isinstance(obj, dict):
        raise ValueError('不是 bencode dict')
    return obj


# ------------------------------------------------------------------ 工具
def node_id_for(pub_raw):
    return hashlib.sha1(b'okrp-node:' + pub_raw).digest()


def record_key(dev_name):
    return hashlib.sha1(b'okrp:' + dev_name.encode()).digest()


def _dist(a, b):
    return int.from_bytes(a, 'big') ^ int.from_bytes(b, 'big')


def _common_prefix(a, b):
    x = _dist(a, b)
    if x == 0:
        return 160
    return 160 - x.bit_length()


def _norm_addr_addr(addr):
    host = addr[0]
    if host.startswith('::ffff:'):
        host = host[7:]
    return (host, int(addr[1]))


def _txt(obj):
    """把 bencode 解出的 bytes 文本字段转成 str，便于打印和比较（二进制字段不在此路径）。"""
    if isinstance(obj, bytes):
        try:
            return obj.decode('utf-8')
        except UnicodeDecodeError:
            return obj
    if isinstance(obj, list):
        return [_txt(x) for x in obj]
    if isinstance(obj, dict):
        return {k: _txt(v) for k, v in obj.items()}
    return obj


def _norm_addr(addr):
    """把 recvfrom 的 4 元组地址规整成 2 元组，兼容 ::ffff: 映射地址。"""
    host = addr[0]
    if host.startswith('::ffff:'):
        host = host[7:]
    return (host, addr[1])


def _txid():
    return base64.b16encode(os.urandom(4)).lower()[:6]


def _is_ip(host):
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(fam, host)
            return True
        except OSError:
            continue
    return False


def resolve_addr(addr):
    """host 可以是域名：引导点用域名，服务商换 IP 不影响客户端。"""
    host, port = addr
    if isinstance(host, bytes):
        host = host.decode()
    host = str(host)
    port = int(port)
    if _is_ip(host):
        return (host, port)
    inf = socket.getaddrinfo(host, port, 0, socket.SOCK_DGRAM)
    if not inf:
        raise ValueError('无法解析引导节点 %s' % host)
    return (inf[0][4][0], port)


# ------------------------------------------------------------------ 路由表
class RoutingTable(object):
    def __init__(self, own_id):
        self.own_id = own_id
        self.buckets = [[] for _ in range(161)]
        self.lock = threading.Lock()

    def add(self, nid, addr):
        if nid == self.own_id:
            return
        idx = _common_prefix(self.own_id, nid)
        with self.lock:
            bucket = self.buckets[idx]
            for i, (oid, _) in enumerate(bucket):
                if oid == nid:
                    bucket[i] = (nid, addr)
                    return
            if len(bucket) < K:
                bucket.append((nid, addr))

    def closest(self, target, count=K):
        with self.lock:
            allnodes = [n for b in self.buckets for n in b]
        allnodes.sort(key=lambda n: _dist(n[0], target))
        return allnodes[:count]

    def all(self):
        with self.lock:
            return [n for b in self.buckets for n in b]

    def snapshot(self):
        with self.lock:
            return [[n[0].hex(), str(n[1][0]), int(n[1][1])]
                    for b in self.buckets for n in b]

    def restore(self, items):
        n = 0
        for it in items or []:
            try:
                nid = bytes.fromhex(it[0])
                if len(nid) != 20:
                    continue
                self.add(nid, (str(it[1]), int(it[2])))
                n += 1
            except Exception:
                continue
        return n

    def __len__(self):
        return len(self.all())


# ------------------------------------------------------------------ DHT 节点
class DHTNode(object):
    """可同时充当 DHT 服务端（应答 ping/find_node/get/put）与客户端。"""

    def __init__(self, pub_raw, seed, bind='::', port=0, log=None):
        self.pub = pub_raw
        self.seed = seed
        self.id = node_id_for(pub_raw)
        self.log = log or setup_log('info', 'okrp.dht')
        self.table = RoutingTable(self.id)
        self.store = {}
        self.signals = {}
        self.peers = {}
        self.inbox = []
        self.queues = {}
        self._waiters = {}
        self._waiters_lock = threading.Lock()
        self._store_lock = threading.Lock()
        self._stop = threading.Event()
        self.socks = self._bind(bind, port)
        self.sock = self.socks[0]
        self.addr = (self.sock.getsockname()[0], self.sock.getsockname()[1])

    # ---- socket
    def _bind(self, host, port):
        """返回可用 socket 列表：IPv6 通配时同时监听 IPv4，避免 v6-only 环境下取不到 IPv4 报文。"""
        socks, errors = [], []
        want_v6 = (':' in host) or host in ('', '0.0.0.0')
        want_v4 = (':' not in host) or host in ('', '::')
        if want_v6:
            h6 = host if ':' in host else '::'
            try:
                s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                s6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    s6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                except OSError:
                    pass
                try:
                    s6.bind((h6, port))
                except OSError:
                    s6.close()
                    raise
                socks.append(s6)
            except OSError as e:
                errors.append('v6: %s' % e)
        if want_v4:
            if socks and port == 0:
                port = socks[0].getsockname()[1]
            h4 = host if (':' not in host and host) else '0.0.0.0'
            try:
                s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s4.bind((h4, port))
                socks.append(s4)
            except OSError as e:
                errors.append('v4: %s' % e)
        if not socks:
            raise OSError('DHT 绑定失败: %s' % '; '.join(errors))
        return socks

    def close(self):
        self.save_state()
        self._stop.set()
        for sk in self.socks:
            try:
                sk.close()
            except Exception:
                pass

    # ---- 记录
    def build_record(self, dev, addrs, port, ttl=MAX_STORE_TTL, extra=None):
        rec = {'dev': dev,
               'pub': base64.b64encode(self.pub).decode(),
               'addrs': [a for a in addrs if a],
               'port': int(port),
               'ts': int(time.time()),
               'ttl': int(ttl),
               'v': DHT_VERSION}
        if extra:
            rec.update(extra)
        canon = bencode(rec)
        rec['sig'] = base64.b64encode(ed25519_sign(self.seed, canon)).decode()
        return rec

    @staticmethod
    def verify_record(rec):
        """返回 (ok, 原因)。ok 时保证 rec 里的公钥与签名一致。"""
        try:
            pub = base64.b64decode(rec['pub'])
            sig = base64.b64decode(rec['sig'])
            body = dict(rec)
            body.pop('sig', None)
            if not ed25519_verify(pub, bencode(body), sig):
                return False, '签名不符'
            if int(rec.get('ts', 0)) + int(rec.get('ttl', MAX_STORE_TTL)) < time.time():
                return False, '记录已过期'
            return True, pub
        except Exception as e:
            return False, '记录格式非法: %s' % e

    def store_put(self, key, raw_rec, pub=None):
        rec = _txt(bdict(raw_rec))
        ok, info = self.verify_record(rec)
        if not ok:
            return False, info
        if isinstance(info, bytes) and pub is not None and info != pub:
            return False, '公钥与键不一致'
        with self._store_lock:
            self.store[key] = (raw_rec, time.time())
        return True, ''

    def store_get(self, key):
        with self._store_lock:
            item = self.store.get(key)
        if not item:
            return None
        raw, _ = item
        try:
            rec = _txt(bdict(raw))
        except Exception:
            return None
        ok, _ = self.verify_record(rec)
        if not ok:
            with self._store_lock:
                self.store.pop(key, None)
            return None
        return raw

    # ---- RPC 客户端
    def _rpc(self, addr, method, args, timeout=RPC_TIMEOUT, sock=None):
        addr = resolve_addr(addr[:2])
        tx = _txid()
        msg = bencode({'t': tx, 'y': 'q', 'q': method,
                       'v': DHT_VERSION, 'a': args})
        own = sock is not None
        s = sock if own else socket.socket(socket.AF_INET6 if ':' in str(addr[0]) else socket.AF_INET,
                                          socket.SOCK_DGRAM)
        s.settimeout(timeout)
        if own:
            box = []
            with self._waiters_lock:
                self._waiters[tx] = box
        try:
            s.sendto(msg, addr)
            deadline = time.time() + timeout
            while time.time() < deadline:
                if own:
                    if box:
                        resp = box[0]
                    else:
                        time.sleep(0.005)
                        continue
                else:
                    data, _ = s.recvfrom(65535)
                    try:
                        resp = bdict(data)
                    except Exception:
                        continue
                    if resp.get('t') != tx:
                        continue
                ry = resp.get('y')
                ry = ry.decode() if isinstance(ry, bytes) else ry
                if ry != 'r':
                    raise ValueError(resp.get('e') and 'DHT 错误: %r' % resp.get('e'))
                return resp.get('r', {})
        finally:
            if own:
                with self._waiters_lock:
                    self._waiters.pop(tx, None)
            else:
                s.close()
        raise socket.timeout('RPC 超时: %s' % method)

    def ping(self, addr):
        r = self._rpc(addr, 'ping', {'id': self.id})
        nid = r.get('id')
        if isinstance(nid, bytes) and len(nid) == 20:
            self.table.add(nid, addr)
        return r

    def find_node(self, addr, target):
        r = self._rpc(addr, 'find_node', {'id': self.id, 'target': target})
        for nid, host, port in r.get('nodes', [])[:K]:
            if isinstance(nid, bytes) and len(nid) == 20 and host:
                self.table.add(nid, (host.decode() if isinstance(host, bytes) else host, int(port)))
        return r

    # ---- 服务器端
    def serve_forever(self):
        import select
        while not self._stop.is_set():
            try:
                ready, _, _ = select.select(self.socks, [], [], 1.0)
            except (OSError, ValueError):
                break
            for sk in ready:
                try:
                    data, addr = sk.recvfrom(65535)
                except OSError:
                    continue
                try:
                    threading.Thread(target=self._handle, args=(data, addr, sk),
                                     daemon=True).start()
                except Exception:
                    pass

    def _handle(self, data, addr, sock=None):
        try:
            msg = bdict(data)
        except Exception:
            return
        y = msg.get('y')
        y = y.decode() if isinstance(y, bytes) else y
        if y == 'r' or y == 'e':
            tx = msg.get('t')
            with self._waiters_lock:
                w = self._waiters.pop(tx, None)
            if w is not None:
                w.append(msg)
            return
        if y != 'q':
            return
        tx = msg.get('t')
        q = msg.get('q')
        q = q.decode() if isinstance(q, bytes) else q
        a = msg.get('a', {}) or {}
        nid = a.get('id')
        if isinstance(nid, bytes) and len(nid) == 20:
            self.table.add(nid, addr)
        sk = sock or self.sock
        rep = {'id': self.id}
        try:
            if q == 'ping':
                pass
            elif q == 'observe':
                rep['seen'] = [str(_norm_addr(addr)[0]).encode(), int(addr[1])]
            elif q == 'find_node':
                target = a.get('target') or b'\x00' * 20
                rep['nodes'] = [[n[0], str(n[1][0]).encode(), int(n[1][1])]
                                for n in self.table.closest(target, K)]
            elif q == 'sget':
                sigs = self.signal_get(a.get('target'))
                rep['signals'] = sigs
                if sigs:
                    rep['signal'] = sigs[0]                # 兼容旧客户端
            elif q == 'sput':
                ok = self.signal_put(a.get('target'), a.get('dev'),
                                     a.get('host'), int(a.get('port') or 0))
                rep['ok'] = 1 if ok else 0
            elif q == 'attach':
                ok = self.attach_peer(a.get('dev'), a.get('host'), int(a.get('port') or 0))
                rep['ok'] = 1 if ok else 0
            elif q == 'xfer':
                ok = self.forward(a.get('dev'), a.get('to'), a.get('payload'),
                                  int(a.get('seq') or 0))
                rep['ok'] = 1 if ok else 0
            elif q == 'xferin':
                rep['ok'] = 1 if self.push_inbox(a.get('dev'), a.get('payload'),
                                                 int(a.get('seq') or 0)) else 0
            elif q == 'get':
                key = a.get('key')
                raw = self.store_get(key) if key else None
                rep['values'] = [raw] if raw else []
            elif q == 'put':
                key = a.get('key')
                raw = a.get('value')
                ok, why = self.store_put(key, raw)
                rep['ok'] = 1 if ok else 0
                rep['err'] = why.encode()
                if ok:
                    threading.Thread(target=self._replicate_onward,
                                     args=(key, raw, int(a.get('hops', 0))),
                                     daemon=True).start()
            else:
                sk.sendto(bencode({'t': tx, 'y': 'e', 'e': (203, b'unknown method')}), _norm_addr(addr))
                return
        except Exception as e:
            sk.sendto(bencode({'t': tx, 'y': 'e', 'e': (203, str(e).encode())}), _norm_addr(addr))
            return
        sk.sendto(bencode({'t': tx, 'y': 'r', 'r': rep}), _norm_addr(addr))

    def _replicate_onward(self, key, raw, hops):
        """把记录继续推给更近的节点（最多 3 跳，防止风暴）。"""
        if hops >= 3:
            return
        for nid, addr in self.table.closest(key, K):
            if addr == self._own_addr():
                continue
            try:
                self._rpc(addr, 'put', {'id': self.id, 'key': key,
                                        'value': raw, 'hops': hops + 1}, timeout=2.0)
            except Exception:
                continue

    def _own_addr(self):
        return (self.addr[0], self.addr[1])

    # ---- 打洞信令（短 TTL，不做签名：只用于引导两端同时发起 TCP，连接本身仍靠握手验签）
    # 一个设备可能在不同时间、从不同出口上报过地址（多网卡、换网络、对称 NAT 下
    # 每个目的地映射不同），所以每个 target 存一组候选，取回时按新到旧给全部。
    SIGNAL_TTL = 60
    MAX_SIGNALS = 8

    def announce_signal(self, target, dev, host=None, port=None, peers=None,
                        addrs=None):
        """把“我在哪”的信令推到 K 个最近节点，供 target 设备回拨。

        addrs 给 [(host, port), ...] 可一次通告多个候选地址（多网卡/多出口）；
        不给则用单个 host/port。peers 给 [(host, port), ...] 直接指定接收节点
        （引导节点），不给则挑路由表里离键最近的 K 个。
        """
        key = record_key('punch:' + target)
        cands = []
        if addrs:
            for h, p in addrs:
                if h and p:
                    cands.append((str(h), int(p)))
        elif host and port:
            cands.append((str(host), int(port)))
        if not cands:
            return 0
        if peers:
            targets = [(None, (h, int(p))) for h, p in peers]
        else:
            targets = self.table.closest(key, K)
        n = 0
        for nid, addr in targets:
            for h, p in cands:
                try:
                    self._rpc(addr, 'sput', {'id': self.id, 'target': target,
                                             'dev': dev, 'host': h, 'port': p},
                              timeout=2.0)
                    n += 1
                except Exception:
                    continue
        return n

    def fetch_signal(self, target, peers=None):
        """取回 target 的全部候选地址，按新旧排序，格式 [(dev, host, port, ts), ...]。

        多个存储节点上的结果会合并去重：不同节点可能在不同时间收到通告，
        合并后命中率更高（对称 NAT 下每个出口映射不同，多一条候选就多一次机会）。
        """
        key = record_key('punch:' + target)
        if peers:
            targets = [(None, (h, int(p))) for h, p in peers]
        else:
            targets = self.table.closest(key, K)
        merged = {}
        for nid, addr in targets:
            try:
                r = self._rpc(addr, 'sget', {'id': self.id, 'target': target}, timeout=2.0)
            except Exception:
                continue
            items = r.get('signals')
            if not items:
                one = r.get('signal')
                items = [one] if one else []
            for sig in items:
                try:
                    dev = sig[0].decode() if isinstance(sig[0], bytes) else sig[0]
                    host = sig[1].decode() if isinstance(sig[1], bytes) else sig[1]
                    port = int(sig[2])
                    ts = int(sig[3]) if len(sig) > 3 else int(time.time())
                except Exception:
                    continue
                if not host or not port:
                    continue
                cur = merged.get((dev, host, port))
                if cur is None or ts > cur:
                    merged[(dev, host, port)] = ts
        out = [(k[0], k[1], k[2], v) for k, v in merged.items()]
        out.sort(key=lambda x: -x[3])
        return out

    def signal_put(self, target, dev, host, port):
        if not target or not dev or not host or not port:
            return False
        target = target.decode() if isinstance(target, bytes) else target
        dev = dev.decode() if isinstance(dev, bytes) else dev
        host = host.decode() if isinstance(host, bytes) else host
        now = time.time()
        with self._store_lock:
            cur = self.signals.get(target)
            if cur is None:
                cur = {}
                self.signals[target] = cur
            cur[(dev, host, int(port))] = int(now)
            # 清过期 + 只留最新的 MAX_SIGNALS 条，防止被刷爆
            dead = [k for k, ts in cur.items() if now - ts > self.SIGNAL_TTL]
            for k in dead:
                cur.pop(k, None)
            if len(cur) > self.MAX_SIGNALS:
                keep = sorted(cur.items(), key=lambda kv: -kv[1])[:self.MAX_SIGNALS]
                self.signals[target] = dict(keep)
        return True

    def signal_get(self, target):
        """返回 [[dev, host, port, ts], ...]，按新旧降序。"""
        target = target.decode() if isinstance(target, bytes) else target
        now = time.time()
        with self._store_lock:
            cur = self.signals.get(target) or {}
            items = [(k, ts) for k, ts in cur.items() if now - ts <= self.SIGNAL_TTL]
            dead = [k for k in cur if now - cur[k] > self.SIGNAL_TTL]
            for k in dead:
                cur.pop(k, None)
        items.sort(key=lambda kv: -kv[1])
        return [[k[0].encode(), str(k[1]).encode(), int(k[2]), int(ts)]
                for k, ts in items[:self.MAX_SIGNALS]]

    # ---- 小流量：attach 登记可达地址，xfer 转发分片（带长度/速率/空闲限制由发送侧控制）
    PEER_TTL = 120
    INBOX_MAX = 256

    def attach_peer(self, dev, host, port):
        if not dev or not host or not port:
            return False
        dev = dev.decode() if isinstance(dev, bytes) else dev
        host = host.decode() if isinstance(host, bytes) else host
        with self._store_lock:
            self.peers[dev] = (host, int(port), int(time.time()))
        return True

    def forward(self, src, to, payload, seq):
        if not to or not payload:
            return False
        src = src.decode() if isinstance(src, bytes) else src
        to = to.decode() if isinstance(to, bytes) else to
        with self._store_lock:
            item = self.peers.get(to)
        if not item:
            return False
        host, port, ts = item
        if time.time() - ts > self.PEER_TTL:
            return False
        msg_txid = _txid()
        msg = bencode({'t': msg_txid, 'y': 'q', 'q': 'xferin', 'v': DHT_VERSION,
                       'a': {'id': self.id, 'dev': src, 'payload': payload, 'seq': seq}})
        try:
            info = socket.getaddrinfo(host, int(port), 0, socket.SOCK_DGRAM)[0]
        except OSError:
            return False
        # 必须走节点自己的 socket（源端口 = 通告端口，对端才认），
        # 应答由 serve_forever 线程按事务 id 派发，不能用临时 socket 抢收。
        tx = msg_txid
        sk = self._sock_for((host, port))
        box = []
        with self._waiters_lock:
            self._waiters[tx] = box
        try:
            sk.sendto(msg, info[4])
            deadline = time.time() + 1.5
            while time.time() < deadline:
                if box:
                    resp = box[0]
                    ry = resp.get('y')
                    ry = ry.decode() if isinstance(ry, bytes) else ry
                    return ry == 'r' and bool(resp.get('r', {}).get('ok'))
                time.sleep(0.005)
            return False
        except OSError:
            return False
        finally:
            with self._waiters_lock:
                self._waiters.pop(tx, None)

    def subscribe(self, dev):
        """为某个对端设备开一个独立收件队列，避免多会话互相抢包。"""
        with self._store_lock:
            return self.queues.setdefault(dev, [])

    def unsubscribe(self, dev):
        with self._store_lock:
            self.queues.pop(dev, None)

    def push_inbox(self, dev, payload, seq):
        dev = dev.decode() if isinstance(dev, bytes) else dev
        with self._store_lock:
            q = self.queues.get(dev)
            if q is not None:
                if len(q) >= self.INBOX_MAX:
                    return False
                q.append((dev, payload, seq))
                return True
            if len(self.inbox) >= self.INBOX_MAX:
                return False
            self.inbox.append((dev, payload, seq))
            return True

    def take_inbox(self):
        with self._store_lock:
            items = self.inbox[:]
            del self.inbox[:]
        return items

    # ---- 迭代查找
    def _walk(self, target, want='get', key=None, per_round=6):
        """返回 {'nodes':..., 'values':[raw...]}。"""
        candidates = list(self.table.closest(target, K))
        queried = set()
        values = []
        for _ in range(6):
            batch = [c for c in candidates if c[0] not in queried][:per_round]
            if not batch:
                break
            for nid, addr in batch:
                queried.add(nid)
                try:
                    if want == 'get':
                        r = self._rpc(addr, 'get', {'id': self.id, 'key': key}, timeout=2.5)
                        values.extend(r.get('values', []) or [])
                        self.find_node(addr, target)
                    else:
                        self.find_node(addr, target)
                except Exception:
                    continue
            candidates = self.table.closest(target, K * 2)
            if want == 'get' and values:
                break
        return {'values': values, 'nodes': self.table.closest(target, K)}

    def observe(self, addr):
        # 必须用节点自己的 socket 发，才能让对端看到真实通告端口
        r = self._rpc(addr, 'observe', {'id': self.id}, timeout=2.0, sock=self._sock_for(addr))
        return self._observe_result(r)

    def _sock_for(self, addr):
        want6 = ':' in str(addr[0])
        for s in self.socks:
            if (s.family == socket.AF_INET6) == want6:
                return s
        return self.socks[0]

    def _observe_result(self, r):
        seen = r.get('seen')
        if not seen:
            raise ValueError('节点没有返回观察地址')
        host, port = seen[0], int(seen[1])
        if isinstance(host, bytes):
            host = host.decode()
        return (host, port)

    # ---- 路由表持久化（照 BT 客户端的做法：发现过的节点落盘，下次直接用）
    def state_name(self):
        return 'dht-state-%s.json' % self.id[:4].hex()

    def save_state(self, limit=400):
        try:
            ok = write_state_file(self.state_name(),
                                  {'v': 1, 'nodes': self.table.snapshot()[:limit]},
                                  base=var_dir())
        except Exception:
            ok = False
        if not ok and not getattr(self, '_save_warned', False):
            # 写不进去就等于缓存失效，必须说出来（通常是 systemd ProtectSystem
            # 没给 /var/lib/okrp 开写权限），不能静默
            self._save_warned = True
            self.log.warning('DHT 路由缓存写入失败：%s 不可写' % var_dir())
        return ok

    def load_state(self):
        data = read_state_file(self.state_name(), base=var_dir())
        if not data:
            return 0
        return self.table.restore(data.get('nodes'))

    def start_state_saver(self, interval=60):
        if getattr(self, '_saver', None):
            return
        ev = threading.Event()
        self._saver = ev

        def loop():
            while not ev.wait(interval):
                self.save_state()
        t = threading.Thread(target=loop, name='dht-state')
        t.daemon = True
        t.start()

    def warm_up(self, peers=None, min_nodes=3, ping_limit=8):
        """启动路径：读缓存 -> ping 存活 -> 不够再连引导点。返回可用节点数。

        引导点只解决"第一次"和缓存全死的场景，日常启动不依赖它。
        """
        self.load_state()
        alive = 0
        for nid, addr in self.table.closest(self.id, ping_limit):
            try:
                self.ping(addr)
                alive += 1
                self.find_node(addr, self.id)
            except Exception:
                continue
        cached = alive
        if peers:
            # 引导点始终连一下：缓存可能来自另一个 DHT 子网（比如只有内网节点），
            # 而按名字查记录必须能问到发布的那个节点。成本只是几个 UDP 包。
            got = self.bootstrap(peers)
            alive += got
            self.log.info('DHT 缓存存活 %d 个，引导点补充 %d 个' % (cached, got))
        else:
            self.log.info('DHT 缓存命中 %d 个节点（无引导点）' % cached)
        self.save_state()
        self.start_state_saver()
        return alive

    def bootstrap(self, peers):
        """peers: [(host, port), ...]；返回可用节点数。"""
        ok = 0
        for host, port in peers:
            try:
                self.ping(resolve_addr((host, port)))
                ok += 1
            except Exception:
                continue
        if self.table.closest(self.id, 1):
            try:
                self.find_node(self.table.closest(self.id, 1)[0][1], self.id)
            except Exception:
                pass
        return ok

    def publish(self, dev, addrs, port, ttl=MAX_STORE_TTL, hops=1, extra=None):
        rec = self.build_record(dev, addrs, port, ttl, extra)
        key = record_key(dev)
        raw = bencode(rec)
        self.store_put(key, raw)
        stored, failed = 1, 0
        for nid, addr in self.table.closest(key, K):
            if nid == self.id or _norm_addr_addr(addr) == _norm_addr_addr(self.addr):
                continue
            try:
                self._rpc(addr, 'put', {'id': self.id, 'key': key,
                                        'value': raw, 'hops': hops}, timeout=2.0)
                stored += 1
            except Exception:
                failed += 1
        return rec, stored, failed

    def lookup(self, dev):
        key = record_key(dev)
        r = self._walk(key, 'get', key)
        out = []
        for raw in r['values']:
            try:
                rec = _txt(bdict(raw))
            except Exception:
                continue
            ok, info = self.verify_record(rec)
            if ok:
                out.append(rec)
        local = self.store_get(key)
        if local:
            rec = _txt(bdict(local))
            if not any(x.get('dev') == rec.get('dev') and x.get('ts') == rec.get('ts') for x in out):
                out.append(rec)
        out.sort(key=lambda x: -int(x.get('ts', 0)))
        return out

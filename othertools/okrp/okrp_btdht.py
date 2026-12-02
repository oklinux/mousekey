"""公共 BitTorrent DHT（BEP5）客户端。

用途：okrp 的 relay 公网地址不写进配置，而是以设备名为键存进公共 DHT，
端点用名字取回来。公共 DHT 是现成的、免费的、全球可用的名字解析层，
不需要域名，也不需要注册。

移植自 okwebview 的 DHT 实现（同一套 bencode 与 Kademlia 思路），
纯标准库，兼容 Python 3.7。

注意：这里说的"记录"是 BitTorrent 的 peer 记录（infohash -> ip:port），
DHT 本身不校验内容，任何人都能对同一个 infohash announce 自己的地址。
所以取回地址后必须再做 okrp 层的身份校验（relay 用私钥签名），
否则谁都能冒充 relay。
"""
import hashlib
import os
import socket
import struct
import threading
import time

from okrp_dht import bencode, bdecode

DEFAULT_BOOTSTRAP = [
    ('dht.transmissionbt.com', 6881),
    ('dht.libtorrent.org', 25401),
    ('router.bittorrent.com', 6881),
    ('router.utorrent.com', 6881),
]


def xor_dist(a, b):
    return int.from_bytes(bytes(x ^ y for x, y in zip(a, b)), 'big')


def pack_nodes(nodes, af=4):
    buf = b''
    for nid, (ip, port) in nodes[:8]:
        try:
            ipb = socket.inet_pton(socket.AF_INET6 if af == 6 else socket.AF_INET, ip)
        except OSError:
            continue
        buf += nid + ipb + struct.pack('>H', port)
    return buf


def unpack_nodes(raw, af=4):
    step = 38 if af == 6 else 26
    fam = socket.AF_INET6 if af == 6 else socket.AF_INET
    out = []
    if not isinstance(raw, (bytes, bytearray)):
        return out
    for i in range(0, len(raw) - step + 1, step):
        nid = bytes(raw[i:i + 20])
        try:
            ip = socket.inet_ntop(fam, bytes(raw[i + 20:i + 20 + (16 if af == 6 else 4)]))
        except OSError:
            continue
        port = struct.unpack('>H', bytes(raw[i + step - 2:i + step]))[0]
        if port:
            out.append((nid, (ip, port)))
    return out


def unpack_peers(raw, af=4):
    out = []
    if not isinstance(raw, (bytes, bytearray)):
        return out
    step = 18 if af == 6 else 6
    for i in range(0, len(raw) - step + 1, step):
        try:
            if af == 6:
                ip = socket.inet_ntop(socket.AF_INET6, bytes(raw[i:i + 16]))
                port = struct.unpack('>H', bytes(raw[i + 16:i + 18]))[0]
            else:
                ip = socket.inet_ntoa(bytes(raw[i:i + 4]))
                port = struct.unpack('>H', bytes(raw[i + 4:i + 6]))[0]
        except OSError:
            continue
        if port:
            out.append((ip, port))
    return out


class BTDHT(object):
    """最小可用的 BEP5 节点：bootstrap、get_peers 迭代查找、announce_peer。"""

    def __init__(self, port=0, family=4, verbose=False):
        self.family = family
        self.id = os.urandom(20)
        self.verbose = verbose
        self.nodes = {}          # nid -> [ip, port, last_seen]
        self.extra6 = []
        self.peers = {}
        self.tokens = {}
        self.lock = threading.Lock()
        self.pending = {}
        self._seq = 0
        self.closed = False
        af = socket.AF_INET6 if family == 6 else socket.AF_INET
        anyaddr = '::' if family == 6 else '0.0.0.0'
        self.sock = socket.socket(af, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            self.sock.bind((anyaddr, port))
        except OSError:
            self.sock.bind((anyaddr, 0))
        self.port = self.sock.getsockname()[1]
        self.sock.settimeout(0.3)
        t = threading.Thread(target=self._loop, name='btdht')
        t.daemon = True
        t.start()

    # ---- 底层收发
    def _next_tid(self):
        self._seq += 1
        return struct.pack('>H', self._seq & 0xffff)

    def _send(self, msg, addr):
        try:
            self.sock.sendto(bencode(msg), addr)
        except OSError:
            pass

    def call(self, addr, q, args, timeout=4):
        tid = self._next_tid()
        key = tid
        ev = threading.Event()
        with self.lock:
            self.pending[key] = [ev, None]
        self._send({'t': tid, 'y': 'q', 'q': q, 'a': args}, addr)
        ev.wait(timeout)
        with self.lock:
            item = self.pending.pop(key, None)
        if item and item[1] is not None:
            r = item[1].get('r')
            if isinstance(r, dict):
                return r
        return None

    def _loop(self):
        while not self.closed:
            try:
                data, addr = self.sock.recvfrom(65536)
            except socket.timeout:
                continue
            except OSError:
                if self.closed:
                    return
                continue
            try:
                msg, _ = bdecode(data)
            except Exception:
                continue
            if not isinstance(msg, dict):
                continue
            # bdecode 只把 dict 的 key 解码成 str，value 仍是 bytes
            y = msg.get('y')
            if isinstance(y, bytes):
                y = y.decode('latin-1')
            if y == 'r':
                tid = msg.get('t')
                if isinstance(tid, str):
                    tid = tid.encode('latin-1')
                with self.lock:
                    item = self.pending.get(tid)
                if item:
                    item[1] = msg
                    item[0].set()
                r = msg.get('r') or {}
                self._add_node(addr, r.get('id'))
            elif y == 'q':
                try:
                    self._answer(msg, addr)
                except Exception:
                    pass

    def _add_node(self, addr, nid):
        if not isinstance(nid, bytes) or len(nid) != 20:
            return
        if addr[0] in ('0.0.0.0', '::'):
            return
        if (self.family == 6) != (':' in addr[0]):
            return
        with self.lock:
            if len(self.nodes) > 600:
                oldest = min(self.nodes.items(), key=lambda kv: kv[1][2])
                self.nodes.pop(oldest[0], None)
            self.nodes[nid] = [addr[0], addr[1], time.time()]

    def _token(self, ip):
        return hashlib.sha1(ip.encode() + b'okrp-btdht').digest()[:8]

    def _answer(self, msg, addr):
        q = msg.get('q')
        if isinstance(q, bytes):
            q = q.decode('latin-1')
        a = msg.get('a') or {}
        tid = msg.get('t', b'')
        if isinstance(tid, str):
            tid = tid.encode('latin-1')
        r = {'id': self.id}
        if q == 'ping':
            pass
        elif q == 'find_node':
            tgt = a.get('target') or self.id
            r['nodes' if self.family == 4 else 'nodes6'] = pack_nodes(
                self._closest(tgt), self.family)
        elif q == 'get_peers':
            ih = a.get('info_hash') or b''
            r['token'] = self._token(addr[0])
            with self.lock:
                vals = self.peers.get(ih)
            if vals:
                packed = []
                for ip, prt in list(vals)[:50]:
                    fam = socket.AF_INET6 if ':' in ip else socket.AF_INET
                    try:
                        packed.append(socket.inet_pton(fam, ip) + struct.pack('>H', prt))
                    except OSError:
                        continue
                r['values'] = packed
            else:
                r['nodes' if self.family == 4 else 'nodes6'] = pack_nodes(
                    self._closest(ih), self.family)
            self.tokens[r['token']] = (addr[0], ih)
        elif q == 'announce_peer':
            ih = a.get('info_hash') or b''
            port = a.get('port') or 0
            if a.get('implied_port'):
                port = addr[1]
            with self.lock:
                if ih and port and len(self.peers.get(ih, ())) < 200:
                    self.peers.setdefault(ih, set()).add((addr[0], int(port)))
        else:
            return
        self._send({'t': tid, 'y': 'r', 'r': r}, addr)

    def _closest(self, target, limit=8):
        with self.lock:
            items = list(self.nodes.items())
        items.sort(key=lambda kv: xor_dist(kv[0], target))
        return [(nid, (v[0], v[1])) for nid, v in items[:limit]]

    # ---- 对外
    def bootstrap(self, timeout=8, seeds=None):
        for host, port in (seeds or DEFAULT_BOOTSTRAP):
            try:
                inf = socket.getaddrinfo(host, port, socket.AF_INET6 if self.family == 6
                                         else socket.AF_INET, socket.SOCK_DGRAM)
                addr = inf[0][4][:2]
            except (OSError, IndexError):
                continue
            r = self.call(addr, 'find_node',
                          {'id': self.id, 'target': self.id}, timeout=timeout)
            if r:
                self._add_node(addr, r.get('id'))
                for nid, a in unpack_nodes(r.get('nodes', b'')):
                    self._add_node(a, nid)
                if self.family == 4:
                    self.extra6.extend(unpack_nodes(r.get('nodes6', b''), 6))
        if self.verbose:
            print('  DHT 引导完成，节点 %d 个' % len(self.nodes))
        return len(self.nodes)

    def get_peers(self, infohash, timeout=20, max_attempts=60, batch_size=6):
        """迭代查找；返回 (peer 地址集合, [(addr, token), ...])。"""
        deadline = time.time() + timeout
        seen = set()
        found = set()
        tokens = []
        with self.lock:
            pool = [(nid, (v[0], v[1]), v[2]) for nid, v in self.nodes.items()]
        pool.sort(key=lambda x: xor_dist(x[0], infohash))
        attempts = 0
        while pool and time.time() < deadline and attempts < max_attempts:
            batch = []
            for item in pool:
                if item[1] in seen:
                    continue
                seen.add(item[1])
                batch.append(item)
                if len(batch) >= batch_size:
                    break
            if not batch:
                break
            results = [None] * len(batch)

            def one(i, addr):
                results[i] = self.call(addr, 'get_peers',
                                       {'id': self.id, 'info_hash': infohash},
                                       timeout=min(4, max(1, deadline - time.time())))

            threads = []
            for i, item in enumerate(batch):
                t = threading.Thread(target=one, args=(i, item[1]))
                t.daemon = True
                threads.append(t)
                t.start()
            for t in threads:
                t.join(max(1, deadline - time.time()))
            for i, item in enumerate(batch):
                attempts += 1
                r = results[i]
                if not r:
                    continue
                self._add_node(item[1], r.get('id'))
                vals = r.get('values')
                if isinstance(vals, bytes):
                    vals = [vals]
                if isinstance(vals, list):
                    for v in vals:
                        for a in unpack_peers(v, self.family):
                            found.add(a)
                if r.get('token'):
                    tokens.append((item[1], r['token']))
                for nid, a in unpack_nodes(r.get('nodes', b'')):
                    self._add_node(a, nid)
                    pool.append((nid, a, time.time()))
            pool = [x for x in pool if x[1] not in seen]
            pool.sort(key=lambda x: xor_dist(x[0], infohash))
        return found, tokens

    def announce(self, infohash, tokens, port):
        ok = 0
        for addr, token in tokens[:40]:
            r = self.call(addr, 'announce_peer',
                          {'id': self.id, 'info_hash': infohash, 'port': port,
                           'token': token, 'implied_port': 0}, timeout=3)
            if r is not None:
                ok += 1
        return ok

    def close(self):
        self.closed = True
        try:
            self.sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------- 名字接口
def name_infohash(name, salt='okrp'):
    return hashlib.sha1(('%s:%s' % (salt, name)).encode()).digest()


def publish_name(name, port, timeout=20, seeds=None, verbose=False):
    """把 name -> port 登记到公共 DHT。返回 (成功条数, token 数)。"""
    ih = name_infohash(name)
    n = BTDHT(verbose=verbose)
    try:
        n.bootstrap(seeds=seeds)
        _, tokens = n.get_peers(ih, timeout=timeout)
        ok = n.announce(ih, tokens, port)
        return ok, len(tokens)
    finally:
        n.close()


def resolve_name(name, timeout=20, seeds=None, verbose=False):
    """从公共 DHT 查 name，返回 [addr...]。"""
    ih = name_infohash(name)
    n = BTDHT(verbose=verbose)
    try:
        n.bootstrap(seeds=seeds)
        found, _ = n.get_peers(ih, timeout=timeout)
        return sorted(found)
    finally:
        n.close()

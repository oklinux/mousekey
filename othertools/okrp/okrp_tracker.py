"""公共 BitTorrent tracker 信令（BEP15 UDP announce，纯标准库）。

比公共 DHT 快一个数量级：DHT 一轮 get_peers 要几十秒且必被投毒，tracker
一次 announce 秒级返回整个 swarm 的成员，且它只回真实 announce 过的地址。

约定：一个设备一个 swarm，名字 `okrp:<设备名>:punch`。双方 announce 到同一
swarm，各自从 peers 里剔掉自己的映射就得到对端。

注意 announce 上报的 port 必须是**打洞实际要用的 TCP 映射端口**（STUN 测得），
不是 announce 这条 UDP 连接的源端口——tracker 记录的是「源 IP + 上报 port」，
而 TCP/UDP 在 NAT 上是两张独立的映射表。
"""

import random
import socket
import struct
import time

# 五个最知名的公共 UDP tracker
TRACKERS = [
    ('tracker.opentrackr.org', 1337),
    ('open.stealth.si', 80),
    ('tracker.qu.ax', 6969),
    ('open.demonii.com', 1337),
    ('tracker.dler.org', 6969),
]

PROTOCOL_ID = 0x41727101980
PEER_ID = b'-OK0001-' + bytes(bytearray([random.randint(0, 255) for _ in range(12)]))


def _connect(sock, host, port, timeout):
    tid = random.randint(0, 0x7FFFFFFF)
    sock.sendto(struct.pack('>QII', PROTOCOL_ID, 0, tid), (host, port))
    data, _ = sock.recvfrom(2048)
    if len(data) < 16:
        raise ValueError('connect 响应过短')
    action, rtid = struct.unpack('>II', data[:8])
    if action != 0 or rtid != tid:
        raise ValueError('connect 响应不匹配')
    return struct.unpack('>Q', data[8:16])[0]


def _announce(sock, host, port, conn_id, info_hash, my_port, timeout):
    tid = random.randint(0, 0x7FFFFFFF)
    pkt = struct.pack('>QII', conn_id, 1, tid)
    pkt += info_hash + PEER_ID
    # downloaded, left, uploaded, event=2(started), ip=0, key, num_want=-1, port
    pkt += struct.pack('>QQQIIIiH', 0, 0, 0, 2, 0,
                       random.randint(0, 0xFFFF), -1, int(my_port))
    sock.sendto(pkt, (host, port))
    data, _ = sock.recvfrom(4096)
    if len(data) < 20:
        raise ValueError('announce 响应过短')
    action, rtid = struct.unpack('>II', data[:8])
    if action != 1 or rtid != tid:
        raise ValueError('announce 响应不匹配')
    body = data[20:]
    out = []
    for i in range(0, len(body) - 5, 6):
        ip = '.'.join(str(b) for b in bytearray(body[i:i + 4]))
        p = struct.unpack('>H', body[i + 4:i + 6])[0]
        out.append((ip, int(p)))
    return out


def announce_one(host, port, info_hash, my_port, timeout=4.0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        conn_id = _connect(sock, host, port, timeout)
        return _announce(sock, host, port, conn_id, info_hash, my_port, timeout)
    finally:
        try:
            sock.close()
        except OSError:
            pass


def swarm_peers(info_hash, my_port, trackers=None, timeout=4.0):
    """按顺序试 tracker，第一个成功就返回它的 peers。

    返回 (peers, tracker_name)；全部失败抛 ValueError。
    """
    last = None
    for host, port in (trackers or TRACKERS):
        try:
            peers = announce_one(host, port, info_hash, my_port, timeout)
            return peers, '%s:%d' % (host, port)
        except Exception as e:
            last = '%s:%d %s' % (host, port, e)
            continue
    raise ValueError('全部 tracker 不可用（最后一个：%s）' % last)

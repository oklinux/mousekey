#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""okrp P2P 打洞增强：端口探测、快速失败、多端口并发同时打开、成功地址记忆。

上一版 okrp_p2p.punch_connect 的问题是：
- 只试一个端口，NAT 换了一个端口就必然失败；
- 一个 listen socket 加一个 connect socket，这其实是"一边听一边撞"，
  不是真正的 TCP 同时打开（simultaneous open）；
- 失败要等满 15 秒，因为不知道对方端口到底通不通。

这一版的做法：
1. 先并发探测整段候选端口，把结果分成 open（已连上）/ alive（收到 RST，
   说明包能穿过 NAT，只是没人听）/ dead（超时，被 NAT 丢弃）；
2. open 直接拿来用，alive 才值得打洞，全是 dead 就立即失败；
3. 打洞用真正的同时打开：单个 socket 绑住端口后直接 connect，
   入向 SYN 与出向 SYN 交叉时内核会合并成一条连接；
4. 记住成功过的端口，下次优先探它。
"""

import errno
import select
import socket
import time

try:
    from okrp_common import read_state_file, write_state_file
except Exception:                                    # 单独跑测试时也能用
    def read_state_file(_n):
        return None

    def write_state_file(_n, _d):
        return False

INPROGRESS = set([errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EAGAIN, 115, 11, 36])
REFUSED = set([errno.ECONNREFUSED, 111])
UNREACH = set([errno.ENETUNREACH, errno.EHOSTUNREACH, 113, 101])

ST_OPEN = 'open'
ST_ALIVE = 'alive'
ST_DEAD = 'dead'
ST_BINDFAIL = 'bindfail'


def parse_ports(spec, span=0):
    """'8080' / '8080-8095' / '8080,8082,8084' → [int]"""
    out = []
    if isinstance(spec, (list, tuple)):
        for x in spec:
            out.extend(parse_ports(x, span))
        return out
    s = str(spec or '').strip()
    if not s:
        return out
    for part in s.replace(' ', ',').split(','):
        if not part:
            continue
        if '-' in part:
            a, b = part.split('-', 1)
            try:
                a, b = int(a), int(b)
            except ValueError:
                continue
            if b < a:
                a, b = b, a
            if b - a > 512:
                b = a + 512
            out.extend(range(a, b + 1))
        else:
            try:
                out.append(int(part))
            except ValueError:
                continue
    if span and len(out) == 1:
        out.extend(range(out[0] + 1, out[0] + int(span)))
        return out
    seen = []
    for p in out:
        if 0 < p < 65536 and p not in seen:
            seen.append(p)
    return seen


def _mk_sock(port=None):
    """port 为 None 时用临时端口（普通 connect），否则绑死该端口。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    except (OSError, AttributeError):
        pass
    if port:
        s.bind(('0.0.0.0', port))
    s.setblocking(False)
    return s


def _close_except(items, keep):
    """探测会同时打出好几条连接，只用一条，其余必须立刻关掉，
    否则服务端会收到一堆连上却不握手的空连接。"""
    for i, (_p, sk) in enumerate(items):
        if i == keep or sk is None:
            continue
        try:
            sk.close()
        except OSError:
            pass


def _is_self_connect(s):
    """TCP 自连检测：源端口==目的端口且源 IP==目的 IP。

    Linux 允许 socket 连到自己的源端口，内核会给出 ESTABLISHED，但对面
    根本没人。打洞时如果不排除，会拿到一条发得出去、收不到任何东西的
    死连接。
    """
    try:
        local = s.getsockname()
        peer = s.getpeername()
    except OSError:
        return False
    return local[0] == peer[0] and local[1] == peer[1]


def _settle(s, out, p, state, t0):
    """收尾一个探测 socket，记录结果并关闭（open 的保留）。"""
    rtt = (time.time() - t0) * 1000.0
    if state == ST_OPEN and _is_self_connect(s):
        # 自连不是真的通，但说明本地端口可用、包能出去
        state = ST_ALIVE
    if state == ST_OPEN:
        try:
            s.setblocking(True)
            s.settimeout(None)
        except OSError:
            pass
        out[p] = (ST_OPEN, s, rtt)
    else:
        try:
            s.close()
        except OSError:
            pass
        out[p] = (state, None, rtt)


def probe(host, ports, timeout=1.5, bind=False):
    """并发探测一段端口。

    返回 {port: (state, sock_or_None, rtt_ms)}：
      open   —— 已建立连接，sock 可直接用
      alive  —— 收到 RST，包能过去但没人监听（NAT 有映射）
      dead   —— 超时，基本是被 NAT 丢弃
    """
    out = {}
    pending = {}
    for p in ports:
        try:
            s = _mk_sock(p if bind else None)
        except OSError:
            out[p] = (ST_BINDFAIL, None, 0.0)
            continue
        t0 = time.time()
        try:
            rc = s.connect_ex((host, p))
        except OSError:
            _settle(s, out, p, ST_DEAD, t0)
            continue
        if rc == 0:
            _settle(s, out, p, ST_OPEN, t0)
        elif rc in REFUSED:
            _settle(s, out, p, ST_ALIVE, t0)
        elif rc in UNREACH:
            _settle(s, out, p, ST_DEAD, t0)
        else:
            pending[s] = (p, t0)

    deadline = time.time() + timeout
    while pending and time.time() < deadline:
        wait = max(0.0, min(0.05, deadline - time.time()))
        try:
            _, wr, er = select.select([], list(pending), list(pending), wait)
        except (OSError, ValueError):
            break
        for s in set(wr) | set(er):
            if s not in pending:
                continue
            p, t0 = pending.pop(s)
            try:
                err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            except OSError:
                err = 0
            if err == 0:
                _settle(s, out, p, ST_OPEN, t0)
            elif err in REFUSED:
                _settle(s, out, p, ST_ALIVE, t0)
            elif err in UNREACH:
                _settle(s, out, p, ST_DEAD, t0)
            else:
                _settle(s, out, p, ST_DEAD, t0)

    for s in list(pending):
        p, t0 = pending.pop(s)
        _settle(s, out, p, ST_DEAD, t0)
    return out


def simultaneous(host, ports, timeout=15.0, log=None, round_ms=200):
    """真正的 TCP 同时打开：每个端口一个 socket，绑住端口后直接 connect。

    入向 SYN 与出向 SYN 在 NAT 上交叉时，内核会把这条连接当作
    simultaneous open 完成，双方都不需要谁先监听。
    """
    deadline = time.time() + timeout
    live = {}
    for p in ports:
        try:
            live[p] = _mk_sock(p)
        except OSError as e:
            if log:
                log.warning('同时打开绑端口 %d 失败: %s', p, e)
    last = None
    while live and time.time() < deadline:
        for p in list(live):
            s = live[p]
            try:
                rc = s.connect_ex((host, p))
            except OSError as e:
                last = e
                try:
                    s.close()
                except OSError:
                    pass
                live.pop(p, None)
                continue
            if rc in REFUSED:
                last = '端口 %d 被 RST' % p
            elif rc in UNREACH:
                last = '端口 %d 不可达' % p
        try:
            _, wr, er = select.select([], list(live.values()),
                                      list(live.values()), 0.2)
        except (OSError, ValueError):
            break
        for s in set(wr) | set(er):
            for p, sk in list(live.items()):
                if sk is not s:
                    continue
                try:
                    err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                except OSError:
                    err = 0
                if err == 0:
                    try:
                        s.getpeername()
                    except OSError:
                        break
                    if _is_self_connect(s):
                        last = '端口 %d 自连' % p
                        try:
                            s.close()
                        except OSError:
                            pass
                        live.pop(p, None)
                        break
                    for q, other in list(live.items()):
                        if other is not s:
                            try:
                                other.close()
                            except OSError:
                                pass
                            live.pop(q, None)
                    s.setblocking(True)
                    s.settimeout(None)
                    live.pop(p, None)
                    if log:
                        log.info('同时打开成功 端口 %d', p)
                    return s, p
                if err in REFUSED:
                    last = '端口 %d 被 RST' % p
                else:
                    last = '端口 %d errno %d' % (p, err)
                try:
                    s.close()
                except OSError:
                    pass
                live.pop(p, None)
                break
        if log and live:
            log.debug('同时打开重试中，剩余 %d 个端口', len(live))
        time.sleep(round_ms / 1000.0)
    for s in live.values():
        try:
            s.close()
        except OSError:
            pass
    raise socket.timeout('同时打开超时: %s (%s)' % (','.join(str(x) for x in ports), last))


def remember(key, host, port):
    """记住打洞成功过的端口，下次先探它。"""
    if not key or not port:
        return False
    data = read_state_file('p2p-memo.json') or {}
    data[str(key)] = {'host': host, 'port': int(port), 'ts': int(time.time())}
    if len(data) > 64:
        items = sorted(data.items(), key=lambda kv: kv[1].get('ts', 0))
        data = dict(items[-64:])
    return write_state_file('p2p-memo.json', data)


def recall(key):
    data = read_state_file('p2p-memo.json') or {}
    rec = data.get(str(key))
    if not rec:
        return None
    if time.time() - int(rec.get('ts', 0)) > 7 * 86400:
        return None
    return rec.get('host'), int(rec.get('port') or 0)


def connect(host, ports, timeout=15.0, log=None, memo_key=None, quick=True,
            gnb_nets=None):
    """探测 → 直连 → 同时打开 → 记忆。返回 (sock, kind)。

    host 落在 OpenGNB 虚拟网段时不做打洞：那条路已经是 OpenGNB 打通的
    无 NAT 平面，打洞必然白跑，直接普通 TCP 连即可。
    """
    ports = parse_ports(ports)
    if not ports:
        raise ValueError('没有可用的 P2P 端口')
    try:
        from okrp_netif import is_gnb_ip
        if is_gnb_ip(host, gnb_nets):
            last = None
            for p in ports:
                try:
                    sk = socket.create_connection((host, p), min(5, timeout))
                except OSError as e:
                    last = e
                    continue
                if log:
                    log.info('目标 %s 位于 OpenGNB 虚拟网段，跳过打洞（%s:%d）', host, host, p)
                sk.settimeout(None)
                return sk, 'gnb-direct'
            raise socket.timeout('GNB 网段直连失败: %s (%s)' % (host, last))
    except ImportError:
        pass
    tried = list(ports)
    memo = recall(memo_key) if memo_key else None
    if memo and memo[1] in ports:
        tried.remove(memo[1])
        tried.insert(0, memo[1])

    t0 = time.time()

    # 第一轮：临时端口直接连。服务端有公网或做了端口映射时，这一步就成。
    res = probe(host, tried, timeout=1.5 if quick else 3.0, bind=False)
    opens = [(p, v[1]) for p, v in res.items() if v[0] == ST_OPEN]
    if opens:
        _close_except(opens, 0)
        p, s = opens[0]
        if memo_key:
            remember(memo_key, host, p)
        if log:
            log.info('P2P 直连成功 %s:%d（探测 %d 个端口，%.0f ms）',
                     host, p, len(tried), (time.time() - t0) * 1000)
        return s, 'ipv4-direct'

    # 第二轮：绑住本地端口再探，能收到 RST 就说明映射存在，这条值得打洞。
    res2 = probe(host, tried, timeout=1.5 if quick else 3.0, bind=True)
    opens = [(p, v[1]) for p, v in res2.items() if v[0] == ST_OPEN]
    if opens:
        _close_except(opens, 0)
        p, s = opens[0]
        if memo_key:
            remember(memo_key, host, p)
        if log:
            log.info('P2P 直连成功 %s:%d（绑端口探测，%.0f ms）',
                     host, p, (time.time() - t0) * 1000)
        return s, 'ipv4-direct'

    alive = [p for p, v in res2.items() if v[0] == ST_ALIVE]
    if not alive:
        raise socket.timeout('P2P 全部端口被丢弃（探测 %d 个端口，%d ms）'
                             % (len(tried), int((time.time() - t0) * 1000)))
    if log:
        log.info('P2P 探测：%d 个端口可达，%d 个被丢弃，开始同时打开',
                 len(alive), len(tried) - len(alive))
    sock, port = simultaneous(host, alive, timeout=max(2.0, timeout - 1.5), log=log)
    if memo_key:
        remember(memo_key, host, port)
    return sock, 'ipv4-p2p'

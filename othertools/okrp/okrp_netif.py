#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""okrp 网卡识别：认出 OpenGNB 的虚拟网卡与网段。

OpenGNB 组出来的接口通常叫 gnb80/gnb90（POINTOPOINT + NOARP，mtu 1280），
网段是它自己的 10.80.0.0/24 之类。在这个平面上做 P2P 打洞没有意义——
路由已经由 OpenGNB 打通，不存在 NAT，打洞分支永远不会命中，只会白跑
一轮探测，还会把虚拟地址塞进候选列表，污染真实 NAT 的判断。

这里只做三件事：列出本机 IPv4 接口、认出哪些是 GNB、判断某个地址是否
落在 GNB 网段里。纯标准库，用 ioctl 取地址/掩码，不调外部命令。
"""

import ipaddress
import socket
import struct

try:
    import fcntl
except ImportError:                      # 非 POSIX 平台
    fcntl = None

SIOCGIFFLAGS = 0x8913
SIOCGIFADDR = 0x8915
SIOCGIFNETMASK = 0x891B

IFF_POINTOPOINT = 0x10

DEFAULT_PREFIXES = ('gnb', 'opengnb')
GNB_MTU_HINT = 1280

_cache = {'ts': 0.0, 'ifaces': None}
CACHE_TTL = 10.0


def _sock():
    return socket.socket(socket.AF_INET, socket.SOCK_DGRAM)


def _ioctl_addr(sock, name, req):
    if fcntl is None:
        return None
    try:
        buf = fcntl.ioctl(sock.fileno(), req,
                          struct.pack('256s', name.encode('utf-8')[:15]))
    except (OSError, IOError):
        return None
    return socket.inet_ntoa(buf[20:24])


def _iface_flags(sock, name):
    if fcntl is None:
        return 0
    try:
        buf = fcntl.ioctl(sock.fileno(), SIOCGIFFLAGS,
                          struct.pack('256s', name.encode('utf-8')[:15]))
    except (OSError, IOError):
        return 0
    return struct.unpack('H', buf[16:18])[0]


def _mtu(name):
    try:
        with open('/sys/class/net/%s/mtu' % name) as f:
            return int(f.read().strip())
    except Exception:
        return 0


def list_ifaces(refresh=False):
    """本机 IPv4 接口列表：[{name, addr, netmask, net, mtu, p2p, gnb}]"""
    import time
    now = time.time()
    if not refresh and _cache['ifaces'] is not None and now - _cache['ts'] < CACHE_TTL:
        return _cache['ifaces']
    out = []
    try:
        names = [n for _i, n in socket.if_nameindex()]
    except (OSError, AttributeError):
        names = []
    sock = _sock()
    try:
        for name in names:
            addr = _ioctl_addr(sock, name, SIOCGIFADDR)
            mask = _ioctl_addr(sock, name, SIOCGIFNETMASK)
            flags = _iface_flags(sock, name)
            if not addr or addr == '127.0.0.1':
                continue
            net = None
            if mask:
                try:
                    net = ipaddress.IPv4Network(u'%s/%s' % (addr, mask), strict=False)
                except ValueError:
                    net = None
            mtu = _mtu(name)
            low = name.lower()
            is_gnb = any(low.startswith(p) for p in DEFAULT_PREFIXES)
            if not is_gnb and (flags & IFF_POINTOPOINT) and mtu == GNB_MTU_HINT:
                # 名字改过的情况：点对点 + 1280 基本只有 OpenGNB 这类虚拟网卡
                is_gnb = True
            out.append({'name': name, 'addr': addr, 'netmask': mask,
                        'net': net, 'mtu': mtu,
                        'p2p': bool(flags & IFF_POINTOPOINT),
                        'gnb': is_gnb})
    finally:
        try:
            sock.close()
        except OSError:
            pass
    _cache['ifaces'] = out
    _cache['ts'] = now
    return out


def gnb_nets(extra=None, refresh=False):
    """所有 GNB 网段（IPv4Network 列表），可追加手工指定的网段。"""
    nets = []
    for it in list_ifaces(refresh=refresh):
        if it['gnb'] and it['net'] is not None:
            if not any(n == it['net'] for n in nets):
                nets.append(it['net'])
    for item in _as_list(extra):
        try:
            n = ipaddress.IPv4Network(u'%s' % item, strict=False)
        except ValueError:
            continue
        if not any(n == x for x in nets):
            nets.append(n)
    return nets


def _as_list(value):
    if not value:
        return []
    if isinstance(value, (list, tuple, set)):
        out = []
        for v in value:
            out.extend(_as_list(v))
        return out
    return [x.strip() for x in str(value).replace(';', ',').split(',') if x.strip()]


def is_gnb_ip(ip, extra=None):
    """地址是否落在某个 GNB 网段里。"""
    try:
        a = ipaddress.IPv4Address(str(ip))
    except ValueError:
        return False
    for n in gnb_nets(extra):
        if a in n:
            return True
    return False


def local_ipv4(exclude_gnb=True):
    """本机可用于打洞的 IPv4，默认把 GNB 接口排除掉。"""
    out = []
    for it in list_ifaces():
        if exclude_gnb and it['gnb']:
            continue
        if it['addr'] not in out:
            out.append(it['addr'])
    return out


def public_v6(exclude_gnb=True):
    """本机可用于直连的公网 IPv6。

    排除 link-local（fe80）、ULA（fc/fd）、回环、NAT64 合成段（64:ff9b）。
    IPv6 没有 NAT，拿到全局地址就是可达地址，优先于任何打洞。
    """
    out = []
    try:
        with open('/proc/net/if_inet6') as f:
            rows = f.read().splitlines()
    except (OSError, IOError):
        return out
    for line in rows:
        p = line.split()
        if len(p) < 6:
            continue
        raw = p[0]
        try:
            addr = socket.inet_ntop(socket.AF_INET6, bytes.fromhex(raw))
        except (ValueError, OSError):
            continue
        low = addr.lower()
        if (low.startswith('fe80') or low.startswith('fc') or low.startswith('fd')
                or low in ('::1', '::') or low.startswith('64:ff9b')):
            continue
        if exclude_gnb:
            try:
                if any(it['addr'] == addr and it['gnb'] for it in list_ifaces()):
                    continue
            except Exception:
                pass
        if addr not in out:
            out.append(addr)
    return out


def describe(extra=None):
    """给日志用的一行摘要。"""
    parts = []
    for it in list_ifaces():
        tag = 'gnb' if it['gnb'] else ('p2p' if it['p2p'] else 'eth')
        net = str(it['net']) if it['net'] else '-'
        parts.append('%s:%s(%s,%s,mtu%d)' % (it['name'], it['addr'], net, tag, it['mtu']))
    for n in gnb_nets(extra):
        if not any(it['net'] == n for it in list_ifaces()):
            parts.append('配置网段:%s' % n)
    return ', '.join(parts) if parts else '无'

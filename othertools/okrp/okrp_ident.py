#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""okrp 设备标识：用本机第一块网卡的 MAC 当标识符。

为什么不拿公钥当标识符：公钥是公开信息，会出现在 DHT 记录、状态文件、
日志里，谁都能抄一份贴到自己机器上"自称"是那台设备。标识符应该是一个
跟这台机器绑定、又不承担认证职责的标签；认证仍然由 Ed25519 签名完成。

取哪块网卡：
1. 有默认路由的那块（真正在用的出口）
2. 其次是有 /sys/class/net/<if>/device 的物理网卡
3. 最后退到其它非虚拟网卡

虚拟网卡一律跳过：lo、gnb*、docker*、veth*、br-*、virbr*、tun*、tap*、
wg*、vmnet*、zt*、tailscale*、utun*。否则在装了 OpenGNB 或跑着容器的
机器上，很容易拿到一个根本不是硬件的地址。
"""

import hashlib
import os

VIRTUAL_PREFIXES = ('lo', 'gnb', 'opengnb', 'docker', 'veth', 'br-', 'virbr',
                    'tun', 'tap', 'wg', 'vmnet', 'zt', 'tailscale', 'utun',
                    'dummy', 'bond', 'vlan', 'sit', 'ip6', 'gre', 'erspan',
                    'nflog', 'ifb', 'macvlan', 'ipvlan', 'vxlan', 'ppp')

SYS_NET = '/sys/class/net'


def _is_virtual(name):
    low = name.lower()
    for p in VIRTUAL_PREFIXES:
        if low == p or low.startswith(p):
            # br-xxx 之类的前缀匹配；lo 要精确匹配，lo0 也算
            if p == 'lo':
                return low in ('lo', 'lo0')
            return True
    return False


def _read(path):
    try:
        with open(path, 'r') as f:
            return f.read().strip()
    except Exception:
        return ''


def iface_mac(name):
    """读单个接口的 MAC，返回规范化的小写冒号格式，取不到返回空串。"""
    raw = _read(os.path.join(SYS_NET, name, 'address'))
    if not raw:
        return ''
    raw = raw.strip().lower()
    parts = raw.replace('-', ':').split(':')
    if len(parts) != 6 or any(len(p) != 2 for p in parts):
        return ''
    try:
        for p in parts:
            int(p, 16)
    except ValueError:
        return ''
    if raw.replace(':', '') == '000000000000':
        return ''
    return ':'.join(parts)


def default_iface():
    """有默认路由的接口名，读 /proc/net/route。"""
    try:
        with open('/proc/net/route') as f:
            next(f)
            best = None
            for line in f:
                cols = line.split()
                if len(cols) < 8:
                    continue
                iface, dest, flags = cols[0], cols[1], cols[3]
                if dest == '00000000' and (int(flags, 16) & 0x1):
                    metric = int(cols[6]) if cols[6].isdigit() else 0
                    if best is None or metric < best[0]:
                        best = (metric, iface)
            return best[1] if best else ''
    except Exception:
        return ''


def list_ifaces():
    try:
        return sorted(os.listdir(SYS_NET))
    except Exception:
        return []


def is_physical(name):
    return os.path.isdir(os.path.join(SYS_NET, name, 'device'))


def primary_iface():
    """挑出代表这台机器的那块网卡。"""
    ev = default_iface()
    if ev and not _is_virtual(ev) and iface_mac(ev):
        return ev
    cands = [n for n in list_ifaces() if not _is_virtual(n) and iface_mac(n)]
    for n in cands:
        if is_physical(n):
            return n
    if ev and iface_mac(ev):
        return ev
    return cands[0] if cands else ''


def primary_mac():
    """本机第一块网卡的 MAC（aa:bb:cc:dd:ee:ff），取不到返回空串。"""
    name = primary_iface()
    return iface_mac(name) if name else ''


def mac_id(mac=''):
    """标识符短哈希：12 位十六进制。

    直接拿 MAC 明文当对外标识，等于把硬件地址公开在 DHT 和日志里；
    用哈希既能做唯一标识，又不泄露原值，还能和 MAC 一一对应地核对。
    """
    mac = mac or primary_mac()
    if not mac:
        return ''
    return hashlib.sha256(mac.encode('utf-8')).hexdigest()[:12]


def describe():
    name = primary_iface()
    mac = iface_mac(name) if name else ''
    return '%s/%s (%s)' % (name or '-', mac or '-', mac_id(mac) or '-')

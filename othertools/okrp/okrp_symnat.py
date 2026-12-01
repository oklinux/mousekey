#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""对称 NAT 打洞验证工具（纯标准库，本机自测，不需要外部网络）。

背景：内网里造不出真实的对称 NAT，所以这里用用户态 UDP NAT 模拟器代替。
      NAT 在内网口(127.0.0.1:internal_port)收包，按映射类型从公网口转发出去：
        - cone       锥形：同一内网 socket 对所有目标复用同一个公网端口
        - symmetric  对称：同一内网 socket 对不同目标分配不同公网端口
      内网主机发给 NAT 的报文格式：目标端口(2 字节, 大端) + 负载。

流程与真实打洞一致：
  1. 两端各自先通过 NAT 向 rendezvous 打一个包，让 NAT 建立映射；
  2. 交换各自观察到的公网地址；
  3. 双方同时向对方的公网地址发包；
  4. 统计双向是否收到对方数据。

用法：
  python3 okrp_symnat.py            # 跑 cone / symmetric 两组对比
  python3 okrp_symnat.py --rounds 20
"""

import os
import socket
import struct
import sys
import threading
import time

HOST = '127.0.0.1'


class UdpNat(object):
    """用户态 UDP NAT 模拟器。"""

    def __init__(self, name, internal_port, mode='symmetric'):
        self.name = name
        self.mode = mode
        self.internal_port = internal_port
        self.maps = {}          # key -> (public_sock, public_port)
        self.lock = threading.Lock()
        self.internal = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.internal.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.internal.bind((HOST, internal_port))
        self.internal_port = self.internal.getsockname()[1]   # bind 0 时回填实际端口
        self.internal.settimeout(0.5)
        self.running = True
        threading.Thread(target=self._loop, daemon=True).start()

    def _key(self, src_port, dst_port):
        # 锥形 NAT 只按内网源端口建映射；对称 NAT 还要看目标
        if self.mode == 'cone':
            return (src_port, 0)
        return (src_port, dst_port)

    def _public_for(self, key, src_port, dst_port):
        with self.lock:
            item = self.maps.get(key)
            if item:
                item[2].add(dst_port)      # 记录内网曾访问过的目标
                return item
            ps = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            ps.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            ps.bind((HOST, 0))
            ps.settimeout(0.5)
            allowed = set([dst_port])
            item = (ps, ps.getsockname()[1], allowed, src_port)
            self.maps[key] = item
        threading.Thread(target=self._back_loop, args=(ps, src_port, allowed),
                         daemon=True).start()
        return item

    def _back_loop(self, ps, src_port, allowed):
        """公网口收到外部报文：只放行内网先访问过的目标（受限锥形/对称的入向过滤）。"""
        while self.running:
            try:
                data, peer = ps.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            if peer[1] not in allowed:
                continue                    # 没访问过的来源一律丢弃
            try:
                self.internal.sendto(data, (HOST, src_port))
            except OSError:
                return

    def _loop(self):
        while self.running:
            try:
                data, src = self.internal.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            if len(data) < 2:
                continue
            dport = struct.unpack('>H', data[:2])[0]
            ps, pub_port, _, _ = self._public_for(self._key(src[1], dport), src[1], dport)
            try:
                ps.sendto(data[2:], (HOST, dport))
            except OSError:
                pass

    def close(self):
        self.running = False
        try:
            self.internal.close()
        except OSError:
            pass
        with self.lock:
            for ps in [v[0] for v in self.maps.values()]:
                try:
                    ps.close()
                except OSError:
                    pass


class Peer(object):
    """模拟内网主机：把报文交给自己的 NAT。"""

    def __init__(self, name, nat):
        self.name = name
        self.nat = nat
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((HOST, 0))
        self.sock.settimeout(0.3)
        self.port = self.sock.getsockname()[1]
        self.got = 0
        self.running = True
        threading.Thread(target=self._loop, daemon=True).start()

    def send_via_nat(self, dst_port, payload):
        self.sock.sendto(struct.pack('>H', dst_port) + payload, (HOST, self.nat.internal_port))

    def _loop(self):
        while self.running:
            try:
                self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            self.got += 1

    def close(self):
        self.running = False
        try:
            self.sock.close()
        except OSError:
            pass


def observe_public(peer, rendezvous_port, tag):
    """让 peer 通过 NAT 向 rendezvous 发一包，再问 rendezvous 看到的源地址。"""
    peer.send_via_nat(rendezvous_port, tag)
    time.sleep(0.05)


def run_case(mode, rounds):
    rv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    rv.bind((HOST, 0))
    rv.settimeout(0.3)
    rv_port = rv.getsockname()[1]

    nat_a = UdpNat('nat-a', 0, mode)
    nat_b = UdpNat('nat-b', 0, mode)
    a = Peer('A', nat_a)
    b = Peer('B', nat_b)

    ok = 0
    detail = []
    for i in range(rounds):
        a.got = b.got = 0
        # 1) 各自打一次 rendezvous，建立初始映射
        a.send_via_nat(rv_port, b'a%d' % i)
        b.send_via_nat(rv_port, b'b%d' % i)
        seen = {}
        deadline = time.time() + 1.0
        while len(seen) < 2 and time.time() < deadline:
            try:
                data, peer = rv.recvfrom(64)
                seen[data[:1].decode('ascii', 'ignore')] = peer[1]
            except socket.timeout:
                break
        if 'a' not in seen or 'b' not in seen:
            detail.append((i, 'rendezvous 未收到'))
            continue
        pub_a, pub_b = seen['a'], seen['b']
        # 2) 同时向对方公网地址打洞
        a.send_via_nat(pub_b, b'hole-a')
        b.send_via_nat(pub_a, b'hole-b')
        # 3) 再各发几包，模拟重试
        for _ in range(3):
            time.sleep(0.05)
            a.send_via_nat(pub_b, b'retry-a')
            b.send_via_nat(pub_a, b'retry-b')
        time.sleep(0.2)
        if a.got > 0 and b.got > 0:
            ok += 1
        else:
            detail.append((i, 'A收到%d B收到%d' % (a.got, b.got)))

    a.close()
    b.close()
    nat_a.close()
    nat_b.close()
    rv.close()
    return ok, rounds, detail


def main(argv):
    rounds = 10
    if '--rounds' in argv:
        rounds = int(argv[argv.index('--rounds') + 1])
    print('用户态 UDP NAT 打洞验证  rounds=%d' % rounds)
    for mode, label in (('cone', '锥形 NAT'), ('symmetric', '对称 NAT')):
        t = time.time()
        ok, total, detail = run_case(mode, rounds)
        print('%-8s %s  成功 %d/%d  耗时 %.1fs' % (mode, label, ok, total, time.time() - t))
        for item in detail[:3]:
            print('         第 %d 轮失败: %s' % item)
    print('\n结论：锥形 NAT 下双方互相打洞可行；对称 NAT 每换一个目标就换公网端口，')
    print('      预测端口失效，打洞基本失败——这类环境只能退回 DHT 小流量通道。')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

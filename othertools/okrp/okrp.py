#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""okrp：单程序，子命令区分 srv / cli。"""

import argparse
import json
import os
import socket
import sys

from okrp_common import (fingerprint, load_okr, load_privkey, load_server_ini,
                         parse_openssh_pub, setup_log)

VERSION = '0.1.0'
DEFAULT_KEY = os.path.expanduser('~/.ssh/id_ed25519')
DEFAULT_SRV = '/etc/okrp/server.ini'


def parse_addr(text):
    if not text:
        return None
    if text.startswith('['):
        host, _, port = text[1:].partition(']:')
    else:
        host, _, port = text.rpartition(':')
    return (host, int(port))


def cmd_srv(args):
    from okrp_server import Server
    cfg = load_server_ini(args.conf)
    key = args.key or cfg.get('host_key') or DEFAULT_KEY
    if not os.path.exists(os.path.expanduser(key)):
        print('找不到服务端私钥: %s' % key, file=sys.stderr)
        return 2
    setup_log(cfg.get('log_level', 'info')).info('okrp srv %s 启动', VERSION)
    Server(cfg, key).serve_forever()
    return 0


def gather_confs(args):
    out = []
    if args.conf:
        out.append((args.conf, load_okr(args.conf)))
    if args.dir:
        for name in sorted(os.listdir(args.dir)):
            if name.endswith('.okr'):
                path = os.path.join(args.dir, name)
                out.append((path, load_okr(path)))
    if not out:
        raise SystemExit('需要 -c 配置文件或 --dir 目录')
    return out


def cmd_cli(args):
    from okrp_client import run
    key = args.key or DEFAULT_KEY
    if not os.path.exists(os.path.expanduser(key)):
        print('找不到本机私钥: %s' % key, file=sys.stderr)
        return 2
    confs = [c for _, c in gather_confs(args)]
    addr = parse_addr(args.addr)
    if not addr:
        link = confs[0]['link'][1]
        addr = parse_addr(link.get('addr', ''))
    if not addr:
        print('缺少服务端地址：配置里写 addr = host:port，或 --addr 指定', file=sys.stderr)
        return 2
    run(confs, addr, key)
    return 0


def _state():
    for path in ('/run/okrp/state.json', os.path.expanduser('~/.okrp/state.json')):
        try:
            with open(path) as f:
                return json.load(f)
        except Exception:
            pass
    return None


def cmd_status(args):
    st = _state()
    if not st:
        print('没有运行中的 cli（读不到状态文件 /run/okrp/state.json 或 ~/.okrp/state.json）')
        return 0
    print('pid %s  更新于 %s' % (st.get('pid'), st.get('ts')))
    print('%-10s %-6s %-6s %-8s %-12s %s' % ('name', 'fport', 'lport', 'link', 'state', 'conns'))
    for t in st.get('tunnels', []):
        print('%-10s %-6s %-6s %-8s %-12s %s' % (
            t.get('name'), t.get('fport'), t.get('lport'), t.get('link'),
            t.get('state'), t.get('conns')))
    return 0


def cmd_keyinfo(args):
    key = args.key or DEFAULT_KEY
    seed, pub = load_privkey(key)
    line = 'ssh-ed25519 ' + __import__('base64').b64encode(
        b'\x00\x00\x00\x0bssh-ed25519' + b'\x00\x00\x00\x20' + pub).decode() + ' okrp'
    print('私钥: %s' % key)
    print('公钥: %s' % line)
    print('指纹: %s' % fingerprint(pub))
    return 0


def cmd_publish(args):
    print('publish 属于阶段 2（DHT 寻址），当前版本 %s 未实现。' % VERSION, file=sys.stderr)
    return 3


def cmd_lookup(args):
    print('lookup 属于阶段 2（DHT 寻址），当前版本 %s 未实现。' % VERSION, file=sys.stderr)
    return 3


def main(argv=None):
    ap = argparse.ArgumentParser(prog='okrp', description='okrp %s' % VERSION)
    sub = ap.add_subparsers(dest='cmd')

    s = sub.add_parser('srv', help='启动服务端')
    s.add_argument('-c', '--conf', default=DEFAULT_SRV)
    s.add_argument('--key', help='服务端私钥路径')
    s.set_defaults(func=cmd_srv)

    c = sub.add_parser('cli', help='加载隧道配置')
    c.add_argument('-c', '--conf', help='单个 .okr 配置')
    c.add_argument('--dir', help='批量加载目录下的 *.okr')
    c.add_argument('--addr', help='服务端地址 host:port，覆盖配置')
    c.add_argument('--key', help='本机私钥路径')
    c.set_defaults(func=cmd_cli)

    st = sub.add_parser('status', help='查看隧道状态')
    st.set_defaults(func=cmd_status)

    k = sub.add_parser('keyinfo', help='查看本机公钥与指纹')
    k.add_argument('--key')
    k.set_defaults(func=cmd_keyinfo)

    p = sub.add_parser('publish', help='向 DHT 发布本机信息（阶段2）')
    p.set_defaults(func=cmd_publish)
    l = sub.add_parser('lookup', help='从 DHT 查询设备（阶段2）')
    l.add_argument('dev')
    l.set_defaults(func=cmd_lookup)

    v = sub.add_parser('version', help='版本')
    v.set_defaults(func=lambda a: print('okrp %s' % VERSION) or 0)

    args = ap.parse_args(argv)
    if not getattr(args, 'func', None):
        ap.print_help()
        return 1
    return args.func(args)


if __name__ == '__main__':
    sys.exit(main())

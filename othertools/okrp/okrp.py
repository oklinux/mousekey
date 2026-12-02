#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""okrp：单程序，子命令区分 srv / cli。"""

import argparse
import base64
import json
import logging
import os
import shutil
import socket
import subprocess
import sys
import time

from okrp_common import (fingerprint, load_okr, load_privkey, load_server_ini,
                         read_state_file, state_dir,
                         parse_openssh_pub, setup_log)

from okrp_common import VERSION  # noqa: E402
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
    setup_log(cfg.get('log_level', 'info'),
              fmt=cfg.get('log_format', 'text')).info('okrp srv %s 启动', VERSION)
    try:
        from okrp_netif import describe, gnb_nets as _gnb
        _nets = _gnb(cfg.get('gnb_nets'))
        logging.getLogger('okrp').info('本机接口: %s', describe(cfg.get('gnb_nets')))
        if _nets:
            logging.getLogger('okrp').info(
                '识别到 OpenGNB 虚拟网段 %s，IPv4 打洞会跳过这些网段',
                ', '.join(str(n) for n in _nets))
    except Exception:
        pass
    srv = Server(cfg, key, conf_path=args.conf)
    p2p = getattr(args, 'p2p_port', 0) or str(cfg.get('p2p_port', 0) or '')
    if p2p and str(p2p) != '0':
        srv.p2p_listen(p2p)
    if getattr(args, 'dht_small', False):
        import threading as _th
        peers = _parse_peers(str(cfg.get('dht_bootstrap', '')).replace(' ', ',').split(','))
        if not peers:
            print('--dht-small 需要 server.ini 里配置 dht_bootstrap', file=sys.stderr)
            return 2
        dev = cfg.get('dev') or socket.gethostname()
        _th.Thread(target=srv.serve_dht_small, args=(peers, dev), daemon=True).start()
    if getattr(args, 'reverse_dev', ''):
        import threading as _th
        peers = _parse_peers(str(cfg.get('dht_bootstrap', '')).replace(' ', ',').split(','))
        if not peers:
            print('--reverse-dev 需要 server.ini 里配置 dht_bootstrap', file=sys.stderr)
            return 2
        _th.Thread(target=srv.serve_reverse, args=(peers, args.reverse_dev), daemon=True).start()
    srv.serve_forever()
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


def resolve_dht_addr(link, key_path, boot):
    """用 DHT 把设备名解析成 (host, port)。"""
    import threading
    from okrp_dht import DHTNode
    seed, pub = load_privkey(key_path)
    node = DHTNode(pub, seed, bind='::')
    threading.Thread(target=node.serve_forever, daemon=True).start()
    node.warm_up(boot)
    dev = link.get('dev') or link.get('name')
    recs = node.lookup(dev)
    if not recs:
        raise ValueError('DHT 未找到设备 %s（已知节点 %d）' % (dev, len(node.table)))
    rec = recs[0]
    addrs = rec.get('addrs') or []
    if not addrs:
        raise ValueError('设备 %s 的记录里没有可用地址' % dev)
    return (addrs[0], int(rec.get('port') or 0)), rec


def cmd_cli(args):
    from okrp_client import run
    reverse = getattr(args, 'reverse', 0) or 0
    key = args.key or DEFAULT_KEY
    if not os.path.exists(os.path.expanduser(key)):
        print('找不到本机私钥: %s' % key, file=sys.stderr)
        return 2
    confs = [c for _, c in gather_confs(args)]
    boot = []
    addr = parse_addr(args.addr)
    if not addr:
        link = confs[0]['link'][1]
        addr = parse_addr(link.get('addr', ''))
    if not addr:
        link = confs[0]['link'][1]
        boot = _parse_peers(args.bootstrap)
        if not boot and link.get('dht'):
            boot = _parse_peers(str(link['dht']).replace(' ', ',').split(','))
        if not boot:
            cfg = load_server_ini(DEFAULT_SRV)
            boot = _parse_peers(str(cfg.get('dht_bootstrap', '')).replace(' ', ',').split(','))
        if not boot:
            print('缺少服务端地址：配置里写 addr = host:port，或用 --bootstrap 让 DHT 解析',
                  file=sys.stderr)
            return 2
        try:
            addr, rec = resolve_dht_addr(link, key, boot)
            print('DHT 解析到 %s:%s（设备 %s）' % (addr[0], addr[1], rec.get('dev')))
        except Exception as e:
            if not args.dht_small and not reverse:
                print('DHT 解析失败: %s' % e, file=sys.stderr)
                return 2
            # 小流量模式完全走 DHT 转发，不需要 TCP 地址；这里只留一个占位
            print('DHT 未解析到地址（%s），按反向/小流量模式继续' % e)
            addr = boot[0]
            rec = {'dev': link.get('dev') or 'srv'}
        confs[0]['link'][1]['addr'] = '%s:%s' % addr
    transport = None
    if args.dht_small:
        import threading as _th
        from okrp_dht import DHTNode
        from okrp_small import SmallEndpoint
        seed, pub = load_privkey(key)
        node = DHTNode(pub, seed, bind='::', log=setup_log('warn'))
        _th.Thread(target=node.serve_forever, daemon=True).start()
        if not boot:
            boot = _parse_peers(args.bootstrap)
        if not boot:
            cfg = load_server_ini(DEFAULT_SRV)
            boot = _parse_peers(str(cfg.get('dht_bootstrap', '')).replace(' ', ',').split(','))
        if not boot:
            print('DHT 小流量需要 --bootstrap 或 server.ini 的 dht_bootstrap', file=sys.stderr)
            return 2
        node.warm_up(boot)
        dev = socket.gethostname()
        target = confs[0]['link'][1].get('dev') or 'srv'
        # 每个引导节点看到的源地址可能不同（对称 NAT 按目的地分配映射），
        # 全部收集去重后一起通告，回拨方多几条候选就多几次机会。
        cands = []
        for h, p in boot:
            try:
                ext = node.observe((h, int(p)))
            except Exception:
                continue
            if ext and ext not in cands:
                cands.append(ext)
        external = cands[0] if cands else None
        if cands:
            node.announce_signal(target, dev, peers=boot, addrs=cands)
        def transport():
            import threading as _t, time as _time
            from okrp_dht import DHTNode as _Node
            d2 = '%s-%s' % (dev, os.urandom(2).hex())
            ext = external
            n2 = _Node(pub, seed, bind='::', log=setup_log('warn'))
            _t.Thread(target=n2.serve_forever, daemon=True).start()
            n2.warm_up(boot)
            try:
                ext = n2.observe(boot[0])
            except Exception:
                pass
            _time.sleep(0.05)
            ep = SmallEndpoint(n2, boot, d2, target, log=setup_log('info'),
                               advertise=ext)
            ep.own_node = True
            return ep
        print('DHT 小流量通道就绪：本机 %s → 目标 %s' % (dev, target))
    tcp_relay = getattr(args, 'tcp_relay', '') or str(confs[0]['link'][1].get('tcp_relay') or '')
    if tcp_relay and transport is None:
        if not boot:
            _link = confs[0]['link'][1]
            boot = _parse_peers(str(_link.get('dht', '')).replace(' ', ',').split(','))
        if not boot:
            _cfg = load_server_ini(DEFAULT_SRV)
            boot = _parse_peers(str(_cfg.get('dht_bootstrap', '')).replace(' ', ',').split(','))
        # boot 可以为空：relay 应答里会带 DHT 引导地址
        from okrp_tcpstun import PunchChannel
        seed, pub = load_privkey(key)
        _r = tcp_relay.replace(' ', '').split(':')
        if len(_r) < 2:
            print('--tcp-relay 格式应为 host:port', file=sys.stderr)
            return 2
        dev = socket.gethostname()
        srv_dev = confs[0]['link'][1].get('dev') or 'srv'
        try:
            ch = PunchChannel(seed, pub, boot, dev, (_r[0], int(_r[1])),
                              log=setup_log('info'))
        except Exception as e:
            print('TCP 打洞通道初始化失败: %s' % e, file=sys.stderr)
            return 2

        def transport():
            return ch.attempt(srv_dev)

        print('TCP 打洞通道就绪：本机 %s 本地端口 %d 公网映射 %s:%d → 目标 %s'
              % (dev, ch.lport, ch.mapping[0], ch.mapping[1], srv_dev))

    if reverse:
        import threading as _th
        from okrp_dht import DHTNode
        seed, pub = load_privkey(key)
        if not boot:
            boot = _parse_peers(args.bootstrap)
        if not boot:
            cfg = load_server_ini(DEFAULT_SRV)
            boot = _parse_peers(str(cfg.get('dht_bootstrap', '')).replace(' ', ',').split(','))
        if not boot:
            print('--reverse 需要 --bootstrap 或 server.ini 的 dht_bootstrap', file=sys.stderr)
            return 2
        node = DHTNode(pub, seed, bind='::', log=setup_log('warn'))
        _th.Thread(target=node.serve_forever, daemon=True).start()
        node.warm_up(boot)
        dev = socket.gethostname()
        target = confs[0]['link'][1].get('dev') or 'srv'
        cands = []
        for h, p in boot:
            try:
                ext = node.observe((h, int(p)))
            except Exception:
                continue
            if ext and ext not in cands:
                cands.append(ext)
        if not cands:
            host = node._local_host()
            cands = [(host, reverse)]
        host = cands[0][0]

        def announce():
            while True:
                try:
                    node.announce_signal(dev, dev, reverse=reverse, peers=boot,
                                         addrs=cands)   # 键=本机设备名
                except Exception:
                    pass
                time.sleep(20)
        node.announce_signal(dev, dev, reverse=reverse, peers=boot, addrs=cands)
        _th.Thread(target=announce, daemon=True).start()
        print('反向拨号已通告：设备 %s 地址 %s:%d（供 %s 拨入）' % (dev, host, reverse, target))
    run(confs, addr, key, p2p_port=args.p2p or '', transport=transport,
        reverse=reverse, http_proxy=getattr(args, 'http_proxy', 0) or 0,
        http_bind=getattr(args, 'http_bind', '127.0.0.1') or '127.0.0.1')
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
    """查看运行状态：默认人读，--json 输出机器可读 JSON（供 agent 解析）。"""
    cli = read_state_file('state.json')
    srv = read_state_file('server-state.json')
    if getattr(args, 'role', 'all') == 'srv':
        cli = None
    elif getattr(args, 'role', 'all') == 'cli':
        srv = None
    if not cli and not srv:
        if getattr(args, 'json', False):
            print(json.dumps({'okrp': VERSION, 'running': False}, ensure_ascii=False))
            return 1
        print('没有运行中的 okrp 进程（读不到 %s/state.json 或 server-state.json）'
              % state_dir())
        return 1
    data = {'okrp': VERSION, 'cli': cli, 'srv': srv}
    if getattr(args, 'json', False):
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0
    if srv:
        print('服务端 pid %s  %s:%s  设备 %s  加密%s  mux%s' % (
            srv.get('pid'), srv.get('bind'), srv.get('port'), srv.get('dev'),
            '开' if srv.get('crypto_enable') else '关',
            '开' if srv.get('mux_enable') else '关'))
        print('  连接 %s（加密 %s） 在途流 %s 入 %s 字节 出 %s 字节 拒绝 %s' % (
            srv.get('conns'), srv.get('crypto_conns'), srv.get('active_streams'),
            srv.get('bytes_in'), srv.get('bytes_out'), srv.get('rejected')))
    if cli:
        print('客户端 pid %s  更新于 %s' % (cli.get('pid'), cli.get('ts')))
        print('%-10s %-6s %-6s %-9s %-10s %-6s %-6s %-8s %s' % (
            'name', 'fport', 'lport', 'link', 'state', 'conns', 'streams', 'enc/mux', 'bytes'))
        for t in cli.get('tunnels', []):
            print('%-10s %-6s %-6s %-9s %-10s %-6s %-6s %-8s %s/%s' % (
                t.get('name'), t.get('fport'), t.get('lport'), t.get('link'),
                t.get('state'), t.get('conns'), t.get('streams'),
                'E' if t.get('encrypted') else '-',
                'M' if t.get('mux') else '-',
                '%s/%s' % (t.get('bytes_in'), t.get('bytes_out'))))
            if t.get('last_error'):
                print('            最近错误: %s' % t.get('last_error'))
    return 0


def cmd_symnat(args):
    from okrp_symnat import main as symnat_main
    argv = ['--rounds', str(getattr(args, 'rounds', 10))]
    return symnat_main(argv) or 0


def cmd_dhtd(args):
    """常驻 DHT 节点（bootstrap 点）。只做路由与信令存储，不承载流量。"""
    import time as _t
    from okrp_dht import DHTNode
    seed, pub = load_privkey(args.key)
    node = DHTNode(pub, seed, bind=args.bind, port=args.port,
                   log=setup_log(args.log_level))
    print('okrp dhtd 监听 %s:%d' % (args.bind, args.port), flush=True)
    import threading as _th
    _th.Thread(target=node.serve_forever, daemon=True).start()
    try:
        while True:
            _t.sleep(5)
    except KeyboardInterrupt:
        return 0


def cmd_tcpstun(args):
    import time as _t
    from okrp_tcpstun import serve_relay
    serve_relay(args.port, log=lambda m: print(m, flush=True), host=args.host,
                dht_port=getattr(args, 'dht_port', 0),
                dht_key=getattr(args, 'dht_key', ''),
                publish_dev=getattr(args, 'publish_dev', ''),
                publish_addr=getattr(args, 'publish_addr', ''),
                sign_seed=_relay_sign_seed(args),
                sign_name=getattr(args, 'publish_dev', ''))
    print('TCP relay 已启动，Ctrl-C 退出')
    try:
        while True:
            _t.sleep(5)
    except KeyboardInterrupt:
        return 0


def _relay_sign_seed(args):
    path = getattr(args, 'sign_key', '') or getattr(args, 'dht_key', '')
    if not path:
        return None
    try:
        return load_privkey(path)[0]
    except Exception:
        return None


def cmd_keyinfo(args):
    key = args.key or DEFAULT_KEY
    seed, pub = load_privkey(key)
    line = 'ssh-ed25519 ' + __import__('base64').b64encode(
        b'\x00\x00\x00\x0bssh-ed25519' + b'\x00\x00\x00\x20' + pub).decode() + ' okrp'
    print('私钥: %s' % key)
    print('公钥: %s' % line)
    print('指纹: %s' % fingerprint(pub))
    try:
        from okrp_ident import describe as _ident
        print('本机标识: %s' % _ident())
    except Exception:
        pass
    return 0


def _parse_peers(items):
    peers = []
    for it in items or []:
        it = it.strip()
        if not it:
            continue
        if it.startswith('[') and ']' in it:
            host, port = it.rsplit(']:', 1)
            peers.append((host[1:], int(port)))
        elif it.count(':') == 1:
            host, port = it.rsplit(':', 1)
            peers.append((host, int(port)))
        else:
            peers.append((it, 7001))
    return peers


def _auto_addrs():
    ips = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            ip = info[4][0]
            if '%' in ip:
                ip = ip.split('%')[0]
            if ip.startswith('127.') or ip in ('::1', '0.0.0.0', '::'):
                continue
            if ip not in ips:
                ips.append(ip)
    except Exception:
        pass
    return ips


def _dht_node(args):
    from okrp_dht import DHTNode
    key = args.key or DEFAULT_KEY
    seed, pub = load_privkey(key)
    log = setup_log('warn')
    return DHTNode(pub, seed, bind=getattr(args, 'bind', '::'),
                   port=int(getattr(args, 'dht_port', 0) or 0), log=log)


def cmd_publish(args):
    import threading
    from okrp_dht import DHTNode  # noqa: F401
    node = _dht_node(args)
    threading.Thread(target=node.serve_forever, daemon=True).start()
    peers = _parse_peers(args.bootstrap)
    if not peers:
        cfg = load_server_ini(DEFAULT_SRV)
        peers = _parse_peers(str(cfg.get('dht_bootstrap', '')).replace(' ', ',').split(','))
    if not peers:
        print('缺少 DHT 引导节点，用 --bootstrap host:port 指定', file=sys.stderr)
        return 4
    ok = node.warm_up(peers)
    dev = args.dev or socket.gethostname()
    addrs = args.addr or _auto_addrs()
    port = int(args.port or 0) or load_server_ini(DEFAULT_SRV).get('control_port', 7000)
    rec, stored, failed = node.publish(dev, addrs, port, args.ttl)
    print('设备 %s  键 %s' % (dev, record_key_hex(dev)))
    print('地址 %s  端口 %d  节点 %d（成功 %d，失败 %d）' % (
        ', '.join(addrs) or '-', port, ok, stored, failed))
    print('DHT 端口 %s  本地节点数 %d' % (node.addr[1], len(node.table)))
    return 0


def record_key_hex(dev):
    import hashlib
    return hashlib.sha1(b'okrp:' + dev.encode()).hexdigest()[:16]


def cmd_lookup(args):
    import threading
    node = _dht_node(args)
    threading.Thread(target=node.serve_forever, daemon=True).start()
    peers = _parse_peers(args.bootstrap)
    if not peers:
        cfg = load_server_ini(DEFAULT_SRV)
        peers = _parse_peers(str(cfg.get('dht_bootstrap', '')).replace(' ', ',').split(','))
    if not peers:
        print('缺少 DHT 引导节点，用 --bootstrap host:port 指定', file=sys.stderr)
        return 4
    node.warm_up(peers)
    recs = node.lookup(args.dev)
    if not recs:
        print('未找到设备 %s（节点数 %d，键 %s）' % (args.dev, len(node.table), record_key_hex(args.dev)))
        return 1
    for rec in recs:
        from okrp_common import fingerprint as _fp
        pub = base64.b64decode(rec['pub'])
        print('设备 %s' % rec['dev'])
        print('  地址 %s  控制端口 %s' % (', '.join(rec.get('addrs') or []) or '-', rec.get('port')))
        print('  指纹 %s  更新 %ds 前  剩余 %ds' % (
            _fp(pub), int(time.time()) - int(rec.get('ts', 0)),
            int(rec.get('ts', 0)) + int(rec.get('ttl', 0)) - int(time.time())))
    return 0



# ---------------------------------------------------------------- 配置生成与安装
LINK_TPL = """# okrp 客户端配置，okrp cli --make 生成
[link]
name = %(name)s
addr = %(addr)s
dev = %(dev)s
crypto = 1
mux = 1

[port]
name = ssh
fport = %(fport)d
lport = %(lport)d
"""

SRV_TPL = """# okrp 服务端配置，okrp srv --make 生成
log_level = %(log_level)s
bind_addr = ::,0.0.0.0
control_port = %(port)d
dev = %(dev)s
dht_enable = 1
dht_allow_small_traffic = 1
crypto_enable = 1
crypto_required = 0
mux_enable = 1
%(extra)s"""

UNIT_CLI = """[Unit]
Description=okrp tunnel client
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
%(user)sExecStart=/usr/bin/okrp cli -c %(conf)s --key %(key)s
Restart=always
RestartSec=5
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
"""

UNIT_SRV = """[Unit]
Description=okrp tunnel server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
%(user)sExecStart=/usr/bin/okrp srv -c %(conf)s --key %(key)s
Restart=always
RestartSec=5
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
"""


def _emit(path, text, force=False):
    if not path:
        sys.stdout.write(text)
        return 0
    p = os.path.expanduser(path)
    if os.path.exists(p) and not force:
        print('已存在，未覆盖：%s（加 --force 覆盖）' % p, file=sys.stderr)
        return 1
    d = os.path.dirname(os.path.abspath(p))
    if d and not os.path.isdir(d):
        os.makedirs(d)
    with open(p, 'w') as f:
        f.write(text)
    print('已写入 %s' % p)
    return 0


def cmd_make_cli(args):
    """生成客户端 .okr 配置。"""
    text = LINK_TPL % {
        'name': args.srv_dev or 'srv',
        'addr': args.addr or '127.0.0.1:7711',
        'dev': args.dev or socket.gethostname(),
        'fport': args.fport,
        'lport': args.lport,
    }
    if getattr(args, 'http_proxy', 0):
        text += "\n[proxy]\nname = web\nlport = %d\nbind = %s\n" % (
            args.http_proxy, args.http_bind or '127.0.0.1')
    return _emit(args.out, text, args.force)


def cmd_make_srv(args):
    """生成服务端 server.ini 配置。"""
    extra = ''
    if args.dht_bootstrap:
        extra += 'dht_bootstrap = %s\n' % args.dht_bootstrap
    if args.tcp_relay:
        extra += 'tcp_relay = %s\n' % args.tcp_relay
    text = SRV_TPL % {
        'log_level': args.log_level or 'info',
        'port': args.port,
        'dev': args.dev or socket.gethostname(),
        'extra': extra,
    }
    return _emit(args.out, text, args.force)


def _root_or_die():
    if os.geteuid() != 0:
        print('安装需要 root，请用 sudo 执行', file=sys.stderr)
        return False
    return True


def _install(conf, key, unit_name, unit_text, user, dry):
    """把配置和私钥装到 /etc/okrp，写 systemd unit 并启用。"""
    conf = os.path.expanduser(conf or '')
    key = os.path.expanduser(key or '')
    if not conf or not os.path.isfile(conf):
        print('找不到配置：%s' % (conf or '(空)'), file=sys.stderr)
        return 2
    dst_dir = '/etc/okrp'
    dst_conf = os.path.join(dst_dir, os.path.basename(conf))
    dst_key = os.path.join(dst_dir, 'host.key' if unit_name.endswith('okrp')
                            else 'client.key')
    if key:
        dst_key = os.path.join(dst_dir, os.path.basename(key))
    unit_path = '/etc/systemd/system/%s.service' % unit_name
    body = unit_text % {'user': ('User=%s\n' % user) if user else '',
                        'conf': dst_conf, 'key': dst_key}

    if dry:
        print('[dry-run] 创建目录 %s' % dst_dir)
        print('[dry-run] %s -> %s' % (conf, dst_conf))
        if key:
            print('[dry-run] %s -> %s' % (key, dst_key))
        print('[dry-run] 写入 %s' % unit_path)
        print(body)
        return 0

    if not _root_or_die():
        return 1
    if not os.path.isdir(dst_dir):
        os.makedirs(dst_dir, 0o755)
    shutil.copyfile(conf, dst_conf)
    os.chmod(dst_conf, 0o600)
    print('配置 -> %s' % dst_conf)
    if key and os.path.isfile(key):
        shutil.copyfile(key, dst_key)
        os.chmod(dst_key, 0o600)
        print('私钥 -> %s' % dst_key)
    elif key:
        print('警告：私钥不存在 %s，unit 里仍按该路径引用' % key, file=sys.stderr)
    with open(unit_path, 'w') as f:
        f.write(body)
    os.chmod(unit_path, 0o644)
    print('unit -> %s' % unit_path)
    for cmd in (['systemctl', 'daemon-reload'],
                ['systemctl', 'enable', '--now', unit_name]):
        try:
            rc = subprocess.call(cmd)
            print('%s -> %d' % (' '.join(cmd), rc))
        except OSError as e:
            print('执行 %s 失败：%s' % (' '.join(cmd), e), file=sys.stderr)
    return 0


def _ensure_user(name):
    if not name or name == 'root':
        return
    try:
        if subprocess.call(['id', '-u', name],
                           stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL) == 0:
            return
        subprocess.call(['useradd', '--system', '--no-create-home',
                         '--shell', '/usr/sbin/nologin', name])
        print('已创建系统用户 %s' % name)
    except OSError as e:
        print('创建用户 %s 失败：%s' % (name, e), file=sys.stderr)


def cmd_inst_cli(args):
    key = args.key or DEFAULT_KEY
    return _install(args.conf, key, 'okrp-client', UNIT_CLI,
                    args.user or '', args.dry_run)


def cmd_inst_srv(args):
    if not args.dry_run and _root_or_die() and args.user:
        _ensure_user(args.user)
    key = args.key or os.path.join(os.path.dirname(args.conf), 'host.key')
    return _install(args.conf, key, 'okrp', UNIT_SRV,
                    args.user or '', args.dry_run)


def main(argv=None):
    ap = argparse.ArgumentParser(prog='okrp', description='okrp %s' % VERSION)
    sub = ap.add_subparsers(dest='cmd')

    s = sub.add_parser('srv', help='启动服务端')
    s.add_argument('-c', '--conf', default=DEFAULT_SRV)
    s.add_argument('--key', help='服务端私钥路径')
    s.add_argument('--p2p-port', default='',
                   help='IPv4 打洞监听端口，支持 "7710" 或区间 "7710-7725"')
    s.add_argument('--dht-small', action='store_true', help='启用 DHT 小流量接收通道')
    s.add_argument('--make', '--maKe', action='store_true', help='生成服务端配置模板')
    s.add_argument('-o', '--out', help='--make 输出路径，缺省打印到 stdout')
    s.add_argument('--force', action='store_true', help='--make 覆盖已存在文件')
    s.add_argument('--dev', default='', metavar='DEV', help='--make 设备名')
    s.add_argument('--port', type=int, default=7711, help='--make 控制端口')
    s.add_argument('--log-level', default='info', help='--make 日志级别')
    s.add_argument('--dht-bootstrap', default='', help='--make DHT 引导节点')
    s.add_argument('--tcp-relay', default='', help='--make relay 地址')
    s.add_argument('--inst', '--inSt', action='store_true', help='安装为 systemd 服务')
    s.add_argument('--user', default='okrp', help='--inst 运行用户')
    s.add_argument('--dry-run', action='store_true', help='--inst 只打印不执行')
    s.add_argument('--reverse-dev', default='', metavar='DEV',
                   help='反向拨号：从 DHT 取该设备的反向地址并主动拨入')
    s.set_defaults(func=cmd_srv)

    c = sub.add_parser('cli', help='加载隧道配置')
    c.add_argument('-c', '--conf', help='单个 .okr 配置')
    c.add_argument('--dir', help='批量加载目录下的 *.okr')
    c.add_argument('--addr', help='服务端地址 host:port，覆盖配置')
    c.add_argument('--key', help='本机私钥路径')
    c.add_argument('--bootstrap', action='append', help='DHT 引导节点 host:port')
    c.add_argument('--p2p', default='',
                   help='IPv4 打洞端口，与服务端 --p2p-port 一致，支持区间')
    c.add_argument('--dht-small', action='store_true', help='用 DHT 小流量通道承载控制帧')
    c.add_argument('--tcp-relay', default='', metavar='HOST:PORT',
                   help='TCP 映射发现与同时打开的 relay 地址，启用后优先用 TCP 打洞直连')
    c.add_argument('--make', '--maKe', action='store_true', help='生成客户端配置模板')
    c.add_argument('-o', '--out', help='--make 输出路径，缺省打印到 stdout')
    c.add_argument('--force', action='store_true', help='--make 覆盖已存在文件')
    c.add_argument('--srv-dev', default='', metavar='DEV', help='--make 服务端设备名')
    c.add_argument('--dev', default='', metavar='DEV', help='--make 本机设备名')
    c.add_argument('--fport', type=int, default=10022, help='--make 本地监听端口')
    c.add_argument('--lport', type=int, default=22, help='--make 远端端口')
    c.add_argument('--inst', '--inSt', action='store_true', help='安装为 systemd 服务')
    c.add_argument('--user', default='', help='--inst 运行用户')
    c.add_argument('--dry-run', action='store_true', help='--inst 只打印不执行')
    c.add_argument('--http-proxy', type=int, default=0, metavar='PORT',
                   help='本地 HTTP 代理端口，浏览器代理填 127.0.0.1:PORT')
    c.add_argument('--http-bind', default='127.0.0.1',
                   help='HTTP 代理绑定地址，默认 127.0.0.1')
    c.add_argument('--reverse', type=int, default=0, metavar='PORT',
                   help='反向拨号：本机监听该端口等 srv 拨入，并把地址通告到 DHT')
    c.set_defaults(func=cmd_cli)

    sn = sub.add_parser('symnat', help='对称 NAT 打洞验证（本机用户态模拟）')
    sn.add_argument('--rounds', type=int, default=10, help='每组的打洞轮数')
    sn.set_defaults(func=cmd_symnat)

    dd = sub.add_parser('dhtd', help='常驻 DHT 节点（bootstrap 点）')
    dd.add_argument('-k', '--key', required=True)
    dd.add_argument('--bind', default='0.0.0.0')
    dd.add_argument('--port', type=int, default=7800)
    dd.add_argument('--log-level', default='info')
    dd.set_defaults(func=cmd_dhtd)

    ts = sub.add_parser('tcpstun', help='TCP 映射 relay（公网机器上跑）')
    ts.add_argument('--port', type=int, default=9201)
    ts.add_argument('--host', default='0.0.0.0')
    ts.add_argument('--dht-port', type=int, default=0,
                    help='同进程再起一个 DHT 引导节点，客户端只需配 relay 即可')
    ts.add_argument('--dht-key', default='', help='DHT 节点私钥，--dht-port 时需要')
    ts.add_argument('--publish-dev', default='',
                    help='把自己的地址发布成这个设备名，端点可用设备名代替 IP')
    ts.add_argument('--publish-addr', default='',
                    help='发布用的地址，留空自动取本机出口 IP')
    ts.add_argument('--sign-key', default='',
                    help='relay 身份私钥（留空复用 --dht-key）；端点用 relay_pub 验签')
    ts.set_defaults(func=cmd_tcpstun)

    st = sub.add_parser('status', help='查看隧道状态')
    st.add_argument('--json', action='store_true', help='输出机器可读 JSON')
    st.add_argument('--role', choices=['all', 'cli', 'srv'], default='all',
                    help='只看某一侧')
    st.set_defaults(func=cmd_status)

    k = sub.add_parser('keyinfo', help='查看本机公钥与指纹')
    k.add_argument('--key')
    k.set_defaults(func=cmd_keyinfo)

    p = sub.add_parser('publish', help='向 DHT 发布本机信息')
    p.add_argument('--key')
    p.add_argument('--dev', help='设备名，默认主机名')
    p.add_argument('--addr', action='append', help='对外可达地址，可多次指定')
    p.add_argument('--port', type=int, help='控制端口，默认读 server.ini')
    p.add_argument('--ttl', type=int, default=3600)
    p.add_argument('--bind', default='::')
    p.add_argument('--dht-port', type=int, default=0)
    p.add_argument('--bootstrap', action='append', help='引导节点 host:port')
    p.set_defaults(func=cmd_publish)
    l = sub.add_parser('lookup', help='从 DHT 查询设备')
    l.add_argument('dev')
    l.add_argument('--key')
    l.add_argument('--bind', default='::')
    l.add_argument('--dht-port', type=int, default=0)
    l.add_argument('--bootstrap', action='append', help='引导节点 host:port')
    l.set_defaults(func=cmd_lookup)

    v = sub.add_parser('version', help='版本')
    v.set_defaults(func=lambda a: print('okrp %s' % VERSION) or 0)

    args = ap.parse_args(argv)
    if args.cmd == 'cli':
        if getattr(args, 'make', False):
            return cmd_make_cli(args)
        if getattr(args, 'inst', False):
            return cmd_inst_cli(args)
    elif args.cmd == 'srv':
        if getattr(args, 'make', False):
            return cmd_make_srv(args)
        if getattr(args, 'inst', False):
            return cmd_inst_srv(args)
    if not getattr(args, 'func', None):
        ap.print_help()
        return 1
    return args.func(args)


if __name__ == '__main__':
    sys.exit(main())

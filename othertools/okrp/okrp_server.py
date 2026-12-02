#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""okrp srv：直连接入监听，公钥验签，端口转发。"""

import base64
import os
import signal
import select
import socket
import struct
import threading
import time

from okrp_common import (T_CLOSE, T_DATA, T_HELLO, T_HELLO_ACK, T_OPEN,
                         T_OPEN_FAIL, T_OPEN_OK, T_PING, T_PONG, T_STREAM,
                         VERSION, ed25519_sign, ed25519_verify, fingerprint, jdump,
                         jload, load_privkey, load_server_ini, pack_frame,
                         recv_frame, send_frame, setup_log, write_state_file)
from okrp_crypto import Link, SessionKeys, x25519, x25519_keypair

MAX_CHUNK = 65536


class Server(object):
    def __init__(self, cfg, key_path, log=None, conf_path=None):
        self.cfg = cfg
        self.conf_path = conf_path
        self.log = log or setup_log(cfg.get('log_level', 'info'),
                                    fmt=cfg.get('log_format', 'text'))
        self.seed, self.pub = load_privkey(key_path)
        self.log.info('服务端公钥指纹 %s', fingerprint(self.pub))
        try:
            from okrp_ident import describe as _ident
            self.log.info('本机标识 %s', _ident())
        except Exception:
            pass
        self.whitelist = [x.strip() for x in cfg.get('ip_whitelist', '').split(',')
                          if x.strip()]
        self.sock = None
        self.threads = []
        self.tunnels = {}
        self.lock = threading.Lock()
        self.started = time.time()
        self.conns = 0
        self.active_streams = 0
        self.bytes_in = 0
        self.bytes_out = 0
        self.rejected = 0
        self.crypto_conns = 0
        self.tcp_relay = str(cfg.get('tcp_relay') or '').strip()
        self.relay_pub = str(cfg.get('relay_pub') or '').strip()
        self.relay_port = str(cfg.get('relay_port') or '').strip()
        self.tcp_punch_ok = 0

    def listen(self):
        addrs = [a.strip() for a in self.cfg['bind_addr'].split(',') if a.strip()]
        socks = []
        port = self.cfg['control_port']
        for a in addrs:
            fam = socket.AF_INET6 if ':' in a else socket.AF_INET
            s = socket.socket(fam, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if fam == socket.AF_INET6:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            try:
                s.bind((a, port))
                s.listen(64)
                socks.append(s)
                self.log.info('监听 %s:%d', a, port)
            except OSError as e:
                self.log.warning('绑定 %s:%d 失败: %s', a, port, e)
                s.close()
        if not socks:
            raise SystemExit('没有可用的监听地址')
        return socks

    def p2p_listen(self, port):
        """打洞接入监听：支持单个端口或区间（"7710" / "7710-7725"）。

        同时打开的场景下对方会绑定同端口反向连，所以监听端口必须和对方
        协商的端口集合一致；这里把整段都监听起来。
        """
        try:
            from okrp_punch import parse_ports
            ports = parse_ports(port)
        except Exception:
            ports = [int(port)] if port else []
        if not ports:
            self.log.warning('P2P 端口 %r 无法解析', port)
            return None
        socks = []
        for p in ports:
            # 优先双栈：IPv6 没有 NAT，客户端可以直接连过来，比打洞可靠得多
            s = None
            try:
                s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                except OSError:
                    pass
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                s.bind(('::', p))
                s.listen(16)
                s.setblocking(False)
                socks.append(s)
                continue
            except OSError:
                if s:
                    s.close()
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:
                pass
            try:
                s.bind(('0.0.0.0', p))
                s.listen(16)
                s.setblocking(False)
            except OSError as e:
                self.log.warning('P2P 端口 %d 绑定失败: %s', p, e)
                s.close()
                continue
            socks.append(s)
        if not socks:
            return None
        try:
            from okrp_netif import gnb_nets as _gnb, list_ifaces
            _nets = _gnb(self.cfg.get('gnb_nets'))
            if _nets:
                _names = [it['name'] for it in list_ifaces() if it['gnb']]
                self.log.info('P2P 监听会覆盖 OpenGNB 接口 %s（%s），这些地址上不需要打洞',
                              ','.join(_names) or '?',
                              ','.join(str(n) for n in _nets))
        except Exception:
            pass
        self.log.info('P2P 打洞监听 0.0.0.0:%s（%d 个端口）',
                      '%d-%d' % (ports[0], ports[-1]) if len(ports) > 1 else str(ports[0]),
                      len(socks))

        def loop():
            while True:
                try:
                    ready, _, _ = select.select(socks, [], [], 1.0)
                except (OSError, ValueError):
                    break
                for s in ready:
                    try:
                        conn, addr = s.accept()
                    except OSError:
                        continue
                    self.log.debug('P2P 接入 %s:%d', addr[0], addr[1])
                    threading.Thread(target=self._handle, args=(conn, addr),
                                     daemon=True).start()
        threading.Thread(target=loop, daemon=True).start()
        self.p2p_socks = socks
        return socks

    def serve_dht_small(self, peers, dev, log=None):
        """DHT 小流量通道：接收经 DHT 节点转发的控制帧，虚拟成一条连接后交给 _handle。"""
        from okrp_dht import DHTNode
        from okrp_small import SmallEndpoint
        log = log or self.log
        node = DHTNode(self.pub, self.seed, bind='::', log=log)
        threading.Thread(target=node.serve_forever, daemon=True).start()
        node.bootstrap(peers)
        host = self.cfg.get('announce_host') or ''
        if not host:
            try:
                host = socket.gethostbyname(socket.gethostname())
            except Exception:
                host = ''
        port = node.addr[1]

        def heartbeat():
            while True:
                time.sleep(20)
                for h, p in peers:
                    try:
                        node._rpc((h, int(p)), 'attach',
                                  {'id': node.id, 'dev': dev, 'host': host, 'port': port},
                                  timeout=2.0)
                    except Exception:
                        continue
        for h, p in peers:
            try:
                node._rpc((h, int(p)), 'attach',
                          {'id': node.id, 'dev': dev, 'host': host, 'port': port}, timeout=2.0)
            except Exception:
                pass
        threading.Thread(target=heartbeat, daemon=True).start()
        active = {}
        log.info('DHT 小流量通道就绪 设备=%s 端口=%d 节点=%d', dev, port, len(node.table))
        while True:
            items = node.take_inbox()
            for cdev, payload, seq in items:
                ep = active.get(cdev)
                if ep is None:
                    ep = SmallEndpoint(node, peers, dev, cdev, log=log)
                    active[cdev] = ep
                    log.info('DHT 小流量会话接入 设备=%s', cdev)
                    threading.Thread(target=self._handle, args=(ep, (cdev, 0)),
                                     daemon=True).start()
                ep._deliver(payload, seq)   # 按 seq 重排，乱序包先缓存
            time.sleep(0.02)

    # ---- 反向拨号（阶段4）：主动拨客户端，握手后按客户端身份转发
    def reverse_once(self, host, port):
        """拨到客户端反向监听端口，完成服务端侧握手后交给 _session。"""
        conn = socket.create_connection((host, int(port)), 10)
        try:
            conn.settimeout(15)
            link, hello = self._do_handshake(conn, (host, int(port)))
            dev = hello.get('dev') or 'reverse'
            self.log.info('反向拨号已接通 %s:%d 设备=%s 指纹=%s 加密=%d', host, int(port), dev,
                          fingerprint(base64.b64decode(hello['pub'])),
                          1 if link.encrypted else 0)
            self._session(link, dev)
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def serve_tcp_punch(self, peers, dev, relay, interval=3.0,
                        relay_pub=None, relay_port=0):
        """TCP 打洞：连 relay 拿到自己的 TCP 映射，通告出去，同时与对端
        发起同时打开，接住的连接交给正常握手流程。

        为什么要服务端也主动发：TCP 同时打开要求双方都往对方映射发 SYN，
        只有一方发的话，入向 SYN 到不了对方的 SYN_SENT socket，NAT 也不会
        为一条无人发起的新四元组开口子。
        """
        from okrp_tcpstun import PunchChannel, punch, punch_loop
        ch = PunchChannel(self.seed, self.pub, peers, dev, relay, log=self.log,
                          relay_pub=relay_pub, relay_port=relay_port, retry=4,
                          is_server=True)
        self.log.info('TCP 打洞就绪 本地端口 %d 公网映射 %s:%d（设备 %s）',
                      ch.lport, ch.mapping[0], ch.mapping[1], dev)
        if ch.bt_mode:
            self._serve_bt_punch(ch, dev)
            return
        recent = {}
        while True:
            try:
                cands = ch.collect()
            except Exception:
                cands = []
            for cli_dev, host, port, ts in cands:
                key = (cli_dev, host, int(port))
                # 同一个地址 20 秒内只在没有活动连接时重试一次，避免狂打
                if time.time() - recent.get(key, 0) < 20:
                    continue
                try:
                    ch.publish(cli_dev)
                except Exception:
                    pass
                try:
                    conn = punch(host, int(port), ch.lport, timeout=6.0,
                                 log=self.log.debug)
                except Exception as e:
                    self.log.debug('TCP 打洞 %s:%d 未成: %s', host, int(port), e)
                    recent[key] = time.time()
                    continue
                recent[key] = time.time()
                self.log.info('TCP 打洞接入 %s:%d（设备 %s）', host, int(port), cli_dev)
                with self.lock:
                    self.tcp_punch_ok += 1
                threading.Thread(target=self._handle, args=(conn, (host, int(port))),
                                 daemon=True).start()
            time.sleep(interval)

    def _serve_udp_punch(self, ch, dev):
        """UDP 打洞服务：STUN 拿映射 → 通告 → 与客户端双向互发。

        TCP 那条已验证走不通（映射端口随目标变，扫描无解），这里用 UDP：
        映射端口固定，双方互发一遍即通。

        重开下一轮时沿用原本地端口，NAT 映射不变，客户端不必重新打洞。
        """
        from okrp_udp import discover_stun_udp, udp_punch, UdpStream
        lport = 0
        tried = {}            # 候选指纹 -> 上次开打时刻
        while True:
            try:
                sock, mapping = discover_stun_udp(lport=lport, log=self.log.info)
            except Exception as e:
                self.log.debug('UDP STUN 不可用: %s', e)
                time.sleep(8)
                continue
            lport = sock.getsockname()[1]
            ch.mapping = mapping
            self.log.info('UDP 映射 %s:%d，等待客户端', mapping[0], mapping[1])
            while True:
                try:
                    ch.publish(dev)
                except Exception:
                    pass
                try:
                    items = ch.collect()
                except Exception:
                    items = []
                # 按通告时间倒序，只试最新几个端口：候选里塞着一堆历史映射
                # 端口，对端现在的端口只会出现在最新那条通告里，全扫描一遍
                # 等于把 NAT 表和 40 秒时间都白花。
                items = sorted(items, key=lambda x: (x[3] or 0), reverse=True)
                cands = [(h, int(p)) for _d, h, p, _t in items if h != mapping[0]][:4]
                # 认准已经连上过的那个公网 IP：公共 tracker/DHT 的同一个
                # swarm 里混着几十个别家地址，它们永远不会回应，全试一遍
                # 就是每轮 13 个目的端口、9 pps 的纯空转。打通一次之后只
                # 跟这个 IP 的历史端口打交道，候选立刻从 13 条降到 1~3 条。
                known = getattr(self, '_peer_ip', None)
                if known:
                    narrowed = [c for c in cands if c[0] == known]
                    if narrowed:
                        cands = narrowed
                if not cands:
                    time.sleep(2)
                    continue
                # 同一批候选 60 秒内只打一次。公共 DHT/tracker 里混着大量
                # 别人的地址，它们永远不会回应；不做这个去重，服务端就会
                # 拿着同一批死地址一轮接一轮扫 40 秒，纯空转。
                key = tuple(sorted(cands))
                if tried.get(key, 0) + 60 > time.time():
                    time.sleep(2)
                    continue
                tried[key] = time.time()
                if len(tried) > 64:
                    cut = time.time() - 300
                    for k in [k for k, v in tried.items() if v < cut]:
                        tried.pop(k, None)
                try:
                    peer = udp_punch(sock, cands, duration=40.0, log=self.log.info)
                except Exception as e:
                    self.log.debug('UDP 打洞本轮未成: %s', e)
                    continue
                stream = UdpStream(sock, peer, log=self.log.info)
                if getattr(self, '_peer_ip', None) != peer[0]:
                    self._peer_ip = peer[0]
                    self._peer_ip_ts = time.time()
                self.log.info('UDP 打洞接入 %s:%d', peer[0], peer[1])
                with self.lock:
                    self.tcp_punch_ok += 1
                # 挂到线程里等数据，主循环立刻回去接下一个洞。
                # 一条 UdpStream 被 connect 锁死到一个对端，没法复用给别的
                # 客户端；但也不能在主循环里等握手——客户的预热通道可能几十
                # 秒后才迎来本地连接，主循环一卡，后面所有 PUNCH 都打不进来。
                threading.Thread(target=self._wait_and_handle,
                                 args=(stream, peer), daemon=True).start()
                break
            time.sleep(1)

    def _serve_bt_punch(self, ch, dev):
        """零基础设施模式：常驻监听 + 持续向客户端映射发 SYN。

        公共 DHT 里混着投毒/爬取地址，它们会在通告端口上监听，普通 connect
        就能连上但过不了 HELLO 验签。把这类地址拉黑 10 分钟，避免每轮都被
        它们抢先返回、打断对真实客户端的 SYN 重传。
        """
        from okrp_tcpstun import simultaneous_open, freq_filter
        if getattr(self, 'udp_mode', True):
            return self._serve_udp_punch(ch, dev)
        bad = {}
        first_seen = {}
        closed = [False]

        def on_fail(addr):
            bad[(addr[0], int(addr[1]))] = time.time() + 600

        def fresh():
            now = time.time()
            try:
                items = ch.collect()
            except Exception:
                items = []
            out = []
            for _d, h, p, _t in items:
                k = (h, int(p))
                if bad.get(k, 0) > now:
                    continue
                if k not in first_seen:
                    first_seen[k] = now
                out.append(k)
            out = freq_filter(out)
            # 新出现的端口排前面：对端刚重启换的端口才打得通，
            # 老端口指向已关闭的监听
            out.sort(key=lambda k: first_seen.get(k, 0), reverse=True)
            return out

        while True:
            try:
                ch.publish(dev)
            except Exception:
                pass
            cands = fresh()
            if not cands:
                time.sleep(2)
                continue
            # 双方都必须出向，各自在自己 NAT 上开洞——同时打开
            if not closed[0]:
                try:
                    ch.keep.close()
                except OSError:
                    pass
                closed[0] = True
            try:
                conn = simultaneous_open(ch.lport, cands, duration=45.0,
                                         log=self.log.info, span=32, per=1.0)
            except Exception as e:
                self.log.debug('TCP 打洞本轮未成: %s', e)
                time.sleep(0.5)
                continue
            peer = conn.getpeername()
            self.log.info('TCP 打洞接入 %s:%d（设备 bt-peer）', peer[0], peer[1])
            with self.lock:
                self.tcp_punch_ok += 1
            threading.Thread(target=self._handle,
                             args=(conn, peer), kwargs={'on_fail': on_fail},
                             daemon=True).start()

    def serve_reverse(self, peers, fetch_dev, interval=2.0, count=4):
        """持续从 DHT 取客户端反向地址并拨入，始终维持 count 条在途反向连接。"""
        from okrp_dht import DHTNode
        log = self.log
        node = DHTNode(self.pub, self.seed, bind='::', log=log)
        node.bootstrap(peers)
        log.info('反向拨号模式就绪 目标=%s 引导节点=%d 维持=%d', fetch_dev, len(peers), count)
        slots = {'n': 0}
        lock = threading.Lock()
        cooldown = {'until': 0.0}

        failed = {}

        def job(host, port):
            try:
                self.reverse_once(host, port)
                failed.pop((host, int(port)), None)
            except Exception as e:
                log.warning('反向拨号失败 %s:%s: %s', host, port, e)
                failed[(host, int(port))] = time.time()
            finally:
                with lock:
                    slots['n'] -= 1

        while True:
            with lock:
                free = slots['n'] < count
            if not free or time.time() < cooldown['until']:
                time.sleep(0.2)
                continue
            try:
                items = node.fetch_signal(fetch_dev) or []
            except Exception:
                items = []
            if not items:
                cooldown['until'] = time.time() + interval
                continue
            # 多候选：按新旧依次尝试，跳过近期已经失败过的地址
            tried_now = 0
            for sig_dev, host, port in [(x[0], x[1], x[2]) for x in items]:
                key = (host, int(port))
                if key in failed and time.time() - failed[key] < 30:
                    continue
                with lock:
                    if slots['n'] >= count:
                        break
                    slots['n'] += 1
                log.info('收到反向信令 设备=%s 地址=%s:%d（候选 %d 条），开始拨号',
                         sig_dev, host, int(port), len(items))
                threading.Thread(target=job, args=(host, port), daemon=True).start()
                tried_now += 1
                time.sleep(0.05)
            if not tried_now:
                cooldown['until'] = time.time() + interval

    def snapshot(self):
        """给状态文件和 HTTP 接口用的运行快照（供 agent 直接读取）。"""
        with self.lock:
            now = int(time.time())
            return {
                'okrp': VERSION, 'role': 'srv', 'pid': os.getpid(), 'ts': now,
                'started': int(self.started), 'uptime': now - int(self.started),
                'bind': self.cfg.get('bind_addr'),
                'port': self.cfg.get('control_port'),
                'dev': self.cfg.get('dev') or socket.gethostname(),
                'fingerprint': fingerprint(self.pub),
                'crypto_enable': bool(self.cfg.get('crypto_enable', True)),
                'crypto_required': bool(self.cfg.get('crypto_required')),
                'mux_enable': bool(self.cfg.get('mux_enable', True)),
                'conns': self.conns, 'crypto_conns': self.crypto_conns,
                'active_streams': self.active_streams,
                'bytes_in': self.bytes_in, 'bytes_out': self.bytes_out,
                'rejected': self.rejected,
                'tcp_relay': bool(self.tcp_relay),
                'tcp_punch_ok': self.tcp_punch_ok,
            }

    def _state_loop(self):
        while True:
            write_state_file('server-state.json', self.snapshot())
            time.sleep(3)

    def _status_http(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        addr = (self.cfg.get('status_addr') or '').strip()
        host, _, port = addr.rpartition(':')
        host = host.strip('[]') or '127.0.0.1'
        me = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                body = jdump(me.snapshot())
                self.send_response(200)
                self.send_header('Content-Type', 'application/json; charset=utf-8')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        try:
            httpd = HTTPServer((host, int(port)), Handler)
        except Exception as e:
            self.log.warning('状态接口 %s 启动失败: %s', addr, e)
            return
        self.log.info('状态接口 http://%s/ （只读 JSON，建议只绑回环）', addr)
        httpd.serve_forever()

    def _install_signals(self):
        """SIGTERM 优雅退出，SIGHUP 重载可热更新的策略项（供 init/systemd 使用）。"""
        def on_term(signum, _frame):
            self.log.info('收到信号 %d，准备退出', signum)
            raise SystemExit(0)

        def on_hup(_signum, _frame):
            self.log.info('收到 SIGHUP，重新加载配置')
            self.reload()

        for sig, fn in ((signal.SIGTERM, on_term), (signal.SIGINT, on_term),
                        (signal.SIGHUP, on_hup)):
            try:
                signal.signal(sig, fn)
            except (ValueError, OSError):
                pass

    def reload(self):
        """只重载能安全热切换的项：白名单、加密/复用开关、日志级别。"""
        if not self.conf_path:
            self.log.warning('没有配置文件路径，SIGHUP 忽略')
            return False
        try:
            new = load_server_ini(self.conf_path)
        except Exception as e:
            self.log.warning('重载配置失败: %s', e)
            return False
        self.whitelist = [x.strip() for x in new.get('ip_whitelist', '').split(',')
                          if x.strip()]
        for k in ('crypto_enable', 'crypto_required', 'mux_enable'):
            self.cfg[k] = new.get(k, self.cfg.get(k))
        lvl = new.get('log_level')
        if lvl:
            self.cfg['log_level'] = lvl
            self.log.setLevel(getattr(__import__('logging'), lvl.upper(),
                                      self.log.level))
        self.log.info('配置已重载 白名单=%d 加密=%s 必须加密=%s 复用=%s',
                      len(self.whitelist), self.cfg.get('crypto_enable'),
                      self.cfg.get('crypto_required'), self.cfg.get('mux_enable'))
        return True

    def serve_forever(self):
        socks = self.listen()
        self._install_signals()
        threading.Thread(target=self._state_loop, daemon=True).start()
        if self.cfg.get('status_addr'):
            threading.Thread(target=self._status_http, daemon=True).start()
        if self.tcp_relay:
            # tcp_relay 可以是 host:port，也可以是 DHT 里的设备名
            _boot = [x.strip() for x in str(self.cfg.get('dht_bootstrap', '')).split(',') if x.strip()]
            _powers = []
            for it in _boot:
                if ':' in it:
                    h, p = it.rsplit(':', 1)
                    _powers.append((h, int(p)))
            threading.Thread(target=self.serve_tcp_punch,
                             args=(_powers, self.cfg.get('dev') or socket.gethostname(),
                                   self.tcp_relay),
                             kwargs={'relay_pub': self.relay_pub,
                                     'relay_port': int(self.relay_port or 0)},
                             daemon=True).start()
        # 每 5 秒回收一次空闲状态
        for s in socks:
            t = threading.Thread(target=self._accept_loop, args=(s,), daemon=True)
            t.start()
            self.threads.append(t)
        try:
            while True:
                time.sleep(5)
        except KeyboardInterrupt:
            pass

    def _accept_loop(self, lsock):
        while True:
            try:
                conn, addr = lsock.accept()
            except OSError:
                return
            if not self._allowed(addr[0]):
                self.log.warning('拒绝不在白名单的地址 %s', addr[0])
                with self.lock:
                    self.rejected += 1
                conn.close()
                continue
            threading.Thread(target=self._handle, args=(conn, addr), daemon=True).start()

    def _allowed(self, ip):
        if not self.whitelist:
            return True
        try:
            ipaddr = socket.inet_pton(socket.AF_INET6 if ':' in ip else socket.AF_INET, ip)
        except OSError:
            return False
        for item in self.whitelist:
            try:
                net, _, bits = item.partition('/')
                bits = int(bits) if bits else (128 if ':' in net else 32)
                import ipaddress
                if ipaddress.ip_network(item, strict=False).network_address == 0:
                    pass
                if ipaddress.ip_address(ip) in ipaddress.ip_network(item, strict=False):
                    return True
            except Exception:
                continue
        return False

    def _do_handshake(self, conn, addr=None):
        """服务端侧握手：验签 + 协商加密，返回 (Link, hello 字典)。失败抛异常。"""
        # 第一帧最多等 10 秒：端口探测会连上来又不说话，不能让它把线程挂死
        conn.settimeout(10)
        try:
            ftype, payload = recv_frame(conn)
        finally:
            conn.settimeout(None)
        if ftype is None:
            raise ConnectionError('对端未握手就断开')
        if ftype != T_HELLO:
            raise ValueError('首帧不是 HELLO')
        hello = jload(payload)
        ver = int(hello.get('v', 1))
        if ver not in (1, 2):
            raise ValueError('协议版本不支持: %s' % ver)
        pub = base64.b64decode(hello['pub'])
        nonce = base64.b64decode(hello['nonce'])
        ts = hello.get('ts', 0)
        if abs(time.time() - ts) > 300:
            self.log.warning('握手时间戳偏差过大: %s', ts)
        cxp = b''
        if ver >= 2:
            cxp = base64.b64decode(hello.get('xpk') or '')
        msg = b'okrp-hello' + pub + nonce + str(ts).encode() + cxp
        if not ed25519_verify(pub, msg, base64.b64decode(hello['sig'])):
            raise ValueError('客户端签名校验失败')
        snonce = os.urandom(16)
        sts = int(time.time())
        xsk, xpk = x25519_keypair()
        sig = ed25519_sign(self.seed,
                           b'okrp-ack' + self.pub + snonce + str(sts).encode() + xpk)
        want = bool(self.cfg.get('crypto_enable', True))
        allow_mac = str(self.cfg.get('allow_mac') or '').replace(';', ',').split(',')
        allow_mac = [x.strip().lower() for x in allow_mac if x.strip()]
        if allow_mac:
            got = str(hello.get('mac') or '').lower()
            gid = str(hello.get('mid') or '').lower()
            if got not in allow_mac and gid not in allow_mac:
                self.log.warning('MAC 不在白名单，拒绝 %s: %s', addr[0] if addr else '?', got or '未上报')
                raise ValueError('MAC 不在白名单: %s' % (got or '未上报'))
        ack = {'v': 2, 'pub': base64.b64encode(self.pub).decode(),
               'nonce': base64.b64encode(snonce).decode(), 'ts': sts,
               'xpk': base64.b64encode(xpk).decode(),
               'crypto': 1 if (want and ver >= 2 and len(cxp) == 32
                                and hello.get('crypto')) else 0,
               'mux': 1 if self.cfg.get('mux_enable', True) else 0,
               'sig': base64.b64encode(sig).decode(),
               'dht_small': bool(self.cfg.get('dht_allow_small_traffic')),
               # 提示客户端去哪里做 TCP 映射发现；客户端没自己配 tcp_relay 时用它。
               # 不在签名范围内，只作引导，客户端配了自己的就以自己的为准。
               'relay': self.tcp_relay,
               'dht': str(self.cfg.get('dht_bootstrap') or '')}
        send_frame(conn, T_HELLO_ACK, jdump(ack))
        cipher = None
        if ack['crypto']:
            shared = x25519(xsk, cxp)
            cipher = SessionKeys.derive(shared, nonce, snonce).server_side()
        elif self.cfg.get('crypto_required'):
            conn.close()
            raise ValueError('服务端要求加密，但客户端未启用')
        conn.settimeout(None)
        return Link(conn, cipher), hello

    def _wait_and_handle(self, stream, peer, timeout=280):
        """等这条通道真的被用起来，再进握手。

        打洞打通不等于有人在用：客户端会先把洞打出来预热，等本地 ssh 连
        进来才发握手，中间可能隔着几十秒。这中间不能去 recv 握手（12 秒
        就超时会白打一次），也不能把主循环卡住。
        """
        try:
            if not stream.wait_data(timeout):
                self.log.info('UDP 通道 %s:%d %d 秒无人使用，丢弃',
                              peer[0], peer[1], int(timeout))
                try:
                    stream.close()
                except Exception:
                    pass
                return
        except Exception as e:
            self.log.debug('等待 UdpStream 数据出错: %s', e)
            return
        self._handle(stream, peer)

    def _handle(self, conn, addr, on_fail=None):
        self.log.debug('接入 %s:%d', addr[0], addr[1])
        try:
            link, hello = self._do_handshake(conn, addr)
            with self.lock:
                self.conns += 1
                if link.encrypted:
                    self.crypto_conns += 1
            self.log.info('客户端 %s 设备=%s mac=%s 标识=%s 指纹=%s 加密=%d mux=%d',
                          addr[0], hello.get('dev'), hello.get('mac') or '-',
                          hello.get('mid') or '-',
                          fingerprint(base64.b64decode(hello['pub'])),
                          1 if link.encrypted else 0,
                          1 if hello.get('v', 1) >= 2 else 0)
            self._session(link, hello.get('dev', ''))
        except (ConnectionError, socket.timeout) as e:
            # 端口探测会连上来立刻断开，这类不算错误
            self.log.debug('探测连接 %s:%d: %s', addr[0], addr[1], e)
            if on_fail:
                on_fail(addr)
        except Exception as e:
            self.log.warning('连接 %s 出错: %s', addr[0], e)
            if on_fail:
                on_fail(addr)
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def _session(self, link, dev):
        """一条控制连接上的会话：兼容单流（T_OPEN/T_DATA）与多路复用（T_STREAM）。"""
        send_lock = threading.Lock()
        dead = threading.Event()
        single = {'sock': None}
        streams = {}
        streams_lock = threading.Lock()

        def send(ftype, payload=b''):
            with send_lock:
                link.send(ftype, payload)

        def heartbeat():
            while not dead.is_set():
                time.sleep(15)
                if dead.is_set():
                    return
                try:
                    send(T_PING, b'')
                except Exception:
                    dead.set()
                    return

        def pump_single(src):
            try:
                while not dead.is_set():
                    data = src.recv(MAX_CHUNK)
                    if not data:
                        break
                    send(T_DATA, data)
                    self.bytes_out += len(data)
            except Exception:
                pass
            finally:
                dead.set()
                try:
                    send(T_CLOSE, b'')
                except Exception:
                    pass

        def pump_stream(sid, src):
            try:
                while not dead.is_set():
                    data = src.recv(MAX_CHUNK)
                    if not data:
                        break
                    send(T_STREAM, struct.pack('>IB', sid, 2) + data)
                    self.bytes_out += len(data)
            except Exception:
                pass
            finally:
                try:
                    send(T_STREAM, struct.pack('>IB', sid, 3))
                except Exception:
                    pass
                with streams_lock:
                    streams.pop(sid, None)
                with self.lock:
                    self.active_streams = max(0, self.active_streams - 1)
                try:
                    src.close()
                except Exception:
                    pass

        def open_stream(sid, req):
            lport = int(req.get('lport', 0))
            host = req.get('host') or '127.0.0.1'
            try:
                src = socket.create_connection((host, lport), 10)
                src.settimeout(None)
            except Exception as e:
                self.log.warning('流 %d 连接目标 %s:%d 失败: %s', sid, host, lport, e)
                try:
                    send(T_STREAM, struct.pack('>IB', sid, 5) + jdump({'why': str(e)}))
                except Exception:
                    pass
                return
            with streams_lock:
                streams[sid] = src
            with self.lock:
                self.active_streams += 1
            send(T_STREAM, struct.pack('>IB', sid, 4) + jdump({'lport': lport}))
            self.log.info('多路流建立 设备=%s 流=%d -> %s:%d', dev, sid, host, lport)
            threading.Thread(target=pump_stream, args=(sid, src), daemon=True).start()

        threading.Thread(target=heartbeat, daemon=True).start()
        try:
            while not dead.is_set():
                ftype, payload = link.recv()
                if ftype is None:
                    break
                if ftype == T_PING:
                    send(T_PONG, b'')
                elif ftype == T_OPEN:
                    req = jload(payload)
                    lport = int(req.get('lport', 0))
                    host = req.get('host') or '127.0.0.1'
                    if not lport:
                        send(T_OPEN_FAIL, jdump({'why': 'no lport'}))
                        continue
                    try:
                        target = socket.create_connection((host, lport), 10)
                        target.settimeout(None)
                    except Exception as e:
                        self.log.warning('连接目标 %s:%d 失败: %s', host, lport, e)
                        send(T_OPEN_FAIL, jdump({'why': str(e)}))
                        continue
                    single['sock'] = target
                    send(T_OPEN_OK, jdump({'lport': lport}))
                    self.log.info('隧道建立 %s -> %s:%d', dev, host, lport)
                    threading.Thread(target=pump_single, args=(target,), daemon=True).start()
                elif ftype == T_DATA:
                    t = single['sock']
                    if t:
                        try:
                            t.sendall(payload)
                            self.bytes_in += len(payload)
                        except Exception:
                            break
                elif ftype == T_CLOSE:
                    break
                elif ftype == T_STREAM:
                    if len(payload) < 5:
                        continue
                    sid, flags = struct.unpack('>IB', payload[:5])
                    body = payload[5:]
                    if flags == 1:
                        threading.Thread(target=open_stream,
                                         args=(sid, jload(body)), daemon=True).start()
                    elif flags == 2:
                        with streams_lock:
                            t = streams.get(sid)
                        if t:
                            try:
                                t.sendall(body)
                                self.bytes_in += len(body)
                            except Exception:
                                pass
                    elif flags == 3:
                        with streams_lock:
                            t = streams.pop(sid, None)
                        if t:
                            try:
                                t.close()
                            except Exception:
                                pass
                            with self.lock:
                                self.active_streams = max(0, self.active_streams - 1)
                elif ftype in (T_HELLO_ACK, T_OPEN_OK, T_OPEN_FAIL):
                    continue
        finally:
            dead.set()
            if single['sock']:
                try:
                    single['sock'].close()
                except Exception:
                    pass
            with streams_lock:
                items = list(streams.items())
                streams.clear()
            for _, t in items:
                try:
                    t.close()
                except Exception:
                    pass

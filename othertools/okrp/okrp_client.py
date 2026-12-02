#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""okrp cli：加载隧道配置，本地监听并转发到远端。"""

import base64
import collections
import json
import os
import queue
import signal
import socket
import struct
import threading
import time

from okrp_common import (T_CLOSE, T_DATA, T_HELLO, T_HELLO_ACK, T_OPEN,
                         T_OPEN_FAIL, T_OPEN_OK, T_PING, T_PONG, T_STREAM,
                         VERSION, ed25519_sign, ed25519_verify, fingerprint, jdump,
                         jload, load_okr, load_privkey, recv_frame, send_frame,
                         setup_log, write_state_file)
from okrp_crypto import Link, SessionKeys, x25519, x25519_keypair

MAX_CHUNK = 65536
STATE_DIR = '/run/okrp'

# 多路复用帧标志
F_OPEN, F_DATA, F_CLOSE, F_OK, F_FAIL = 1, 2, 3, 4, 5


class MuxUnavailable(Exception):
    """服务端不支持多路复用，回退到单流。"""
    pass


class Stream(object):
    """一条复用流：本地连接与远端之间的一对队列。"""

    def __init__(self, sid, conn):
        self.sid = sid
        self.conn = conn
        self.q = queue.Queue(maxsize=256)
        self.open_ev = threading.Event()
        self.open_err = None
        self.closed = False
        self.bytes_in = 0
        self.bytes_out = 0

    def opened(self, ok, why=None):
        if not ok:
            self.open_err = why or 'unknown'
        self.open_ev.set()

    def feed(self, data):
        if self.closed:
            return
        try:
            self.q.put(data, timeout=60)
        except queue.Full:
            self.close()
        self.bytes_in += len(data)

    def send_data(self, data):
        if self.closed:
            return
        self.conn.send(self.sid, F_DATA, data)
        self.bytes_out += len(data)

    def close(self):
        if self.closed:
            return
        self.closed = True
        self.open_ev.set()
        try:
            self.q.put_nowait(None)
        except queue.Full:
            pass


class MuxConn(object):
    """一条物理连接上复用多条流，读取线程统一分派。"""

    def __init__(self, link, log):
        self.link = link
        self.log = log
        self.send_lock = threading.Lock()
        self.streams = {}
        self.lock = threading.Lock()
        self.next_sid = 1
        self.dead = False
        threading.Thread(target=self._reader, daemon=True).start()

    def send(self, sid, flags, body=b''):
        with self.send_lock:
            self.link.send(T_STREAM, struct.pack('>IB', sid, flags) + body)

    def open(self, lport, host='127.0.0.1', timeout=20):
        with self.lock:
            sid = self.next_sid
            self.next_sid += 1
            st = Stream(sid, self)
            self.streams[sid] = st
        try:
            self.send(sid, F_OPEN, jdump({'lport': lport, 'host': host}))
        except Exception:
            with self.lock:
                self.streams.pop(sid, None)
            raise
        if not st.open_ev.wait(timeout):
            with self.lock:
                self.streams.pop(sid, None)
            raise ValueError('多路流打开超时')
        if st.open_err:
            with self.lock:
                self.streams.pop(sid, None)
            raise ValueError('多路流打开失败: %s' % st.open_err)
        return st

    def _reader(self):
        try:
            while True:
                ftype, payload = self.link.recv()
                if ftype is None:
                    break
                if ftype == T_PING:
                    self.link.send(T_PONG, b'')
                    continue
                if ftype != T_STREAM or len(payload) < 5:
                    continue
                sid, flags = struct.unpack('>IB', payload[:5])
                body = payload[5:]
                with self.lock:
                    st = self.streams.get(sid)
                if st is None:
                    continue
                if flags == F_DATA:
                    st.feed(body)
                elif flags == F_OK:
                    st.opened(True)
                elif flags == F_FAIL:
                    try:
                        why = jload(body).get('why')
                    except Exception:
                        why = ''
                    st.opened(False, why)
                elif flags == F_CLOSE:
                    st.close()
                    with self.lock:
                        self.streams.pop(sid, None)
        except Exception as e:
            if not self.dead:
                self.log.warning('多路连接中断: %s', e)
        finally:
            self.dead = True
            with self.lock:
                items = list(self.streams.values())
                self.streams.clear()
            for st in items:
                st.close()


class Tunnel(object):
    def __init__(self, conf, link_name, link, key_seed, key_pub, addr,
                 log, timeout=20, p2p_port=0, transport=None, reverse=False):
        self.conf = conf
        self.link_name = link_name
        self.link = link
        self.seed = key_seed
        self.pub = key_pub
        self.addr = addr
        self.log = log
        self.timeout = timeout
        self.expect_fp = None
        if link.get('sshkey'):
            from okrp_common import parse_openssh_pub
            self.expect_fp = fingerprint(parse_openssh_pub(link['sshkey'])[1])
        self.p2p_port = p2p_port
        self.relay_pub = str(link.get('relay_pub') or '').strip()
        self.relay_port = str(link.get('relay_port') or '').strip()
        self.gnb_nets = link.get('gnb_nets') or ''
        self.report_mac = str(link.get('mac', '1')).lower() not in ('0', 'false', 'no', 'off')
        self.mac = ''
        self.mid = ''
        if self.report_mac:
            try:
                from okrp_ident import mac_id, primary_mac
                self.mac = primary_mac()
                self.mid = mac_id(self.mac)
            except Exception:
                self.mac = ''
                self.mid = ''
        try:
            from okrp_punch import parse_ports
            self.p2p_ports = parse_ports(p2p_port) if p2p_port else []
        except Exception:
            self.p2p_ports = [int(p2p_port)] if p2p_port else []
        self.transport = transport
        self.relay_hint = ''      # 服务端下发的 relay 地址（可以是设备名）
        self.dht_hint = ''        # 服务端下发的 DHT 引导列表
        # 下发信息落盘：重启后第一条连接就能走打洞，不用先直连一次
        try:
            from okrp_common import read_state_file, var_dir
            saved = read_state_file('client-relay-%s.json' % self.link_name,
                                    base=var_dir())
            if saved:
                self.relay_hint = str(saved.get('relay') or '')
                self.dht_hint = str(saved.get('dht') or '')
        except Exception:
            pass
        self.remote_dev = str(link.get('dev') or '')
        self._puncher = None
        self.link_type = 'tcp'
        self.listen_sock = None
        self.state = 'init'
        self.conns = 0
        self.reverse = bool(reverse)
        self.pool = collections.deque()
        self.pool_cond = threading.Condition()
        self.crypto = str(link.get('crypto', '1')).lower() not in ('0', 'false', 'no', 'off')
        self.require_crypto = str(link.get('crypto_required', '0')).lower() in (
            '1', 'true', 'yes', 'on')
        self.encrypted = False
        self.mux = str(link.get('mux', '1')).lower() not in ('0', 'false', 'no', 'off')
        self.mux_ok = False
        self.mux_conns = []
        self.bytes_in = 0
        self.bytes_out = 0
        self.streams = 0
        self.last_error = ''

    def _punch_sock(self):
        if self._puncher is None:
            from okrp_tcpstun import PunchChannel
            r = self.relay_hint.replace(' ', '').split(':')
            boot = []
            for item in (self.dht_hint or '').replace(' ', '').split(','):
                if ':' in item:
                    h, p = item.rsplit(':', 1)
                    boot.append((h, int(p)))
            # relay 写成设备名时，boot 由服务端下发
            relay = (r[0], int(r[1])) if len(r) >= 2 else self.relay_hint
            self._puncher = PunchChannel(self.seed, self.pub, boot,
                                         socket.gethostname(), relay, log=self.log,
                                         relay_pub=self.relay_pub,
                                         relay_port=int(self.relay_port or 0), retry=4,
                                         peer_dev=self.remote_dev)
            self.log.info('按服务端下发的 relay 建立打洞通道 本地端口 %d → 公网 %s:%d',
                          self._puncher.lport, self._puncher.mapping[0],
                          self._puncher.mapping[1])
        if getattr(self, 'udp_mode', True):
            return self._puncher.attempt_udp(self.remote_dev, duration=90.0)
        return self._puncher.attempt(self.remote_dev)

    # ---- 建一条到服务端的隧道连接
    def warm_loop(self, interval=15.0):
        """常驻出向：不等本地连接，一直在后台把打洞通道打出来。

        实测这一对 NAT 是地址相关过滤，双方都得出向 SYN 才开洞；只在有本地
        连接时才打，服务端那侧永远是单方 SYN，必然全丢。
        """
        while True:
            try:
                if self.relay_hint and self.transport is None:
                    sock = self._punch_sock()
                    if self.transport is None:
                        self.transport = sock
                        self.log.info('打洞通道已预热，等待本地连接复用')
            except Exception as e:
                self.log.debug('预热打洞未成: %s', e)
            time.sleep(interval)

    def _try_ipv6(self, host, port):
        """IPv6 直连优先：无 NAT，能连就连，比任何打洞都稳。

        命中条件是 addr 本身是 IPv6 字面量，或者域名解析出 AAAA。本机没有
        全局 IPv6 时直接跳过，不浪费时间。
        """
        try:
            from okrp_netif import public_v6
        except Exception:
            return None
        if ':' in host:
            targets = [(host, port)]
        else:
            if not public_v6():
                return None
            try:
                infos = socket.getaddrinfo(host, port, socket.AF_INET6,
                                           socket.SOCK_STREAM)
            except socket.gaierror:
                return None
            targets = []
            for i in infos:
                a = i[4][0]
                if a.lower().startswith('fe80'):
                    continue
                if (a, port) not in targets:
                    targets.append((a, port))
        for h, p in targets:
            try:
                s = socket.create_connection((h, p), self.timeout)
            except OSError as e:
                self.log.debug('IPv6 直连 %s:%d 失败: %s', h, p, e)
                continue
            s.settimeout(self.timeout)
            self.log.info('IPv6 直连 %s:%d', h, p)
            return s
        return None

    def connect_backend(self):
        host, port = self.addr
        # 第一顺位：IPv6
        if self.transport is None:
            sock = self._try_ipv6(host, port)
            if sock is not None:
                try:
                    link = self._handshake(sock)
                    self.link_type = 'ipv6'
                    self.log.info('IPv6 直连建立 link_type=ipv6')
                    return link
                except Exception as e:
                    self.log.debug('IPv6 直连握手失败: %s', e)
                    try:
                        sock.close()
                    except OSError:
                        pass
        if self.transport is not None:
            self.link_type = 'dht-small'
            sock = self.transport() if callable(self.transport) else self.transport
            if not callable(self.transport):
                self.transport = None
            sock.settimeout(self.timeout)
            return self._handshake(sock)
        self.log.debug('connect_backend p2p_ports=%r transport=%r', self.p2p_ports, self.transport)
        # 没自己配 tcp_relay，但服务端握手时下发过：优先试着打洞直连
        if self.relay_hint:
            for _try in range(6):
                try:
                    sock = self._punch_sock()
                except Exception as e:
                    self.log.debug('按服务端下发的 relay 打洞未成: %s', e)
                    break
                try:
                    link = self._handshake(sock)
                    self.link_type = 'punch'
                    self.log.info('打洞直连建立 link_type=punch')
                    return link
                except Exception as e:
                    # 公共 DHT 混入的投毒/爬取地址过不了验签：拉黑再打，
                    # 不急着回落直连，把真服务端从候选里筛出来
                    try:
                        peer = sock.getpeername()
                    except OSError:
                        peer = None
                    try:
                        sock.close()
                    except OSError:
                        pass
                    if peer and self._puncher is not None:
                        self._puncher.mark_bad(peer[0], peer[1])
                        self.log.info('打洞地址 %s:%d 验签失败，拉黑重试', peer[0], peer[1])
                    else:
                        self.log.debug('打洞握手失败: %s', e)
                        break
        if self.p2p_ports:
            from okrp_punch import connect as p2p_connect
            sock, kind = p2p_connect(host, self.p2p_ports, timeout=self.timeout,
                                     log=self.log, gnb_nets=self.gnb_nets,
                                     memo_key='%s:%s' % (self.addr[0], self.link_name))
            self.link_type = kind
        else:
            sock = socket.create_connection((host, port), self.timeout)
        sock.settimeout(self.timeout)
        return self._handshake(sock)

    def _handshake(self, sock):
        nonce = os.urandom(16)
        ts = int(time.time())
        xsk, xpk = x25519_keypair()
        msg = b'okrp-hello' + self.pub + nonce + str(ts).encode() + xpk
        hello = {'v': 2, 'dev': socket.gethostname(), 'link': self.link_name,
                 'mac': self.mac, 'mid': self.mid,
                 'pub': base64.b64encode(self.pub).decode(),
                 'nonce': base64.b64encode(nonce).decode(), 'ts': ts,
                 'xpk': base64.b64encode(xpk).decode(),
                 'crypto': 1 if self.crypto else 0,
                 'sig': base64.b64encode(ed25519_sign(self.seed, msg)).decode()}
        send_frame(sock, T_HELLO, jdump(hello))
        ftype, payload = recv_frame(sock)
        if ftype != T_HELLO_ACK:
            sock.close()
            raise ValueError('服务端没有正确应答')
        ack = jload(payload)
        spub = base64.b64decode(ack['pub'])
        snonce = base64.b64decode(ack['nonce'])
        sts = str(ack['ts']).encode()
        sigmsg = b'okrp-ack' + spub + snonce + sts
        axpk = b''
        if int(ack.get('v', 1)) >= 2:
            axpk = base64.b64decode(ack.get('xpk') or '')
            sigmsg += axpk
        if not ed25519_verify(spub, sigmsg, base64.b64decode(ack['sig'])):
            sock.close()
            raise ValueError('服务端签名校验失败')
        fp = fingerprint(spub)
        if self.expect_fp and fp != self.expect_fp:
            sock.close()
            raise ValueError('服务端指纹不匹配: %s != %s' % (fp, self.expect_fp))
        cipher = None
        if ack.get('crypto') and self.crypto and len(axpk) == 32:
            shared = x25519(xsk, axpk)
            cipher = SessionKeys.derive(shared, nonce, snonce).client_side()
            self.encrypted = True
        elif self.require_crypto:
            sock.close()
            raise ValueError('本地要求加密，但服务端未启用')
        self.mux_ok = bool(ack.get('mux')) and self.mux
        relay = ack.get('relay') or ''
        if relay and not self.relay_hint:
            self.relay_hint = str(relay)
            self.dht_hint = str(ack.get('dht') or '')
            try:
                from okrp_common import write_state_file, var_dir
                write_state_file('client-relay-%s.json' % self.link_name,
                                 {'relay': self.relay_hint, 'dht': self.dht_hint},
                                 base=var_dir())
            except Exception:
                pass
            self.log.info('服务端下发 relay=%s dht=%s（下次重连优先打洞）',
                          self.relay_hint, self.dht_hint or '-')
        sock.settimeout(None)
        return Link(sock, cipher)

    def open_tunnel(self, link, lport):
        link.send(T_OPEN, jdump({'lport': lport}))
        while True:
            ftype, payload = link.recv()
            if ftype is None:
                raise ValueError('连接被关闭')
            if ftype == T_PING:
                link.send(T_PONG, b'')
                continue
            if ftype == T_OPEN_OK:
                return True
            if ftype == T_OPEN_FAIL:
                raise ValueError('目标端口不可达: %s' % jload(payload).get('why'))

    def handle_local(self, local, lport):
        link = None
        if self.mux:
            try:
                mc = self._mux_conn()
                st = mc.open(lport)
            except MuxUnavailable:
                pass
            except Exception as e:
                self.log.warning('%s 多路流失败: %s', self.conf['name'], e)
                self.state = 'failed'
                self.last_error = str(e)
                try:
                    local.close()
                except Exception:
                    pass
                return
            else:
                self.state = 'connected'
                self.conns += 1
                self.log.info('本地连接 %s 复用流 %d', self.conf['name'], st.sid)
                return self._run_stream(local, st)
        try:
            last = None
            if self.reverse:
                link = self._take_reverse(wait=30)
                if link is None:
                    raise ValueError('30 秒内没有反向连接可用')
                self.link_type = 'reverse'
            for attempt in range(0 if self.reverse else 3):
                try:
                    link = self.connect_backend()
                    self.open_tunnel(link, lport)
                    break
                except Exception as e:
                    last = e
                    if link:
                        try:
                            link.close()
                        except Exception:
                            pass
                        link = None
                    time.sleep(1 + attempt)
            if link is None and not self.reverse:
                raise last or ValueError('连接失败')
            if self.reverse:
                self.open_tunnel(link, lport)     # 反向连接已在池里握过手，直接发 OPEN
            self.state = 'connected'
            self.conns += 1
        except Exception as e:
            self.log.warning('%s 隧道失败: %s', self.conf['name'], e)
            self.state = 'failed'
            self.last_error = str(e)
            try:
                local.close()
            except Exception:
                pass
            if link:
                link.close()
            return

        self._pump(local, link)

    # ---- 双泵，正常/反向共用
    def _pump(self, local, link):
        dead = threading.Event()
        send_lock = threading.Lock()

        def up():            # 本地 -> 远端
            try:
                while not dead.is_set():
                    d = local.recv(MAX_CHUNK)
                    if not d:
                        break
                    with send_lock:
                        link.send(T_DATA, d)
                    self.bytes_out += len(d)
            except Exception:
                pass
            finally:
                dead.set()
                with send_lock:
                    try:
                        link.send(T_CLOSE, b'')
                    except Exception:
                        pass

        def down():          # 远端 -> 本地
            try:
                while not dead.is_set():
                    ftype, payload = link.recv()
                    if ftype is None:
                        break
                    if ftype == T_DATA:
                        local.sendall(payload)
                        self.bytes_in += len(payload)
                    elif ftype == T_PING:
                        with send_lock:
                            link.send(T_PONG, b'')
                    elif ftype in (T_CLOSE,):
                        break
            except Exception:
                pass
            finally:
                dead.set()
                try:
                    local.close()
                except Exception:
                    pass

        threading.Thread(target=up, daemon=True).start()
        threading.Thread(target=down, daemon=True).start()

    # ---- 多路复用：物理连接池 + 流
    def _mux_conn(self):
        alive = [c for c in self.mux_conns if not c.dead]
        if alive:
            return alive[0]
        mcl = []
        last = None
        for attempt in range(3):
            try:
                link = self.connect_backend()
                if not self.mux_ok:
                    try:
                        link.close()
                    except Exception:
                        pass
                    raise MuxUnavailable('服务端未启用多路复用')
                mc = MuxConn(link, self.log)
                mcl.append(mc)
                break
            except MuxUnavailable:
                raise
            except Exception as e:
                last = e
                time.sleep(1 + attempt)
        else:
            raise last or ValueError('多路连接建立失败')
        self.mux_conns = alive + mcl
        if len(self.mux_conns) > 4:
            self.mux_conns = self.mux_conns[-4:]
        return self.mux_conns[0]

    def open_stream_any(self, host, port, timeout=20):
        """按任意 host:port 开一条流，HTTP 代理用。"""
        mc = self._mux_conn()
        self.state = 'connected'
        return mc.open(int(port), host=host, timeout=timeout)

    def start_http_proxy(self, port, bind='127.0.0.1'):
        from okrp_httpproxy import HttpProxy
        return HttpProxy(self, port, self.log, bind).start()

    def _run_stream(self, local, st):
        """把一条本地连接接到复用流上，两个方向各一个线程。"""
        def down():
            while True:
                try:
                    d = st.q.get(timeout=3600)
                except queue.Empty:
                    break
                if d is None:
                    break
                try:
                    local.sendall(d)
                except Exception:
                    break
                self.bytes_in += len(d)
            try:
                local.close()
            except Exception:
                pass
            st.close()

        def up():
            try:
                while not st.closed:
                    d = local.recv(MAX_CHUNK)
                    if not d:
                        break
                    st.send_data(d)
                    self.bytes_out += len(d)
            except Exception:
                pass
            finally:
                try:
                    st.conn.send(st.sid, F_CLOSE)
                except Exception:
                    pass
                st.close()
                with self.pool_cond:
                    self.streams = sum(len(c.streams) for c in self.mux_conns if not c.dead)

        threading.Thread(target=down, daemon=True).start()
        up()

    # ---- 反向拨号：服务端拨进来，握手后入池，本地连接来取
    def add_reverse(self, sock):
        """已由服务端主动拨入并完成握手的连接，放进池子等本地连接取用。"""
        try:
            link = self._handshake(sock)
        except Exception as e:
            self.log.warning('反向连接握手失败: %s', e)
            try:
                sock.close()
            except Exception:
                pass
            return False
        with self.pool_cond:
            self.pool.append(link)
            self.pool_cond.notify()
        self.state = 'reverse-ready'
        return True

    def _take_reverse(self, wait=30):
        deadline = time.time() + wait
        with self.pool_cond:
            while not self.pool:
                left = deadline - time.time()
                if left <= 0:
                    return None
                self.pool_cond.wait(min(left, 1.0))
            return self.pool.popleft()

    def listen_reverse(self, port):
        """监听服务端拨入的反向连接。"""
        s = None
        try:
            s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            s.bind(('::', port))
        except OSError:
            if s:
                s.close()
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(('0.0.0.0', port))
        s.listen(32)
        self.listen_sock = s
        self.state = 'reverse-listen'
        self.log.info('反向拨号监听 :%d，等待 %s 拨入', port, self.link_name)
        while True:
            try:
                conn, addr = s.accept()
            except OSError:
                return
            conn.settimeout(15)
            self.log.info('反向连接来自 %s:%d', addr[0], addr[1])
            threading.Thread(target=self.add_reverse, args=(conn,), daemon=True).start()

    def listen_loop(self):
        fam = socket.AF_INET6
        s = socket.socket(fam, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            s.bind(('::', self.conf['fport']))
        except OSError:
            s.close()
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(('0.0.0.0', self.conf['fport']))
        s.listen(32)
        self.listen_sock = s
        self.state = 'listening'
        self.log.info('本地监听 :%d -> %s 的 %d 端口 (%s)',
                      self.conf['fport'], self.link_name, self.conf['lport'],
                      self.state)
        while True:
            try:
                local, addr = s.accept()
            except OSError:
                return
            self.log.info('本地连接 %s:%d 进入 %s', addr[0], addr[1], self.conf['name'])
            threading.Thread(target=self.handle_local,
                             args=(local, self.conf['lport']), daemon=True).start()


def run(confs, addr, key_path, threads_each=0, p2p_port=0, transport=None, reverse=0,
        http_proxy=0, http_bind='127.0.0.1'):
    log = setup_log('info')
    seed, pub = load_privkey(key_path)
    log.info('本机设备 %s 公钥指纹 %s', socket.gethostname(), fingerprint(pub))
    try:
        from okrp_ident import describe as _ident
        log.info('本机标识 %s', _ident())
    except Exception:
        pass
    if http_proxy:
        for conf in confs:
            conf.setdefault('proxy', []).append(
                {'name': 'http', 'lport': int(http_proxy), 'bind': http_bind})
    tunnels = []
    for conf in confs:
        link_name, link = conf['link']
        for p in conf['ports']:
            if not p['fport']:
                continue
            t = Tunnel(p, link_name, link, seed, pub, addr, log, p2p_port=p2p_port,
                       transport=transport, reverse=bool(reverse))
            tunnels.append(t)
            threading.Thread(target=t.listen_loop, daemon=True).start()
            threading.Thread(target=t.warm_loop, daemon=True).start()
            if reverse:
                # 反向拨号：本地监听照常接用户连接，另起一个反向监听等 srv 拨入
                threading.Thread(target=t.listen_reverse, args=(reverse,),
                                 daemon=True).start()
        # HTTP 代理：复用这条 link 的多路流，按请求里的目标地址拨号
        proxies = conf.get('proxy') or []
        if proxies:
            if tunnels:
                base = tunnels[-1]
            else:
                base = Tunnel({'name': 'proxy', 'fport': 0, 'lport': 0},
                              link_name, link, seed, pub, addr, log,
                              p2p_port=p2p_port, transport=transport,
                              reverse=False)
                threading.Thread(target=base.warm_loop, daemon=True).start()
            for pr in proxies:
                if not pr.get('lport'):
                    continue
                base.start_http_proxy(pr['lport'], pr.get('bind') or '127.0.0.1')
                log.info('HTTP 代理 -> %s 的 %d 端口（浏览器代理填 %s:%d）',
                         link_name, pr['lport'], pr.get('bind') or '127.0.0.1',
                         pr['lport'])
        if not conf['ports'] and not proxies:
            log.warning('%s 没有 [port] 段', conf.get('path'))
    write_state(tunnels)

    def on_term(signum, _frame):
        log.info('收到信号 %d，退出', signum)
        write_state(tunnels)
        raise SystemExit(0)

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, on_term)
        except (ValueError, OSError):
            pass
    try:
        while True:
            time.sleep(3)
            write_state(tunnels)
    except KeyboardInterrupt:
        pass


def write_state(tunnels):
    mac = ''
    mid = ''
    try:
        from okrp_ident import mac_id, primary_mac
        mac = primary_mac()
        mid = mac_id(mac)
    except Exception:
        pass
    data = {'okrp': VERSION, 'role': 'cli', 'pid': os.getpid(),
            'ts': int(time.time()), 'mac': mac, 'mid': mid,
            'tunnels': [{'name': t.conf['name'], 'fport': t.conf['fport'],
                         'lport': t.conf['lport'], 'link': t.link_name,
                         'state': t.state, 'conns': t.conns,
                         'local': t.addr[0] + ':' + str(t.addr[1]),
                         'encrypted': bool(t.encrypted),
                         'mux': bool(t.mux_ok),
                         'bytes_in': t.bytes_in, 'bytes_out': t.bytes_out,
                         'streams': sum(len(c.streams) for c in t.mux_conns
                                        if not c.dead),
                         'last_error': t.last_error}
                        for t in tunnels]}
    write_state_file('state.json', data)

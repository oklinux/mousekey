#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""okrp srv：直连接入监听，公钥验签，端口转发。"""

import base64
import os
import socket
import struct
import threading
import time

from okrp_common import (T_CLOSE, T_DATA, T_HELLO, T_HELLO_ACK, T_OPEN,
                         T_OPEN_FAIL, T_OPEN_OK, T_PING, T_PONG,
                         ed25519_sign, ed25519_verify, fingerprint, jdump,
                         jload, load_privkey, pack_frame, recv_frame,
                         send_frame, setup_log)

MAX_CHUNK = 65536


class Server(object):
    def __init__(self, cfg, key_path, log=None):
        self.cfg = cfg
        self.log = log or setup_log(cfg.get('log_level', 'info'))
        self.seed, self.pub = load_privkey(key_path)
        self.log.info('服务端公钥指纹 %s', fingerprint(self.pub))
        self.whitelist = [x.strip() for x in cfg.get('ip_whitelist', '').split(',')
                          if x.strip()]
        self.sock = None
        self.threads = []
        self.tunnels = {}
        self.lock = threading.Lock()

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
        """打洞接入监听：与客户端“同时打开”配合，接受对方主动连上来的连接。"""
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError:
            pass
        try:
            s.bind(('0.0.0.0', port))
            s.listen(16)
        except OSError as e:
            self.log.warning('P2P 端口 %d 绑定失败: %s', port, e)
            s.close()
            return None
        self.log.info('P2P 打洞监听 0.0.0.0:%d', port)

        def loop():
            while True:
                try:
                    conn, addr = s.accept()
                except OSError:
                    break
                self.log.info('P2P 接入 %s:%d', addr[0], addr[1])
                threading.Thread(target=self._handle, args=(conn, addr),
                                 daemon=True).start()
        threading.Thread(target=loop, daemon=True).start()
        return s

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
            ftype, payload = recv_frame(conn)
            if ftype != T_HELLO:
                raise ValueError('对端首帧不是 HELLO')
            hello = jload(payload)
            pub = base64.b64decode(hello['pub'])
            nonce = base64.b64decode(hello['nonce'])
            ts = hello.get('ts', 0)
            msg = b'okrp-hello' + pub + nonce + str(ts).encode()
            if not ed25519_verify(pub, msg, base64.b64decode(hello['sig'])):
                raise ValueError('客户端签名校验失败')
            snonce = os.urandom(16)
            sts = int(time.time())
            sig = ed25519_sign(self.seed, b'okrp-ack' + self.pub + snonce + str(sts).encode())
            ack = {'v': 1, 'pub': base64.b64encode(self.pub).decode(),
                   'nonce': base64.b64encode(snonce).decode(), 'ts': sts,
                   'sig': base64.b64encode(sig).decode(),
                   'dht_small': bool(self.cfg.get('dht_allow_small_traffic'))}
            send_frame(conn, T_HELLO_ACK, jdump(ack))
            conn.settimeout(None)
            dev = hello.get('dev') or 'reverse'
            self.log.info('反向拨号已接通 %s:%d 设备=%s 指纹=%s', host, int(port), dev,
                          fingerprint(pub))
            self._session(conn, dev)
        finally:
            try:
                conn.close()
            except Exception:
                pass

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

        def job(host, port):
            try:
                self.reverse_once(host, port)
            except Exception as e:
                log.warning('反向拨号失败 %s:%s: %s', host, port, e)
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
                item = node.fetch_signal(fetch_dev)
            except Exception:
                item = None
            if not item:
                cooldown['until'] = time.time() + interval
                continue
            sig_dev, host, port = item
            log.info('收到反向信令 设备=%s 地址=%s:%d，开始拨号', sig_dev, host, int(port))
            with lock:
                slots['n'] += 1
            threading.Thread(target=job, args=(host, port), daemon=True).start()
            time.sleep(0.1)

    def serve_forever(self):
        socks = self.listen()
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

    def _handle(self, conn, addr):
        self.log.info('接入 %s:%d', addr[0], addr[1])
        try:
            conn.settimeout(None)
            ftype, payload = recv_frame(conn)
            if ftype != T_HELLO:
                conn.close()
                return
            hello = jload(payload)
            if hello.get('v') != 1:
                conn.close()
                return
            pub = base64.b64decode(hello['pub'])
            nonce = base64.b64decode(hello['nonce'])
            ts = hello.get('ts', 0)
            if abs(time.time() - ts) > 300:
                self.log.warning('握手时间戳偏差过大: %s', ts)
            msg = b'okrp-hello' + pub + nonce + str(ts).encode()
            if not ed25519_verify(pub, msg, base64.b64decode(hello['sig'])):
                self.log.warning('客户端签名校验失败 %s', addr[0])
                conn.close()
                return
            self.log.info('客户端 %s 设备=%s 指纹=%s', addr[0], hello.get('dev'),
                          fingerprint(pub))
            snonce = os.urandom(16)
            sts = int(time.time())
            sig = ed25519_sign(self.seed, b'okrp-ack' + self.pub + snonce + str(sts).encode())
            ack = {'v': 1, 'pub': base64.b64encode(self.pub).decode(),
                   'nonce': base64.b64encode(snonce).decode(), 'ts': sts,
                   'sig': base64.b64encode(sig).decode(),
                   'dht_small': bool(self.cfg.get('dht_allow_small_traffic'))}
            send_frame(conn, T_HELLO_ACK, jdump(ack))
            self._session(conn, hello.get('dev', ''))
        except Exception as e:
            self.log.warning('连接 %s 出错: %s', addr[0], e)
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def _session(self, conn, dev, send_lock=None):
        target = None
        send_lock = send_lock or threading.Lock()
        dead = threading.Event()

        def heartbeat():
            while not dead.is_set():
                time.sleep(15)
                if dead.is_set():
                    return
                try:
                    with send_lock:
                        send_frame(conn, T_PING, b'')
                except Exception:
                    dead.set()
                    return

        def pump(src):
            try:
                while not dead.is_set():
                    data = src.recv(MAX_CHUNK)
                    if not data:
                        break
                    with send_lock:
                        send_frame(conn, T_DATA, data)
            except Exception:
                pass
            finally:
                dead.set()
                with send_lock:
                    try:
                        send_frame(conn, T_CLOSE, b'')
                    except Exception:
                        pass

        threading.Thread(target=heartbeat, daemon=True).start()
        try:
            while not dead.is_set():
                ftype, payload = recv_frame(conn)
                if ftype is None:
                    break
                if ftype == T_PING:
                    with send_lock:
                        send_frame(conn, T_PONG, b'')
                elif ftype == T_OPEN:
                    req = jload(payload)
                    lport = int(req.get('lport', 0))
                    host = req.get('host') or '127.0.0.1'
                    if not lport:
                        with send_lock:
                            send_frame(conn, T_OPEN_FAIL, jdump({'why': 'no lport'}))
                        continue
                    try:
                        target = socket.create_connection((host, lport), 10)
                        target.settimeout(None)
                    except Exception as e:
                        self.log.warning('连接目标 %s:%d 失败: %s', host, lport, e)
                        with send_lock:
                            send_frame(conn, T_OPEN_FAIL, jdump({'why': str(e)}))
                        continue
                    with send_lock:
                        send_frame(conn, T_OPEN_OK, jdump({'lport': lport}))
                    self.log.info('隧道建立 %s -> %s:%d', dev, host, lport)
                    threading.Thread(target=pump, args=(target,), daemon=True).start()
                elif ftype == T_DATA:
                    if target:
                        try:
                            target.sendall(payload)
                        except Exception:
                            break
                elif ftype == T_CLOSE:
                    break
                elif ftype in (T_HELLO_ACK, T_OPEN_OK, T_OPEN_FAIL):
                    continue
        finally:
            dead.set()
            if target:
                try:
                    target.close()
                except Exception:
                    pass

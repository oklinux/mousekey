#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""okrp HTTP 代理：把浏览器/curl 的代理指到本机端口，请求经隧道由对端发出。

两种请求都处理：

- ``CONNECT host:port HTTP/1.1`` —— 建一条流到 host:port，回 200，
  之后原样双向透传。HTTPS、WebSocket 都走这条。
- ``GET http://host/path HTTP/1.1`` —— 建流到 host:80，把请求行改写成
  相对路径后转发，只把响应回传。

每个客户端连接对应一条多路流，用完即关。目标地址由请求本身决定，所以
能访问对端内网的任意 HTTP 服务，不需要预先在 ``[port]`` 里逐个写死。

默认只绑定 127.0.0.1：这是个能进对端内网的通道，对外开着等于把对端内网
暴露给整个局域网。
"""

import queue
import socket
import threading

MAX_HEAD = 65536
MAX_CHUNK = 65536


class HttpProxy(object):
    def __init__(self, tunnel, port, log, bind='127.0.0.1'):
        self.tunnel = tunnel
        self.port = int(port)
        self.log = log
        self.bind = bind
        self.conns = 0

    # ---- 生命周期
    def start(self):
        threading.Thread(target=self._serve, name='http-proxy', daemon=True).start()
        return self

    def _serve(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((self.bind, self.port))
        except OSError as e:
            self.log.warning('HTTP 代理绑定 %s:%d 失败: %s', self.bind, self.port, e)
            try:
                s.close()
            except OSError:
                pass
            return
        s.listen(64)
        self.log.info('HTTP 代理 监听 %s:%d，配置浏览器代理即可访问对端内网',
                      self.bind, self.port)
        while True:
            try:
                c, addr = s.accept()
            except OSError:
                return
            threading.Thread(target=self._client, args=(c, addr),
                             name='http-proxy-c', daemon=True).start()

    # ---- 单个客户端连接
    def _client(self, c, addr):
        st = None
        try:
            c.settimeout(60)
            head, rest = self._read_head(c)
            if head is None:
                return
            lines = head.split(b'\r\n')
            if not lines or not lines[0]:
                return
            parts = lines[0].split(b' ')
            if len(parts) < 3:
                self._say(c, 400, 'Bad Request')
                return
            method, target = parts[0], parts[1]
            if method.upper() == b'CONNECT':
                st = self._do_connect(c, target)
                if st is None:
                    return
                if rest:
                    st.send_data(rest)
                self._pump(c, st)
            elif target[:7].lower() == b'http://':
                self._do_plain(c, target, lines, rest)
            else:
                self._say(c, 400, 'Bad Request: 只支持 http:// 或 CONNECT')
        except Exception as e:
            self.log.debug('HTTP 代理连接出错: %s', e)
        finally:
            try:
                c.close()
            except Exception:
                pass
            if st is not None:
                try:
                    st.close()
                except Exception:
                    pass

    def _read_head(self, c):
        buf = b''
        while b'\r\n\r\n' not in buf:
            d = c.recv(4096)
            if not d:
                return None, b''
            buf += d
            if len(buf) > MAX_HEAD:
                return None, b''
        head, _, rest = buf.partition(b'\r\n\r\n')
        return head, rest

    def _say(self, c, code, text):
        body = ('%d %s' % (code, text)).encode()
        try:
            c.sendall(b'HTTP/1.1 ' + body +
                      b'\r\nContent-Length: ' + str(len(body)).encode() +
                      b'\r\nConnection: close\r\n\r\n' + body)
        except OSError:
            pass

    # ---- 两个分支
    def _do_connect(self, c, target):
        host, _, port = target.rpartition(b':')
        if not host:
            host, port = target, b'443'
        try:
            port = int(port)
        except ValueError:
            self._say(c, 400, 'Bad Request: 端口不对')
            return None
        host = host.strip(b'[]').decode('utf-8', 'replace')
        try:
            st = self.tunnel.open_stream_any(host, port)
        except Exception as e:
            self.log.warning('代理建流 %s:%d 失败: %s', host, port, e)
            self._say(c, 502, 'Bad Gateway: %s' % e)
            return None
        self.log.info('代理 CONNECT %s:%d -> 流 %d', host, port, st.sid)
        try:
            c.sendall(b'HTTP/1.1 200 Connection Established\r\n\r\n')
        except OSError:
            st.close()
            return None
        return st

    def _do_plain(self, c, target, lines, rest):
        url = target[7:]
        hostpart, _, path = url.partition(b'/')
        host, _, p = hostpart.partition(b':')
        if not host:
            self._say(c, 400, 'Bad Request: 没有主机名')
            return
        try:
            port = int(p) if p else 80
        except ValueError:
            self._say(c, 400, 'Bad Request: 端口不对')
            return
        path = b'/' + path
        host = host.decode('utf-8', 'replace')
        out = [lines[0].replace(target, path, 1)]
        for line in lines[1:]:
            low = line.lower()
            if low.startswith(b'proxy-connection'):
                continue
            if low.startswith(b'connection'):
                continue
            out.append(line)
        out.append(b'Connection: close')
        req = b'\r\n'.join(out) + b'\r\n\r\n' + rest
        try:
            st = self.tunnel.open_stream_any(host, port)
        except Exception as e:
            self.log.warning('代理建流 %s:%d 失败: %s', host, port, e)
            self._say(c, 502, 'Bad Gateway: %s' % e)
            return
        self.log.info('代理 %s %s:%d -> 流 %d', lines[0].split(b' ')[0].decode(),
                      host, port, st.sid)
        try:
            st.send_data(req)
        except Exception:
            st.close()
            return
        self._drain(c, st)

    # ---- 数据泵
    def _pump(self, local, st):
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
            try:
                local.close()
            except Exception:
                pass
            st.close()

        t = threading.Thread(target=down, name='http-proxy-down', daemon=True)
        t.start()
        try:
            while not st.closed:
                d = local.recv(MAX_CHUNK)
                if not d:
                    break
                st.send_data(d)
        except Exception:
            pass
        try:
            st.close()
        except Exception:
            pass
        t.join(timeout=5)

    def _drain(self, local, st):
        """单向：只把响应回给客户端。"""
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
        st.close()

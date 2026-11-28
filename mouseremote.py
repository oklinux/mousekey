#!/usr/bin/env python3
#coding: utf-8
'''
欧侃鼠标远程（手机端）
在装有 mousekey 的机器上运行，监听 3062 端口，手机浏览器打开即可用数字键盘页面远程操作鼠标。
用法：
  sudo python3 ./mouseremote.py            # 监听 0.0.0.0:3062
  python3 ./mouseremote.py 8080            # 自定义端口
复用 mousekey.py 中的后端与业务逻辑，默认走 ctypes 内核后端，不依赖 X。
'''

import os
import sys
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# 从同目录的 mousekey.py 导入后端与控制器
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from mousekey import (CtypesEvdevBackend, PynputBackend, Controller,
                      MOVE_VECTORS, LAPTOP_TOKEN)


PAGE = '''<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">
<title>鼠标远程</title>
<style>
* { margin:0; padding:0; box-sizing:border-box; -webkit-tap-highlight-color:transparent; }
body { background:#0f1115; color:#e6e8eb; font-family:system-ui,sans-serif;
       min-height:100vh; display:flex; flex-direction:column; align-items:center; padding:14px; }
h1 { font-size:16px; font-weight:600; margin:6px 0 14px; color:#9fb4d8; }
.pad { width:100%; max-width:420px; display:grid; grid-template-columns:repeat(3,1fr); gap:10px; }
button { height:64px; border:1px solid #2a3345; border-radius:14px; background:#1b2230;
         color:#e6e8eb; font-size:20px; font-weight:600; touch-action:none; user-select:none; }
button:active, button.hold { background:#2f4a7a; border-color:#5b82c0; }
button.wide { grid-column:span 2; }
button.fn { height:48px; font-size:15px; background:#171d28; color:#9fb4d8; }
.row3 { display:grid; grid-template-columns:repeat(3,1fr); gap:10px; width:100%; max-width:420px; margin-top:10px; }
#status { margin-top:12px; font-size:13px; color:#7d8aa0; min-height:18px; }
</style>
</head>
<body>
<h1>欧侃鼠标远程 · 数字键盘</h1>
<div class="pad">
  <button class="fn" data-k="/" data-repeat="1">/ 轮上</button>
  <button class="fn" data-k="*" data-repeat="1">* 轮下</button>
  <button class="fn" data-k="-" data-repeat="0">- 右键</button>

  <button data-k="7" data-repeat="1">7</button>
  <button data-k="8" data-repeat="1">8</button>
  <button data-k="9" data-repeat="1">9</button>

  <button data-k="4" data-repeat="1">4</button>
  <button data-k="5" data-repeat="0">5<br><small>单击</small></button>
  <button data-k="6" data-repeat="1">6</button>

  <button data-k="1" data-repeat="1">1</button>
  <button data-k="2" data-repeat="1">2</button>
  <button data-k="3" data-repeat="1">3</button>

  <button class="wide" data-k="0" data-repeat="0">0 按住左键</button>
  <button data-k="." data-repeat="0">. 释放</button>

  <button class="fn" data-k="+" data-repeat="0">+ 双击</button>
</div>
<div id="status"></div>
<script>
const statusEl = document.getElementById('status');
let timer = null;
async function send(k) {
  try {
    const r = await fetch('/action?key=' + encodeURIComponent(k), {method:'POST'});
    const d = await r.json();
    statusEl.textContent = d.ok ? ('已发送: ' + k) : ('错误: ' + d.error);
  } catch (e) { statusEl.textContent = '连接失败'; }
}
function start(btn) {
  const k = btn.dataset.k;
  btn.classList.add('hold');
  send(k);
  if (btn.dataset.repeat === '1') {
    clearInterval(timer);
    timer = setInterval(() => send(k), 130);
  }
}
function stop(btn) {
  btn.classList.remove('hold');
  clearInterval(timer); timer = null;
}
document.querySelectorAll('button').forEach(btn => {
  btn.addEventListener('touchstart', e => { e.preventDefault(); start(btn); }, {passive:false});
  btn.addEventListener('touchend', e => { e.preventDefault(); stop(btn); }, {passive:false});
  btn.addEventListener('touchcancel', () => stop(btn));
  btn.addEventListener('mousedown', () => start(btn));
  btn.addEventListener('mouseup', () => stop(btn));
  btn.addEventListener('mouseleave', () => stop(btn));
});
</script>
</body>
</html>'''


class Remote:
  def __init__(self):
    #优先 ctypes 零依赖后端，失败再尝试 pynput
    try:
      device = os.environ.get('MOUSEKEY_DEVICE')
      backend = CtypesEvdevBackend(device, require_keypad=False)
      self.backend_name = 'ctypes'
    except Exception as e:
      print('ctypes 后端不可用（%s），尝试 pynput' % e)
      backend = PynputBackend()
      self.backend_name = 'pynput'
    self.ctl = Controller(backend, 'numpad')
    self.ctl.mode = 1  # 手机端始终处于鼠标模式

  def action(self, key):
    if key not in MOVE_VECTORS and key not in ('5', '-', '+', '/', '*', '0', '.'):
      raise ValueError('不支持的按键: %s' % key)
    self.ctl.handle_key(key)


def make_handler(remote):
  class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
      pass

    def _json(self, obj, code=200):
      body = json.dumps(obj, ensure_ascii=False).encode()
      self.send_response(code)
      self.send_header('Content-Type', 'application/json; charset=utf-8')
      self.send_header('Content-Length', str(len(body)))
      self.end_headers()
      self.wfile.write(body)

    def do_GET(self):
      if self.path.split('?')[0] == '/':
        body = PAGE.encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
      else:
        self._json({'ok': False, 'error': 'not found'}, 404)

    def do_POST(self):
      path = self.path.split('?')[0]
      if path != '/action':
        self._json({'ok': False, 'error': 'not found'}, 404)
        return
      from urllib.parse import urlparse, parse_qs
      qs = parse_qs(urlparse(self.path).query)
      key = (qs.get('key') or [''])[0]
      try:
        remote.action(key)
        self._json({'ok': True, 'key': key})
      except Exception as e:
        self._json({'ok': False, 'error': str(e)}, 400)

  return Handler


def main():
  port = 3062
  if len(sys.argv) > 1 and sys.argv[1].isdigit():
    port = int(sys.argv[1])
  remote = Remote()
  server = ThreadingHTTPServer(('0.0.0.0', port), make_handler(remote))
  print('鼠标远程已启动，后端 %s，监听 0.0.0.0:%d' % (remote.backend_name, port))
  try:
    server.serve_forever()
  except KeyboardInterrupt:
    pass
  finally:
    server.server_close()


if __name__ == '__main__':
  main()

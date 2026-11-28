#!/usr/bin/env python3
#coding: utf-8
sshuoming='''
欧侃鼠标导航 0.3
使用方法：
一，安装
在终端下执行python3 ./mousekey.py setup
不安装，可直接执python3 ./mousekey.py
提示：您在安装或者首次运行本脚本会自动安装pip3、Python-xlib和pynput
二，使用
基本延续了Windows的鼠标键和KDE3、4时代的鼠标导航功能，但把/和*两个键设定为鼠标滚轮，给将来支持安卓应用做准备。除了右侧的数字小键盘区，主键盘区的数字键和相关符号键拥有同等作用。按Num Lock键一到两下进入鼠标控制状态，按任意一个非鼠标控制键即退出鼠标控制状态。注：小键盘在数字输入状态才能控制鼠标。
0 按住左键、. 释放左键，可配合方向键拖拽；先按 Ctrl/Shift/Alt 再点鼠标键为带修饰键的点击；长按方向键会逐步加速。
三，后端
自动按会话环境选择输入后端，也可手动指定：
  python3 ./mousekey.py --backend pynput          # X11，默认
  python3 ./mousekey.py --backend evdev           # X11/Wayland 通用，需 python-evdev 与 input/uinput 权限
  python3 ./mousekey.py --backend ctypes          # 纯标准库直读内核设备，零第三方依赖，老系统防 X 崩溃
  python3 ./mousekey.py --backend ctypes --device /dev/input/event4
  设备路径也可用环境变量 MOUSEKEY_DEVICE 指定。
作者信息：
作者：陈欧侃<sjchenkan@qq.com>
语言：基于Python3加pynput模块开发
授权协议；GPL V2
感谢：SUNBING@红旗
     司延腾@Linux人社区
'''

import os
import sys
import time
import glob
import ctypes
import tempfile

# 内核输入事件常量（linux/input-event-codes.h）
EV_SYN=0x00; EV_KEY=0x01; EV_REL=0x02
SYN_REPORT=0x00
REL_X=0x00; REL_Y=0x01; REL_WHEEL=0x08
BTN_LEFT=0x110; BTN_RIGHT=0x111
KEY_LEFTSHIFT=0x2a; KEY_LEFTCTRL=0x1d; KEY_LEFTALT=0x38; KEY_LEFTMETA=0x7d
KEY_NUMLOCK=0x45
KEY_KP=dict(zip(range(0x52,0x5c), '0123456789'))  # KEY_KP0..9
KEY_KPDOT=0x53; KEY_KPENTER=0x60; KEY_KPMINUS=0x4a
KEY_KPPLUS=0x4e; KEY_KPSLASH=0x62; KEY_KPASTERISK=0x37
# uinput ioctl
UI_SET_EVBIT=0x40045564; UI_SET_KEYBIT=0x40045565; UI_SET_RELBIT=0x40045566
UI_DEV_CREATE=0x5501; UI_DEV_DESTROY=0x5502


class timeval(ctypes.Structure):
  _fields_=[('tv_sec', ctypes.c_long), ('tv_usec', ctypes.c_long)]


class input_event(ctypes.Structure):
  _fields_=[('time', timeval), ('type', ctypes.c_ushort),
            ('code', ctypes.c_ushort), ('value', ctypes.c_int)]


class input_id(ctypes.Structure):
  _fields_=[('bustype', ctypes.c_ushort), ('vendor', ctypes.c_ushort),
            ('product', ctypes.c_ushort), ('version', ctypes.c_ushort)]


class uinput_user_dev(ctypes.Structure):
  _fields_=[('name', ctypes.c_char * 80), ('id', input_id),
            ('ff_effects_max', ctypes.c_uint32),
            ('absmax', ctypes.c_int32 * 64), ('absmin', ctypes.c_int32 * 64),
            ('absfuzz', ctypes.c_int32 * 64), ('absflat', ctypes.c_int32 * 64)]


def _ioctl(fd, request, arg=0):
  rc = ctypes.set_errno(0)
  libc = ctypes.CDLL(None, use_errno=True)
  return libc.ioctl(fd, request, arg)



anzhuang_sh='''#!/bin/bash
mkdir -p /usr/share/ok-mousekey
cp %s /usr/share/ok-mousekey/mousekey.py
echo "#!/bin/bash
python3 /usr/share/ok-mousekey/mousekey.py RUN >/dev/null &
">/usr/bin/mousekey
chmod 755 /usr/bin/mousekey
chmod 755 /usr/share/ok-mousekey/mousekey.py
tee<<desktop>/usr/share/autostart/mousekey.desktop
[Desktop Entry]
Name=mousekey
Exec=mousekey
Icon=
Type=Application
desktop
rm -f $0
''' % sys.argv[0]

# 修饰键统一令牌
MOD_TOKENS={
  'Key.alt':'alt',
  'Key.ctrl':'ctrl',
  'Key.ctrl_l':'ctrl',
  'Key.ctrl_r':'ctrl',
  'Key.shift':'shift',
  'Key.shift_l':'shift',
  'Key.shift_r':'shift',
  'Key.cmd':'cmd',
  'Key.cmd_l':'cmd',
  'Key.cmd_r':'cmd',
}

#方向键基础位移向量
MOVE_VECTORS={
  '7':(-20,-25), '8':(0,-20), '9':(20,-25),
  '4':(-20,0), '6':(30,0),
  '1':(-30,35), '2':(0,15), '3':(30,20),
}


class Backend:
  #后端统一接口：鼠标动作、修饰键动作、事件监听
  def move(self, x, y): raise NotImplementedError
  def click(self, button, count): raise NotImplementedError
  def scroll(self, dy): raise NotImplementedError
  def mouse_press(self, button): raise NotImplementedError
  def mouse_release(self, button): raise NotImplementedError
  def key_press(self, name): raise NotImplementedError
  def key_release(self, name): raise NotImplementedError
  def listen(self, dispatch): raise NotImplementedError


class PynputBackend(Backend):
  #X11 后端：pynput 全局监听 + suppress 吞键
  def __init__(self):
    from pynput.mouse import Controller, Button
    from pynput.keyboard import Controller as KController, Key
    self.mouse = Controller()
    self.kbd = KController()
    self.Key = Key
    self.Button = Button
    self._mod_map = {
      'alt': Key.alt, 'ctrl': Key.ctrl, 'cmd': Key.cmd, 'shift': Key.shift_r,
    }

  def move(self, x, y): self.mouse.move(x, y)
  def click(self, button, count): self.mouse.click(button, count)
  def scroll(self, dy): self.mouse.scroll(0, dy)
  def mouse_press(self, button): self.mouse.press(button)
  def mouse_release(self, button): self.mouse.release(button)
  def key_press(self, name): self.kbd.press(self._mod_map[name])
  def key_release(self, name): self.kbd.release(self._mod_map[name])

  def _token(self, key):
    #字符键返回字符本身，特殊键返回 'Key.xxx' 形式
    if hasattr(key, 'char') and key.char is not None:
      return key.char
    return str(key)

  def listen(self, dispatch):
    from pynput.keyboard import Listener
    def on_press(key): dispatch(self._token(key), True)
    def make_release(mode_value):
      def on_release(key):
        if self._mode == mode_value:
          return False
      return on_release
    #通过闭包共享当前模式，由控制器在切换时更新
    self._mode = 0
    while True:
      self._mode = 0
      with Listener(on_press=on_press, on_release=make_release(1)) as l1:
        l1.join()
      self._mode = 1
      with Listener(on_press=on_press, on_release=make_release(0), suppress=True) as l2:
        l2.join()


class EvdevBackend(Backend):
  #evdev 后端：X11/Wayland 通用，直接读 /dev/input 并用 uinput 注入
  KP_MAP = None

  def __init__(self, device_path=None):
    import evdev
    from evdev import ecodes
    self.evdev = evdev
    self.ecodes = ecodes
    self.device_path = device_path or self._find_device()
    if not self.device_path:
      raise RuntimeError('未找到带数字小键盘的输入设备，请用 --device 或 MOUSEKEY_DEVICE 指定')
    self.dev = evdev.InputDevice(self.device_path)
    self._grabbed = False
    self._mouse = None
    self._kbd = None
    self._init_kp_map()

  def _init_kp_map(self):
    e = self.ecodes
    self.KP_MAP = {
      e.KEY_KP0:'0', e.KEY_KP1:'1', e.KEY_KP2:'2', e.KEY_KP3:'3',
      e.KEY_KP4:'4', e.KEY_KP5:'5', e.KEY_KP6:'6', e.KEY_KP7:'7',
      e.KEY_KP8:'8', e.KEY_KP9:'9', e.KEY_KPDOT:'.', e.KEY_KPENTER:'enter',
      e.KEY_KPMINUS:'-', e.KEY_KPPLUS:'+', e.KEY_KPSLASH:'/',
      e.KEY_KPASTERISK:'*', e.KEY_NUMLOCK:'Key.num_lock',
    }
    self.MOD_EV = {
      'alt': e.KEY_LEFTALT, 'ctrl': e.KEY_LEFTCTRL,
      'shift': e.KEY_LEFTSHIFT, 'cmd': e.KEY_LEFTMETA,
    }

  @classmethod
  def _find_device(cls):
    import glob
    candidates = []
    by_id = glob.glob('/dev/input/by-id/*')
    for link in by_id:
      real = os.path.realpath(link)
      try:
        d = cls._probe(real)
        if d: candidates.append(real)
      except Exception:
        pass
    if not candidates:
      for path in glob.glob('/dev/input/event*'):
        try:
          if cls._probe(path): candidates.append(path)
        except Exception:
          pass
    return candidates[0] if candidates else None

  @staticmethod
  def _probe(path):
    import evdev
    d = evdev.InputDevice(path)
    caps = d.capabilities().get(evdev.ecodes.EV_KEY, [])
    ok = evdev.ecodes.KEY_KP0 in caps and evdev.ecodes.KEY_KP9 in caps
    d.close()
    return ok

  def _open_uinput(self):
    evdev = self.evdev
    e = self.ecodes
    if self._mouse is None:
      self._mouse = evdev.UInput({
        e.EV_KEY: [e.BTN_LEFT, e.BTN_RIGHT],
        e.EV_REL: [e.REL_X, e.REL_Y, e.REL_WHEEL],
      }, name='mousekey-mouse')
    if self._kbd is None:
      self._kbd = evdev.UInput({
        e.EV_KEY: list(self.MOD_EV.values()),
      }, name='mousekey-kbd')

  def set_grab(self, grab):
    #鼠标模式下独占设备吞键，普通模式释放
    if grab == self._grabbed:
      return
    if grab:
      self.dev.grab()
    else:
      self.dev.ungrab()
    self._grabbed = grab

  def move(self, x, y):
    self._open_uinput()
    self._mouse.write(self.ecodes.EV_REL, self.ecodes.REL_X, int(x))
    self._mouse.write(self.ecodes.EV_REL, self.ecodes.REL_Y, int(y))
    self._mouse.syn()

  def click(self, button, count):
    e = self.ecodes
    btn = e.BTN_LEFT if button == 'left' else e.BTN_RIGHT
    for _ in range(count):
      self.mouse_press(button)
      self.mouse_release(button)

  def scroll(self, dy):
    self._open_uinput()
    self._mouse.write(self.ecodes.EV_REL, self.ecodes.REL_WHEEL, 1 if dy > 0 else -1)
    self._mouse.syn()

  def mouse_press(self, button):
    self._open_uinput()
    e = self.ecodes
    btn = e.BTN_LEFT if button == 'left' else e.BTN_RIGHT
    self._mouse.write(e.EV_KEY, btn, 1)
    self._mouse.syn()

  def mouse_release(self, button):
    self._open_uinput()
    e = self.ecodes
    btn = e.BTN_LEFT if button == 'left' else e.BTN_RIGHT
    self._mouse.write(e.EV_KEY, btn, 0)
    self._mouse.syn()

  def key_press(self, name):
    self._open_uinput()
    self._kbd.write(self.ecodes.EV_KEY, self.MOD_EV[name], 1)
    self._kbd.syn()

  def key_release(self, name):
    self._open_uinput()
    self._kbd.write(self.ecodes.EV_KEY, self.MOD_EV[name], 0)
    self._kbd.syn()

  def listen(self, dispatch):
    e = self.ecodes
    for event in self.dev.read_loop():
      if event.type != e.EV_KEY:
        continue
      token = self.KP_MAP.get(event.code)
      if token is None:
        #非小键盘按键也上报，业务层据此退出鼠标模式；普通键用 KEY 名令牌
        names = self.evdev.events.keys.get(event.code, '')
        token = str(names).replace('KEY_', 'Key.').lower() if names else 'Key.unknown'
      if event.value in (1, 0):
        dispatch(token, event.value == 1)


class CtypesEvdevBackend(Backend):
  #纯 ctypes 后端：只依赖标准库，直接读写 /dev/input 与 /dev/uinput，不碰 X
  KP_TOKEN = None

  def __init__(self, device_path=None):
    self.EVENT_SIZE = ctypes.sizeof(input_event)
    self.device_path = device_path or self._find_device()
    if not self.device_path:
      raise RuntimeError('未找到带数字小键盘的输入设备，请用 --device 或 MOUSEKEY_DEVICE 指定')
    self.fd = os.open(self.device_path, os.O_RDONLY | os.O_NONBLOCK)
    self._grabbed = False
    self._mouse_fd = None
    self._kbd_fd = None
    self._init_kp_map()

  def _init_kp_map(self):
    self.KP_TOKEN = {code: ch for code, ch in KEY_KP.items()}
    self.KP_TOKEN.update({
      KEY_KPDOT:'.', KEY_KPENTER:'enter', KEY_KPMINUS:'-',
      KEY_KPPLUS:'+', KEY_KPSLASH:'/', KEY_KPASTERISK:'*',
      KEY_NUMLOCK:'Key.num_lock',
    })
    self.MOD_CODE = {
      'alt': KEY_LEFTALT, 'ctrl': KEY_LEFTCTRL,
      'shift': KEY_LEFTSHIFT, 'cmd': KEY_LEFTMETA,
    }

  @staticmethod
  def _ioc(direction, dev_type, nr, size):
    return (direction << 30) | (size << 16) | (dev_type << 8) | nr

  @classmethod
  def _has_keypad(cls, path):
    EVIOCGRAB_DUMMY = None
    try:
      fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except OSError:
      return False
    try:
      # EVIOCGBIT(EV_KEY, 256 字节的位图)
      req = cls._ioc(2, ord('E'), 0x20 + EV_KEY, 256)
      buf = (ctypes.c_ubyte * 256)()
      libc = ctypes.CDLL(None, use_errno=True)
      if libc.ioctl(fd, req, buf) < 0:
        return False
      return bool(buf[0x52 >> 3] & (1 << (0x52 & 7))) and \
             bool(buf[0x5b >> 3] & (1 << (0x5b & 7)))
    finally:
      os.close(fd)

  @classmethod
  def _find_device(cls):
    for path in sorted(glob.glob('/dev/input/by-id/*')):
      real = os.path.realpath(path)
      if cls._has_keypad(real):
        return real
    for path in sorted(glob.glob('/dev/input/event*')):
      if cls._has_keypad(path):
        return path
    return None

  def set_grab(self, grab):
    if grab == self._grabbed:
      return
    EVIOCGRAB = self._ioc(1, ord('E'), 0x90, 4)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.ioctl(self.fd, EVIOCGRAB, ctypes.c_int(1 if grab else 0)) != 0:
      err = ctypes.get_errno()
      raise OSError(err, 'EVIOCGRAB 失败: %s' % os.strerror(err))
    self._grabbed = grab

  def _create_uinput(self, name, key_bits, rel_bits):
    fd = os.open('/dev/uinput', os.O_WRONLY | os.O_NONBLOCK)
    libc = ctypes.CDLL(None, use_errno=True)
    for bit in [EV_KEY, EV_REL]:
      if libc.ioctl(fd, UI_SET_EVBIT, bit) != 0:
        raise OSError(ctypes.get_errno(), 'UI_SET_EVBIT 失败')
    for bit in key_bits:
      if libc.ioctl(fd, UI_SET_KEYBIT, bit) != 0:
        raise OSError(ctypes.get_errno(), 'UI_SET_KEYBIT 失败')
    for bit in rel_bits:
      if libc.ioctl(fd, UI_SET_RELBIT, bit) != 0:
        raise OSError(ctypes.get_errno(), 'UI_SET_RELBIT 失败')
    setup = uinput_user_dev()
    setup.name = name.encode()
    setup.id = input_id(0x03, 0x1234, 0x5678, 1)
    os.write(fd, setup)
    if libc.ioctl(fd, UI_DEV_CREATE) != 0:
      raise OSError(ctypes.get_errno(), 'UI_DEV_CREATE 失败')
    time.sleep(0.1)
    return fd

  def _open_devices(self):
    if self._mouse_fd is None:
      self._mouse_fd = self._create_uinput(
        'mousekey-mouse', [BTN_LEFT, BTN_RIGHT], [REL_X, REL_Y, REL_WHEEL])
    if self._kbd_fd is None:
      self._kbd_fd = self._create_uinput(
        'mousekey-kbd', list(self.MOD_CODE.values()), [])

  def _emit(self, fd, ev_type, code, value):
    ev = input_event()
    ev.type = ev_type; ev.code = code; ev.value = value
    os.write(fd, ev)
    syn = input_event()
    syn.type = EV_SYN; syn.code = SYN_REPORT
    os.write(fd, syn)

  def move(self, x, y):
    self._open_devices()
    self._emit_rel(self._mouse_fd, REL_X, int(x))
    self._emit_rel(self._mouse_fd, REL_Y, int(y))

  def _emit_rel(self, fd, code, value):
    ev = input_event(); ev.type = EV_REL; ev.code = code; ev.value = value
    os.write(fd, ev)
    syn = input_event(); syn.type = EV_SYN; syn.code = SYN_REPORT
    os.write(fd, syn)

  def click(self, button, count):
    self._open_devices()
    code = BTN_LEFT if button == 'left' else BTN_RIGHT
    for _ in range(count):
      self._emit(self._mouse_fd, EV_KEY, code, 1)
      self._emit(self._mouse_fd, EV_KEY, code, 0)

  def scroll(self, dy):
    self._open_devices()
    self._emit_rel(self._mouse_fd, REL_WHEEL, 1 if dy > 0 else -1)

  def mouse_press(self, button):
    self._open_devices()
    code = BTN_LEFT if button == 'left' else BTN_RIGHT
    self._emit(self._mouse_fd, EV_KEY, code, 1)

  def mouse_release(self, button):
    self._open_devices()
    code = BTN_LEFT if button == 'left' else BTN_RIGHT
    self._emit(self._mouse_fd, EV_KEY, code, 0)

  def key_press(self, name):
    self._open_devices()
    self._emit(self._kbd_fd, EV_KEY, self.MOD_CODE[name], 1)

  def key_release(self, name):
    self._open_devices()
    self._emit(self._kbd_fd, EV_KEY, self.MOD_CODE[name], 0)

  def listen(self, dispatch):
    #阻塞读取，每次按 input_event 大小取一条
    os.set_blocking(self.fd, True)
    while True:
      data = b''
      while len(data) < self.EVENT_SIZE:
        chunk = os.read(self.fd, self.EVENT_SIZE - len(data))
        if not chunk:
          break
        data += chunk
      if len(data) < self.EVENT_SIZE:
        continue
      ev = input_event.from_buffer_copy(data)
      if ev.type != EV_KEY:
        continue
      token = self.KP_TOKEN.get(ev.code)
      if token is None:
        token = 'Key.code%d' % ev.code
      if ev.value in (1, 0):
        dispatch(token, ev.value == 1)


class Controller:
  #业务控制器：模式、修饰键、加速，全部只依赖后端接口
  def __init__(self, backend):
    self.backend = backend
    self.mode = 0                 # 0 关闭 / 1 鼠标模式
    self.held_modifiers = []
    self.last_move_key = ''
    self.last_move_ts = 0.0
    self.move_step = 0

  def release_modifiers(self):
    for name in self.held_modifiers:
      self.backend.key_release(name)
    self.held_modifiers = []

  def handle_special(self, token):
    if token in MOD_TOKENS:
      name = MOD_TOKENS[token]
      if self.mode == 1 and name not in self.held_modifiers:
        self.backend.key_press(name)
        self.held_modifiers.append(name)
    if token == 'Key.num_lock':
      if self.mode == 1:
        self.mode = 0
        self.release_modifiers()
      else:
        self.mode = 1
      self._apply_grab()

  def _apply_grab(self):
    if isinstance(self.backend, (EvdevBackend, CtypesEvdevBackend)):
      self.backend.set_grab(self.mode == 1)
    if isinstance(self.backend, PynputBackend):
      self.backend._mode = self.mode

  def accelerated_move(self, key):
    now = time.time()
    if key != self.last_move_key or now - self.last_move_ts > 0.4:
      self.move_step = 1.0
    else:
      self.move_step = min(self.move_step * 1.25, 4.0)
    self.last_move_key = key
    self.last_move_ts = now
    vx, vy = MOVE_VECTORS[key]
    self.backend.move(int(vx * self.move_step), int(vy * self.move_step))

  def modified_click(self, button, count):
    self.backend.click(button, count)
    self.release_modifiers()

  def handle_key(self, token):
    b = self.backend
    if self.mode != 1:
      return
    if token in MOVE_VECTORS:
      self.accelerated_move(token)
    elif token == '5':
      self.modified_click('left', 1)
    elif token == '-':
      self.modified_click('right', 1)
    elif token == '+':
      self.modified_click('left', 2)
    elif token == '/':
      b.scroll(20)
    elif token == '*':
      b.scroll(-30)
    elif token == '0':
      b.mouse_press('left')
    elif token == '.':
      b.mouse_release('left')
      self.release_modifiers()
    else:
      self.mode = 0
      self.release_modifiers()
      self._apply_grab()

  def dispatch(self, token, pressed):
    if not pressed:
      return
    if token in MOD_TOKENS or token == 'Key.num_lock':
      self.handle_special(token)
    else:
      self.handle_key(token)


#为检查依赖做准备。。。
def zhixingJB(JMJB):
  fd, JBWenjian = tempfile.mkstemp(suffix='.py', prefix='mousekey-check-', dir='/dev/shm')
  with os.fdopen(fd, 'w') as f:
    f.write(JMJB)
  zhixingJG = os.system('python3 %s' % JBWenjian)
  os.unlink(JBWenjian)
  return zhixingJG


def anzhuang():
  for cs in sys.argv:
    if cs == 'setup':
      az = open('setup.sh', 'w')
      az.write(anzhuang_sh)
      az.close()
      os.system('sudo bash ./setup.sh')


def jianchaYL():
  test = '''from pynput.mouse import *
import os,sys
'''
  anzhuang()
  if zhixingJB(test) != 0:
    if os.path.isfile('/usr/bin/apt'):
      os.system('sudo apt update')
    elif os.path.isfile('/usr/bin/apt-get'):
      os.system('sudo apt-get update')
    if not os.path.isfile('/usr/bin/pip3'):
      if os.path.isfile('/usr/bin/dnf'):
        os.system('sudo dnf install -y python3-pip python3-xlib')
      elif os.path.isfile('/usr/bin/yum'):
        os.system('sudo yum install -y python3-pip python3-xlib')
      elif os.path.isfile('/usr/bin/apt-get'):
        os.system('sudo apt-get install -y python3-pip python3-xlib')
    os.system('sudo pip3 install pynput')


def have_module(name):
  try:
    __import__(name)
    return True
  except Exception:
    return False


def choose_backend(argv):
  backend_name = None
  device_path = os.environ.get('MOUSEKEY_DEVICE')
  if '--backend' in argv:
    i = argv.index('--backend')
    backend_name = argv[i + 1]
  if '--device' in argv:
    i = argv.index('--device')
    device_path = argv[i + 1]

  if backend_name is None:
    if os.environ.get('XDG_SESSION_TYPE') == 'wayland' and have_module('evdev'):
      backend_name = 'evdev'
    elif have_module('pynput'):
      backend_name = 'pynput'
    elif have_module('evdev'):
      backend_name = 'evdev'
    else:
      backend_name = 'ctypes'  #零依赖兜底，只需要内核设备权限

  if backend_name == 'pynput':
    return PynputBackend()
  if backend_name == 'evdev':
    if have_module('evdev'):
      return EvdevBackend(device_path)
    return CtypesEvdevBackend(device_path)
  if backend_name == 'ctypes':
    return CtypesEvdevBackend(device_path)
  raise RuntimeError('未知后端：%s（可选 pynput / evdev / ctypes）' % backend_name)


#启动
if __name__ == '__main__':
  jianchaYL()
  backend = choose_backend(sys.argv)
  ctl = Controller(backend)
  backend.listen(ctl.dispatch)

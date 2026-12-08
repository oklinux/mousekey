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
四，键盘布局
自动识别：有数字小键盘的台式机走 numpad 布局；笔记本无小键盘时自动走 laptop 布局，也可手动指定：
  python3 ./mousekey.py --layout laptop
  python3 ./mousekey.py --layout numpad
笔记本布局键位（主键区）：
  7 8 9 为左上/上/右上，u o 为左/右，j k l 为左下/下/右下，
  i 左键单击，h 右键单击，= 左键双击，
  y 滚轮向上，n 滚轮向下，m 按住左键，, 释放左键（拖拽）；
  开关除 NumLock 外，ScrollLock 也可切换（方便笔记本 Fn 组合）。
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
KEY_NUMLOCK=0x45; KEY_SCROLLLOCK=0x46
KEY_KP=dict(zip(range(0x52,0x5c), '0123456789'))  # KEY_KP0..9
KEY_KPDOT=0x53; KEY_KPENTER=0x60; KEY_KPMINUS=0x4a
KEY_KPPLUS=0x4e; KEY_KPSLASH=0x62; KEY_KPASTERISK=0x37
# ioctl 编码：MIPS 方向位与通用架构不同，运行时按架构计算，避免写死 x86 常量
import platform as _platform
if _platform.machine().startswith('mips'):
  _IOC_NONE, _IOC_READ, _IOC_WRITE = 1, 2, 4
  _IOC_DIRSHIFT = 29
  _IOC_DIRMASK = 7
else:
  _IOC_NONE, _IOC_READ, _IOC_WRITE = 0, 2, 1
  _IOC_DIRSHIFT = 30
  _IOC_DIRMASK = 3

def _ioc_encode(direction, dev_type, nr, size):
  return ((direction & _IOC_DIRMASK) << _IOC_DIRSHIFT) | \
         ((size & 0x1fff) << 16) | ((dev_type & 0xff) << 8) | (nr & 0xff)

def _IOW(dev_type, nr, size):
  return _ioc_encode(_IOC_WRITE, dev_type, nr, size)

def _IOR(dev_type, nr, size):
  return _ioc_encode(_IOC_READ, dev_type, nr, size)

def _IO(dev_type, nr):
  return _ioc_encode(_IOC_NONE, dev_type, nr, 0)

# uinput ioctl（'U'=0x55，参数 int=4 字节）
UI_SET_EVBIT = _IOW(0x55, 100, 4)
UI_SET_KEYBIT = _IOW(0x55, 101, 4)
UI_SET_RELBIT = _IOW(0x55, 102, 4)
UI_DEV_CREATE = _IO(0x55, 1)
UI_DEV_DESTROY = _IO(0x55, 2)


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

#笔记本无小键盘：主键区字母键映射到逻辑鼠标键，值为对应的小键盘逻辑令牌
LAPTOP_TOKEN={
  '7':'7', '8':'8', '9':'9',
  'u':'4', 'o':'6',
  'j':'1', 'k':'2', 'l':'3',
  'i':'5',          #左键单击
  'h':'-',          #右键单击
  '=':'+',          #左键双击
  'y':'/',          #滚轮向上
  'n':'*',          #滚轮向下
  'm':'0',          #按住左键（拖拽开始）
  ',':'.',          #释放左键（拖拽结束）
}
#笔记本上 NumLock 可能要 Fn 组合，额外允许 ScrollLock 当开关
LAPTOP_TOGGLE='Key.scroll_lock'


class Backend:
  #后端统一接口：鼠标动作、修饰键动作、事件监听
  def move(self, x, y): raise NotImplementedError
  def click(self, button, count): raise NotImplementedError
  def scroll(self, dy): raise NotImplementedError
  def mouse_press(self, button): raise NotImplementedError
  def mouse_release(self, button): raise NotImplementedError
  def key_press(self, name): raise NotImplementedError
  def key_release(self, name): raise NotImplementedError
  def type_char(self, token): raise NotImplementedError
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

  def type_char(self, token):
    #pynput 直接按字符注入，特殊键名映射到 Key；修饰键锁定支持组合
    if not hasattr(self, '_latch'):
      self._latch = []
    special = {'enter': self.Key.enter, 'backspace': self.Key.backspace,
               'space': self.Key.space, 'tab': self.Key.tab,
               'esc': self.Key.esc, 'del': self.Key.delete,
               'ins': getattr(self.Key, 'insert', None),
               'menu': getattr(self.Key, 'menu', None),
               'home': self.Key.home, 'end': self.Key.end,
               'pgup': self.Key.page_up, 'pgdn': self.Key.page_down,
               'up': self.Key.up, 'down': self.Key.down,
               'left': self.Key.left, 'right': self.Key.right}
    special = {k: v for k, v in special.items() if v is not None}
    special.update({'f%d' % i: getattr(self.Key, 'f%d' % i) for i in range(1, 13)})
    mod_keys = {'ctrl': self.Key.ctrl, 'shift': self.Key.shift,
                'alt': self.Key.alt, 'meta': self.Key.cmd}
    if token in mod_keys:
      key_obj = mod_keys[token]
      if key_obj in self._latch:
        self._latch.remove(key_obj)
      else:
        self._latch.append(key_obj)
      return
    target = special.get(token, token)
    for m in self._latch:
      self.kbd.press(m)
    self.kbd.press(target); self.kbd.release(target)
    for m in reversed(self._latch):
      self.kbd.release(m)
    self._latch = []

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

  def __init__(self, device_path=None, require_keypad=True):
    import evdev
    from evdev import ecodes
    self.evdev = evdev
    self.ecodes = ecodes
    self.require_keypad = require_keypad
    self.device_path = device_path or self._find_device(require_keypad)
    if not self.device_path:
      raise RuntimeError('未找到可用的键盘设备，请用 --device 或 MOUSEKEY_DEVICE 指定')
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
  def _find_device(cls, require_keypad=True):
    import glob
    candidates = []
    paths = [os.path.realpath(p) for p in glob.glob('/dev/input/by-id/*')]
    paths += glob.glob('/dev/input/event*')
    seen = set(); uniq = []
    for p in paths:
      if p not in seen:
        seen.add(p); uniq.append(p)
    if require_keypad:
      for p in uniq:
        try:
          if cls._probe(p): candidates.append(p)
        except Exception:
          pass
      return candidates[0] if candidates else None
    #笔记本：先找带小键盘的，再找普通键盘
    for p in uniq:
      try:
        if cls._probe(p): return p
      except Exception:
        pass
    for p in uniq:
      try:
        if cls._probe_keyboard(p): return p
      except Exception:
        pass
    return None

  @staticmethod
  def _probe_keyboard(path):
    import evdev
    d = evdev.InputDevice(path)
    caps = d.capabilities().get(evdev.ecodes.EV_KEY, [])
    ok = evdev.ecodes.KEY_Q in caps and evdev.ecodes.KEY_A in caps \
       and evdev.ecodes.KEY_SPACE in caps
    d.close()
    return ok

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

  def type_char(self, token):
    #python-evdev 后端：直接写对应 KEY 码，上档字符与大写自动配 shift
    from evdev import UInput
    e = self.ecodes
    if not hasattr(self, '_typeboard'):
      caps = {e.EV_KEY: list(range(1, 143))}
      self._typeboard = UInput(caps, name='mousekey-typeboard')
      self._latch = []
    ui = self._typeboard
    special = {'enter': e.KEY_ENTER, 'backspace': e.KEY_BACKSPACE, 'tab': e.KEY_TAB,
               'space': e.KEY_SPACE, 'esc': e.KEY_ESC, 'del': e.KEY_DELETE,
               'home': e.KEY_HOME, 'end': e.KEY_END, 'pgup': e.KEY_PAGEUP,
               'pgdn': e.KEY_PAGEDOWN, 'up': e.KEY_UP, 'down': e.KEY_DOWN,
               'left': e.KEY_LEFT, 'right': e.KEY_RIGHT}
    mod_keys = {'ctrl': e.KEY_LEFTCTRL, 'shift': e.KEY_LEFTSHIFT,
                'alt': e.KEY_LEFTALT, 'meta': e.KEY_LEFTMETA}
    if token in mod_keys:
      code = mod_keys[token]
      if code in self._latch:
        self._latch.remove(code)
      else:
        self._latch.append(code)
      return
    if token in special:
      code = special[token]
    elif len(token) == 1:
      name = 'KEY_' + token.upper()
      code = getattr(e, name, None)
      if code is None:
        raise ValueError('不支持的字符: %s' % token)
    else:
      raise ValueError('不支持的令牌: %s' % token)
    need_shift = token.isupper() or token in '!@#$%^&*()_+{}|:"~<>?'
    for m in self._latch:
      ui.write(e.EV_KEY, m, 1)
    if need_shift:
      ui.write(e.EV_KEY, e.KEY_LEFTSHIFT, 1)
    ui.write(e.EV_KEY, code, 1)
    ui.write(e.EV_KEY, code, 0)
    if need_shift:
      ui.write(e.EV_KEY, e.KEY_LEFTSHIFT, 0)
    for m in reversed(self._latch):
      ui.write(e.EV_KEY, m, 0)
    self._latch = []
    ui.syn()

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

  def __init__(self, device_path=None, require_keypad=True):
    self.EVENT_SIZE = ctypes.sizeof(input_event)
    self.require_keypad = require_keypad
    self.device_path = device_path or self._find_device(require_keypad)
    if not self.device_path:
      if require_keypad:
        raise RuntimeError('未找到可用的键盘设备，请用 --device 或 MOUSEKEY_DEVICE 指定')
      #纯远程注入模式：没有源键盘也允许，只写 uinput，不做监听
      self.fd = None
    else:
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
    #主键区可打印键：扫描码 -> 字符，供笔记本布局使用
    self.PRINTABLE = {}
    rows = [
      (16, 'qwertyuiop'), (30, 'asdfghjkl'), (44, 'zxcvbnm'),
    ]
    for start, chars in rows:
      for i, ch in enumerate(chars):
        self.PRINTABLE[start + i] = ch
    self.PRINTABLE.update({
      2:'1', 3:'2', 4:'3', 5:'4', 6:'5', 7:'6', 8:'7', 9:'8', 10:'9', 11:'0',
      12:'-', 13:'=', 51:',', 52:'.', 53:'/',
    })
    self.MOD_CODE = {
      'alt': KEY_LEFTALT, 'ctrl': KEY_LEFTCTRL,
      'shift': KEY_LEFTSHIFT, 'cmd': KEY_LEFTMETA,
    }

  @staticmethod
  def _ioc(direction, dev_type, nr, size):
    #调用方按通用方向值传入（读=2、写=1），这里换算成当前架构真实编码
    mapped = _IOC_READ if direction == 2 else _IOC_WRITE
    return _ioc_encode(mapped, dev_type, nr, size)

  @classmethod
  def _read_key_bits(cls, path):
    #返回设备 EV_KEY 位图，打不开或不支持返回 None
    try:
      fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except OSError:
      return None
    try:
      req = cls._ioc(2, ord('E'), 0x20 + EV_KEY, 256)
      buf = (ctypes.c_ubyte * 256)()
      libc = ctypes.CDLL(None, use_errno=True)
      if libc.ioctl(fd, req, buf) < 0:
        return None
      return bytearray(buf)
    finally:
      os.close(fd)

  @staticmethod
  def _bit(buf, code):
    return bool(buf[code >> 3] & (1 << (code & 7)))

  @classmethod
  def _has_keypad(cls, path):
    buf = cls._read_key_bits(path)
    if buf is None:
      return False
    return cls._bit(buf, 0x52) and cls._bit(buf, 0x5b)

  @classmethod
  def _is_keyboard(cls, path):
    #普通键盘：同时具备 Q(16)、A(30)、空格(57)
    buf = cls._read_key_bits(path)
    if buf is None:
      return False
    return cls._bit(buf, 16) and cls._bit(buf, 30) and cls._bit(buf, 57)

  @classmethod
  def _find_device(cls, require_keypad=True):
    paths = [os.path.realpath(p) for p in sorted(glob.glob('/dev/input/by-id/*'))]
    paths += sorted(glob.glob('/dev/input/event*'))
    seen = set(); uniq = []
    for p in paths:
      if p not in seen:
        seen.add(p); uniq.append(p)
    if require_keypad:
      for p in uniq:
        if cls._has_keypad(p):
          return p
      return None
    #笔记本：优先小键盘，其次普通键盘
    for p in uniq:
      if cls._has_keypad(p):
        return p
    for p in uniq:
      if cls._is_keyboard(p):
        return p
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
    #只声明实际需要的事件类型，老内核（如 4.19）对无 REL 位却声明 EV_REL 会 EINVAL
    ev_bits = [EV_KEY]
    if rel_bits:
      ev_bits.append(EV_REL)
    for bit in ev_bits:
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

  # ===== 远程键盘：完整字符输入用的独立 uinput 设备 =====
  CHAR_SCAN = None
  SHIFTED_SCAN = None
  SPECIAL_SCAN = None

  def _build_scan_maps(self):
    #字符 -> 基础扫描码（US 布局，linux/input-event-codes.h）
    rows = [
      (2, '1234567890'), (12, '-='), (16, 'qwertyuiop'), (26, '[]'),
      (30, 'asdfghjkl'), (39, ";'"), (41, '`'), (43, '\\'),
      (44, 'zxcvbnm'), (51, ',./'),
    ]
    self.CHAR_SCAN = {}
    for start, chars in rows:
      for i, ch in enumerate(chars):
        self.CHAR_SCAN[ch] = start + i
    self.CHAR_SCAN[' '] = 57
    #上档字符 -> 基础键扫描码（配合 shift 注入）
    shifted = '!@#$%^&*()_+{}|:"~<>?'
    bases = '1234567890-=[]\\;\'`,./'
    assert len(shifted) == len(bases), (len(shifted), len(bases))
    self.SHIFTED_SCAN = dict(zip(shifted, [self.CHAR_SCAN[b] for b in bases]))
    self.SPECIAL_SCAN = {'enter': 28, 'backspace': 14, 'tab': 15, 'space': 57}
    #控制键与方向键（linux/input-event-codes.h）
    self.CONTROL_SCAN = {
      'esc': 1, 'del': 113, 'ins': 110, 'sleep': 142, 'menu': 139,
      'home': 102, 'pgup': 104, 'pgdn': 109, 'end': 107,
      'up': 103, 'left': 105, 'right': 106, 'down': 108,
    }
    #F1-F12 扫描码 59..70
    self.CONTROL_SCAN.update({'f%d' % i: 58 + i for i in range(1, 13)})
    self.MOD_SCAN = {'ctrl': 29, 'shift': 42, 'alt': 56, 'meta': 125}

  def _open_type_device(self):
    if getattr(self, '_type_fd', None) is not None:
      return
    self._build_scan_maps()
    self._latch = []  #待组合的修饰键扫描码
    bits = sorted(set(self.CHAR_SCAN.values()) |
                  set(self.SPECIAL_SCAN.values()) |
                  set(self.CONTROL_SCAN.values()) |
                  set(self.MOD_SCAN.values()) |
                  {42, 54})  # 左右 shift
    self._type_fd = self._create_uinput('mousekey-typeboard', bits, [])

  def _raw_key(self, code, down):
    self._emit(self._type_fd, EV_KEY, code, 1 if down else 0)

  def _with_mods(self, emit_key):
    #先按下已锁定的修饰键，发完主键再统一释放
    for code in self._latch:
      self._raw_key(code, True)
    emit_key()
    for code in reversed(self._latch):
      self._raw_key(code, False)
    self._latch = []

  def type_char(self, token):
    self._open_type_device()
    #修饰键：点一下锁定，再点取消，配合下一个按键自动释放
    if token in self.MOD_SCAN:
      code = self.MOD_SCAN[token]
      if code in self._latch:
        self._latch.remove(code)
      else:
        self._latch.append(code)
      return list(self.MOD_SCAN.keys())[list(self.MOD_SCAN.values()).index(code)]
    if token in self.CONTROL_SCAN:
      code = self.CONTROL_SCAN[token]
      self._with_mods(lambda: (self._raw_key(code, True), self._raw_key(code, False)))
      return
    if token in self.SPECIAL_SCAN:
      code = self.SPECIAL_SCAN[token]
      self._with_mods(lambda: (self._raw_key(code, True), self._raw_key(code, False)))
      return
    if token in self.SHIFTED_SCAN:
      code = self.SHIFTED_SCAN[token]
      def emit_shift():
        self._raw_key(42, True)
        self._raw_key(code, True)
        self._raw_key(code, False)
        self._raw_key(42, False)
      self._with_mods(emit_shift)
      return
    upper = False
    if token not in self.CHAR_SCAN:
      if len(token) == 1 and token.isalpha() and token.lower() in self.CHAR_SCAN:
        upper = True
        token = token.lower()
      else:
        raise ValueError('不支持的字符: %s' % token)
    code = self.CHAR_SCAN[token]
    if upper:
      def emit_upper():
        self._raw_key(42, True)
        self._raw_key(code, True)
        self._raw_key(code, False)
        self._raw_key(42, False)
      self._with_mods(emit_upper)
    else:
      self._with_mods(lambda: (self._raw_key(code, True), self._raw_key(code, False)))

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
        token = self.PRINTABLE.get(ev.code)
      if token is None:
        if ev.code == KEY_SCROLLLOCK:
          token = 'Key.scroll_lock'
        else:
          token = 'Key.code%d' % ev.code
      if ev.value in (1, 0):
        dispatch(token, ev.value == 1)


class Controller:
  #业务控制器：模式、修饰键、加速，全部只依赖后端接口
  def __init__(self, backend, layout='numpad'):
    self.backend = backend
    self.layout = layout          # numpad / laptop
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
    if token == 'Key.num_lock' or (self.layout == 'laptop' and token == LAPTOP_TOGGLE):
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
    #笔记本布局先把物理键翻译成逻辑令牌
    if self.layout == 'laptop' and token in LAPTOP_TOKEN:
      token = LAPTOP_TOKEN[token]
    if token in MOD_TOKENS or token == 'Key.num_lock' or \
       (self.layout == 'laptop' and token == LAPTOP_TOGGLE):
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


def jianchaYL():
  test = '''from pynput.mouse import *
import os,sys
'''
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
  layout = None
  device_path = os.environ.get('MOUSEKEY_DEVICE')
  if not layout:
    layout = os.environ.get('MOUSEKEY_LAYOUT')
  if '--backend' in argv:
    i = argv.index('--backend')
    backend_name = argv[i + 1]
  if '--device' in argv:
    i = argv.index('--device')
    device_path = argv[i + 1]
  if '--layout' in argv:
    i = argv.index('--layout')
    layout = argv[i + 1]

  #自动判断：先看系统里有没有带小键盘的设备，没有就按笔记本布局
  if layout is None:
    if device_path:
      layout = 'numpad'
    elif CtypesEvdevBackend._find_device(True) is not None:
      layout = 'numpad'
    else:
      layout = 'laptop'
  require_keypad = (layout == 'numpad')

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
    return PynputBackend(), layout
  if backend_name == 'evdev':
    if have_module('evdev'):
      return EvdevBackend(device_path, require_keypad), layout
    return CtypesEvdevBackend(device_path, require_keypad), layout
  if backend_name == 'ctypes':
    return CtypesEvdevBackend(device_path, require_keypad), layout
  raise RuntimeError('未知后端：%s（可选 pynput / evdev / ctypes）' % backend_name)


# ========== 手机远程模式（同一程序内的 web 入口） ==========
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

INSTALL_DIR = '/usr/share/ok-mousekey'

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
h1 { font-size:16px; font-weight:600; margin:6px 0 12px; color:#9fb4d8; }
.tabs { width:100%; max-width:420px; display:flex; gap:8px; margin-bottom:12px; }
.tabs button { flex:1; height:42px; border-radius:10px; font-size:15px; background:#171d28;
               color:#9fb4d8; border:1px solid #2a3345; }
.tabs button.active { background:#2f4a7a; color:#fff; border-color:#5b82c0; }
.pad { width:100%; max-width:420px; display:none; grid-template-columns:repeat(3,1fr); gap:10px; }
.pad.active { display:grid; }
.tri-pad { width:100%; max-width:480px; display:none; }
.tri-pad.active { display:flex; }
button.key { height:64px; border:1px solid #2a3345; border-radius:14px; background:#1b2230;
         color:#e6e8eb; font-size:18px; font-weight:600; touch-action:none; user-select:none; }
button.key:active, button.key.hold { background:#2f4a7a; border-color:#5b82c0; }
button.key small { font-weight:400; font-size:12px; color:#9fb4d8; }
button.fn { height:52px; font-size:14px; background:#171d28; color:#9fb4d8; }
#status { margin-top:12px; font-size:13px; color:#7d8aa0; min-height:18px; }
/* ===== 三角热区键盘 ===== */
.tri-pad { flex-direction:column; gap:8px; }
.tri-row { display:flex; gap:8px; }
.tri-cell { position:relative; flex:1; aspect-ratio:1/1;
            border:1px solid #3a465c; border-radius:10px; overflow:hidden; background:#141a26; }
.tri-cell.hcell { aspect-ratio:auto; height:56px; overflow:visible; }
.tri-btn {
  position:absolute; inset:0; border:0; padding:0; margin:0;
  background:#1b2230; color:#e6e8eb; touch-action:none; user-select:none;
  font-weight:700; font-size:15px;
}
.tri-btn.tl { clip-path:polygon(0 0,100% 0,0 100%); }
.tri-btn.br { clip-path:polygon(100% 0,100% 100%,0 100%); }
.tri-btn.full { position:relative; clip-path:none; border-radius:9px; height:100%;
                display:flex; align-items:center; justify-content:center; }
.tri-btn span { position:absolute; font-size:13px; }
/* 字符键：三角内垂直居中 */
.tri-btn.char.tl span { top:50%; left:12%; transform:translateY(-50%); }
.tri-btn.char.br span { top:50%; right:12%; transform:translateY(-50%); }
/* 非字符键：左上贴顶、右下贴底 */
.tri-btn.nc.tl span { top:10%; left:10%; }
.tri-btn.nc.br span { bottom:10%; right:10%; }
.tri-btn.full span { position:static; }
.tri-btn:active { background:#2f4a7a; }
.tri-btn.latched { background:#3a5d96; }
.tri-line { position:absolute; left:-8%; top:-8%; width:116%; height:116%;
            pointer-events:none; z-index:2;
            background:linear-gradient(to bottom right, transparent calc(50% - 1px),
            #3a465c calc(50% - 1px), #3a465c calc(50% + 1px), transparent calc(50% + 1px)); }
</style>
</head>
<body>
<h1>欧侃鼠标远程</h1>
<div class="tabs">
  <button id="tab1" class="active" onclick="showTab(1)">鼠标</button>
  <button id="tab2" onclick="showTab(2)">键盘</button>
</div>

<div class="pad active" id="pad1">
  <button class="key fn" data-k="/" data-repeat="1">/ 轮上</button>
  <button class="key fn" data-k="*" data-repeat="1">* 轮下</button>
  <button class="key fn" data-k="-" data-repeat="0">- 右键</button>
  <button class="key" data-k="7" data-repeat="1">↖</button>
  <button class="key" data-k="8" data-repeat="1">↑</button>
  <button class="key" data-k="9" data-repeat="1">↗</button>
  <button class="key" data-k="4" data-repeat="1">←</button>
  <button class="key" data-k="5" data-repeat="0">●<br><small>单击</small></button>
  <button class="key" data-k="6" data-repeat="1">→</button>
  <button class="key" data-k="1" data-repeat="1">↙</button>
  <button class="key" data-k="2" data-repeat="1">↓</button>
  <button class="key" data-k="3" data-repeat="1">↘</button>
  <button class="key" data-k="0" data-repeat="0">0<br><small>按住左键</small></button>
  <button class="key" data-k="." data-repeat="0">.<br><small>释放</small></button>
  <button class="key fn" data-k="+" data-repeat="0">+<br><small>双击</small></button>
</div>

<div class="tri-pad" id="pad2"></div>

<a href="/screenshot" target="_blank"
   style="width:100%;max-width:420px;height:40px;line-height:40px;text-align:center;
          border-radius:10px;background:#171d28;color:#9fb4d8;
          border:1px solid #2a3345;text-decoration:none;font-size:15px;">截图</a>

<div id="status"></div>
<script>
const statusEl=document.getElementById('status');
let timer=null;
function showTab(n){
  document.getElementById('tab1').classList.toggle('active',n===1);
  document.getElementById('tab2').classList.toggle('active',n===2);
  document.getElementById('pad1').classList.toggle('active',n===1);
  document.getElementById('pad2').classList.toggle('active',n===2);
}
async function send(k){
  try{
    const r=await fetch('/action?key='+encodeURIComponent(k),{method:'POST'});
    const d=await r.json();
    statusEl.textContent=d.ok?('已发送: '+k):('错误: '+d.error);
  }catch(e){statusEl.textContent='连接失败';}
}
function start(btn){
  const k=btn.dataset.k; btn.classList.add('hold'); send(k);
  if(btn.dataset.repeat==='1'){clearInterval(timer);timer=setInterval(()=>send(k),130);}
}
function stop(btn){btn.classList.remove('hold');clearInterval(timer);timer=null;}
document.querySelectorAll('button.key').forEach(btn=>{
  btn.addEventListener('touchstart',e=>{e.preventDefault();start(btn);},{passive:false});
  btn.addEventListener('touchend',e=>{e.preventDefault();stop(btn);},{passive:false});
  btn.addEventListener('touchcancel',()=>stop(btn));
  btn.addEventListener('mousedown',()=>start(btn));
  btn.addEventListener('mouseup',()=>stop(btn));
  btn.addEventListener('mouseleave',()=>stop(btn));
});

// ===== 三角热区键盘：按排位构建 =====
const LABELS={
  f1:'F1',f2:'F2',f3:'F3',f4:'F4',f5:'F5',f6:'F6',
  f7:'F7',f8:'F8',f9:'F9',f10:'F10',f11:'F11',f12:'F12',
  esc:'Esc',del:'Del',ins:'Ins',home:'Home',end:'End',
  pgup:'PgUp',pgdn:'PgDn',sleep:'Sleep',menu:'菜单',
  up:'▲',down:'▼',left:'◀',right:'▶',
  enter:'回车',backspace:'退格',space:'空格',
  ctrl:'Ctrl',shift:'Shift',alt:'Alt',meta:'Win'
};
//每排：cells 格数，每格两个三角令牌（末排为整键）
const LAYOUT=[
 {n:6,keys:[['f1','f2'],['f3','f4'],['f5','f6'],['f7','f8'],['f9','f10'],['f11','f12']]},
 {n:6,keys:[['esc','home'],['end','del'],['ins','sleep'],['pgup','pgdn'],['up','left'],['down','right']]},
 {n:5,keys:[['1','2'],['3','4'],['5','6'],['7','8'],['9','0']]},
 {n:5,keys:[['q','w'],['e','r'],['t','y'],['u','i'],['o','p']]},
 {n:5,keys:[['a','s'],['d','f'],['g','h'],['j','k'],['l','enter']]},
 {n:5,keys:[['z','x'],['c','v'],['b','n'],['m',','],['.','backspace']]},
 {n:6,keys:[['ctrl',null],['shift',null],['meta',null],['space',null],
            ['alt',null],['menu',null]]}
];
const MODS=['ctrl','shift','alt','meta'];
function lab(k){return LABELS[k]||k;}
async function sendType(k){
  try{
    const r=await fetch('/type?key='+encodeURIComponent(k),{method:'POST'});
    const d=await r.json();
    statusEl.textContent=d.ok?('已输入: '+lab(k)):('错误: '+d.error);
  }catch(e){statusEl.textContent='连接失败';}
}
function clearLatchVisual(){
  document.querySelectorAll('.tri-btn.latched').forEach(b=>b.classList.remove('latched'));
}
function bindTri(btn,token){
  function down(e){
    e.preventDefault();
    if(MODS.includes(token)){btn.classList.toggle('latched');}
    else{clearLatchVisual();}
    sendType(token);
  }
  function up(e){e.preventDefault();}
  btn.addEventListener('touchstart',down,{passive:false});
  btn.addEventListener('touchend',up,{passive:false});
  btn.addEventListener('touchcancel',up);
  btn.addEventListener('mousedown',down);
  btn.addEventListener('mouseup',up);
}
(function build(){
  const pad=document.getElementById('pad2');
  LAYOUT.forEach(row=>{
    const rowEl=document.createElement('div');
    rowEl.className='tri-row';
    row.keys.forEach(pair=>{
      const cell=document.createElement('div');
      const hasTwo = pair[0]!==null && pair[1]!==null;
      cell.className='tri-cell'+(hasTwo?'':' hcell');
      if(hasTwo){
        pair.forEach((token,idx)=>{
          const btn=document.createElement('button');
          const kind=(token.length===1)?'char':'nc';
          btn.className='tri-btn '+kind+' '+(idx===0?'tl':'br');
          const sp=document.createElement('span');
          sp.textContent=lab(token);
          btn.appendChild(sp);
          bindTri(btn,token);
          cell.appendChild(btn);
        });
        const line=document.createElement('div');
        line.className='tri-line';
        cell.appendChild(line);
      }else{
        const token=pair[0];
        const btn=document.createElement('button');
        btn.className='tri-btn full';
        btn.textContent=lab(token);
        bindTri(btn,token);
        cell.appendChild(btn);
      }
      rowEl.appendChild(cell);
    });
    pad.appendChild(rowEl);
  });
})();
</script>
</body>
</html>'''

REMOTE_KEYS = set(MOVE_VECTORS) | {'5', '-', '+', '/', '*', '0', '.'}
SECRET_FILE = INSTALL_DIR + '/secret'
DEFAULT_PASSWORD = 'okmouse'


def hash_password(pw, salt=None):
  import hashlib, binascii
  if salt is None:
    salt = binascii.hexlify(os.urandom(8)).decode()
  digest = hashlib.sha256((salt + pw).encode()).hexdigest()
  return salt + ':' + digest


def check_password(pw):
  if not os.path.isfile(SECRET_FILE):
    return pw == DEFAULT_PASSWORD
  line = open(SECRET_FILE).read().strip()
  salt, digest = line.split(':', 1)
  import hashlib
  return hashlib.sha256((salt + pw).encode()).hexdigest() == digest


def set_password(new_pw):
  sh('mkdir -p %s' % INSTALL_DIR)
  with open(SECRET_FILE, 'w') as f:
    f.write(hash_password(new_pw))
  sh('chmod 600 %s' % SECRET_FILE)
  print('密码已更新，配置文件 %s' % SECRET_FILE)


def make_web_handler(ctl):
  class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
      pass

    def _json(self, obj, code=200):
      body = json.dumps(obj, ensure_ascii=False).encode()
      self.send_response(code)
      self.send_header('Content-Type', 'application/json; charset=utf-8')
      self.send_header('Content-Length', str(len(body)))
      self.end_headers()
      self.wfile.write(body)

    def _need_auth(self):
      self.send_response(401)
      self.send_header('WWW-Authenticate',
                       'Basic realm="mousekey", charset="UTF-8"')
      self.send_header('Content-Length', '0')
      self.end_headers()

    def _authed(self):
      import base64
      header = self.headers.get('Authorization', '')
      if not header.startswith('Basic '):
        return False
      try:
        decoded = base64.b64decode(header[6:]).decode('utf-8')
        user, pw = decoded.split(':', 1)
      except Exception:
        return False
      return user == 'mousekey' and check_password(pw)

    def do_GET(self):
      if not self._authed():
        self._need_auth()
        return
      plain_path = self.path.split('?')[0]
      if plain_path == '/screenshot':
        from urllib.parse import parse_qs, urlparse
        small = parse_qs(urlparse(self.path).query).get('small') == ['1']
        try:
          if small:
            body = capture_x11_jpeg(0.5)
            ctype = 'image/jpeg'
          else:
            body = capture_x11_png()
            ctype = 'image/png'
        except Exception as e:
          self._json({'ok': False, 'error': str(e)}, 400)
          return
        self.send_response(200)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
      elif plain_path == '/':
        body = PAGE.encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
      else:
        self._json({'ok': False, 'error': 'not found'}, 404)

    def do_POST(self):
      if not self._authed():
        self._need_auth()
        return
      from urllib.parse import urlparse, parse_qs
      path = self.path.split('?')[0]
      if path == '/type':
        #键盘标签：远程输入字符
        key = (parse_qs(urlparse(self.path).query).get('key') or [''])[0]
        if len(key) != 1 and key not in (
            'enter', 'backspace', 'tab', 'space',
            'ctrl', 'alt', 'meta', 'shift', 'esc', 'del', 'ins', 'sleep', 'menu',
            'home', 'end', 'pgup', 'pgdn', 'up', 'down', 'left', 'right',
            'f1', 'f2', 'f3', 'f4', 'f5', 'f6',
            'f7', 'f8', 'f9', 'f10', 'f11', 'f12'):
          self._json({'ok': False, 'error': '不支持的按键: %s' % key}, 400)
          return
        try:
          ctl.backend.type_char(key)
        except Exception as e:
          self._json({'ok': False, 'error': str(e)}, 400)
          return
        self._json({'ok': True, 'key': key})
        return
      if path != '/action':
        self._json({'ok': False, 'error': 'not found'}, 404)
        return
      key = (parse_qs(urlparse(self.path).query).get('key') or [''])[0]
      #笔记本标签的物理键先翻译成逻辑令牌
      if key in LAPTOP_TOKEN:
        key = LAPTOP_TOKEN[key]
      if key not in REMOTE_KEYS:
        self._json({'ok': False, 'error': '不支持的按键: %s' % key}, 400)
        return
      ctl.handle_key(key)
      self._json({'ok': True, 'key': key})

  return Handler


def run_remote(port):
  try:
    backend = CtypesEvdevBackend(os.environ.get('MOUSEKEY_DEVICE'),
                                 require_keypad=False)
    name = 'ctypes'
  except Exception as e:
    print('ctypes 后端不可用（%s），尝试 pynput' % e)
    backend = PynputBackend()
    name = 'pynput'
  ctl = Controller(backend, 'numpad')
  ctl.mode = 1
  server = ThreadingHTTPServer(('0.0.0.0', port), make_web_handler(ctl))
  print('鼠标远程已启动，后端 %s，监听 0.0.0.0:%d' % (name, port))
  try:
    server.serve_forever()
  except KeyboardInterrupt:
    pass
  finally:
    server.server_close()


# ========== X11 截图（ctypes + zlib，零额外依赖） ==========
class _XImage(ctypes.Structure):
  _fields_ = [
    ('width', ctypes.c_int), ('height', ctypes.c_int),
    ('xoffset', ctypes.c_int), ('format', ctypes.c_int),
    ('data', ctypes.c_char_p),
    ('byte_order', ctypes.c_int), ('bitmap_unit', ctypes.c_int),
    ('bitmap_bit_order', ctypes.c_int), ('bitmap_pad', ctypes.c_int),
    ('depth', ctypes.c_int),
    ('bits_per_pixel', ctypes.c_ulong),
    ('red_mask', ctypes.c_ulong), ('green_mask', ctypes.c_ulong),
    ('blue_mask', ctypes.c_ulong),
    ('obdata', ctypes.c_ulong),
  ]


def _setup_x_env():
  #服务以 root 运行时，借用桌面用户的 Xauthority；已显式设置则不覆盖
  if not os.environ.get('DISPLAY'):
    os.environ['DISPLAY'] = ':0'
  if not os.environ.get('XAUTHORITY'):
    candidates = []
    for home in ('/home', '/root'):
      try:
        names = os.listdir(home)
      except OSError:
        continue
      for name in names:
        p = os.path.join(home, name, '.Xauthority')
        if os.path.isfile(p):
          candidates.append((os.path.getmtime(p), p))
    if candidates:
      os.environ['XAUTHORITY'] = max(candidates)[1]


def _mask_shift(mask):
  if not mask:
    return 0, 0
  low = 0
  while (mask >> low) & 1 == 0:
    low += 1
  size = mask.bit_length() - low
  return low, size


def capture_x11_rgb():
  #返回 (宽, 高, RGB 原始字节)
  _setup_x_env()
  try:
    x11 = ctypes.CDLL('libX11.so.6')
  except OSError:
    raise RuntimeError('未找到 libX11，X11 截图不可用')
  x11.XOpenDisplay.restype = ctypes.c_void_p
  x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
  #全部显式声明类型，避免 64 位下句柄/XID 被默认截断成 c_int
  x11.XDefaultScreen.restype = ctypes.c_int
  x11.XDefaultScreen.argtypes = [ctypes.c_void_p]
  x11.XDefaultRootWindow.restype = ctypes.c_ulong
  x11.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
  x11.XDisplayWidth.restype = ctypes.c_int
  x11.XDisplayWidth.argtypes = [ctypes.c_void_p, ctypes.c_int]
  x11.XDisplayHeight.restype = ctypes.c_int
  x11.XDisplayHeight.argtypes = [ctypes.c_void_p, ctypes.c_int]
  x11.XCloseDisplay.argtypes = [ctypes.c_void_p]
  x11.XDestroyImage.argtypes = [ctypes.POINTER(_XImage)]
  dpy = x11.XOpenDisplay(None)
  if not dpy:
    raise RuntimeError('无法打开 X 显示 %s（检查 DISPLAY/XAUTHORITY）'
                       % os.environ.get('DISPLAY'))
  try:
    screen = x11.XDefaultScreen(dpy)
    root = x11.XDefaultRootWindow(dpy)
    w = x11.XDisplayWidth(dpy, screen)
    h = x11.XDisplayHeight(dpy, screen)
    x11.XGetImage.restype = ctypes.POINTER(_XImage)
    x11.XGetImage.argtypes = [ctypes.c_void_p, ctypes.c_ulong,
                              ctypes.c_int, ctypes.c_int,
                              ctypes.c_uint, ctypes.c_uint,
                              ctypes.c_ulong, ctypes.c_int]
    img = x11.XGetImage(dpy, root, 0, 0, w, h, ctypes.c_ulong(~0), 2)
    if not img:
      raise RuntimeError('XGetImage 失败')
    im = img.contents
    raw = ctypes.string_at(im.data, im.width * im.height *
                           (im.bits_per_pixel // 8))
    bpp = int(im.bits_per_pixel)
    rl, rs = _mask_shift(im.red_mask)
    gl, gs = _mask_shift(im.green_mask)
    bl, bs = _mask_shift(im.blue_mask)
    stride = (w * bpp + 7) // 8
    rgb = bytearray()
    for y in range(h):
      base = y * stride
      for x in range(w):
        if bpp >= 32:
          pixel = int.from_bytes(raw[base + x * 4:base + x * 4 + 4], 'little')
        elif bpp >= 16:
          pixel = int.from_bytes(raw[base + x * 2:base + x * 2 + 2], 'little')
        else:
          pixel = raw[base + x]
        r = ((pixel & im.red_mask) >> rl) << (8 - rs)
        g = ((pixel & im.green_mask) >> gl) << (8 - gs)
        b = ((pixel & im.blue_mask) >> bl) << (8 - bs)
        rgb += bytes((r, g, b))
    x11.XDestroyImage(img)
  finally:
    x11.XCloseDisplay(dpy)
  return w, h, bytes(rgb)


def _png_encode(w, h, rgb):
  import zlib
  rows = []
  row_bytes = w * 3
  for y in range(h):
    rows.append(b'\x00' + rgb[y * row_bytes:(y + 1) * row_bytes])
  def chunk(tag, data):
    crc = zlib.crc32(tag + data) & 0xffffffff
    return (len(data).to_bytes(4, 'big') + tag + data +
            crc.to_bytes(4, 'big'))
  ihdr = (w.to_bytes(4, 'big') + h.to_bytes(4, 'big') +
          bytes((8, 2, 0, 0, 0)))  # 8位、RGB
  return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', ihdr) +
          chunk(b'IDAT', zlib.compress(b''.join(rows), 6)) +
          chunk(b'IEND', b''))


def capture_x11_png():
  w, h, rgb = capture_x11_rgb()
  return _png_encode(w, h, rgb)


def capture_x11_jpeg(scale=1, quality=55):
  #需要 Pillow；scale<1 时先缩小，回传体积可降一个数量级
  try:
    from PIL import Image
  except ImportError:
    raise RuntimeError('未安装 Pillow，无法输出 JPEG')
  import io
  w, h, rgb = capture_x11_rgb()
  im = Image.frombytes('RGB', (w, h), rgb)
  if scale and scale != 1:
    im = im.resize((max(1, int(w * scale)), max(1, int(h * scale))))
  buf = io.BytesIO()
  im.save(buf, 'JPEG', quality=quality, optimize=True)
  return buf.getvalue()


# ========== UPnP IGD：申请端口映射并获取光猫公网 IP ==========
def _ssdp_discover():
  import socket
  msg = ('M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n'
         'MAN: "ssdp:discover"\r\nMX: 2\r\n'
         'ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n')
  s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
  s.settimeout(5)
  s.sendto(msg.encode(), ('239.255.255.250', 1900))
  locations = []
  while True:
    try:
      data, addr = s.recvfrom(4096)
    except socket.timeout:
      break
    for line in data.decode(errors='replace').splitlines():
      if line.upper().startswith('LOCATION:'):
        loc = line.split(':', 1)[1].strip()
        if loc not in locations:
          locations.append(loc)
  if not locations:
    raise RuntimeError('未发现 UPnP 网关（IGD）')
  return locations[0]


def _upnp_soap(control_url, service_type, action, fields):
  #用 http.client 保留 SOAPAction 大小写：urllib 会把它规范化成 Soapaction，
  #这台嵌入式 IGD 按精确字符串匹配，会回 400
  import http.client, urllib.parse
  body_rows = ['<?xml version="1.0"?>',
               '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
               's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">',
               '<s:Body><u:%s xmlns:u="%s">' % (action, service_type)]
  for k, v in fields:
    body_rows.append('<%s>%s</%s>' % (k, v, k))
  body_rows.append('</u:%s></s:Body></s:Envelope>' % action)
  parts = urllib.parse.urlparse(control_url)
  conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=8)
  conn.request('POST', parts.path, ''.join(body_rows).encode(), {
    'SOAPAction': '"%s#%s"' % (service_type, action),
    'Content-Type': 'text/xml; charset=utf-8',
    'User-Agent': 'mousekey-upnp/1.0'})
  resp = conn.getresponse()
  text = resp.read().decode(errors='replace')
  conn.close()
  if resp.status >= 400:
    raise RuntimeError('%s %s 返回 %d：%s' %
                       (action, control_url, resp.status, text))
  return text


def upnp_aiport(ext_port=10022, int_port=22, proto='TCP'):
  import urllib.request, urllib.parse
  import xml.etree.ElementTree as ET
  location = _ssdp_discover()
  desc = urllib.request.urlopen(location, timeout=8).read()
  root = ET.fromstring(desc)

  def tag(e):
    return e.tag.split('}', 1)[-1]
  base = None
  for e in root.iter():
    if tag(e) == 'URLBase' and e.text:
      base = e.text
  if not base:
    parts = urllib.parse.urlparse(location)
    base = '%s://%s' % (parts.scheme, parts.netloc)

  control_url = service_type = None
  for svc in root.iter():
    if tag(svc) != 'service':
      continue
    stype = next((x.text for x in svc if tag(x) == 'serviceType'), '')
    if stype.endswith(('WANIPConnection:1', 'WANPPPConnection:1',
                       'WANIPConnection:2')):
      cup = next((x.text for x in svc if tag(x) == 'controlURL'), '')
      control_url = urllib.parse.urljoin(base, cup)
      service_type = stype
      break
  if not control_url:
    raise RuntimeError('IGD 描述中未找到 WAN 连接服务')

  ext_resp = _upnp_soap(control_url, service_type,
                        'GetExternalIPAddress', [])
  public_ip = ''
  er = ET.fromstring(ext_resp)
  for e in er.iter():
    if tag(e) == 'NewExternalIPAddress':
      public_ip = e.text or ''

  #本机内网 IP：取默认路由出口网卡上的地址
  import socket
  probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
  try:
    probe.connect((urllib.parse.urlparse(base).hostname or '192.168.1.1', 80))
    lan_ip = probe.getsockname()[0]
  finally:
    probe.close()

  _upnp_soap(control_url, service_type, 'AddPortMapping', [
    ('NewRemoteHost', ''),
    ('NewExternalPort', int(ext_port)),
    ('NewProtocol', proto),
    ('NewInternalPort', int(int_port)),
    ('NewInternalClient', lan_ip),
    ('NewEnabled', 1),
    ('NewPortMappingDescription', 'mousekey-ssh'),
    ('NewLeaseDuration', 0),
  ])
  return {'public_ip': public_ip, 'external_port': int(ext_port),
          'internal_port': int(int_port), 'protocol': proto,
          'lan_ip': lan_ip, 'control_url': control_url}


# ========== AI agent 接口：单次执行即退出，输出 JSON ==========
AGENT_TYPE_TOKENS = set(
    'enter backspace tab space ctrl alt meta shift esc del ins sleep menu '
    'home end pgup pgdn up down left right '
    'f1 f2 f3 f4 f5 f6 f7 f8 f9 f10 f11 f12'.split())


def run_agent(argv):
  try:
    backend = CtypesEvdevBackend(os.environ.get('MOUSEKEY_DEVICE'),
                                 require_keypad=False)
    name = 'ctypes'
  except Exception:
    backend = PynputBackend()
    name = 'pynput'

  def out(obj, code=0):
    obj['backend'] = name
    print(json.dumps(obj, ensure_ascii=False))
    return code

  if not argv:
    return out({'ok': False, 'error': '缺少动作，见 mousekey agent help'}, 1)
  action = argv[0]
  if action == 'help':
    print('''用法：mousekey agent <动作> [参数]
  move <dx> <dy>            相对移动鼠标
  click [left|right|middle] [次数]  单击，默认左键一次
  dblclick [button]         双击
  press [button]            按住鼠标键（默认左键）
  release [button]          释放鼠标键
  wheel <dy>                滚轮，正向上负向下
  key <令牌...>             按键，如 key a / key ctrl c / key enter
  text <字符串>             逐字符输入整段文本
  shot [输出路径]           X11 截图存 PNG，默认 /tmp/mousekey-shot.png
输出统一为 JSON，退出码 0 成功、1 失败。''')
    return 0
  try:
    if action == 'move':
      if len(argv) < 3:
        raise ValueError('move 需要 dx dy 两个参数')
      backend.move(int(argv[1]), int(argv[2]))
    elif action in ('place', 'absmove'):
      #通过 X11 把指针绝对定位到屏幕坐标（uinput 只支持相对移动）
      if len(argv) < 3:
        raise ValueError('place 需要 x y 两个参数')
      _setup_x_env()
      x11 = ctypes.CDLL('libX11.so.6')
      x11.XOpenDisplay.restype = ctypes.c_void_p
      dpy = x11.XOpenDisplay(None)
      if not dpy:
        raise RuntimeError('无法打开 X 显示，place 不可用')
      x11.XWarpPointer.argtypes = [ctypes.c_void_p, ctypes.c_ulong,
                                   ctypes.c_ulong, ctypes.c_int, ctypes.c_int,
                                   ctypes.c_uint, ctypes.c_uint,
                                   ctypes.c_int, ctypes.c_int]
      x11.XWarpPointer(dpy, 0, 0, 0, 0, 0, 0, int(argv[1]), int(argv[2]))
      x11.XFlush(dpy)
      x11.XCloseDisplay(dpy)
    elif action in ('click', 'dblclick'):
      button = argv[1] if len(argv) > 1 else 'left'
      if action == 'dblclick':
        count = 2
      elif len(argv) > 2:
        count = int(argv[2])
      else:
        count = 1
      backend.click(button, count)
    elif action in ('press', 'release'):
      button = argv[1] if len(argv) > 1 else 'left'
      if action == 'press':
        backend.mouse_press(button)
      else:
        backend.mouse_release(button)
    elif action == 'wheel':
      if len(argv) < 2:
        raise ValueError('wheel 需要滚动量参数')
      backend.scroll(int(argv[1]))
    elif action == 'key':
      tokens = argv[1:]
      if not tokens:
        raise ValueError('key 至少需要一个按键令牌')
      for t in tokens:
        if len(t) != 1 and t not in AGENT_TYPE_TOKENS:
          raise ValueError('不支持的按键: %s' % t)
      #修饰键走后端锁定机制，紧跟主键自动组合并释放
      for t in tokens:
        backend.type_char(t)
    elif action == 'text':
      if len(argv) < 2:
        raise ValueError('text 需要字符串参数')
      for ch in argv[1]:
        backend.type_char(ch)
    elif action == 'shot':
      rest = argv[1:]
      small = '--small' in rest
      rest = [a for a in rest if a != '--small']
      path = rest[0] if rest else '/tmp/mousekey-shot.png'
      if path.lower().endswith(('.jpg', '.jpeg')):
        data = capture_x11_jpeg(0.5 if small else 1)
        kind = 'jpeg'
      else:
        if small:
          try:
            from PIL import Image
            w, h, rgb = capture_x11_rgb()
            im = Image.frombytes('RGB', (w, h), rgb).resize((w // 2, h // 2))
            import io
            buf = io.BytesIO(); im.save(buf, 'PNG'); data = buf.getvalue()
            kind = 'png-small'
          except ImportError:
            data = capture_x11_png(); kind = 'png'
        else:
          data = capture_x11_png(); kind = 'png'
      with open(path, 'wb') as f:
        f.write(data)
      return out({'ok': True, 'action': 'shot', 'path': path,
                  'format': kind, 'bytes': len(data)})
    else:
      raise ValueError('未知动作: %s' % action)
  except Exception as e:
    return out({'ok': False, 'error': str(e)}, 1)
  return out({'ok': True, 'action': action}, 0)


# ========== 安装：桌面自启 + 远程服务一次配齐 ==========
SYSTEMD_UNIT = '''[Unit]
Description=OK Mouse Remote (phone keypad web service)
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/mousekey remote
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
'''

SYSV_SCRIPT = '''#!/bin/bash
### BEGIN INIT INFO
# Provides:          mouseremote
# Required-Start:    $network $local_fs
# Required-Stop:     $network
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: OK Mouse Remote
### END INIT INFO
DAEMON=/usr/bin/mousekey
ARGS="remote"
PIDFILE=/var/run/mouseremote.pid
case "$1" in
  start) echo "Starting mouseremote"
    start-stop-daemon --start --background --make-pidfile --pidfile "$PIDFILE" \\
      --exec "$DAEMON" -- $ARGS ;;
  stop) echo "Stopping mouseremote"
    start-stop-daemon --stop --pidfile "$PIDFILE" --retry 5; rm -f "$PIDFILE" ;;
  restart) $0 stop; sleep 1; $0 start ;;
  status) status_of_proc -p "$PIDFILE" "$DAEMON" mouseremote ;;
  *) echo "Usage: $0 {start|stop|restart|status}"; exit 1 ;;
esac
exit 0
'''


def sh(cmd):
  print('+ ' + cmd)
  return os.system(cmd)


def have(cmd):
  return any(os.access(os.path.join(p, cmd), os.X_OK)
             for p in os.environ.get('PATH', '/usr/bin:/bin').split(':'))


def open_firewall():
  sh('iptables -C INPUT -p tcp --dport 3062 -j ACCEPT 2>/dev/null || '
     'iptables -I INPUT 1 -p tcp --dport 3062 -j ACCEPT')
  rules = '/etc/network/iptables.up.rules'
  if os.path.isfile(rules) and '--dport 3062' not in open(rules).read():
    sh('cp %s %s.bak' % (rules, rules))
    awk = ("awk 'BEGIN{f=0} /^\\*filter/{f=1} f&&!done&&/DROP/{print "
           "\"-A INPUT -p tcp --dport 3062 -j ACCEPT\"; done=1} {print}'")
    sh('%s %s > %s.new && mv %s.new %s' % (awk, rules, rules, rules, rules))


def install_all():
  #清理旧版桌面自启残留（/usr/bin/mousekey 是命令入口，下面重建）
  sh('rm -f /usr/share/autostart/mousekey.desktop')
  # 远程部分：单文件复制 + 服务
  sh('mkdir -p %s' % INSTALL_DIR)
  sh('cp %s %s/mousekey.py' % (os.path.abspath(__file__), INSTALL_DIR))
  # 命令入口 wrapper，透传所有子命令
  sh("printf '#!/bin/bash\\nexec /usr/bin/python3 %s/mousekey.py \"$@\"\\n' > /usr/bin/mousekey"
     % INSTALL_DIR)
  sh('chmod 755 /usr/bin/mousekey')
  open_firewall()
  if have('systemctl') and os.path.isdir('/run/systemd/system'):
    with open('/etc/systemd/system/mouseremote.service', 'w') as f:
      f.write(SYSTEMD_UNIT)
    sh('systemctl daemon-reload')
    sh('systemctl enable mouseremote')
    sh('systemctl restart mouseremote')
  else:
    p = '/etc/init.d/mouseremote'
    with open(p, 'w') as f:
      f.write(SYSV_SCRIPT)
    sh('chmod 755 %s' % p)
    if have('update-rc.d'):
      sh('update-rc.d mouseremote defaults')
    elif have('chkconfig'):
      sh('chkconfig --add mouseremote')
    sh('%s restart' % p)
  print('安装完成：桌面自启 + 远程服务均已配置')


def remove_all():
  if os.path.exists('/etc/systemd/system/mouseremote.service'):
    sh('systemctl disable --now mouseremote')
    sh('rm -f /etc/systemd/system/mouseremote.service')
    sh('systemctl daemon-reload')
  if os.path.exists('/etc/init.d/mouseremote'):
    sh('/etc/init.d/mouseremote stop || true')
    if have('update-rc.d'):
      sh('update-rc.d -f mouseremote remove')
    elif have('chkconfig'):
      sh('chkconfig --del mouseremote')
    sh('rm -f /etc/init.d/mouseremote')
  print('远程服务已移除（程序文件保留）')


# ========== 统一入口 ==========
def main():
  args = sys.argv[1:]
  if args and args[0] in ('setup', 'install'):
    install_all()
    return
  if args and args[0] == 'remove':
    remove_all()
    return
  if args and args[0] in ('passwd', 'password'):
    if len(args) < 2:
      print('用法：mousekey passwd 新密码')
      return
    set_password(args[1])
    return
  if args and args[0] == 'remote':
    port = int(args[1]) if len(args) > 1 and args[1].isdigit() else 3062
    run_remote(port)
    return
  if args and args[0] == 'agent':
    sys.exit(run_agent(args[1:]))
  if args and args[0] == 'aiport':
    ext = int(args[1]) if len(args) > 1 and args[1].isdigit() else 10022
    intp = int(args[2]) if len(args) > 2 and args[2].isdigit() else 22
    try:
      result = upnp_aiport(ext, intp)
      print(json.dumps(dict(result, ok=True), ensure_ascii=False))
    except Exception as e:
      print(json.dumps({'ok': False, 'error': str(e)},
                       ensure_ascii=False))
      sys.exit(1)
    return
  # 默认：本机键盘模式
  jianchaYL()
  backend, layout = choose_backend(sys.argv)
  ctl = Controller(backend, layout)
  backend.listen(ctl.dispatch)


if __name__ == '__main__':
  main()

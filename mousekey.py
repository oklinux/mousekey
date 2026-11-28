#!/usr/bin/env python3
#coding: utf-8
sshuoming='''
欧侃鼠标导航 0.2
使用方法：
一，安装
在终端下执行python3 ./mousekey.py setup
不安装，可直接执python3 ./mousekey.py
提示：您在安装或者首次运行本脚本会自动安装pip3、Python-xlib和pynput
二，使用
基本延续了Windows的鼠标键和KDE3、4时代的鼠标导航功能，但把/和*两个键设定为鼠标滚轮，给将来支持安卓应用做准备。除了右侧的数字小键盘区，主键盘区的数字键和相关符号键拥有同等作用。按Num Lock键一到两下进入鼠标控制状态，按任意一个非鼠标控制键即退出鼠标控制状态。注：小键盘在数字输入状态才能控制鼠标。
0 按住左键、. 释放左键，可配合方向键拖拽；先按 Ctrl/Shift/Alt 再点鼠标键为带修饰键的点击；长按方向键会逐步加速。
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
import tempfile

# 0 关闭 / 1 鼠标模式
kaiguan=0
# 当前按住的键盘修饰键（pynput Key 对象列表）
held_modifiers=[]
# 方向键加速状态
last_move_key=''
last_move_ts=0.0
move_step=0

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


def release_modifiers():
  #释放所有按住的修饰键，避免按键卡住
  global held_modifiers
  if not held_modifiers:
    return
  from pynput.keyboard import Key,Controller
  ctl=Controller()
  for k in held_modifiers:
    ctl.release(k)
  held_modifiers=[]


def kaiguanjian(cs):
  #鼠标导航开关与修饰键
  global kaiguan
  global jp
  global held_modifiers
  from pynput.keyboard import Key,Controller
  jp = Controller()
  aj = Key

  # 鼠标模式下记录修饰键，不改变模式，供后续点击组合使用
  if kaiguan == 1:
    if cs in '.alt' and aj.alt not in held_modifiers:
      jp.press(aj.alt); held_modifiers.append(aj.alt)
    if cs in '.ctrl' and aj.ctrl not in held_modifiers:
      jp.press(aj.ctrl); held_modifiers.append(aj.ctrl)
    if cs in '.cmd' and aj.cmd not in held_modifiers:
      jp.press(aj.cmd); held_modifiers.append(aj.cmd)
    if cs in '.shift' and aj.shift_r not in held_modifiers:
      jp.press(aj.shift_r); held_modifiers.append(aj.shift_r)

  if cs in 'Key.num_lock':
    if kaiguan == 1:
      kaiguan=0
      release_modifiers()
    else:
      kaiguan=1

  return int(kaiguan)

#为检查依赖做准备。。。
def zhixingJB(JMJB):
  fd, JBWenjian = tempfile.mkstemp(suffix='.py', prefix='mousekey-check-', dir='/dev/shm')
  with os.fdopen(fd, 'w') as f:
    f.write(JMJB)
  zhixingJG=os.system('python3 %s' % JBWenjian)
  os.unlink(JBWenjian)
  return zhixingJG

#利用shell把本软件安装到系统中，并设置成随桌面启动。。。
def anzhuang():
  for cs in sys.argv:
    if cs == 'setup':
      az=open('setup.sh','w')
      az.write(anzhuang_sh)
      az.close()
      os.system('sudo bash ./setup.sh')


#检查pynput依赖，如过未安装，就使用pip安装。
def jianchaYL():
  test='''from pynput.mouse import *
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

#获取键盘按键信息。。。
def on_press(jian):
  try:
    shubiao(format(jian.char))
    print(jian)
  except AttributeError:
    kaiguanjian(format(jian))
    print(jian)

def anjian(jan):
  if kaiguan == 1:
    return False

def anjian2(jan):
  if kaiguan == 0:
    return False

#持续侦听。。。
def zhenting():
  from pynput.keyboard import Key,Listener,Controller

  while 0==0:
    if kaiguan == 0:
      with Listener(on_press=on_press,on_release=anjian) as listener:
        listener.join()
    if kaiguan == 1:
      with Listener(on_press=on_press,on_release=anjian2,suppress=True) as listener2:
        listener2.join()

#方向键基础位移向量
MOVE_VECTORS={
  '7':(-20,-25), '8':(0,-20), '9':(20,-25),
  '4':(-20,0), '6':(30,0),
  '1':(-30,35), '2':(0,15), '3':(30,20),
}

def accelerated_move(mouse, key):
  #同一方向连按时步长逐步加大，换方向或停顿则重置
  global last_move_key, last_move_ts, move_step
  now=time.time()
  if key != last_move_key or now-last_move_ts > 0.4:
    move_step=1.0
  else:
    move_step=min(move_step*1.25, 4.0)
  last_move_key=key
  last_move_ts=now
  vx,vy=MOVE_VECTORS[key]
  mouse.move(int(vx*move_step), int(vy*move_step))


def modified_click(mouse, button, count=1):
  #修饰键已在物理层面按住，直接点击，点完释放
  mouse.click(button, count)
  release_modifiers()


#驱动鼠标
def shubiao(jian):
  from pynput.mouse import Controller,Button
  mouse=Controller()
  global kaiguan
  if kaiguan == 1:
    if jian in MOVE_VECTORS:
      print(jian)
      accelerated_move(mouse, jian)
    elif jian == '5':
      modified_click(mouse, Button.left, 1)   #左键点击
    elif jian == '-':
      modified_click(mouse, Button.right, 1)  #右键点击
    elif jian == '+':
      modified_click(mouse, Button.left, 2)   #左键双击
    elif jian == '/':
      mouse.scroll(0,20)  #滚轮向上
    elif jian == '*':
      mouse.scroll(0,-30)  #滚轮向下
    elif jian == '0':
      mouse.press(Button.left)   #按住左键，开始拖拽
    elif jian == '.':
      mouse.release(Button.left) #释放左键，结束拖拽
      release_modifiers()
    else:
      kaiguan=0
      release_modifiers()

#启动
if __name__ == '__main__':
  jianchaYL()
  zhenting()

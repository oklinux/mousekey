# mousekey

单文件 Python 工具，两部分能力合在一个脚本里：

1. **本机键盘模拟鼠标**：用键盘（数字小键盘或笔记本主键区）控制鼠标移动、点击、双击、拖拽、滚轮，不需要鼠标也能操作桌面。
2. **手机远程控制**：内置 Web 服务，手机浏览器打开即可用，包含鼠标控制页和完整远程键盘页，支持 Basic 认证密码，防止未授权访问。

纯标准库即可运行（ctypes 后端），不依赖 X，X11 / Wayland、x86 / MIPS 均可用。

---

## 功能特性

### 本机键盘模式

- 两套布局自动识别：带数字小键盘的机器走 `numpad`，笔记本无小键盘走 `laptop`，也可手动指定
- 鼠标八方向移动，支持连按加速（1.25 倍步进，上限 4 倍）
- 左键单击、右键、双击、按住/释放（拖拽）、滚轮上下
- Ctrl / Shift / Alt 修饰键组合点击后自动释放
- NumLock（numpad）或 ScrollLock（laptop）切换鼠标模式开关

### 远程 Web 服务

- 默认监听 `0.0.0.0:3062`，ThreadingHTTPServer 实现，支持多请求并发
- **鼠标页**：五排三格统一尺寸，方向键用箭头显示，触摸连发
- **键盘页**：三角热区布局，前两排六格、其后五格，每格沿对角线拆成两个三角，触摸面积大、键位不拥挤
  - 字母、数字、逗号、句号等字符键在三角内居中
  - F1–F12、Esc、Home、End、Del、Insert、Sleep、PgUp/PgDn、方向、回车、退格等非字符键上下贴边
  - 末排整键：Ctrl、Shift、Win、空格、Alt、菜单
  - 修饰键点一下锁定（高亮），再按任意键自动组合并释放，支持 Ctrl+C、Alt+Tab 等组合
- HTTP Basic 认证：用户名固定 `mousekey`，密码加盐 SHA256 存储，可随时修改

### 三种后端

| 后端 | 依赖 | 说明 |
|------|------|------|
| ctypes | 仅标准库 | 直接读写 `/dev/input` 与 `/dev/uinput`，全程不碰 X，默认优先使用 |
| python-evdev | evdev 包 | 读设备 + uinput 注入，X11/Wayland 通用 |
| pynput | pynput 包 | X11 全局监听，依赖显示服务 |

ioctl 编码在运行时按架构生成，已适配 MIPS 平台特殊的方向位编码（x86 写死的常量在 MIPS 上会全部 EINVAL）。没有物理键盘设备的机器也能以纯注入模式运行远程服务。

### 平台兼容性

- x86 / x86_64：已验证
- MIPS（龙芯旧架构，Loongnix）：已验证
- LoongArch（龙架构）：尚未验证，待测试
- ARM、RISC-V：暂无验证计划

---

## 系统要求

- Linux，Python 3.7+
- ctypes 后端：无需任何第三方包
- 注入需要 `/dev/uinput` 写权限，远程服务通常以 root 运行（普通用户需加入 input 组并配置 uinput 权限）
- 若使用 pynput 后端：需要 X11 显示环境；Wayland 下 pynput 全局监听不工作，请用 ctypes 或 evdev

---

## 快速开始

直接运行（本机键盘模式，自动选择后端与布局）：

```bash
python3 mousekey.py
```

手动指定布局：

```bash
python3 mousekey.py --layout laptop
python3 mousekey.py --layout numpad
```

手动指定后端或输入设备：

```bash
python3 mousekey.py --backend ctypes
python3 mousekey.py --device /dev/input/event2
```

前台启动远程服务（可带端口号，默认 3062）：

```bash
python3 mousekey.py remote
python3 mousekey.py remote 8080
```

---

## 安装与卸载

一键安装（复制程序、创建命令入口、开通防火墙、注册并启动服务，systemd 与 sysv 自动识别）：

```bash
sudo python3 mousekey.py setup
```

安装后可直接使用命令入口：

```bash
mousekey remote
mousekey passwd 新密码
```

卸载服务与安装文件：

```bash
sudo mousekey remove
```

---

## 命令一览

| 命令 | 作用 |
|------|------|
| `mousekey` | 本机键盘模式（默认） |
| `mousekey remote [端口]` | 前台启动远程 Web 服务，默认 3062 |
| `mousekey setup` / `install` | 安装程序、命令入口与系统服务 |
| `mousekey remove` | 停止并卸载服务 |
| `mousekey passwd 新密码` | 修改远程访问密码 |

---

## 路径与服务

- 命令入口：`/usr/bin/mousekey`（透传 wrapper）
- 程序目录：`/usr/share/ok-mousekey/mousekey.py`
- 密码文件：`/usr/share/ok-mousekey/secret`（权限 600）
- systemd 单元：`/etc/systemd/system/mouseremote.service`
- sysv 脚本：`/etc/init.d/mouseremote`
- 监听端口：TCP 3062

服务管理：

```bash
systemctl status mouseremote
systemctl restart mouseremote
```

---

## 安全说明

- 首次安装未设置密码时使用默认密码 `okmouse`，**部署后请立即用 `mousekey passwd` 修改**
- 服务监听所有网卡（含 IPv6），请确认防火墙策略，只向可信网络开放 3062
- 密码文件使用随机盐 + SHA256 保存，不明文存储
- 键盘页的 `Sleep` 键会触发系统睡眠，可能导致远程连接断开，使用前留意

---

## 许可证

本项目遵循 **GNU General Public License v2.0 (GPL-2.0)**，可以自由使用、修改和分发，但分发（包括基于本项目的衍生作品）必须同样以 GPL-2.0 开源并保留版权声明。完整条款见 [LICENSE](LICENSE)。

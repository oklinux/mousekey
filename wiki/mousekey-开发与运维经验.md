> 飞书知识库同步副本，原文：https://my.feishu.cn/docx/K2LQdtyKVosIqVxO6izcsT2Unbf
> 同步时间：2026-12-07，内容以飞书原文为准。

# mousekey 开发与运维经验

# 定位与历史

mousekey 是这套工具链里最早的一个：一台没有键盘、没有显示器的机器，要能从手机的 SSH 或者浏览器上把它操作起来。项目起点是 2026-11-28，那天把它从一个独立的 mouseremote 合并成单文件 `mousekey.py`，之后所有功能都长在这一个文件里。

单文件、三个入口：

- 默认（不带子命令）：本机键盘模式，终端里直接接管键鼠事件。
- `mousekey remote`：起 3062 端口的 Web 服务，手机浏览器操作。
- `mousekey setup`：统一安装，自动识别 systemd 与 sysv。

此外还有 `install` / `remove` / `passwd` / `aiport` / `agent` 等子命令。

# 三种注入后端

这是整个工具最核心的设计：业务逻辑收在 Controller 里，只调 Backend 接口，不感知具体实现。

- **pynput**：最初的实现，走 X11，功能最全，但在 g9 上把 X 搞崩过。
- **python-evdev**：直读 `/dev/input`，鼠标模式下 grab 独占吞键，用两个 UInput 分别注入鼠标与修饰键，X11 与 Wayland 通用。
- **ctypes（CtypesEvdevBackend）**：纯标准库直读 `/dev/input` 与 `/dev/uinput`，零依赖、完全不经过 X。就是为了解决 pynput 让 X 崩溃才写的，后来成了默认首选，失败再回退 pynput。

g2 是 Loongnix mips64，evdev 的 ioctl 常量在这套架构上跟 x86 不一样，走 ctypes 时要按 mips 的 ioctl 编码重算，这是 g2 上唯一必须单独适配的地方。g2 也没有物理键盘，ctypes 后端能跑全部动作是验证过的。

启动时探测设备：找含 `KEY_KP0` / `KEY_KP9` 的即判为带小键盘的普通键盘，找不到就自动切 laptop 布局；也可以用 `--backend`、`--device`、`--layout` 或环境变量 `MOUSEKEY_LAYOUT` / `MOUSEKEY_DEVICE` 强制指定。

# 手机端页面

3062 端口上是一个手机友好的网页，顶部两个标签：数字键盘、笔记本键盘。两边都不是“虚拟键盘渲染”，而是一个个令牌，服务端把令牌翻译成扫描码注入。

- **数字键盘页**：五排三格，15 个键等高宽。最初 0 跨两格、+ 悬空导致大小不一，改成一格一键、功能说明用小字标在键内。移动端有加速（1.25–4 倍），支持拖拽（m 按住、逗号释放之类）。
- **笔记本键盘页**：10 列 QWERTY，数字行加三排字母，带回车、退格、逗号、空格、句号，⇧ 上档可切大写与 `!@#$` 等符号。服务端 `POST /type` 做字符白名单校验，非法多字符直接拦掉。
- **三角热区版**：手机按键偏小，后来把每排做成六个大方块、每块沿对角线拆成两个三角，一排 12 个键。排位是 F1–F12、Esc/Home/End/Del/Ins/Sleep/PgUp/PgDn 加四个方向、数字 1–0 占五格、字母区两两配对。对齐规则：字符键在三角内垂直居中，非字符键左上三角贴顶、右下三角贴底。

# 认证

因为机器可能直接暴露在 IPv6 上，加了 HTTP Basic Auth：用户名固定 `mousekey`，密码加盐 SHA256 存在 `/usr/share/ok-mousekey/secret`（权限 600），未配置时默认 `okmouse`，改密用 `mousekey passwd 新密码`。

踩过的坑：微信、QQ 的内置浏览器对 Basic 认证兼容很差，得用系统浏览器；错误凭据会被浏览器缓存，要重开标签页。服务端本身没问题，回环 curl 用正确密码返回 200、无认证返回 401，可以先这样自证。

# 给 AI 用的 agent 接口

`mousekey agent` 子命令组：`move`（相对）、`click` / `dblclick`、`press` / `release`、`wheel`、`key`（支持 `key ctrl c` 这种组合与 `key enter` 令牌）、`text`（整段逐字符）、`place` / `absmove`（XWarpPointer 绝对定位）、`shot`（截图）。

设计约束：统一输出 JSON，退出码 0 成功、1 失败，非法令牌在注入前就拦截；执行一次即退出，不启长驻服务。这样一次 SSH 命令就能让 agent 完成一次点击。

截图是零依赖实现，X11 抓根窗口加 zlib 压缩编码 PNG，后来补了 JPEG 与小图（`.jpg` 结尾走 Pillow、`--small` 半尺寸，Web 端 `/screenshot?small=1`）。

# aiport：UPnP 端口映射

`mousekey aiport` 通过光猫的 UPnP 把外部端口映射到内部 22，默认外部 10022、内部 22，控制地址形如 `http://192.168.31.1:1900/ipc`。g2 上实测成功，返回的是 `100.107.116.28`，属于 CGNAT 段，所以“映射成功”不等于“外网可直连”，这一步要单独验证。

# 安装与自启

安装路径固定：程序 `/usr/share/ok-mousekey/mousekey.py`，命令入口 `/usr/bin/mousekey`，服务名 `mouseremote`（`/etc/systemd/system/mouseremote.service`，无 systemd 的机器写 `/etc/init.d`）。

`/usr/bin/mousekey` 是个透传 wrapper：`#!/bin/bash` 加 `exec /usr/bin/python3 /usr/share/ok-mousekey/mousekey.py "$@"`。systemd 与 sysv 的启动命令统一写 `/usr/bin/mousekey remote`，不直接写 python 路径。曾经把它当残留删过一次，被用户纠正后恢复。

# 踩过的坑

1. g9 的 3062 被 INPUT 链 DROP 段（1726–3388）拦截过一次，要在 `/etc/network/iptables.up.rules` 里加 ACCEPT，改之前先 .bak 备份。
2. pynput 后端在 g9 上让整个 X 崩溃，这才催生 ctypes 后端。
3. 服务一直 `activating`，原因是旧的手动进程占着 3062，清掉才 active。
4. `.desktop` 自启代码删干净了，但残留的 desktop 文件要在 setup 里主动清理，否则仍会自启一份旧的。
5. 去 `%s` 格式化后 SYSTEMD_UNIT / SYSV_SCRIPT 里残留字符串格式化会报错。
6. root 下没有 git 身份与 Gitee 凭据，提交要显式指定 `user.name=qomolinux`、`user.email=linuxrenorg@163.com`，或改用 ck 身份。
7. `SHIFTED_SCAN` 配对字符串长度不一致触发断言（bases 多写一个引号），21 对 21 才对；大写字母与 space 令牌要单独补。
8. curl 测 `+` 键要写 `%2B`，否则被解析成空格返回 400，这不是代码问题。
9. 用相对移动当绝对坐标去点窗口会点飞（点出 Plasma 面板菜单、点到时钟），绝对定位必须走 `place`。

# 提交链

`269ed16`（0.3 三后端）→ `f9b9be7`（laptop 布局）→ `f28c0ab`（并入单文件、删 desktop）→ `ebcbd12`（/usr/bin wrapper）→ `6545e2b`（双标签 + Basic 认证）→ `ffb8315`（键盘页 QWERTY 与 /type）→ `e38fc1f`（控制键）→ `8866d94`（F1–F12）→ `2a723cc`（方向键实心三角）→ `b3a5a72`（三角文字对齐）→ `c17f7f8`（退格位置）→ `896348f`（数字页五排三格）→ `285cb08`（agent CLI 与截图）→ `b1322cb`（aiport 与绝对定位）。

仓库在 g9 的 `/home/data/mousekey`，Gitee 与 GitHub 双远端同步；本地工作副本在 `/home/user/Doubao/chats/38454553428600066/mousekey.py`，README 已单独成文。

# othertools 目录划分

同一仓库下的 `othertools/` 放的是日常运维脚本，和 mousekey.py 本身无关，但共用一套提交链。目录划分原则是「根目录放成品，`src/` 放需要整目录维护的源码」。

- 根目录：okgnb、okwebview、okpkg、okssh、okvpn、okvncs、okapps、okautorun、okddns-noip6、okddns-oray、okgit、okqn、okwebip.py、qq-auto、f21sys，共 15 个单文件成品，拷贝即用
- `src/`：目前只有 `okrp/`，Python 包形态，多文件、要整目录同步

判定口径看文件内容而不是看后缀。okgnb 里是 `SRC = """H4sIA..."""`，一段内嵌的 gzip+base64 源码包；okwebview 把 QtWebKit 的 C++ 宿主也内嵌在同一个 py 文件里。这类单文件自解压、源码或二进制内嵌的，都算成品，留在根目录直接 `cp` 到 `/bin`。

中途走过一次弯路：先把 15 个单文件全部 `git mv` 进 `src/`（`d1bae80`），发现成品被当源码后整批移回根目录，`src/` 只留 okrp（`5d6774f`）。okrp 的路径因此从 `othertools/okrp` 变成 `othertools/src/okrp`，外部脚本如果按旧路径取用要同步改。

仓库里搜过 `othertools/okgnb`、`othertools/okrp` 这类硬路径引用，除 okrp 内部说明外没有外部依赖，移动不会断链。
# othertools

日常运维中积累的一组独立小工具，以 Bash 为主，另有一个 Python 服务。每个脚本可单独拷贝使用，互不依赖；多数脚本首次运行会自行安装到 `/bin`、`/etc/init.d` 并生成 systemd 服务。

## 工具一览

| 工具 | 语言 | 用途 |
| --- | --- | --- |
| okgnb | sh+python3 | GNB 1.5.0.c 组网：源码内嵌、双守护、密钥打包 |
| okvpn | bash | PPTP VPN 客户端拨号与服务器配置 |
| okddns-noip6 | bash | 每步（meibu）IPv6 DDNS，附带 IPv6 默认路由维护 |
| okddns-oray | bash | 贝锐（花生壳）DDNS 更新 |
| okwebip.py | python3 | 按账号记录客户机最新 IP 的 Web 服务 |
| okapps | bash | apt 本地镜像与私有 deb 仓库构建、deb 打包改造 |
| okpkg | bash | 在 Slackware 上转换安装 deb 包 |
| okssh | bash | SSH 主机信息管理与自动输密码（含 scp/VNC 辅助） |
| okvncs | bash | VNC/xrdp 远程桌面部署，配合 frp 暴露端口 |
| okautorun | bash | 通用开机自启：执行 `/etc/okautorun` 中的命令 |
| okgit | bash | 一键提交并推送，带凭据缓存 |
| okwebview | python3 | SSH 下查看网页/登录：qt、pyqt、gtk、http 四后端自动选择 |
| okqn | bash | 基于 qshell 的七牛云存储同步与静态索引生成 |
| qq-auto | bash | Wine 环境下 QQ 自动登录 |

---

## 网络与组网

### okgnb

GNB 1.5.0.c 组网工具，源码内嵌在脚本里，不需要联网 clone。一次配置生成 `/etc/okgnb-id.conf`，之后由 `okgnb-attend` / `okgnb-keeper` 双守护互相看护：按 tun 逐个检查、逐个拉起，启动前先清同名残留接口，索引服务 `index-gnb` 也归守护管。二进制另存一份到 `/usr/local/lib/okgnb/lite-gnb`，`/tmp` 重启被清空后守护会自己补回。

```bash
sudo ./okgnb                          # 无参数：装自启并打印用法
sudo ./okgnb 2 33366680 80            # 本机号 2、密码、网段 80 → 1082 / gnb80 / 10.80.0.2
sudo ./okgnb 2 33366680 80 47.236.139.20   # 指定索引服务器
sudo ./okgnb build                    # 只编译（源码在脚本 SRC 段）
```

日常维护：

```bash
okgnb status         # 节点、接口、守护状态
okgnb start          # 起双守护
okgnb stop           # 停全部（lite-gnb + index-gnb + 双守护）
okgnb restart        # 重启
okgnb conn           # socket / udp / 端口 / 连接数上限
okgnb mksysd         # systemd 自启（Debian/Ubuntu/Loongnix）
okgnb mksysv         # SysV + rc.local 自启（Slackware，只装不启动）
okgnb index          # 开索引服务：写 /etc/okgnb.index，起 index-gnb -P -l 9188
okgnb rmindex        # 关索引服务
okgnb del <tun>      # 删单个 tun 的进程和配置行
okgnb rmlite         # 清掉本机节点配置
okgnb remove         # 完全卸载（含自启）
```

密钥打包（ed25519 互信，从老版 okgnb 拆出并整合）：

```bash
okgnb keygen 9 90                 # 生成 1099 密钥 + node/route/address 配置，并向已有机节点互铺公钥
okgnb pack 9 90 okgnb-1099.run    # 打成自解压安装包（头部 bash 安装器 + tar.gz）
okgnb usekey 1099                 # 用包里带来的密钥起节点（只加一行，不动别的 tun）
okgnb delkey 1099                 # 只删这个节点：停它的进程、摘配置行、删目录
```

密钥仓库 `/var/okgnb/keys/<nodeid>/`，安装后 `/usr/share/okgnb/<nodeid>/`；每套含 `node.conf`（nodeid/端口）、`route.conf`（0-199 正序）、`address.conf`（索引地址）、`security/`（私钥）、`ed25519/`（全部节点公钥）。互信靠 `_trust_sync()` 把每台公钥铺进所有节点目录。

内置服务器 `47.236.139.20`，接口名 `gnb<网段>`，节点号 `1000+末位`。

### okvpn

PPTP 拨号工具，同时支持客户端和服务器两种角色。无参数运行会交互式询问用户名、密码、服务器、是否设为默认路由，配置写入 `/etc/vpn-userscfg`，之后可用 `auto` 免输入拨号。

```bash
sudo ./okvpn                    # 交互式配置并拨号
sudo okvpn auto                 # 按 /etc/vpn-userscfg 自动拨号
sudo okvpn dns                  # 配置 VPN 侧 DNS
sudo okvpn iptables             # 生成 PPTP 所需防火墙规则
sudo okvpn defsrv               # 配置默认路由
sudo okvpn srvuser <用户> <密码> # 服务器端添加账号（写 chap-secrets）
```

别名 `lro` 对应内置服务器 `101.36.228.59`。脚本末尾附有一份 Perl 版 pptpsetup 源码备用。

### okddns-noip6

守护循环，维护 IPv6 默认路由，并在全局 IPv6 地址变化时向每步（meibu）上报。

```bash
sudo ./okddns-noip6
```

配置文件 `/etc/noip.cnf`，字段：

```bash
addr=你的域名
pass=密码
```

上报地址为 `http://v6.meibu.com/v6.asp?name=...&pwd=...`，地址未变化时不重复请求。

### okddns-oray

贝锐（花生壳）DDNS。先用 `nc` 探测目标地址 22 端口判断当前 IP 是否已经生效，未生效才调用更新接口，避免频繁请求。

```bash
sudo ./okddns-oray
```

配置文件按通配 `/etc/okddns-oray*.cnf` 加载，可同时放多个：

```bash
addr=你的域名
user=用户名
pass=密码
```

更新接口：`http://ddns.oray.com/ph/update?hostname=...`。

### okwebip.py

按账号记录最新访问 IP 的轻量 Web 服务，自带 systemd 部署和客户机上报脚本生成。

```bash
# 前台运行
python3 okwebip.py

# systemd 部署（默认端口 3099）
sudo python3 okwebip.py install
sudo python3 okwebip.py install --port 9399
sudo python3 okwebip.py status
sudo python3 okwebip.py uninstall

# 生成客户机上报脚本
python3 okwebip.py gen-client --account g2 --server http://47.236.139.20:3099
```

接口（后台前缀 `ADMIN_PATH`，默认 `address`）：

- `GET /<ADMIN_PATH>/<账号>`：记录访问者自身 IP，覆盖旧值
- `GET /<ADMIN_PATH>/<账号>?ipv6=240e:...`：同时记录上报的 IPv6
- `GET /<ADMIN_PATH>/client/<账号>?server=<URL>`：下发该账号的上报脚本
- `GET /<账号>`：纯文本返回最新 IP（优先 IPv6）

---

## 软件包与源

### okapps

apt 本地镜像、私有仓库构建和 deb 包改造的综合工具。首次运行生成 `/etc/okapps` 主配置（仓库名、镜像目录、发布服务器等），子命令如下：

```bash
okapps setup                 # 初始化环境
okapps deb <包.deb>          # 按架构归类 deb 到仓库目录
okapps tb                    # bind 挂载本地镜像，生成全套 deb/deb-src 源条目
okapps down                  # 爬取 apt 仓库索引，生成下载脚本
okapps look                  # 查看索引
okapps build                 # 构建仓库（生成 apt 列表、签名、客户端安装脚本）
okapps jicons                # 提取 deb 内图标
okapps uos <包.deb>          # 改造为 UOS 应用格式（补 appid 等）
okapps rebuild <包.deb>      # 解包重打（Electron 应用路径改造等）
okapps relib                 # 合并 libs 仓库列表
okapps n <名称> <版本> <架构> # 打包 NW.js 应用
okapps e <名称> <版本> <架构> # 打包 Electron 应用，自动下载对应运行时
okapps auto                  # 自动化执行
okapps ftp                   # 上传相关操作
```

支持 amd64、i386、arm64、mips（loongson）、loongarch64 等架构归类；Electron/NW.js 的 mips64el 运行时使用华为云镜像。

### okpkg

在 Slackware 上安装 deb：`ar` 解包 deb，按 Slackware 布局重打成 txz，再调用 `installpkg`/`upgradepkg`。

```bash
okpkg <包名.deb>      # 转换并安装单个 deb
okpkg xzdeb [参数]   # 爬 apt 仓库索引，生成 .down 下载脚本
```

配置文件 `/etc/okpkg.conf`（root 首次运行时自动从脚本中剥离生成）。只用于安装应用层软件，不替换系统组件。

---

## 远程与自动化

### okssh

管理常用 SSH 主机，配置存在 `~/.okssh/`。没有 sshpass 时用 pynput 模拟键盘自动输入密码。

```bash
okssh setup                      # 安装到 /bin 并尝试装 sshpass
okssh add <名称> <主机> [端口]    # 添加主机
okssh add <名称>                 # 按已有配置更新
okssh edit <名称>                # 编辑主机配置
okssh pass <名称>                # 调用该主机连接
okssh v<名称>                    # VNC 连接辅助（krdc）
```

scp 封装：

```bash
okssh ul <名称> <本地路径>           # 上传
okssh dl <名称> <远程路径> [本地路径] # 下载
```

### okvncs

一键部署 VNC 远程桌面：创建 `vncuser`、生成 xstartup（全屏终端）、启动 vncserver，并通过 okfrp 暴露 5900/5800 端口；也支持 xrdp。

```bash
sudo ./okvncs              # 安装依赖并完整部署
okvncs start               # 守护方式启动
okvncs xrdp                # 安装配置 xrdp
okvncs vncpw reset         # 重置 VNC 密码
```

VNC 密码文件 `/etc/okvnc.pass`，显示号从 50 起。部署时同时 frp 映射 22、5900、3389。

### okautorun

通用开机自启框架。安装后每次开机执行 `/etc/okautorun` 中的内容。

```bash
sudo ./okautorun                  # 安装服务
okautorun edit                    # 编辑 /etc/okautorun
okautorun start                   # 立即执行一次
okautorun "<命令>"                # 追加一条自启命令
```

同时提供 SysV init 头和 systemd 服务，两类系统都能用。

### okgit

在当前仓库一键 `git add -A && git commit && git push`，凭据缓存到 `~/.git-credentials`，无图形界面也可运行。

```bash
okgit                # 提交并推送到 origin
okgit github         # 推送到指定 remote
```

GitHub 推送须使用 PAT 或 SSH 密钥（账号密码已不支持），Gitee 仍可用密码；凭据按 remote 分别存在 `~/.gituserpass*`。

### okqn

基于 qshell 的七牛云同步工具。读取 `qn-*.conf` 配置（`name` 桶名、`dir` 本地目录、`title` 索引标题），生成 `/bin/okqn-<名称>` 独立实例并注册开机服务。

```bash
sudo ./okqn                 # 按 qnconf/qn-*.conf 生成各实例
okqn-<名称> start           # 启动同步循环
okqn-<名称> html            # 只生成静态 HTML 索引
okqn-<名称> down            # 拉取/校验本地文件
okqn-<名称> del             # 清理远端多余文件
okqn-<名称> setup           # 重建 systemd 服务
```

同步使用 `qshell qupload2`，自动生成目录 `index.html`；对 iso/rpm/tgz/deb 等大文件设置下载类型；凌晨 3 点额外执行一次远端清理，删除本地已不存在的对象。

### qq-auto

Wine（或 CrossOver）环境下自动启动 QQ 并输入密码登录。

```bash
./qq-auto
```

首次运行生成 `~/.qq.pass` 模板，填入后再运行：

```bash
pp=QQ密码
xx=850        # QQ 图标屏幕坐标 x
yy=520        # 坐标 y
ss=23         # 启动等待秒数
```

脚本自动查找 Wine 目录或 CrossOver 菜单中的 QQ，双击后用 pynput 输入密码并回车。

---

### okwebview

SSH 下使用的轻量网页工具，按场景自动选择渲染后端。四个后端共用一套命令，`open / js / text / forms / fill / click / shot` 都能用在同一套操作习惯上。

| 后端 | 依赖 | 特点 |
| --- | --- | --- |
| qt | qtbase5-dev、libqt5webkit5-dev | C++ 宿主源码内嵌在脚本里，首次运行自动 qmake+make 编译，无头可跑 |
| pyqt | python3-pyqt5、python3-pyqt5.qtwebkit | 纯 Python 进程内调用 QtWebKit，无头可跑 |
| gtk | python3-gi、gir1.2-webkit2-4.0 | WebKitGTK，必须有真实 X（`DISPLAY=:0 XAUTHORITY=~/.Xauthority`） |
| http | 无 | 纯标准库，只解析 HTML 表单，不执行 JS、不渲染 |

默认 `--backend auto`，按 qt → pyqt → gtk → http 顺序探测，用第一个可用的；探测失败会自动降级，不会中断。

```bash
./okwebview --list-backends                      # 看各后端可用性
./okwebview https://example.com                  # auto，进交互模式
./okwebview https://example.com --js "document.title"
./okwebview https://example.com --shot page.png   # qt / pyqt 支持截图
./okwebview http://192.168.31.1 --wait 2000 --js "document.querySelectorAll('input').length"  # 动态页面先等 JS 跑完
./okwebview -b gtk http://192.168.31.1           # 强制 GTK（路由器这类 JS 登录页）
./okwebview -g http://192.168.31.1               # 等价写法
./okwebview -d https://mirrors.aliyun.com/ubuntu/ls-lR.gz -o t.gz -t 4
```

#### 下载（纯标准库，不用 wget/curl）

支持的协议与写法：

| 协议 | 多线程 | 续传 | 备注 |
|---|---|---|---|
| http / https | 是（服务器支持 Range 且 ≥1MB） | 单线程时自动从已有文件续传 | `-k` 忽略证书 |
| ftp | 否 | 是（服务器支持 REST） | 大块 256KB 传输 |
| file | 否 | — | 本地复制，带进度 |
| ed2k | 是（多 peer 分片窗口并发） | 是（多分片按 hashset 校验后续传） | 电驴 eMule 客户端协议 |

认证用 `-u 用户:密码`，或直接写在 URL 里 `https://user:pass@host/...`，凭据会被剥出，不会带进请求路径。

```bash
./okwebview -d https://example.com/big.iso -o big.iso -t 4
./okwebview -d file:///tmp/a.tar.gz -o a.tar.gz
./okwebview -d ftp://ftp.gnu.org/gnu/hello/hello-2.10.tar.gz
./okwebview -d https://example.com/priv.zip -u user:pass
./okwebview -d https://example.com/big.iso -t 1          # 单线程，可断点续传
./okwebview -d https://example.com/big.iso --no-resume   # 强制从头下
./okwebview -d https://example.com/big.iso --retries 5   # 失败重试次数
```

交互里 `d URL [文件名] [线程数]`，也可以 `d 编号` 下链接列表里的那一条。多线程分段时目标文件已存在会直接重下（分段位置未知），要续传就用单线程。

#### BitTorrent（纯标准库，不依赖 libtorrent）

```bash
./okwebview -d ./xxx.torrent -o ./download            # 本地种子
./okwebview -d https://example.com/xxx.torrent -o .    # 在线种子
./okwebview -d ./xxx.torrent --bt-peer 1.2.3.4:6881    # 手动补 peer
./okwebview -d ./xxx.torrent --bt-pieces 5            # 只下前 5 个分片（测试）
./okwebview -d "magnet:?xt=urn:btih:..." -o .          # 磁力链接（DHT 取元数据）
./okwebview -d ./xxx.torrent --bt-seed 300             # 下完后继续做种 300 秒
./okwebview -d ./xxx.torrent --no-dht                  # 只用 tracker/手动 peer
```

支持：BEP 3 种子解析、HTTP/HTTPS 与 UDP(BEP 15) tracker、WebSocket(`ws/wss`) tracker、TCP 直连对等、BEP 19 webseed、逐分片 SHA1 校验、多文件按目录落盘、已下载分片自动跳过续传；BEP 5 DHT（节点引导、get_peers 迭代查找、announce_peer、被动应答）；BEP 9/10 扩展协议与磁力链接取元数据；BEP 11 PEX（接收并在做种连接里下发）；BEP 14 LSD 组播发现；被动监听端口做种上传（含 bitfield、request 应答、ut_metadata 下发）。

IPv6：DHT 双栈（IPv4 `nodes` + IPv6 `nodes6`，`values` 按连接族解析，v6 引导走域名 AAAA，并会用 v4 节点返回的 `nodes6` 当种子节点）；对等连接、监听端口（双栈 `::` 监听，IPv4 映射可连）、HTTP tracker 的 `peers6`、UDP tracker 按域名解析结果选 IPv4/IPv6 均支持；手动 peer 写 `[2001:db8::1]:6881` 即可。

已知限制：LSD 只有 IPv4 组播 239.192.152.143:6771（BEP 14 本身只有 IPv4 定义）；不做全量 DHT 爬虫；不做上传限速、不做选择性下载全部文件；WebSocket tracker 走纯文本 announce，未在真实服务上验证过。

#### eD2K / 电驴（纯标准库，不依赖 aMule/eMule）

```bash
./okwebview -d "ed2k://|file|xxx.exe|3389035|3D366ED505B977FC61C9A6EE01E96329|/" -o .
./okwebview -d "ed2k://..." --ed2k-peer 1.2.3.4:4662      # 手动指定 peer
./okwebview -d "ed2k://..." --ed2k-servers 1.2.3.4:4232   # 手动指定服务器
```

支持：自写 MD4（RFC1320）与 eD2K 哈希（分片 9728000 字节、片哈希串接再 MD4；单分片文件直接用文件 MD4）；server.met 解析（默认 upd.emule-security.org）；服务器 LOGIN 与 GET_SOURCES（登录需带服务器能力标签，只发名字/版本会被静默丢包）；客户端 HELLO、EMULEINFO、REQUESTFILENAME、SETREQFILEID/FILESTATUS、HASHSETREQUEST、STARTUPLOADREQ、REQUESTPARTS/SENDINGPART；按 FILESTATUS 位图只向该 peer 实际持有的分片要数据；多 peer 并行握手筛选（试拉一个块确认真的有数据），再按分片窗口并发拉取；多分片用 hashset 逐片 MD4 校验；已存在且校验通过的分片直接跳过（续传）。

实测：真实 eMule peer 下 `eMule0.50a-Installer.exe`（3389035 字节），MD4 `3D366ED505B977FC61C9A6EE01E96329` 与链接一致；20MB/3 分片文件 hashset 全片校验通过；g9（Ubuntu 20.04）与 g2（Loongnix mips64 / Python 3.7）两机各自下完，sha256 完全相同（`28411261cb3f...c832`）。

已知限制：只做 eD2K（TCP 服务器 + 客户端协议），不做 Kad（UDP Kademlia）；不做上传共享、积分、好友槽；eD2K 协议本身是 IPv4，IPv6 只在 BitTorrent/DHT 那条线支持；冷门文件可能全无源。


互通情况：已与 Transmission 2.94 实测互通（5MB/20 分片单文件种子，4 线程下载完成后整文件 SHA1 与源一致）。针对其回包省略 length 字段的情况做了自适应解析，并给每条连接分配独立 peer id 避免被对端按重复 ID 断开。

交互命令（单字母即可，长名同样可用）：

| 键 | 作用 |
| --- | --- |
| o URL | 打开网页 |
| j 表达式 | 执行 JavaScript |
| t / m | 纯文本 / HTML |
| i / u | 标题 / 地址 |
| g 关键词 | 搜索（默认必应，可用 OKWEBVIEW_SEARCH 换引擎） |
| f / l | 表单 / 链接 |
| v 选择器 值 | 填值 |
| c 选择器 | 点击 |
| s 文件 | 截图 |
| p k=v | POST（http） |
| k | Cookie（http） |
| d URL [文件名] [线程数] | 多线程分段下载（http/https/ftp/file），纯标准库 |
| w 毫秒 | 等待 |
| b [qt\|pyqt\|gtk\|http] | 查看或切换后端 |
| q | 退出 |

查看内嵌的 C++ 源码可直接搜脚本里的 `QT_CPP_SOURCE`。

## 通用约定

- 需要 root 的操作脚本内部会自动 sudo 提权，部分脚本首次运行会把自身拷贝到 `/bin`。
- 服务类脚本同时生成 SysV init 脚本（`/etc/init.d/`）和 systemd unit（`/etc/systemd/system/`），在两类系统上均可部署。
- 配置统一放在 `/etc` 或用户家目录的点文件中，脚本内不写死业务密码。
- 依赖按工具不同主要为：`pynput`（Python3）、`sshpass`、`qshell`、`vnc4server`、`git`、`wine`，各脚本在 setup/install 时会尝试自行安装。

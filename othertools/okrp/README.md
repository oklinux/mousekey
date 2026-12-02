# okrp（ok reverse proxy）

单程序反向代理：`srv` 监听接入，`cli` 把本地端口转发到远端内网端口。纯 Python 标准库，无第三方依赖，GPLv2。

链路顺序：IPv6 直连 → IPv4 P2P 打洞 → DHT 小流量。不中转业务流量：公网 relay 只在 P2P 建立阶段用来发现自己的公网映射，链路一通数据就走两端直连；relay 不可用时回落 DHT 小流量，不和 okddns 联动。

## 当前进度

| 阶段 | 内容 | 状态 |
|---|---|---|
| 1 | 基础骨架：TCP 隧道、Ed25519 握手验签、`.okr` 解析、心跳、重连、status | 完成 |
| 2 | DHT publish/lookup（Kademlia，记录签名校验） | 完成 |
| 3 | IPv4 P2P 打洞（同端口 listen+connect 混合） | 完成（对称 NAT 结论见下） |
| 4 | DHT 小流量通道（分片、滑窗、限速、反向拨号） | 完成 |
| 5 | 安全加固：隧道加密、单连接多路复用、结构化日志、状态接口 | 完成 |
| 5.1 | 系统服务化：SysV/rc.d 脚本、systemd 单元、SIGTERM 优雅退出、SIGHUP 热重载 | 完成 |
| 5.2 | IPv4 打洞强化：端口区间、三类探测、真同时打开、自连检测、快速失败、成功记忆 | 完成 |
| 5.3 | OpenGNB 网段识别：打洞跳过虚拟网段，本机地址枚举排除 gnb 接口 | 完成 |
| 5.4 | 设备标识改为网卡 MAC：握手携带、白名单准入、启动与状态展示 | 完成 |
| 5.5 | DHT 打洞信令多候选 + TCP 打洞真实链路验证 | 完成 |
| 5.6 | TCP 映射发现接进主链路：真实 NAT 下同时打开直连，不依赖 OpenGNB | 完成 |
| 5.7 | 部署布局固化为三机 systemd 服务，新增 `okrp dhtd` 常驻引导节点 | 完成 |
| 5.8 | relay 兼做 DHT 引导，两端配置压到单个 `tcp_relay` 字段 | 完成 |
| 5.9 | DHT 引导去单点化：引导点支持域名与多候选、路由表落盘、启动先读缓存 | 完成 |
| 5.10 | 公共 DHT 名字解析：relay 地址存进 BitTorrent DHT，端点按名字取回 | 完成 |
| 5.11 | relay 身份验签：签名覆盖名字+地址+时间戳，候选失败自动换下一个 | 完成 |
| 5.12 | 零基础设施信令：公共 STUN 发现映射 + 公共 tracker/DHT 交换地址，`tcp_relay = stun` 一个词 | 完成 |
| 6.0 | UDP 传输层：UDP STUN + 双向打洞 + 窗口重传可靠流，真实 NAT 下打通并承载 ssh | 完成 |
| 6.1 | IPv6 优先：链路顺序改为 IPv6 直连 → UDP 打洞 → TCP → DHT，服务端 p2p 双栈 | 完成 |
| 6.2 | 打洞节流：候选分批展开 + 轮间隔，服务端接入后守流不换 socket，消除空转 | 完成 |
| 6.3~6.9 | 空转根治：候选取最新、同批不重扫、按已知对端收窄、只打最新 4 个端口、去掉 PUNCH 乒乓、握手等数据线程化 | 完成 |
| 7.0 | 配置生成与安装：`--make` 生成配置、`--inst` 装成 systemd 服务 | 完成 |
| 7.2 | HTTP 代理：本地起代理端口，经隧道访问对端内网任意 HTTP/HTTPS 服务 | 完成 |

当前版本 **0.7.2**。

版本号约定：只走 `0.x`，不设 `1.0`。第二位跟阶段号绑定（阶段 7 → 0.7.x），
第三位是同阶段内的修补。

## 用法

```bash
okrp srv -c /etc/okrp/server.ini          # 服务端
okrp cli -c /etc/okrp/ssh.okr             # 单份配置
okrp cli --dir /etc/okrp                  # 批量加载 *.okr
okrp status                               # 人读状态
okrp status --json                        # 机器可读（agent 用）
okrp keyinfo                              # 本机公钥与指纹
okrp symnat                               # 对称 NAT 打洞验证（本机自测）
```

## 隧道加密（阶段 5）

握手时就地协商，不额外增加往返：

1. 双方在 `HELLO` / `HELLO_ACK` 里各带一个临时 X25519 公钥，这个公钥被原有 Ed25519 签名一起覆盖，中间人改不了；
2. 双方算 `X25519(私钥, 对端公钥)`，再用 `HKDF-SHA256(salt=客户端nonce||服务端nonce, info="okrp-v1")` 派生出四个 32 字节密钥（两个方向各自的加密密钥与 MAC 密钥）；
3. 握手之后所有帧都走 `T_ENC`：`seq(8) || ChaCha20(inner) || HMAC-SHA256[:16]`，每方向独立计数，接收方要求 `seq` 严格连续，跳号/重复/篡改一律断链；
4. 加密在 `Link` 层统一加锁，多线程发送也不会串序号。

算法都是自实现并通过公开测试向量：X25519（RFC 7748 向量）、ChaCha20（RFC 8439 §2.4.2 向量）、HKDF-SHA256（RFC 5869 用例 1）。

配置（默认都开）：

```ini
# server.ini
crypto_enable = true      # 是否接受加密
crypto_required = false   # 打开后拒绝明文客户端（fail closed）
```

```ini
# *.okr
[link]
crypto: 1                 # 0 = 不加密
crypto_required: 1        # 1 = 服务端不支持加密就拒绝连接
```

实测：两端都开启时 `加密=1`；服务端 `crypto_required=1` 而客户端 `crypto:0` 时服务端日志记
`服务端要求加密，但客户端未启用` 并断开。纯 Python 的 ChaCha20 是本工具的主要性能瓶颈，加密后吞吐约 0.5–1.1 MB/s（见下）。

## 单连接多路复用（阶段 5）

一条物理连接上跑多条流，帧类型 `T_STREAM`：`sid(4) || flags(1) || body`，
flags 为 `1 OPEN / 2 DATA / 3 CLOSE / 4 OPEN_OK / 5 OPEN_FAIL`。

- 客户端每份配置维护一个最多 4 条物理连接的池，本地连接进来就分配一个 `sid`，不再每条本地连接都重新握手；
- 每条流有独立接收队列和下发线程，慢连接不会卡住同一条物理连接上的其他流；
- 服务端 `_session` 同时兼容老的 `T_OPEN/T_DATA` 单流帧，服务端 `mux_enable = false` 时客户端自动回退到单流；
- `*.okr` 里 `mux: 0` 可单独关掉。

## 状态接口（阶段 5）

三种读法，内容一致：

1. **状态文件**：`/run/okrp/state.json`（cli）与 `/run/okrp/server-state.json`（srv），不可写时退到 `~/.okrp/`，权限 0600，每 3 秒刷新；
2. **命令行**：`okrp status --json [--role cli|srv]`，直接打印上面两份的合并结果；
3. **HTTP 只读接口**：`server.ini` 里 `status_addr = 127.0.0.1:7801`，`GET /` 返回同一份 JSON。

字段包括：`okrp` 版本、`pid`、`uptime`、`bind`/`port`、`dev`、`fingerprint`、`crypto_enable`/`crypto_required`/`mux_enable`、`conns`、`crypto_conns`、`active_streams`、`bytes_in`/`bytes_out`、`rejected`；cli 侧每条隧道还有 `state`、`link`、`encrypted`、`mux`、`streams`、`bytes_in`/`bytes_out`、`last_error`。

日志可切 JSON（一行一条，便于 agent 解析）：

```ini
log_format = json     # text | json
```

## 权限与部署

- 私钥只需要读权限：`chmod 600 /etc/okrp/*.key`，`cli` 与 `srv` 都以普通用户运行即可，只有端口 < 1024 时才需要 `setcap` 或 root。
- `.okr` 里含远端公钥与地址，建议 `chmod 600`；`server.ini` 含绑定地址与白名单，同样建议 0600。
- 状态文件与 HTTP 接口包含设备名、端口、指纹、流量计数，只应给本机或受信内网看：`status_addr` 建议只绑 `127.0.0.1`，不要把 7801 暴露到公网。
- 常用排查：`ss -ltnp | grep 7000` 看服务端在不在听；`okrp status --json` 看 `state` 与 `last_error`；服务端 `WARNING` 行会带具体失败原因（目标端口拒绝、签名校验失败、加密帧校验失败等）。

## 系统服务：SysV / systemd

两种方式共用一份配置：`/etc/okrp/service.conf`（可由环境变量 `OKRP_SERVICE_CONF` 改路径），里面描述「跑哪个角色、用哪份配置、pid/日志放哪」。示例见 `service.example.conf`：

```
OKRP_ROLE=srv
OKRP_CONF=/etc/okrp/server.ini
OKRP_KEY=/etc/okrp/server.key
OKRP_BIN=/usr/bin/okrp
PIDFILE=/run/okrp/okrp.pid
LOGFILE=/var/log/okrp/okrp.log
OKRP_STOP_WAIT=10
```

`OKRP_BIN` 允许带参数（如 `OKRP_BIN="python3 /opt/okrp/okrp.py"`），适合还没装到 `/usr/bin` 的场合。`RUNAS=okrp` 时若以 root 启动会切到该用户。

**SysV / rc.d**

```
install -m 755 okrp.init /etc/init.d/okrp          # Debian/Ubuntu
# 或 Slackware：install -m 755 okrp.init /etc/rc.d/rc.okrp
ln -s ../init.d/okrp /etc/rc2.d/S90okrp            # 开机自启（按发行版惯例）
sh /etc/init.d/okrp start
sh /etc/init.d/okrp status
sh /etc/init.d/okrp reload      # 发 SIGHUP，热重载白名单/加密/复用/日志级别
sh /etc/init.d/okrp stop
```

脚本是 POSIX sh，不依赖 start-stop-daemon：启动时由子进程自己写 pid 文件（`$$` 在 `exec` 前后不变），所以 pid 一定指向真正的 okrp 进程，不会出现 pid 复用误判。`status` 会再校验 `/proc/<pid>/cmdline` 里是否含 `okrp`。`stop` 先 SIGTERM 等 `OKRP_STOP_WAIT` 秒，超时才 SIGKILL。

**systemd**

```
install -m 644 okrp.service        /etc/systemd/system/
install -m 644 okrp-client.service /etc/systemd/system/   # 只跑客户端时才装
systemctl daemon-reload
systemctl enable --now okrp
systemctl reload okrp            # == ExecReload: kill -HUP，热重载上面那几项
systemctl status okrp
journalctl -u okrp -f
```

`okrp.service` 默认 `User=okrp`、`ProtectSystem=strict`、`ReadWritePaths=/run/okrp /var/log/okrp`，因此这两个目录要提前建好并 `chown okrp:okrp`。`okrp-client.service` 用 `--dir ${OKRP_CONF}` 批量加载目录下所有 `.okr`；只有一份配置时把 `ExecStart` 改成 `cli -c /etc/okrp/ssh.okr`。

私钥路径写在 `server.ini` 的 `host_key=/etc/okrp/server.key`，不要塞进 `ExecStart`——systemd 不会把变量按空格拆成多个参数。要加别的命令行参数（如 `--reverse-dev`）用 `systemctl edit okrp` 写 override，覆盖整条 `ExecStart`。

**热重载覆盖范围**：`ip_whitelist`、`crypto_enable`、`crypto_required`、`mux_enable`、`log_level`。改 `bind_addr`/`control_port` 这类监听参数必须 restart，reload 不会动它们（避免已建立的隧道断开）。若新配置写错，reload 只打一条 WARNING 并保留旧配置，服务不中断。

## 设备标识（阶段 5.4）

公钥不适合当标识符。它是公开信息，会出现在 DHT 记录、状态文件、日志里，谁都能抄一份贴到自己机器上自称是那台设备。标识符应该是跟这台机器绑定的标签，认证则交给 Ed25519 签名——两件事分开。

`okrp_ident.py` 取**本机第一块网卡的 MAC** 作为标识：

- 优先级：有默认路由的接口 → 有 `/sys/class/net/<if>/device` 的物理网卡 → 其它非虚拟网卡
- 跳过虚拟接口：`lo`、`gnb*`、`docker*`、`veth*`、`br-*`、`virbr*`、`tun*`、`tap*`、`wg*`、`sit*`、`ppp*`、`dummy*` 等
- 握手报文带两个字段：`mac`（明文，方便运维核对）和 `mid`（MAC 的 SHA-256 前 12 位，做标识不泄露原值）

启动时：

```
INFO 本机标识 enp3s0/00:23:9e:05:b3:48 (7bd22670312e)
```

服务端接入时：

```
INFO 客户端 10.80.0.2 设备=oukan-pc mac=00:23:9e:05:b3:48 标识=7bd22670312e 指纹=SHA256:... 加密=1 mux=1
```

**白名单**（`server.ini`）：

```
allow_mac=00:23:9e:05:b3:48,c8:cb:b8:12:18:27
```

逗号分隔，可以写明文 MAC，也可以写 `mid`。不在名单里的直接拒绝，日志给 `MAC 不在白名单: xx:xx:...`。

不想上报标识时，`.okr` 的 `[link]` 段写 `mac=0`。

**安全边界**：MAC 可以随意伪造，`allow_mac` 只是准入过滤，不能替代验签。真正的身份保证仍然是握手阶段的 Ed25519 双向验签加可选的 `sshkey` 指纹比对；白名单的作用是不让无关设备进入握手流程、少暴露一点服务端信息。

## 对称 NAT 验证（阶段 5 补做）

内网造不出真实对称 NAT，因此提供 `okrp/symnat` 的用户态模拟器（`okrp_symnat.py`）：内网口收包、公网口发包，`cone` 模式对同一内网 socket 复用公网端口，`symmetric` 模式按目标分配不同端口，并按真实 NAT 做入向过滤（只放行内网访问过的目标）。

```
$ python3 okrp_symnat.py --rounds 10
cone      锥形 NAT  成功 10/10
symmetric 对称 NAT  成功 0/10
```

结论：锥形 NAT 下双向打洞可用；对称 NAT 下每换一个目标就换公网端口，双方预测端口失效，打洞必然失败——这类环境只能退回 DHT 小流量通道（阶段 4）。

## TCP 打洞真实链路验证（阶段 5.5）

`okrp_symnat.py` 测的是 UDP 行为，不能直接推断 TCP。所以另做一个工具，用一台公网机器当 rendezvous，让两台位于不同 NAT 后的真实主机互相打洞，把"TCP 同时打开到底能不能成"实测出来。

三个角色：

```sh
# 公网机器（如 VPS）
python3 okrp_holepunch.py relay --port 9101 --probe-port 9102

# NAT 后的两台机器，id 不同、本地端口不同
python3 okrp_holepunch.py peer --id A --relay <公网IP>:9101 --probe <公网IP>:9102 --port 7793
python3 okrp_holepunch.py peer --id B --relay <公网IP>:9101 --probe <公网IP>:9102 --port 7794
```

流程分四步：

1. peer 用固定本地端口连 relay 信令口，relay 记下它看到的源地址 `(IP, Port)`，这就是该端口在 NAT 上的映射；
2. peer 用**同一个本地端口**再连 relay 的探测口，比较两次被看到的映射端口：相同 → 映射与目的地无关（锥形）；不同 → 对称 NAT；
3. relay 把两端的映射互相告知；
4. 双方各自 bind 本地端口，同时 `listen` 和 `connect` 对方映射，入向 SYN 与出向 SYN 交叉，建立连接后互发一行数据做双向确认。

### 实测结果

g2 与 g9 分别位于 192.168.31.0/24 和 192.168.71.0/24 两个私有网段，经公网 VPS 做 rendezvous：

```
[g2] relay 看到的映射 106.111.16.58:38899
[g2] 探测映射 106.111.16.58:38899 → NAT 判定 cone（同一本地端口对不同目的用同一映射）
[g2] 对端映射 114.92.168.69:9224，开始打洞（本地端口 7793）
[g2] 出向 connect 转 ESTABLISHED，同时打开成立
[g2] 双向确认成功：收到 'PING g9'

[g9] relay 看到的映射 114.92.168.69:9224
[g9] 探测映射 114.92.168.69:9224 → NAT 判定 cone
[g9] 对端映射 106.111.16.58:38899，开始打洞（本地端口 7794）
[g9] 出向 connect 转 ESTABLISHED，同时打开成立
[g9] 双向确认成功：收到 'PING g2'
```

两端出口 IP 不同（106.111.16.58 / 114.92.168.69），私网也不同，连续多轮复测都成功，映射端口保持不变（38899 / 9224）。两边都是 `via=dial`，也就是双向 SYN 在 NAT 上交叉后由内核转 `ESTABLISHED`——这是真正的 TCP 同时打开，不是"一方监听一方连"。

### 这条路径对 okrp 的意义

之前所有标称"P2P 直连"的测试都跑在 OpenGNB 的 10.80.0.0/24 虚拟平面上，第一轮探测必然 `open`，`okrp_punch.simultaneous()` 从未被真正触发。现在这条约束被解开：本机实测证明，当两端 NAT 都是锥形（同一本地端口对不同目的地复用同一映射）时，TCP 同时打开能稳定成立。

要把它接进 okrp 主链路还差一步：DHT 的 `observe` 拿到的是 **UDP** 映射地址，而 TCP 与 UDP 的 NAT 映射相互独立，不能直接拿来当 TCP 打洞的目标。需要补一个基于 TCP 的地址交换（性质与本工具的 relay 相同），这部分尚未实现。

## TCP 打洞直连（阶段 5.6）

阶段 5.5 验证了"锥形 NAT 下 TCP 同时打开能成"，但只在独立工具里成立。这一步把它接进 okrp 主链路：客户端和服务端在真实 NAT 下直接同时打开，数据不经过任何中继。

### 为什么需要一台 relay

打洞必须知道自己在公网上的 TCP 地址。DHT 的 `observe` 拿到的是 **UDP** 映射，NAT 对 TCP 和 UDP 是两套独立映射表，UDP 的公网端口拿来打 TCP 一定不通。所以需要一台公网机器，让两端各自连上去，由它告诉两端"我在 TCP 层看到你是什么地址"。

这台机器只做地址发现，不转发任何数据：

```sh
okrp tcpstun --port 9201        # 公网机器上跑
```

它收到连接后回一行 `MY <ip> <port>` 并**保持连接不关**——连接一断，NAT 上的映射表项就过期了。

### 两端怎么配置

服务端 `server.ini`：

```ini
tcp_relay = 47.236.139.20:9201
dht_bootstrap = 10.80.0.2:7800
dev = g9srv
```

客户端 `.okr`：

```ini
[link]
dev = g9srv
dht = 10.80.0.2:7800
tcp_relay = 47.236.139.20:9201
```

也可以命令行覆盖：`okrp cli -c x.okr --tcp-relay 47.236.139.20:9201`。

### 流程

1. 两端各自连 relay，拿到自己的 TCP 公网映射，连接保持不断；
2. 通过 DHT 的 signal 存储交换映射（键是 `<对端设备名>:tcp`，存的是 relay 观测到的 TCP 地址，不是 DHT 自己 observe 的 UDP 地址）；
3. 双方各自 bind 本地端口，同时 `listen` 与 `connect` 对方映射；
4. 建好的连接直接进入正常握手流程（Ed25519 验签、MAC 标识、加密、多路复用全部照旧）。

服务端必须也主动发起：TCP 同时打开要求双方都往对方映射发 SYN，只有一方发的话入向 SYN 到不了对方的 `SYN_SENT` socket。

### 实测

g2（192.168.31.0/24，出口 106.111.16.58）与 g9（192.168.71.0/24，出口 114.92.168.69）通过公网 relay 交换映射：

```
[g2 cli] TCP 映射发现 本地端口 44446 → 公网 106.111.16.58:40713
[g2 cli] 本地连接 127.0.0.1:38084 进入 web
[g2 cli] TCP 打洞成功 114.92.168.69:10917（本地端口 44446）

[g9 srv] TCP 映射发现 本地端口 45134 → 公网 114.92.168.69:10917
[g9 srv] 同时打开：入向 SYN 到达（106.111.16.58:40713）
[g9 srv] TCP 打洞接入 106.111.16.58:40713（设备 oukan-pc）
[g9 srv] 客户端 ... 加密=1 mux=1
[g9 srv] 多路流建立 设备=oukan-pc 流=1 -> 127.0.0.1:19222
```

本地 python 客户端连 `127.0.0.1:19221` 发一行数据，g9 上的 echo 服务原样回显，全程约 3 秒（含 DHT 通告往返）。这条链路完全不经过 OpenGNB 的 10.80.0.0/24 虚拟平面。

### 限制

- 两端 NAT 必须是对称性较弱的类型（地址无关映射）。任一端是对称 NAT 时，对端拿到的端口只对 relay 有效，打洞会失败，此时需要回退到 DHT 小流量。
- relay 是单点，必须公网可达；只传两行文本，带宽开销可以忽略。
- 服务端每 3 秒轮询一次映射，同一地址 20 秒内只重试一次，避免空转打洞。

## 部署布局

只有三样东西，一台公网机器 + 两端各一个字符串。

| 机器 | 装什么 | 跑什么 |
|---|---|---|
| 公网 VPS | `/usr/lib/okrp` + `/usr/bin/okrp` | `okrp-relay.service` |
| 服务端 | 同上 | `okrp.service` |
| 客户端 | 同上 | `okrp-client.service` |

`/usr/bin/okrp` 是七行包装脚本：

```python
#!/usr/bin/env python3
import sys
sys.path.insert(0, '/usr/lib/okrp')
from okrp import main
sys.exit(main())
```

**公网 VPS** —— 一个进程同时当 TCP relay 和 DHT 引导节点：

```sh
okrp tcpstun --port 9201 --dht-port 9301 --dht-key /etc/okrp/relay.key
```

它告诉两端各自的 TCP 公网映射，顺带把 DHT 引导地址一起下发。所以**两端都不用再配 DHT**。

**服务端** `/etc/okrp/server.ini`：

```ini
[server]
bind_addr = 0.0.0.0
control_port = 7711
host_key = /etc/okrp/server.key
dev = g9srv
status_addr = 127.0.0.1:7811
p2p_port = 7791
tcp_relay = <VPS>:9201
```

**客户端** `/etc/okrp/g9.okr`：

```ini
[link]
name = g9
addr = 10.80.0.9:7711
dev = g9srv
tcp_relay = <VPS>:9201
crypto = 1
mux = 1

[port]
name = ssh
fport = 10022
lport = 22
```

就这么多。`tcp_relay` 一行启用打洞；不写它就走 `addr` 直连。`addr` 也可以不写，那就全靠打洞。

装完在客户端 `ssh -p 10022 <user>@127.0.0.1` 登服务端：

```
[cli] TCP 映射发现 本地端口 36742 → 公网 106.111.16.58:37462
[cli] DHT 引导点取自 relay: 47.236.139.20:9301
[cli] TCP 打洞成功 114.92.168.69:11751（本地端口 36742）
[srv] TCP 打洞接入 106.111.16.58:37462（设备 oukan-pc）
[srv] 多路流建立 设备=oukan-pc 流=1 -> 127.0.0.1:22
```

## IPv6 优先（阶段 6.1）

链路选择顺序改成 **IPv6 直连 → UDP 打洞 → TCP → DHT**。IPv6 没有 NAT，两端都有全球单播地址时直连是唯一稳定路径，不该排在打洞后面。

- `okrp_netif.public_v6()`：读 `/proc/net/if_inet6` 取全球单播地址，排除 `fe80`/`fc`/`fd`/`::1`/`::`/`64:ff9b::`（NAT64 合成）与 gnb 隧道网卡。
- `okrp_client._try_ipv6()`：`addr` 写成 `[240e:xxxx::1]:7711` 时直接连；写域名时解析 AAAA 逐个试。本机没有全球 v6 地址就直接跳过，不做无谓等待。
- `okrp_server.p2p_listen()`：优先 `AF_INET6` + `IPV6_V6ONLY=0` 双栈 bind `::`，失败回落 `AF_INET`。
- 直连握手失败会立刻回落到原来的打洞路径，不影响现有可用链路。

注意：v6 直连要求两端都具备全球 IPv6。一端只有 NAT64 合成地址时该端仍走 UDP 打洞。

## 配置生成与安装（阶段 7.0）

不用再手写 `.okr` 和 `server.ini`。

```sh
# 客户端配置：打印到屏幕
okrp cli --make --srv-dev g9 --addr 10.80.0.9:7711 --dev g2

# 写到文件（已存在不覆盖，--force 才覆盖）
okrp cli --make -o /root/g9.okr --srv-dev g9 --addr 10.80.0.9:7711 --fport 10022 --lport 22

# 服务端配置
okrp srv --make -o /tmp/server.ini --dev g9srv --port 7711 \
  --dht-bootstrap 47.236.139.20:9301 --tcp-relay stun

# 装成 systemd 服务（先看要做什么）
sudo okrp cli --inst -c /root/g9.okr --key /root/.ssh/id_ed25519 --dry-run
sudo okrp cli --inst -c /root/g9.okr --key /root/.ssh/id_ed25519
sudo okrp srv --inst -c /tmp/server.ini --key /etc/okrp/host.key --user okrp
```

`--inst` 做的事：配置私钥复制到 `/etc/okrp/`（0600）、写
`/etc/systemd/system/okrp-client.service`（或 `okrp.service`）、
`daemon-reload`、`enable --now`。服务端 `--inst` 会顺便创建系统用户 `okrp`。
`--dry-run` 只打印将要执行的动作，不落盘。

生成的客户端配置字段：`[link]` 里 `name`/`addr`/`dev`/`crypto`/`mux`，
`[port]` 里 `fport`（本地监听）/`lport`（远端端口）。生成后会立刻用
`load_okr` 读回验证过，格式与手工写的一致。

## HTTP 代理（阶段 7.2）

端口转发只能访问一个写死的目标端口。要访问对端内网的任意 HTTP 服务，用代理：

```ini
[proxy]
name = web
lport = 8123
bind = 127.0.0.1
```

或命令行：`okrp cli -c g9.okr --key ... --http-proxy 8123`

然后浏览器代理填 `127.0.0.1:8123`，或者：

```sh
curl -x http://127.0.0.1:8123 http://192.168.1.10/
curl -x http://127.0.0.1:8123 https://192.168.1.20/
```

两种请求都支持：

- `CONNECT host:port` —— 建流到目标，回 `200 Connection Established`，之后原样双向透传。HTTPS、WebSocket 走这条。
- `GET http://host/path` —— 建流到 host:80，把请求行改写成相对路径后转发，只回传响应。

目标地址由请求本身决定，服务端按 `host:port` 现拨号，不需要在 `[port]` 里逐个写死。每个客户端连接对应一条多路流，用完即关。

`bind` 默认 `127.0.0.1`：这条通道能进对端内网，对外开着等于把对端内网暴露给整个局域网，不要改成 `0.0.0.0`，除非你清楚后果。

实测：本地起 `srv` + `cli`（`[proxy] lport = 18888`），`curl -x http://127.0.0.1:18888 http://127.0.0.1:18080/` 返回对端文件内容；`curl -p -x ...`（强制 CONNECT）同样正常。

## 打洞空转治理（阶段 6.2~6.9）

一对一只需要一条通道，但公共 tracker/DHT 的同一个 swarm 里混着几十个别家地址，它们永远不会回应。早期实现会把它们当成候选一轮接一轮地扫，实测出过 62 秒 4689 包、21 条 NAT 映射、75 pps 的纯空转——低端路由器的 NAT 表在老化和重建之间被反复冲刷。

现在做了五件事：

1. **候选分批展开**：先打最新 4 个端口，每 2 秒多加 4 个，最多 12 个；每轮之间 sleep `gap` 秒（默认 1.0）。老版本 `gap` 参数定义了但没实现，循环是"全发一遍 → recvfrom 0.3 秒超时 → 再发一遍"。
2. **只试最新端口**：候选按通告时间倒序，取前 4 个。对端端口是固定的，只会出现在最新通告里。
3. **同批候选 60 秒内不重扫**，避免拿同一批死地址反复扫满 40 秒。
4. **认准已连上的公网 IP**，收窄到该 IP 的历史端口。
5. **去掉 PUNCH 乒乓**：`UdpStream` 收到 `T_PUNCH` 曾会回一个 `T_PUNCH`，打洞阶段两端互拍形成死循环（实测 62 秒 5 万包、800 pps）。现在直接丢弃。

另外握手等待改成线程化：`_wait_and_handle` 先等这条通道真有数据再进握手（客户端预热通道可能几十秒后才迎来本地连接），既不 12 秒白超时一次，也不阻塞主循环接下一个洞。

实测（g9 服务端，62 秒抓包）：空闲 3 pps、7 个目的端口，本地 UDP socket 恒为 1 个；隧道 `ssh -p 10022` 连两次均返回 `TUNNEL_OK`。改造前是 75 pps / 21 个目的端口。

## UDP 传输层（阶段 6.0）

### 为什么 TCP 打洞在这对网络上不可能成功

同一对网络（g2 在运营商 CGNAT 后，g9 在普通 NAT 后）用 TCP 和 UDP 测，结果完全相反：

| 协议 | 映射端口行为 | 实测 |
|---|---|---|
| TCP | 随目标变化，对 STUN 是一个、对端是另一个 | 端口窗口扫描 200 个目标，0 命中；g9 发 107 个 SYN，g2 零回包 |
| UDP | 固定，STUN 报的就是真实端口 | 双方互发一遍即通，12 万包零丢失 |

家用路由器和运营商 CGNAT 普遍对 TCP 做对称映射、对 UDP 做锥形映射。所以 0.6.0 把传输层换成 UDP。

### 组成

```
discover_stun_udp()   UDP STUN 拿映射，socket 一直用到数据面，不换端口
udp_punch()           双向往候选发 PUNCH，收到即打通，锁定四元组
UdpStream             UDP 上的可靠字节流，接口与 socket 对齐
```

`UdpStream` 提供 `sendall / recv / settimeout / close / getpeername`，语义与 TCP 一致，所以握手、加密、多路复用这几层原样复用，没有改动。

可靠层：14 字节包头（magic/type/seq/ack），滑动窗口 64 片，片长 1186 字节（1200 MTU 不分片），300ms 超时重传、上限 12 次，接收侧按 seq 重排去重，300 秒空闲断开。

### 实测

```
16:30:55  g9  UDP STUN 映射 114.92.168.69:11934
16:30:59  g2  UDP STUN 映射 106.111.16.58:40784
16:31:37  g2  UDP 打洞成功 对端 114.92.168.69:11934
16:31:37  g9  UDP 打洞接入 106.111.16.58:40784
```

隧道承载真实 ssh：

```
$ ssh -p 10022 ck@127.0.0.1
TUNNEL_OK
ck-HP-EliteOne-800-G1-AiO
```

全程只用公共 STUN（stun.nextcloud.com:443）和公共 tracker 交换地址，没有任何自建公网机参与。

### 限制

- 依赖对端通告的地址时效：对端重启换了映射端口后，要等下一轮信令刷新（约 15 秒）。
- 服务端每接入一条连接就换一个新 socket 重新发现映射，老连接继续用原四元组。
- 加密和复用跑在 `UdpStream` 之上，UDP 本身不加密；未启用 `crypto = 1` 时链路是明文。

## 已知限制

- 只支持 ssh-ed25519 密钥，且私钥不能带密码。
- 纯 Python ChaCha20：加密吞吐约 0.5–1.1 MB/s，大文件传输会明显慢于明文；需要跑满带宽时可临时 `crypto: 0`（仅限可信内网）。
- 未实现 UDP 转发与每流精确窗口流控（当前靠队列上限做背压）。
- DHT 承载流量带宽低、延迟不稳，只适合 SSH 这类交互小包。

## DHT 寻址（阶段 2）

`okrp` 自带一个极简 Kademlia DHT（UDP，KRPC + bencode，纯标准库），只存签名记录，
不做公共 BitTorrent 网络互通，用途是把自己的控制端口发布出去，让另一端在没有
`addr` 配置时也能找到服务端。

- 键 = `sha1("okrp:" + 设备名)`；值 = bencode 设备记录
  `{dev, pub, addrs, port, ts, ttl, v, sig}`
- `sig` 是对去掉 `sig` 后整条记录的 bencode 结果做的 Ed25519 签名
- 任何节点取回记录都会用记录里的 `pub` 验签、并检查 TTL；被改动或过期的记录直接丢弃
- UDP 同时监听 IPv6 与 IPv4（`::` 失败会退到 `0.0.0.0`，两者都绑时优先 IPv6 报文）

发布与查询：

```sh
# 发布本机：设备名、对外地址、控制端口
okrp publish --dev g9dev --addr 10.80.0.9 --port 7700 --bootstrap 10.80.0.2:7800

# 查询设备
okrp lookup g9dev --bootstrap 10.80.0.9:7800
```

`lookup` 输出设备名、地址、控制端口、公钥指纹与记录剩余有效期。

引导节点可以写在 `/etc/okrp/server.ini`：

```ini
dht_port = 7800
dht_bootstrap = 10.80.0.2:7800,10.80.0.9:7800
```

`.okr` 里如果不想写死 `addr`，可以改用设备名 + DHT 引导：

```ini
[link]
name: g9link
dev: g9dev
dht: 10.80.0.9:7800
sshkey: ssh-ed25519 AAAA... oklinux@g9
```

`cli` 启动时会先做一次 DHT 查询拿到 `addr`，再走正常握手；指纹比对仍然生效，
所以即使 DHT 上被投毒也只能让你连不上，不能冒充服务端。

## 公共 DHT 名字解析（阶段 5.10）

配置里不写 relay 的 IP，也不需要域名：relay 把自己登记进 BitTorrent 的公共 DHT，端点按名字取回地址。

- infohash = `SHA1("okrp:<设备名>")`，例如 `okrp:okrp-relay`；
- relay 每 10 分钟 `announce_peer` 一次，实测一次发布 19/19 个节点接受；
- 端点 `get_peers` 迭代查找，g9 在 54 秒内取回 `47.236.139.20:9201`；
- 实现移植自 okwebview 的 BEP5 客户端（`okrp_btdht.py`），纯标准库，20 字节 node id，路由表上限 600 节点；
- 解析顺序：自家 DHT 查到就用自家的，查不到才走公共 DHT，避免每次启动都等几十秒。

**投毒问题与解法（阶段 5.11）**：BitTorrent 的 peer 记录不做任何认证，实测同一个 infohash 下已经出现无关地址（`31.200.249.237:31904`），任何人都能往里塞自己的机器。所以公共 DHT 只当"地址线索"，身份判定在连接建立后做：

- relay 用自身 Ed25519 私钥签 `okrp-relay|<名字>|<它看到的IP>|<端口>|<时间戳>`，随 `MY` 行一起下发：`MY <ip> <port> DHT <ip> <port> SIG <ts> <base64>`；
- 端点配置 `relay_pub`（openssh 公钥行或裸 32 字节 base64）和 `relay_port`，`discover()` 收到后逐项核对名字、地址、时间戳，时间窗口 600 秒；
- 验不过就关闭连接、把该候选拉黑，自动换下一个候选重试（最多 4 个）；
- `relay_port` 还用于先过滤候选：公共 DHT 里端口不符的地址优先排后。

实测（JK，2026-12-02）：

```
验签(正确): True   验签(改IP): False   验签(改名): False
验签(过期): False  验签(错钥): False
真 relay + 期望公钥   : OK 映射 ('47.236.139.20', 46120)
真 relay + 别人的公钥 : 正确拒绝 relay 身份校验失败（名字 okrp-relay）
```

配置示例：

```ini
# server.ini / .okr [link]
tcp_relay  = okrp-relay
relay_pub  = ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... relay
relay_port = 9201
```

relay 侧 `okrp tcpstun --sign-key /etc/okrp/relay.key --publish-dev okrp-relay`（`--sign-key` 留空时复用 `--dht-key`）。

## DHT 引导与路由缓存（阶段 5.9）

照 BT 客户端的做法，引导点不再是一个必须活着的固定 IP：

- **引导点支持域名**：`dht_bootstrap` 写 `router.example.com:9301` 即可，解析在 `resolve_addr()` 里用 `getaddrinfo` 完成，A 记录变了不用改配置。可逗号分隔多个候选。
- **路由表落盘**：每次运行把路由表写进状态目录的 `dht-state-<id>.json`（0600，最多 400 个节点），`DHTNode.close()` 和后台线程每 60 秒各写一次。
- **启动顺序**：`warm_up()` 先读缓存并 ping 前 8 个节点，再连引导点补齐；缓存存活数少于 3 时会额外借引导点扩散一轮。
- **每个进程按节点 id 分文件**，同一台机器上 `srv`、`cli`、`dhtd` 互不覆盖。

实测（g9）：首次启动 `DHT 缓存存活 0 个，引导点补充 2 个`；落盘内容包含 `10.80.0.2:9301` 与 `47.236.139.20:9301`；重启后 `DHT 缓存存活 2 个`，随后照常解析到 relay 并完成打洞。

引导点仍是"第一次"和"缓存全死"时的入口，但不再只有一台机器：g2 与 JK 各跑一个 `dhtd`，任一台在线即可启动。

## DHT 小流量通道（阶段 4）

链路建不起来时（对称 NAT、端口全封），控制帧可以走 DHT 节点的 UDP 转发：

```sh
okrp srv -c /etc/okrp/server.ini --dht-small
okrp cli -c t.okr --dht-small --bootstrap 10.80.0.9:7800
```

- 512 字节 MTU 分片、8 片滑窗在途、接收侧按 `seq` 重排去重（乱序缓存 512 片）；
- 预约式令牌桶限速 64 KB/s，短传输有 `8×MTU` 的突发额度；
- 每片必须收到对端 `ok=1` 才算出站成功，`sendall` 每片重试 3 次；
- 实测跨机 64 KB 传输 2.2–2.3 s，约 58 KB/s。

## 反向拨号（阶段 4）

服务端主动拨客户端，用于客户端在 NAT 后面、无法主动连入的场景：

```sh
okrp cli -c t.okr --reverse 7941          # 客户端开反向监听
okrp srv -c /etc/okrp/server.ini --reverse-dev oukan-pc   # 服务端按设备名拨入
```

服务端每 2 秒从 DHT 取一次客户端通告的反向地址，始终维持 4 条在途连接；握手角色不变（客户端仍发 `HELLO`），拨通的连接进入客户端池，本地连接到来时取用。

**信令多候选**：同一个设备可能有多块网卡、多个出口，对称 NAT 下每个目的地还会分配到不同的公网端口，所以信令不再只存一条。客户端把每个引导节点 `observe` 到的地址全部收集、去重后一起通告（`announce_signal(..., addrs=[...])`），服务端存成一组候选（按目标设备聚合，保留最新的 8 条、60 秒过期），`fetch_signal` 返回合并去重后的全部候选并按新旧排序。反向拨号按顺序尝试，30 秒内失败过的地址先跳过。

## IPv4 P2P 打洞（阶段 3）

链路顺序：IPv6 直连 → IPv4 P2P → DHT 小流量。P2P 只在控制链路上做引导，不中转流量。

服务端开启打洞端口，支持单个端口或整段区间：

```sh
okrp srv -c /etc/okrp/server.ini --p2p-port 7910
okrp srv -c /etc/okrp/server.ini --p2p-port 7910-7925   # 16 个端口一起监听
# 或 server.ini 里写 p2p_port = 7910-7925
```

客户端用同一段端口：

```sh
okrp cli -c t.okr --p2p 7910-7925
```

**为什么用区间**：NAT 对外映射的公网端口不可预知，只打一个端口时，只要 NAT 换了个端口就必然失败。监听并试探一段连续端口，把命中条件从"必须精确相等"放宽成"落进这一段"。

**连接流程**（`okrp_punch.py`）：

1. **探测**：对整段端口并发发 SYN，每个端口的结果分三类——
   - `open`：握手完成，直接可用（服务端有公网或做了映射）
   - `alive`：收到 RST，说明包能穿过 NAT，只是没人监听，值得打洞
   - `dead`：超时，被 NAT 丢弃
2. **快速失败**：整段全是 `dead` 时立刻报错，不再空等。实测从 15 秒降到 1 秒级。
3. **同时打开**：只在 `alive` 的端口上做。每个端口一个 socket，绑定该端口后直接 connect——入向 SYN 与出向 SYN 交叉时内核合并成一条连接，两端都不需要谁先监听。这一步带**自连检测**：Linux 允许 socket 连到自己的源端口并返回 ESTABLISHED，不排除会拿到一条看起来正常、实际收不到任何数据的死连接。
4. **记忆**：成功过的端口写进 `p2p-memo.json`（状态目录，0600），下次优先探它，7 天过期。

链路类型仍记 `ipv4-direct`（第一轮探测就通）或 `ipv4-p2p`（走同时打开）。拿到 socket 后照旧走 HELLO/ACK 握手，指纹比对不变，加密与多路复用不受影响。

**实测**（g2 mips64 → g9 x86，同内网）：`P2P 直连成功 10.80.0.9:7791（探测 5 个端口，15 ms）`，连接落在 P2P 端口 7791 而非控制端口；4MB `scp` 18.93 秒、216 KB/s、两侧 md5 一致——吞吐瓶颈仍在纯 Python 的 ChaCha20，与打洞路径无关。

### 识别并跳过 OpenGNB 网段

OpenGNB 组出来的 `gnb80`/`gnb90` 是 `POINTOPOINT + NOARP + mtu 1280` 的虚拟网卡，网段是它自己的（如 `10.80.0.0/24`）。这条路上路由已经由 OpenGNB 打通，中间没有 NAT，打洞分支永远不会命中——只会白跑一轮探测，还会把虚拟地址塞进候选列表，混掉真实 NAT 的判断。

`okrp_netif.py` 负责识别，纯标准库，用 ioctl 取地址和掩码，不调外部命令：

- 接口名以 `gnb` / `opengnb` 开头 → 判定为 GNB
- 名字被改过时，用 `IFF_POINTOPOINT` 且 `mtu == 1280` 兜底
- 网段由接口地址加掩码算出（`ipaddress`），不是写死

被识别到之后：

1. 目标地址落在 GNB 网段 → 直接普通 TCP 连接，跳过探测与同时打开，链路类型记 `gnb-direct`
2. 本机地址枚举（多网卡并发）排除 GNB 接口，只用物理网卡打洞
3. 服务端启动时打印识别结果，`P2P 监听会覆盖 OpenGNB 接口` 会明确提示

实测（g2，mips64）：

```
本机接口: enp3s0:192.168.31.232(192.168.31.0/24,eth,mtu1500),
          gnb80:10.80.0.2(10.80.0.0/24,gnb,mtu1280)
识别到 OpenGNB 虚拟网段 10.80.0.0/24，IPv4 打洞会跳过这些网段
可用于打洞的本机地址: ['192.168.31.232']
```

客户端连 `10.80.0.9` 时日志：

```
目标 10.80.0.9 位于 OpenGNB 虚拟网段，跳过打洞（10.80.0.9:7791）
```

如果接口名被改得认不出，可以手工补网段：`server.ini` 或 `.okr` 的 `[link]` 段里写 `gnb_nets=10.80.0.0/24,10.81.0.0/24`，多个用逗号分隔。

**能力边界**：这条路径覆盖的是"端口可预测的锥形 NAT"。两端都在对称 NAT 后时，映射端口每次连接都变，区间扫描只能提高概率、不能保证成功，仍按规划降级到 DHT 小流量通道（`okrp symnat` 的验证结论不变）。

`okrp status` 里 `link` 字段会显示 `tcp` / `ipv4-direct` / `ipv4-p2p` / `dht-small` / `reverse`。

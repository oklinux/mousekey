# okrp（ok reverse proxy）

单程序反向代理：`srv` 监听接入，`cli` 把本地端口转发到远端内网端口。纯 Python 标准库，无第三方依赖，GPLv2。

链路顺序：IPv6 直连 → IPv4 P2P 打洞 → DHT 小流量。不做云中转、不做 relay，不和 okddns 联动。

## 当前进度

| 阶段 | 内容 | 状态 |
|---|---|---|
| 1 | 基础骨架：TCP 隧道、Ed25519 握手验签、`.okr` 解析、心跳、重连、status | 完成 |
| 2 | DHT publish/lookup（Kademlia，记录签名校验） | 完成 |
| 3 | IPv4 P2P 打洞（同端口 listen+connect 混合） | 完成（对称 NAT 结论见下） |
| 4 | DHT 小流量通道（分片、滑窗、限速、反向拨号） | 完成 |
| 5 | 安全加固：隧道加密、单连接多路复用、结构化日志、状态接口 | 完成 |
| 5.1 | 系统服务化：SysV/rc.d 脚本、systemd 单元、SIGTERM 优雅退出、SIGHUP 热重载 | 完成 |

当前版本 **0.4.0**。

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

## 对称 NAT 验证（阶段 5 补做）

内网造不出真实对称 NAT，因此提供 `okrp/symnat` 的用户态模拟器（`okrp_symnat.py`）：内网口收包、公网口发包，`cone` 模式对同一内网 socket 复用公网端口，`symmetric` 模式按目标分配不同端口，并按真实 NAT 做入向过滤（只放行内网访问过的目标）。

```
$ python3 okrp_symnat.py --rounds 10
cone      锥形 NAT  成功 10/10
symmetric 对称 NAT  成功 0/10
```

结论：锥形 NAT 下双向打洞可用；对称 NAT 下每换一个目标就换公网端口，双方预测端口失效，打洞必然失败——这类环境只能退回 DHT 小流量通道（阶段 4）。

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

## IPv4 P2P 打洞（阶段 3）

链路顺序：IPv6 直连 → IPv4 P2P → DHT 小流量。P2P 只在控制链路上做引导，不中转流量。

服务端开启打洞端口：

```sh
okrp srv -c /etc/okrp/server.ini --p2p-port 7910
# 或 server.ini 里写 p2p_port = 7910
```

客户端走 P2P：

```sh
okrp cli -c t.okr --p2p 7910
```

行为：
- 先尝试 3 秒内直连 `对端:7910`，成功则链路类型记 `ipv4-direct`；
- 直连失败则进入同时打开：本机 bind 7910 后主动 connect，同时 accept 对方主动连进来的连接，任一方向成功即用（`ipv4-p2p`）；
- 两端都是对称 NAT 时打洞失败（已用 `okrp symnat` 验证：锥形 10/10，对称 0/10），按规划降级到 DHT 小流量通道；
- 拿到 socket 后仍走原来的 HELLO/ACK 握手，指纹比对不变。

`okrp status` 里 `link` 字段会显示 `tcp` / `ipv4-direct` / `ipv4-p2p` / `dht-small` / `reverse`。

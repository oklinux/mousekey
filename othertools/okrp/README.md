# okrp（ok reverse proxy）

单程序反向代理：`srv` 监听接入，`cli` 把本地端口转发到远端内网端口。纯 Python 标准库，无第三方依赖。

## 当前进度

- 阶段 1（基础骨架）已实现：TCP 隧道、端口转发、Ed25519 握手验签（双方签 nonce，客户端还比对标配指纹）、`.okr` 配置解析、心跳保活、断线重试、`status` 状态文件、`keyinfo`。
- 阶段 2（DHT publish/lookup）未实现，`okrp publish/lookup` 会直接说明未实现。
- 阶段 3（IPv4 P2P 打洞）、阶段 4（DHT 小流量通道）、阶段 5（加密与多隧道加固）未实现。

## 用法

```bash
okrp srv -c /etc/okrp/server.ini          # 服务端
okrp cli -c /etc/okrp/ssh.okr             # 单份配置
okrp cli --dir /etc/okrp                  # 批量加载 *.okr
okrp status                               # 查看隧道状态
okrp keyinfo                              # 本机公钥与指纹
```

`.okr` 里 `[link] addr` 是服务端地址（阶段 1 必须显式写；阶段 2 起可由 DHT 生成）。`sshkey` 填远端设备公钥，客户端握手时比对指纹，防中间人和 DHT 投毒。

## 安全

- 双方各用 SSH Ed25519 私钥对 nonce 签名，公钥验签；私钥不上传。
- 服务端可配 `ip_whitelist`，支持单 IP 和 CIDR。
- 纯标准库实现 Ed25519（已通过 RFC 8032 向量校验），兼容 openssh-key-v1 未加密私钥。

## 已知限制

- 只支持 ssh-ed25519 密钥，且私钥不能带密码。
- 每条本地连接都会新建一条到服务端的握手连接（未做多路复用）。
- 未实现 UDP 转发、限速、流量统计。
- eD2K 之外的部分与 okwebview 无关，本工具不依赖 okddns 或云中转。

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
- 两端都是对称 NAT 时大概率失败，按规划降级到 DHT 小流量通道（阶段 4）；
- 拿到 socket 后仍走原来的 HELLO/ACK 握手，指纹比对不变。

`okrp status` 里 `type` 字段会显示 `tcp` / `ipv4-direct` / `ipv4-p2p`。

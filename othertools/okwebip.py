#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
okwebip —— 按账号记录最新 IP 的小服务（已集成 systemd 自部署 + 客户机上报脚本生成）

普通运行（前台）：
    python3 okwebip.py

systemd 部署（需 root）：
    sudo python3 okwebip.py install            # 生成服务、启用并启动、开机自启（默认端口 3099）
    sudo python3 okwebip.py install --port 9399   # 指定实际监听端口
    sudo python3 okwebip.py status             # 查看服务状态
    sudo python3 okwebip.py uninstall          # 停止并移除服务

生成客户机上报脚本：
    python3 okwebip.py gen-client --account g2 --server http://47.236.139.20:3099
    # 可选：--admin-path 前缀  --interval 秒  --out 输出文件

接口（ADMIN_PATH 为后台记录前缀，默认 address，可改）：
    访问 /<ADMIN_PATH>/<账号名>                     ：记录访问者自身 IP（覆盖旧值，只留最新）
    访问 /<ADMIN_PATH>/<账号名>?ipv6=240e:xxxx      ：同时记录客户机上报的 IPv6
    访问 /<ADMIN_PATH>/client/<账号名>?server=<URL>  ：直接下发客户机上报脚本（纯文本）
    访问 /<账号名>                                  ：纯文本返回最新 IP（有 IPv6 则返回 IPv6，否则 IPv4）

修改后台记录地址（任选其一）：
    1) 直接改下面的 ADMIN_PATH 默认值；
    2) 环境变量：IPR_ADMIN_PATH=mysecret python3 okwebip.py；
    3) 命令行：  python3 okwebip.py serve --admin-path mysecret
   部署时带参数会写入 systemd，服务同样生效：
    sudo python3 okwebip.py install --admin-path mysecret
"""

import os
import sys
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from datetime import datetime
from urllib.parse import urlparse, unquote, parse_qs

# ---------------- 可配置项 ----------------

# 后台记录地址前缀，相当于“后台入口”，请改成不易被猜到的字符串；也可用环境变量覆盖。
ADMIN_PATH = os.environ.get("IPR_ADMIN_PATH", "address")

# 监听端口，默认 3099；可用环境变量 IPR_PORT 覆盖。
PORT = int(os.environ.get("IPR_PORT", "3099"))

# ---------------- systemd 自部署相关 ----------------

SERVICE_NAME = "okwebip"
SERVICE_FILE = f"/etc/systemd/system/{SERVICE_NAME}.service"
SERVICE_USER = "okwebip"

# 统一安装位置
INSTALL_DIR = "/usr/bin"
INSTALL_PATH = os.path.join(INSTALL_DIR, "okwebip.py")

# ---------------- 客户机上报脚本模板 ----------------

CLIENT_TEMPLATE = r"""#!/bin/sh
# okwebip 客户机上报脚本（由服务器自动生成，可直接运行）
# 用法：
#   ./okwebip-client.sh once      # 上报一次（默认）
#   ./okwebip-client.sh loop      # 常驻，每 INTERVAL 秒上报一次
#   ./okwebip-client.sh install   # 装成 systemd 服务，开机自启并常驻上报（需 root）
#   ./okwebip-client.sh status    # 查看服务状态
#   ./okwebip-client.sh uninstall # 卸载服务
#   ./okwebip-client.sh ip        # 只打印本机检测到的 IPv6

SERVER="{{SERVER}}"
ACCOUNT="{{ACCOUNT}}"
ADMIN="{{ADMIN}}"
INTERVAL={{INTERVAL}}
SERVICE=okwebip-client
LOG=/var/log/okwebip-client.log

log() {
    msg="$(date '+%Y-%m-%d %H:%M:%S') $*"
    echo "$msg"
    [ -w "$LOG" ] && echo "$msg" >> "$LOG"
    return 0
}

# 取本机全局 IPv6：排除链路本地与 NAT64 映射前缀，默认取第一个
get_v6() {
    if [ -n "$OKWEBIP_IFACE" ]; then
        ip -6 -o addr show dev "$OKWEBIP_IFACE" scope global 2>/dev/null
    else
        ip -6 -o addr show scope global 2>/dev/null
    fi | awk '{print $2, $4}' | while read -r iface cidr; do
        v=${cidr%%/*}
        case "$v" in
            64:ff9b:*|fe80:*|::1|"") continue ;;
        esac
        echo "$v"
        break
    done | head -n 1
}

report() {
    v6="$(get_v6)"
    if [ -z "$v6" ]; then
        log "未检测到全局 IPv6，跳过上报"
        return 2
    fi
    url="$SERVER/$ADMIN/$ACCOUNT?ipv6=$v6"
    if command -v curl >/dev/null 2>&1; then
        out="$(curl -fsS --max-time 15 "$url" 2>&1)"
        rc=$?
    elif command -v wget >/dev/null 2>&1; then
        out="$(wget -q -O- -T 15 "$url" 2>&1)"
        rc=$?
    else
        log "缺少 curl / wget，无法上报"
        return 3
    fi
    if [ $rc -eq 0 ]; then
        log "上报 IPv6 $v6 -> $out"
    else
        log "上报失败（$v6）：$out"
        return 1
    fi
}

case "$1" in
    once|"")
        report
        ;;
    ip)
        get_v6
        ;;
    loop)
        while :; do
            report
            sleep "$INTERVAL"
        done
        ;;
    install)
        [ "$(id -u)" = 0 ] || { echo "install 需要 root"; exit 1; }
        SELF="$(readlink -f "$0")"
        DEST=/usr/bin/$SERVICE.sh
        if [ "$SELF" != "$DEST" ]; then
            mkdir -p /usr/bin
            cp -f "$SELF" "$DEST"
        fi
        chmod 755 "$DEST"
        cat > "/etc/systemd/system/$SERVICE.service" <<EOF
[Unit]
Description=okwebip client (report IPv6 for $ACCOUNT)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=OKWEBIP_IFACE=${OKWEBIP_IFACE}
ExecStart=/bin/sh /usr/bin/$SERVICE.sh loop
Restart=always
RestartSec=10
StandardOutput=null

[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload
        systemctl enable "$SERVICE" >/dev/null 2>&1
        systemctl restart "$SERVICE"
        echo "已安装并启动：$SERVICE（脚本 /usr/bin/$SERVICE.sh，每 $INTERVAL 秒上报一次，账号 $ACCOUNT）"
        ;;
    status)
        systemctl --no-pager --full status "$SERVICE"
        ;;
    uninstall)
        [ "$(id -u)" = 0 ] || { echo "uninstall 需要 root"; exit 1; }
        systemctl disable --now "$SERVICE" >/dev/null 2>&1
        rm -f "/etc/systemd/system/$SERVICE.service"
        systemctl daemon-reload
        echo "已卸载 $SERVICE（/usr/bin/$SERVICE.sh 保留，可手动删除）"
        ;;
    *)
        echo "用法: $0 [once|loop|install|status|uninstall|ip]"
        exit 1
        ;;
esac
"""


def render_client(server, account, admin_path, interval):
    """把模板里的占位符替换成实际值。"""
    return (CLIENT_TEMPLATE
            .replace("{{SERVER}}", server.rstrip("/"))
            .replace("{{ACCOUNT}}", account)
            .replace("{{ADMIN}}", admin_path)
            .replace("{{INTERVAL}}", str(int(interval))))


def gen_client(server, account, admin_path, interval, out):
    script = render_client(server, account, admin_path, interval)
    with open(out, "w", encoding="utf-8") as f:
        f.write(script)
    os.chmod(out, 0o755)
    print(f"已生成客户机脚本：{out}")
    print(f"  服务器 {server.rstrip('/')}/{admin_path}/{account}")
    print(f"  上报间隔 {interval} 秒")
    print("  拷到客户机后执行：sudo sh " + os.path.basename(out) + " install（会自动装到 /usr/bin）")
    return out


def run(cmd, check=True, capture=False):
    """执行系统命令。"""
    return subprocess.run(
        cmd,
        check=check,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        text=True,
    )


def need_root():
    if os.geteuid() != 0:
        sys.exit("该操作需要 root 权限，请加 sudo 运行。")


def user_exists(name):
    return run(["id", "-u", name], check=False, capture=True).returncode == 0


def install_service(admin_path, port):
    need_root()
    script_path = os.path.abspath(__file__)
    python_bin = sys.executable
    work_dir = INSTALL_DIR

    print(f"==> 0/5 安装脚本到 {INSTALL_PATH}")
    import shutil
    if os.path.abspath(script_path) != os.path.abspath(INSTALL_PATH):
        os.makedirs(INSTALL_DIR, exist_ok=True)
        shutil.copy2(script_path, INSTALL_PATH)
    os.chmod(INSTALL_PATH, 0o755)
    script_path = INSTALL_PATH

    print("==> 1/5 创建专用系统用户", SERVICE_USER)
    if not user_exists(SERVICE_USER):
        run(["useradd", "--system", "--no-create-home",
             "--shell", "/usr/sbin/nologin", SERVICE_USER])

    print("==> 2/5 生成 systemd 服务文件", SERVICE_FILE)
    unit = f"""[Unit]
Description=okwebip (per-account latest IP)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User={SERVICE_USER}
Group={SERVICE_USER}
WorkingDirectory={work_dir}
Environment=IPR_ADMIN_PATH={admin_path}
Environment=IPR_PORT={port}
ExecStart={python_bin} {script_path}
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
"""
    with open(SERVICE_FILE, "w", encoding="utf-8") as f:
        f.write(unit)

    print("==> 3/5 重新加载 systemd")
    run(["systemctl", "daemon-reload"])

    print("==> 4/5 启用并启动服务（开机自启）")
    run(["systemctl", "enable", SERVICE_NAME])
    run(["systemctl", "restart", SERVICE_NAME])

    print("==> 5/5 当前状态")
    run(["systemctl", "--no-pager", "--full", "status", SERVICE_NAME], check=False)
    print(f"\n部署完成，后台记录前缀：{admin_path}，监听端口：{port}")
    print(f"记录：curl http://127.0.0.1:{port}/{admin_path}/<账号名>")
    print(f"查询：curl http://127.0.0.1:{port}/<账号名>")
    print(f"下发客户机脚本：curl http://127.0.0.1:{port}/{admin_path}/client/<账号名>?server=<公网地址>")


def uninstall_service():
    need_root()
    print("==> 停止并禁用服务")
    run(["systemctl", "disable", "--now", SERVICE_NAME], check=False)
    if os.path.exists(SERVICE_FILE):
        os.remove(SERVICE_FILE)
    run(["systemctl", "daemon-reload"], check=False)
    if user_exists(SERVICE_USER):
        run(["userdel", SERVICE_USER], check=False)
    print("已卸载。")


def service_status():
    run(["systemctl", "--no-pager", "--full", "status", SERVICE_NAME], check=False)


# ---------------- Web 服务相关 ----------------

# 每个账号只保存最新一条：{账号名: {"ip4": ..., "ip6": ..., "ts": ...}}
latest = {}


def get_client_ip(handler):
    """优先取反向代理透传的真实 IP，没有则用直连地址。"""
    xff = handler.headers.get("X-Forwarded-For")
    if xff:
        # X-Forwarded-For: client, proxy1, proxy2 —— 第一个为原始客户端
        return xff.split(",")[0].strip()
    real_ip = handler.headers.get("X-Real-IP")
    if real_ip:
        return real_ip.strip()
    addr = handler.client_address[0]
    # 双栈监听下 IPv4 客户端会显示成 ::ffff:1.2.3.4，去掉映射前缀
    return addr[7:] if addr.startswith("::ffff:") else addr


def valid_v6(text):
    """粗校验 IPv6 字面量：只允许十六进制、冒号、点，且至少 3 段。"""
    if len(text) > 45 or text.count(":") < 2:
        return False
    allowed = set("0123456789abcdefABCDEF:.")
    return all(ch in allowed for ch in text)


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, content_type="text/plain; charset=utf-8"):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        parts = [unquote(p) for p in parsed.path.split("/") if p]
        query = parse_qs(parsed.query)

        def q(key):
            vals = query.get(key, [])
            return vals[0].strip() if vals else ""

        # /<ADMIN_PATH>/client/<账号名>?server=<服务器地址>：下发客户机上报脚本
        if len(parts) == 3 and parts[0] == ADMIN_PATH and parts[1] == "client":
            account = parts[2]
            server = q("server")
            if not server.startswith("http"):
                self._send(400, "缺少 server 参数，示例：/client/g2?server=http://47.236.139.20:3099")
                return
            interval = q("interval") or "300"
            if not interval.isdigit():
                interval = "300"
            self._send(200, render_client(server, account, ADMIN_PATH, int(interval)),
                       "text/x-shellscript; charset=utf-8")

        # /<ADMIN_PATH>/<账号名>：记录访问者 IP，可选带 ?ipv6= 上报客户机 IPv6
        elif len(parts) == 2 and parts[0] == ADMIN_PATH:
            name = parts[1]
            ip4 = get_client_ip(self)
            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            rec = latest.setdefault(name, {})
            rec["ip4"] = ip4
            rec["ts"] = now
            v6 = q("ipv6") or q("v6")
            if v6:
                if not valid_v6(v6):
                    self._send(400, f"IPv6 格式不合法：{v6}")
                    return
                rec["ip6"] = v6
                self._send(200, f"已记录 {name} 的最新 IPv6：{v6}")
            else:
                self._send(200, f"已记录 {name} 的最新 IP：{ip4}")

        # /<账号名>：纯文本返回最新 IP（优先 IPv6）
        elif len(parts) == 1:
            name = parts[0]
            rec = latest.get(name)
            if rec and (rec.get("ip6") or rec.get("ip4")):
                self._send(200, rec.get("ip6") or rec.get("ip4"))
            else:
                self._send(404, "无记录")

        else:
            self._send(404, "404 Not Found")

    def log_message(self, fmt, *args):
        print(f"[{datetime.now().strftime('%H:%M:%S')}] {self.address_string()} "
              f"{fmt % args}")


class DualStackServer(ThreadingHTTPServer):
    """优先双栈监听（IPv6 + IPv4），系统不支持时退回纯 IPv4。"""

    def __init__(self, addr, handler, bind_and_activate=True):
        import socket
        self.address_family = socket.AF_INET6
        self._v6 = True
        try:
            super().__init__(addr, handler, bind_and_activate)
        except OSError:
            self._v6 = False
            self.address_family = socket.AF_INET
            super().__init__((addr[0].replace("::", "0.0.0.0"), addr[1]), handler,
                             bind_and_activate)

    def server_bind(self):
        import socket
        if self._v6:
            try:
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            except OSError:
                pass
        super().server_bind()


def _ipv6_ok():
    import socket
    try:
        socket.socket(socket.AF_INET6, socket.SOCK_STREAM).close()
        return True
    except OSError:
        return False


def serve():
    addr = ("::", PORT) if _ipv6_ok() else ("0.0.0.0", PORT)
    server = DualStackServer(addr, Handler)
    print(f"服务已启动：{'[::]' if server._v6 else '0.0.0.0'}:{PORT}（双栈）")
    print(f"后台记录：/{ADMIN_PATH}/<账号名>    查询：/<账号名>")
    print(f"客户机脚本：/{ADMIN_PATH}/client/<账号名>?server=<服务器地址>")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n服务已停止")
        server.shutdown()


def parse_admin_path(argv):
    """从参数中解析 --admin-path，并做合法性校验。"""
    global ADMIN_PATH
    admin_path = ADMIN_PATH
    if "--admin-path" in argv:
        i = argv.index("--admin-path")
        if i + 1 >= len(argv):
            sys.exit("--admin-path 后面需要跟一个字符串")
        admin_path = argv[i + 1]
    if not admin_path or "/" in admin_path or " " in admin_path:
        sys.exit("后台前缀不能为空，且不能包含 '/' 或空格")
    ADMIN_PATH = admin_path
    return admin_path


def parse_port(argv):
    """解析 --port / IPR_PORT，默认 3099。"""
    global PORT
    value = arg_value(argv, "--port", os.environ.get("IPR_PORT", str(PORT)))
    if not str(value).isdigit() or not (1 <= int(value) <= 65535):
        sys.exit("--port 需要是 1-65535 之间的端口号")
    PORT = int(value)
    return PORT


def arg_value(argv, key, default=None, required=False):
    if key in argv:
        i = argv.index(key)
        if i + 1 >= len(argv):
            sys.exit(f"{key} 后面需要跟一个值")
        return argv[i + 1]
    if required:
        sys.exit(f"缺少必填参数 {key}")
    return default


def main():
    command = sys.argv[1] if len(sys.argv) > 1 else "serve"
    extra = sys.argv[2:]
    if command == "serve":
        parse_admin_path(extra)
        parse_port(extra)
        serve()
    elif command == "install":
        admin_path = parse_admin_path(extra)
        port = parse_port(extra)
        install_service(admin_path, port)
    elif command == "uninstall":
        uninstall_service()
    elif command == "status":
        service_status()
    elif command == "gen-client":
        admin_path = parse_admin_path(extra)
        account = arg_value(extra, "--account", required=True)
        server = arg_value(extra, "--server", required=True)
        interval = arg_value(extra, "--interval", "300")
        if not str(interval).isdigit():
            sys.exit("--interval 需要是秒数")
        out = arg_value(extra, "--out", f"okwebip-client-{account}.sh")
        gen_client(server, account, admin_path, int(interval), out)
    else:
        sys.exit("用法: python3 okwebip.py [serve|install|status|uninstall|gen-client] "
                 "[--admin-path 前缀]")


if __name__ == "__main__":
    main()

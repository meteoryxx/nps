# WSL 本地部署 — 访问说明

## 一、访问地址

| 用途 | 地址 | 备注 |
|---|---|---|
| **Web 管理后台** | `http://172.28.90.49:8090` | 推荐，IPv4 最可靠 |
| Web 管理后台（备选） | `http://localhost:8090` | 走 IPv6 `::1`，部分功能（如 TCP 隧道）不通 |
| Bridge（npc 连接） | `172.28.90.49:8024` | TCP |
| Bridge TLS | `172.28.90.49:8025` | TLS 加密 |
| HTTP 代理 | `172.28.90.49:8088` | 服务端全局代理 |
| HTTPS 代理 | `172.28.90.49:8443` | 服务端全局代理 |
| 测试隧道 | `172.28.90.49:18000` | → 客户端 `127.0.0.1:8080` |

### 默认密码

| 项目 | 值 | 位置 |
|---|---|---|
| **Web 管理后台账号** | `admin` | `conf/nps.conf` → `web_username` |
| **Web 管理后台密码** | `123` | `conf/nps.conf` → `web_password` |
| 客户端访问密码（vkey） | `mactest001` | 测试客户端 id=36 |
| 全局访问密码 | `123456789` | `conf/global.json` → `global_password` |
| public_vkey | `123` | `conf/nps.conf` |

修改方式：

```bash
# 服务端管理账号密码（改完重启 nps）
wsl -e bash -lc 'sed -i "s/^web_username=.*/web_username=你的账号/; s/^web_password=.*/web_password=你的密码/" /tmp/npsrun2/conf/nps.conf'
# 全局访问密码
wsl -e bash -lc 'sed -i "s/\"global_password\":\"[^\"]*\"/\"global_password\":\"新密码\"/" /tmp/npsrun2/conf/global.json'
```

> 注意：`web_password` 留空则无法用密码登录；`global_password` 留空表示不启用全局密码。

### WSL IP 会变

WSL2 每次重启可能重新分配 IP，用下面命令获取当前地址：

```bash
wsl hostname -I | awk '{print $1}'
```

也可以在 Windows 侧：

```powershell
wsl hostname -I
```

## 二、为什么不是 8081

本机 **Everything** 的 HTTP Server 占用了 `8081`，导致：

- `http://127.0.0.1:8081` → 命中 Everything（返回 Everything 界面）
- `http://localhost:8081` → 同样被抢占

所以 nps 的 `web_port` 改成了 **8090**。

## 三、IPv4 / IPv6 的坑

WSL2 的 `wslrelay` 只监听在 `::1`（IPv6 localhost）：

- `localhost` → 解析到 `::1` → wslrelay → WSL ✅
- `127.0.0.1` → IPv4，**没有** wslrelay 监听 → 502 ❌

而且全局密码认证是**按 IP 授权**的，IPv4 和 IPv6 是两个不同的 IP，
必须用同一个地址完成「认证 → 访问」，不能混用。

**结论：始终用 WSL 的 IPv4 地址（`172.28.x.x`）访问所有接口。**

## 四、常用运维命令

### systemd 服务管理（推荐）

nps / npc 已注册为 systemd user service，**崩溃自动重启**，随 WSL 启动。

```bash
wsl -e bash -lc 'export XDG_RUNTIME_DIR=/run/user/$(id -u); systemctl --user status nps.service npc.service'

# 重启
wsl -e bash -lc 'export XDG_RUNTIME_DIR=/run/user/$(id -u); systemctl --user restart nps.service npc.service'

# 停止 / 启动
wsl -e bash -lc 'export XDG_RUNTIME_DIR=/run/user/$(id -u); systemctl --user stop nps.service npc.service'
wsl -e bash -lc 'export XDG_RUNTIME_DIR=/run/user/$(id -u); systemctl --user start nps.service npc.service'

# 查看实时日志
wsl -e bash -lc 'export XDG_RUNTIME_DIR=/run/user/$(id -u); journalctl --user -u nps.service -f'
```

服务文件位置：
- `~/.config/systemd/user/nps.service`
- `~/.config/systemd/user/npc.service`

> **注意**：nps 重启后如果报 `bind: address already in use`，
> 说明有残留进程占用端口，执行 `killall -9 nps3 npc2` 后再重启。
> 服务文件里的 `ExecStartPre=-/usr/bin/killall -9 nps3` 就是干这个的。

### 其他常用命令

```bash
# 进入 WSL
wsl

# 查看 nps/npc 进程
pgrep -af "nps3|npc2"

# 查看监听端口
ss -tlnp | grep -E "8090|8024|8088|18000"

# 实时看服务端日志
tail -f /tmp/npsrun2/server.log

# 实时看客户端日志
tail -f /tmp/npcrun2/npc.log

# 重新编译（代码改动后）
cd "/mnt/d/工作文件夹/开发/nps/nps"
export PATH=$HOME/go/bin:$PATH GOPROXY=https://goproxy.cn,direct
go build -o /tmp/nps3 ./cmd/nps && go build -o /tmp/npc2 ./cmd/npc
# 编译后重启服务
wsl -e bash -lc 'export XDG_RUNTIME_DIR=/run/user/$(id -u); systemctl --user restart nps.service npc.service'

# 同步前端资源（模板改动后必须重启 nps 才生效）
cp -r "/mnt/d/工作文件夹/开发/nps/nps/web/." /tmp/npsrun2/web/
```

## 五、目录结构

| 路径 | 说明 |
|---|---|
| `/tmp/npsrun2/` | nps 运行目录（`conf/` + `web/`） |
| `/tmp/npsrun2/conf/nps.conf` | 服务端配置（web_port=8090） |
| `/tmp/npsrun2/server.log` | 服务端运行日志 |
| `/tmp/npcrun2/conf/npc.conf` | 客户端配置 |
| `/tmp/npcrun2/npc.log` | 客户端运行日志 |
| `~/go/bin/go` | Go 1.23.4（无 sudo 安装） |

## 六、已知限制

- **WSL 场景下 ARP 反查拿到的是虚拟网卡 MAC**（`00:15:5d:*`，Hyper-V 前缀），
  不是宿主机物理网卡 MAC。若要用物理 MAC 做白名单，请用 npc 主动上报方案。
- 全局密码开启后，隧道访问需要先访问 `/nps_global_auth` 提交密码。
- `httpProxy` 模式按 Host 头转发，不配 `target_addr` 会返回 404（设计行为）。

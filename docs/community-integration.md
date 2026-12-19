# 社区版功能集成说明（io-club/nps v0.34.6 → 本地 ehang-io/nps）

参考代码位于 `_nps-community-reference/`（目录带下划线前缀避免 Go 构建误扫描）。
本文件记录已集成、已验证、已跳过的内容与兼容性说明。

## 兼容性总原则

- **所有新特性默认关闭或自动降级**，旧客户端（npc 老版本 / curl 脚本 / 旧浏览器）行为不变。
- 桥接协议未破坏：TCP 8024 行为与原来完全一致；WS/WSS 是新增的并行监听端口。
- 配置文件新增项均有零值默认（0/空 = 关闭）。

## 一、安全增强（模块01）✅

| 功能 | 文件 | 配置/用法 | 状态 |
|---|---|---|---|
| TOTP 两步验证 | `lib/crypt/otp.go` | `nps.conf: totp_secret=密钥`；生成密钥：`nps -gen2fa`；看实时码：`nps -get2fa=密钥` | ✅ 已验证（无码登录被拒、密码+码/code字段均通过） |
| RSA 加密登录 | `lib/crypt/rsa_login.go` + 登录页 JSEncrypt | 自动启用：密钥生成于 `conf/web_rsa.key`；明文登录仍兼容（curl/脚本） | ✅ 已验证（加密登录成功、重放被拒） |
| 登录限频封禁 | `web/controllers/login.go` | 本地原有功能（`login_max_fail_times` 等） | ✅ 已有 |

## 二、混合代理（模块04）✅

| 功能 | 文件 | 用法 | 状态 |
|---|---|---|---|
| mixProxy 同端口双协议 | `server/proxy/mix.go` | 隧道模式选"混合代理(HTTP+SOCKS5)"；嗅探首字节自动分发 | ✅ 已验证（HTTP/SOCKS5/CONNECT 三路全通） |
| 隧道级目标 ACL | `lib/common/proxyacl.go` | 隧道表单"目标地址限制"：白名单/黑名单 + 条目列表（IP/CIDR/域名/通配符） | ✅ 已验证（黑白名单端到端通过） |

## 三、域名转发增强（模块03）✅（部分）

| 功能 | 用法 | 状态 |
|---|---|---|
| 路径重写 PathRewrite | 域名表单"路径重写"：`/new` 将 `/old/x` 转为 `/new/x`；含 `{path}` 用完整原路径 | ✅ 已验证（上游收到重写路径） |
| 307 重定向 RedirectURL | 域名表单"重定向地址(307)"，支持 `{host}` `{path}` 变量 | ✅ 已验证（Location 含查询串） |
| CONNECT 隧道 | 本地原有 | ✅ 已有 |
| ACME/LRU 证书缓存 | — | ⏭️ 跳过（依赖重、本地 TLS 架构差异大） |
| 自定义响应头 | — | ⏭️ 跳过（本地流式管道需解析响应流，侵入大） |

## 四、管理界面（模块06）✅（核心项）

| 功能 | 文件 | 状态 |
|---|---|---|
| 明暗主题 | `web/static/css/nps-darkmode.css` + `js/nps-theme.js`（导航栏 ☀/🌙 按钮，localStorage 持久化，默认跟随系统） | ✅ |
| 客户端延迟检测 | `server/ping.go` + `/client/pingclient` API + 客户端列表心跳按钮 | ✅ 已验证（rtt 返回正常） |
| RSA 加密登录页 | 见模块01 | ✅ |
| bootstrap-table Cookie 持久化 / 移动端深度适配 | — | ⏭️ 跳过 |

## 五、协议支持（模块02）✅（WS/WSS）

| 功能 | 用法 | 状态 |
|---|---|---|
| WebSocket 桥接 | `nps.conf: ws_bridge_port=8026`（0 关闭）；npc 配置 `conn_type=ws`、`server_addr=host:8026` | ✅ 已验证（WS 客户端连接+隧道转发+MAC 握手全通过） |
| WSS 桥接 | `nps.conf: wss_bridge_port=8027`；npc `conn_type=wss` | ✅ 代码就绪（证书复用 TLS 桥） |
| KCP | 本地原有（npc `conn_type=kcp`） | ✅ 已有 |
| QUIC/HTTP3 | — | ⏭️ 跳过（依赖 quic-go，风险高） |

**兼容性**：旧 npc 不配置 ws 即走 TCP 8024，服务端 TCP/WS/WSS 三个监听互不影响。

## 六、性能优化与其他增强（模块05/07）

本地 v0.26.10 基线**已内置**：KCP、Snappy 压缩、令牌桶限速（lib/rate）、连接池（ants）、sheap 优先队列、pmux/nps_mux 多路复用、P2P 打洞、UDP 转发。
⏭️ 跳过：mux 深度重构、P2P 大改、WebDAV 文件隧道、DNS 增强（收益低/风险高，如需可后续单独评估）。

## 新增配置项速查（nps.conf）

```ini
totp_secret=            # 管理后台 2FA 密钥（留空关闭）
ws_bridge_port=0        # WebSocket 桥接端口（0 关闭）
wss_bridge_port=0       # WSS 桥接端口（0 关闭）
# RSA 登录加密自动启用，私钥 conf/web_rsa.key
```

## 新增命令行

```bash
nps -gen2fa              # 生成 2FA 密钥 + ASCII 二维码
nps -get2fa=<secret>     # 显示实时验证码
```

## 集成测试脚本（docs/）

| 脚本 | 覆盖 |
|---|---|
| `lib/crypt/otp_rsa_test.go` | TOTP 往返 + RSA 负载解析（go test） |
| `lib/common/proxyacl_test.go` | ACL 匹配（IP/CIDR/域名/通配符/IPv6） |
| `test_rsa_login.py` | 加密登录 + 重放拒绝 |
| `test_totp_login.sh` | 2FA 强制生效 + 两种验证码方式 |
| `test_mixproxy.py` / `test_dest_acl.py` | 混合代理双协议 + ACL 黑白名单 |
| `test_host_rewrite.py` / `test_path_rewrite.py` | 307 重定向 + 路径重写 |
| `test_ws_bridge.sh` | WS 桥接 + 旧 TCP 兼容回归 |

> 注意：docs/ 下 shell 脚本为 Windows 生成（CRLF），WSL 运行前需 `tr -d '\r'`。

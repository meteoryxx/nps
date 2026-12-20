# nps 开放接口（/api，API Token 鉴权）

所有接口**只接受 API Token**，不走登录会话：

- 请求头：`X-API-Token: <token>`
- 或查询/表单参数：`api_token=<token>`

Token 在「系统运维 → 开放 API Token」里创建，只显示一次明文，服务端只存哈希。
未携带、无效、已过期或来源 IP 不在白名单内时返回 **401** 与 `{"status":0,"msg":"API Token 不存在或无效"}`（`msg` 会说明具体原因）。

统一响应格式：

```json
{"status": 1, "msg": "ok", "data": {...}}
```

失败时 `status` 为 0，`msg` 为原因。所有写操作都会写入操作审计（操作者为 `api-token:<令牌名称>`）。

> 字段含义与 Web 页面一致；update 类接口里未传的字段保持不变。

## Token 权限、有效期与来源 IP

每个 Token 可以单独设置三项限制：创建时指定，之后在「系统运维 → 开放 API Token」页面或 `POST /system/tokenupdate` 修改。

| 项 | 取值 | 效果 |
| --- | --- | --- |
| 权限 `scope` | `readwrite`（默认）/ `readonly` | 只读 Token 只能调用查询接口（GET/HEAD/OPTIONS）；任何写操作返回 **403** 与 `{"status":0,"msg":"API Token 为只读权限，不能执行写操作"}` |
| 到期时间 `expire_at` | Unix 秒；`0` 或不填 = 永不过期 | 过期后所有请求返回 **401** 与 `{"status":0,"msg":"API Token 已过期"}`；创建/修改时必须晚于当前时间 |
| 来源 IP 白名单 `ip_whitelist` | 每行一个 IP 或 CIDR；留空 = 不限制 | 来源不在白名单内返回 **401** 与 `{"status":0,"msg":"API Token 来源 IP 不在白名单内"}` |

要点：

- 来源 IP 取**真实 TCP 连接地址**（`RemoteAddr`），不信任 `X-Forwarded-For`；前面有反向代理时，请按反代到 nps 的实际来源网段配置。
- 白名单只接受 IP 与 CIDR，域名、非法网段会在创建/修改时直接报错（避免配错把自己锁在门外）；`#` 或 `;` 开头的行按注释忽略。
- 只读 Token 调 Web 端接口（`/system/...` 等）同样受限：这些接口多数是 POST，只读 Token 调用会拿到 403；需要列表或查询请用 `/api/...` 的 GET 接口。
- 修改立即生效，不需要重启。旧版本创建的 Token 没有 `scope` 字段，按**读写、永不过期、不限来源**处理。
- 每次通过校验都会更新该 Token 的「最近使用时间 / 最近来源 IP」。

### Token 管理接口

需要管理员会话或读写 Token。`POST /system/tokencreate` 返回的 `token` 字段是**唯一一次**明文，请立即保存。

| 方法 | 路径 | 参数 |
| --- | --- | --- |
| POST | /system/tokencreate | `name`（必填）、`scope`、`expire_at`（Unix 秒）或 `expire_days`（相对天数）、`ip_whitelist` |
| POST | /system/tokenupdate | `id`（必填）；`name` / `scope` / `expire_at` 或 `expire_days` / `ip_whitelist` 按需传，**未传的不改**（`ip_whitelist` 传空串表示清空） |
| GET | /system/tokenlist | 全部 Token（不含明文；含 `scope`、`expire_at`、`expired`、`ip_whitelist`、最近使用时间与来源 IP） |
| POST | /system/tokendelete | `id` |

## 接口一览

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | /api/spec | 接口说明 |
| GET | /api/clients | 客户端列表（offset/limit/search/sort/order/client_id） |
| POST | /api/client/create | 创建客户端 |
| POST | /api/client/update | 修改客户端（id 必填） |
| POST | /api/client/status | 启用/停用客户端（id、status） |
| POST | /api/client/delete | 删除客户端及其隧道/域名 |
| GET | /api/tunnels | 隧道列表（type/client_id/search/offset/limit） |
| POST | /api/tunnel/create | 创建隧道 |
| POST | /api/tunnel/update | 修改隧道（id 必填） |
| POST | /api/tunnel/start | 启动隧道（id） |
| POST | /api/tunnel/stop | 停止隧道（id） |
| POST | /api/tunnel/delete | 删除隧道（连带删除代理账号） |
| GET | /api/hosts | 域名列表（client_id/search/offset/limit） |
| POST | /api/host/create | 创建域名 |
| POST | /api/host/update | 修改域名（id 必填） |
| POST | /api/host/delete | 删除域名（id） |
| GET | /api/proxy/info | 代理隧道连接信息（id=隧道ID） |
| GET | /api/proxy/accounts | 代理账号与 Top 目标（id=隧道ID） |
| POST | /api/proxy/account/save | 新增/修改代理账号（id=隧道ID，account=JSON） |
| POST | /api/proxy/account/delete | 删除代理账号（id=隧道ID，account_id） |

## 客户端

`POST /api/client/create`

| 参数 | 说明 |
| --- | --- |
| remark | 备注 |
| vkey | 验证密钥，留空自动生成 |
| u / p | 客户端级基础认证用户名/密码 |
| compress / crypt | 是否压缩 / 加密（true/false） |
| config_conn_allow | 是否允许配置文件连接 |
| rate_limit | 限速（KB/s），0 不限 |
| max_conn | 最大连接数，0 不限 |
| max_tunnel | 最大隧道数，0 不限 |
| flow_limit | 流量配额（MB），0 不限 |
| expire_time | 到期时间（2006-01-02 15:04:05 等格式），留空不过期 |
| web_username / web_password | Web 登录账号（必须成对出现） |
| blackiplist / maclist | 黑名单 / MAC 白名单（每行一条） |

`POST /api/client/update`：`id` 必填，其余字段按需传。

## 隧道

`POST /api/tunnel/create`

| 参数 | 说明 |
| --- | --- |
| client_id | 所属客户端 ID；`-1` 表示「本机 (NPS服务器)」，即服务端出网 |
| type | tcp / udp / socks5 / httpProxy / mixProxy / secret / p2p |
| port | 服务端端口，0 或不传自动分配 |
| server_ip | 监听地址（多 IP 时使用） |
| target | 目标地址，多个用换行分隔 |
| local_proxy | 是否由客户端本机出网（本机客户端强制 true） |
| password | 密钥（secret/p2p 必填） |
| remark | 备注 |
| bypass_global_password | 是否跳过全局密码验证 |
| dest_acl_mode / dest_acl | 目标 ACL：0 关闭 / 1 白名单 / 2 黑名单；条目每行一个 |
| proxy_ip_whitelist | 代理来源 IP 白名单（每行一个 IP/CIDR，空=不限制；socks5 / httpProxy / mixProxy 均生效） |
| proxy_allow_private | 服务端出网代理是否允许访问内网/回环地址（nps 自身端口始终拒绝） |
| proxy_accounts | 代理账号 JSON 数组（见下） |

### 代理账号 JSON

```json
[{"username":"alice","password":"s3cret","enabled":true,"term":"long","expire_at":0,
  "flow_limit":1073741824,"max_conn":20,"qps":50,"remark":"市场部"}]
```

- `password` 只在新增或重置时需要；更新时留空表示沿用原密码（服务端只存 salt + 哈希）。
- `term` 账号期限：`long`（长期，不设到期时间）/ `short`（短期，必须带晚于当前时间的 `expire_at`）。
  不传时按 `expire_at` 推断（有到期时间即短期）且不做强校验，兼容隧道页表单与既有 API 调用。
- `expire_at` 为 Unix 秒，0 表示永不过期。
- `flow_limit` 单位字节，0 不限；`max_conn` / `qps` 为 0 表示不限。
- 传 `id` 表示修改已有账号；不在该隧道下的 ID 会被拒绝。
- **服务端出网代理（client_id=-1 的 socks5/httpProxy/mixProxy）必须至少有一个账号**，否则启动失败。

### 代理账号统一管理接口（Web 端）

管理员会话或读写 Token 可用；只读 Token 只能调用 `GET /proxyaccount/list`，写操作返回 403。

| 方法 | 路径 | 参数 |
| --- | --- | --- |
| GET | /proxyaccount/index | 代理账号统一管理页（列表 + 新增 / 编辑 / 启停 / 删除） |
| GET | /proxyaccount/list | 全部代理账号（含所属隧道信息、期限、到期标记与运行态）与可选隧道列表 |
| POST | /proxyaccount/save | 新增（不传 `id`）/ 修改（传 `id`）：`tunnel_id`、`username`、`password`、`term`、`expire_at` 或 `expire_days`、`enabled`、`flow_limit`（字节）、`max_conn`、`qps`、`remark` |
| POST | /proxyaccount/toggle | `id`、`enabled`；不做期限与到期校验，已到期的短期账号也能停用 |
| POST | /proxyaccount/delete | `id` |

- 新建时隧道必须是 socks5 / httpProxy / mixProxy；编辑时不允许跨隧道移动（`tunnel_id` 被忽略）。
- 显式传 `term=long` 不允许带到期时间；显式传 `term=short` 必须带晚于当前时间的到期时间。
- 新增、停用、删除立即生效（认证读实时账号库），无需重启隧道；密码只在新建或重置时返回一次明文，页面不回显。

### 出网代理的防滥用策略

- 默认拒绝回环、私网、链路本地与保留地址（含 100.64/10、192.0.0.0/24、198.18/15、240/4）；
  `proxy_allow_private=true` 可放开内网，但 nps 自身监听端口（web / bridge / http 代理 / https 代理 / p2p 与隧道自身端口）始终拒绝。
- 域名目标会先解析成 IP 再校验，并按解析出的 IP 拨号，避免用指向内网的域名或 DNS 重绑定绕过；解析失败按拒绝处理。
- `proxy_ip_whitelist` 非空时，只有白名单内的来源 IP 能建立连接。
- nps.conf 的 `proxy_require_auth=false` 可关闭「出网代理必须配账号」的强制要求（缺省开启）。
- 创建或启动校验不通过时不会留下隧道记录。

## 代理

`GET /api/proxy/info?id=<隧道ID>`：连接地址、是否强制认证、账号列表、Top 目标、连接示例与 PAC 地址。

`GET /api/proxy/accounts?id=<隧道ID>`：账号（流量、并发、累计连接、被拒次数）与 Top 目标。

`POST /api/proxy/account/save`：`id`=隧道ID，`account`=单个账号 JSON 或账号数组。

`POST /api/proxy/account/delete`：`id`=隧道ID，`account_id`=账号ID。

## 域名

`POST /api/host/create`、`POST /api/host/update` 常用参数：

`client_id`、`host`、`location`、`scheme`、`target`、`remark`、`header`、`hostchange`、
`AutoHttps`、`cert_id`、`path_rewrite`、`redirect_url`、`security_headers`、`ip_acl_mode`、`ip_acl`、
`deny_ua`、`referer_whitelist`、`referer_check_empty`、`rate_limit_qps`、`enable_http2`、`bypass_global_password`。

## 示例

```bash
# 创建一条服务端出网的 SOCKS5 代理（带账号）
curl -X POST "http://127.0.0.1:19080/api/tunnel/create" \
  -H "X-API-Token: $NPS_TOKEN" \
  -d "client_id=-1" -d "type=socks5" -d "port=19188" -d "remark=出网代理" \
  -d 'proxy_accounts=[{"username":"alice","password":"s3cret","enabled":true,"max_conn":10}]'

# 查看连接信息
curl -H "X-API-Token: $NPS_TOKEN" "http://127.0.0.1:19080/api/proxy/info?id=1"

# 客户端使用
curl -x socks5h://alice:s3cret@<服务器IP>:19188 https://example.com
```

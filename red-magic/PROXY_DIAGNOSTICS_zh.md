# Red Magic：公开反向代理入口诊断

这项检查用于判断**已经配置的 HTTPS 入口是否通向当前记录中心或工作区，并保留所需鉴权和控制协议**。它与本机服务就绪、客户同意、模型额度和消息记录完整性分别报告。

## 使用入口

在原安装目录所属的系统用户下执行：

```bash
python3 oneclick.py audit --action health --state-dir /absolute/private/audit --no-prompt
python3 oneclick.py desk --action health --state-dir /absolute/private/desk --no-prompt
```

输出分为 `local_readiness` 和 `public_proxy`。本机先检查原有的只读健康或原生控制协议；只有本机已就绪，才继续访问安装记录中已保存的公开入口。公开入口已配置但检查失败时，`health` 返回需要处理的非零结果，不会把本机成功当成公开入口成功。

工作区的一键诊断也包含相同公开入口检查：

```bash
python3 oneclick.py desk --action doctor --state-dir /absolute/private/desk --json --no-prompt
python3 oneclick.py desk --action doctor --state-dir /absolute/private/desk --offline --json --no-prompt
```

`doctor --offline` 不做任何网络探测。在线 `doctor` 先沿用原有源码完整性、客户与系统用户绑定、运行时和本机鉴权检查；这些前置条件未通过，不向公开入口发送控制凭据。普通 `status` 和服务启动内部的本机就绪检查没有新增公开入口探测。

没有配置公开地址时，`public_proxy.status` 为 `not_configured`，本机检查仍然有效。本功能只读取原安装中的 `public_origin`（Audit）或 `public_host`（Desk）及匹配的私有连接文件，不接受临时输入的任意 URL，不自动设置 DNS、证书、Nginx 或 Cloudflare。

## 实际检查顺序

| 范围 | 检查内容 | 通过依据 |
| --- | --- | --- |
| 两种服务 | 私有安装及连接文件 | 文件类型、当前用户权限、固定入口与凭据一致；Desk 同时核对客户和环境绑定 |
| 两种服务 | DNS 与 TLS | 只允许规范 HTTPS 域名和 443；所有解析答案均为公网地址；同次检查固定一个地址，TLS 核验原域名和证书 |
| Audit | 匿名管理健康请求 | 不含令牌的请求必须被 `/v1/health` 以 401 拒绝，不触发错误身份认证 |
| Audit | 已鉴权管理健康 | 原管理员令牌、随机检查码、原安装身份、存储可读状态与到期清理状态均通过既有健康协议 |
| Desk | 浏览器登录状态 | `/api/session` 返回匿名状态、当前 HTTPS 根地址、正确代理模式和禁止缓存策略 |
| Desk | 匿名浏览器 WebSocket | 不带 Cookie 的 `/api/ws` 请求必须被 401 拒绝 |
| Desk | Origin 限制 | `/ws` 必须拒绝随机的不可信 Origin；本次请求不含工作区令牌 |
| Desk | 原生 WebSocket | 使用当前公开 Origin 完成 Upgrade 挑战和协议 28 鉴权，只发送 `auth`、`leave` 和关闭帧 |

Audit 使用当前安装的管理员健康令牌，Desk 使用当前工作区令牌；**不读取或发送模型 API Key**。控制凭据只会在前序 TLS 和匿名访问边界通过后，发给原配置的同一域名与固定地址。诊断不登录浏览器、不创建 Cookie 会话、不改变二次验证、不发送模型任务、不重放回执，也不把会话元数据写入结果。

网络阶段共用一个单调时钟期限，默认 5 秒，模块允许 0.1–15 秒；DNS、TLS、HTTP 和 WebSocket 都消耗这同一预算，不重试或自动切换地址。文件读取有各自大小上限，但不声称能强制中断底层文件系统阻塞。已有其他 DNS 查询卡住时，本进程返回 `dns_busy`，不会不断创建解析线程。

## 如何读结果

只有 `public_proxy.status: ready` 且 `public_proxy_verified: true` 才表示**这次、从本机出发、针对已配置入口**的检查通过。`tls_verified`、`http_verified`、`anonymous_rejected`、`authenticated`、`protocol_verified` 分别显示完成了哪些部分；Desk 另有 `untrusted_origin_rejected` 和 `websocket_verified`。部分步骤通过不等于整体通过。

| 原因 | 含义与处理方向 |
| --- | --- |
| `configuration_invalid` / `configuration_changed` | 私有连接与安装记录不一致，或诊断期间被更新；核对原连接文件后重查 |
| `non_public_address` | 域名含内网、回环、链路本地或其他非公网解析；该目标未连接，内部专用部署继续使用本机检查 |
| `dns_failed` / `dns_busy` / `connection_failed` | 域名解析或连接未完成；核对当前域名和网络，不根据这一个结果判断服务永久故障 |
| `tls_failed` | 证书不受信任、主机名不匹配或 TLS 握手失败；没有跳过证书核验 |
| `redirect_refused` | 入口返回 3xx；未跟随 `Location`、未把凭据交给其他目标，应将原配置明确设为最终入口 |
| `edge_challenge` | 收到 Cloudflare 的 `cf-mitigated: challenge` 标记，应用协议没有正常抵达；由管理员核对该入口适用的访问策略 |
| `proxy_forbidden` / `route_missing` | 403 或固定路径未提供；检查公开 Host、Origin、路径和反代规则；这些状态自身不能证明具体哪一层配置错误 |
| `authentication_bypassed` / `origin_policy_failed` | 应受保护的匿名或不可信 Origin 请求没有明确拒绝，停止后续凭据检查 |
| `origin_mismatch` | 页面回传的 URL 或代理 HTTPS 模式与原安装不一致 |
| `websocket_unavailable` / `protocol_mismatch` | Upgrade 或应用协议不符；HTTP 页面可打开仍不能当成工作区连接成功 |
| `authentication_failed` | 公开入口没有接受原安装的控制凭据；核对是否转发到了另一实例或使用了旧凭据 |
| `cache_policy_invalid` / `response_invalid` / `response_too_large` | 状态响应可能被缓存、变形、压缩或超出界限，没有将其当成健康证明 |
| `check_timed_out` / `rate_limited` / `service_unavailable` | 本次时限、限流或服务临时不可用；没有自动重复操作 |
| `local_not_ready` / `prerequisite_failed` / `offline` | 本次没有做公开入口认证；先处理对应前置项或明确选择在线检查 |

Cloudflare 分类只依据其[官方记录的响应头](https://developers.cloudflare.com/cloudflare-challenges/challenge-types/challenge-pages/detect-response/)，不抓取挑战正文、不尝试绕过挑战。所有诊断结果使用固定原因和说明，不回显响应正文、跳转 URL、令牌或私有会话内容。环境中的 HTTP 代理和 TLS 密钥日志设置不会被这一传输使用。

## 消息回传队列与反代结果的关系

`doctor` 的 `pending_receipts` 现使用 `desk_outbox.status`：核对回执 JSON 结构、事件编号、固定身份、权限和检查期间是否变化，再报告合法待回传数、无效数、非预期条目数与最老回执年龄。

非法回执会阻断诊断；正在变化的队列单独提示重查；合法待回传回执会提示查看原任务与连接。空队列始终保留 `central_delivery_verified: false`，不能证明中央拥有全部消息。队列体检与备份说明见 [DESK_OUTBOX_zh.md](DESK_OUTBOX_zh.md)。

## 验收范围和剩余边界

本轮新增 22 项反代专项测试，使用真实本机 TLS、HTTP 和 WebSocket 连接。测试 DNS 和连接映射将所有目标限定在本机夹具；一项直接运行真实 `AuditHTTPServer` 经 TLS 完成无凭据拒绝与管理员健康请求，并验证 SQLite 写入次数没有增加。另覆盖证书信任与主机名失败、混合内外网 DNS、跳转、403、Cloudflare 标记、chunked、无效或超限 JSON、错误 Upgrade、错误协议、配置切换及总超时。没有访问真实用户域名、使用真实账户或调用模型。

这不是完整公网可用性证明。它不测试其他运营商或地区、不扫描 HTTP 80 端口、不执行真实浏览器登录及二次验证、不提供服务端硬件证明或客户隔离沙箱。Audit 本身不使用 WebSocket，因此该项没有对应的 WebSocket 成功声明。

合法反向代理入口的健康情况，也不能证明或否定共享凭据、未经授权转发、转售或客户违规。此类行为风险需要独立结合记录中心证据核查，不能用一个网络状态给客户定性。

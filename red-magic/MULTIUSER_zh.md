# Red Magic：多人网关部署与运行手册

适用版本：Red Magic 4.10.0（保留既有多用户管理协议）。全新安装从 [ONECLICK_zh.md](ONECLICK_zh.md)开始；本文负责固定账户语义、旧部署迁移和日常运维。Cage／AgentRoute 维护另见 [INTEGRATIONS_zh.md](INTEGRATIONS_zh.md)，Red Magic 本机开发环境 另见 [CC_GATEWAY_zh.md](CC_GATEWAY_zh.md)，定期更新见 [UPDATES_zh.md](UPDATES_zh.md)。

ccg 和 Cage 共用同一用户 Key 时，其额度、并发和历史用量仍按同一服务端身份合计。客户端 profile 切换不会创建新上游身份、增加额度或绕过固定账户白名单。新增客户端无需更换 Cloudflare 域名，也无需把原版 cc-gateway 单账户代理串接进服务端。

本版让多个用户共用一个 HTTPS 域名，每人一个网关 Key，固定绑定一个获授权的上游账户，并设置每日 token、每月估计费用、并发与请求频率。新安装自动录入首位用户的 Anthropic Console API Key，不使用 Pro/Max OAuth 代替 API 授权。服务器、域名和模型服务费用另计。

4.5 的中文终端和浏览器管理台支持新增获授权的 Console API 用户、继续新增任务、预览并确认限额修改、启停、换 Key、连接文件和用量。服务端运行 `sudo red-magic web`，通过同端口 SSH 转发访问 `http://127.0.0.1:17644/`，使用终端中的十分钟一次性登录码。页面还提供完整备份恢复及签名更新；永久撤销仍按本文明确命令执行。入口操作见 [WEB_zh.md](WEB_zh.md) 和 [SIMPLE_zh.md](SIMPLE_zh.md)。历史完成记录和配置限额不代表本次连接成功或精确剩余额度。

## 1. 入口、身份与隔离方式

客户端访问 `https://api.example.com`，Cloudflare Tunnel 转发到 `edge:8080`。Nginx 先核对用户 Key、并发和请求频率，Magpie 再执行该 Key 的账户白名单、模型白名单和日／月额度。

| 层级 | 本版执行的规则 |
| --- | --- |
| 用户身份 | 一人一个 Key；该用户多台设备共用这一身份、额度和并发 |
| 固定上游 | 一个 Key 只绑定一个原生稳定账户 ID；模型范围只能属于同一 provider |
| 权限 | 用户 Key 无 Magpie 管理、MCP、签发子 Key 或上游配额卡片权限 |
| 并发 | 三条 API 路径共同计数，SSE 持续到结束或取消；其他用户独立计数 |
| 用量 | 按稳定 Gateway Key ID 汇总；轮换 Key 后历史连续 |
| 管理入口 | Red Magic 浏览器管理台和 Magpie 私有后台分别通过本机或受控 SSH 转发访问，公共域名用于客户端 API |

这是**同一 Magpie 实例内的账户与权限隔离**。它没有为每人创建独立容器、VM、工作目录或操作系统用户，也没有账单支付、充值、工单或自助注册页面。客户端的代码、终端和项目仍在客户端运行。

程序不自动把请求切换到另一用户的账户；绑定账户不可用时应返回错误。账户绑定与模型白名单必须同时成立：仅限制一个 provider 的账户，却允许其他 provider 的模型，不能形成此处所需的固定对应关系。

## 2. 已有 1.0 部署如何升级

先安排短暂维护时间。启用严格多用户入口后，原 `devices/` 中的设备 Key **不再获准通过入口调用**；需要给用户签发新 Key 并更新客户端。启用前不要把旧设备 Key 当成已隔离的用户身份。

先在旧源码目录运行加密备份：

```bash
sudo bash install.sh --root /opt/claude-gateway backup
```

保存输出的 `.tar.gz.gpg` 文件和独立的备份口令。将新版 ZIP 解压到新的源码目录，保留旧源码；下面路径可按实际下载位置调整：

```bash
unzip Red-Magic.zip -d ~/claude-gateway-v2
cd ~/claude-gateway-v2/claude-gateway-kit
sudo bash install.sh --root /opt/claude-gateway up
sudo bash install.sh --root /opt/claude-gateway enable-multiuser
```

**继续使用原持久化目录，不能对它再次执行 `init`。** 如果旧部署使用自定义目录，每条命令都传入原来的 `--root`，并放在子命令前。省略时默认 `/opt/claude-gateway`。

`up` 应用新版容器配置；入口改为挂载整个生成目录，使后续原子写入与 Nginx reload 生效。首次应用可能重建入口容器。Cloudflare 的 hostname、Tunnel 和目标 `edge:8080` 保持原配置。

`enable-multiuser` 创建严格用户策略并检查入口边界。此时尚无活跃用户，公共 API 拒绝旧 Key。接下来按第 4 节核对获授权上游，再逐一创建用户。重复执行该命令不会自动清理旧用户或重置用量。

启用时还会升级部署标识，旧 1.0 管理脚本将拒绝继续操作此目录，避免误用旧脚本恢复宽松入口。之后请一直使用新版源码目录管理；即使整个 `users/` 目录丢失，新版也会停止而不会退回旧模式。

## 3. 全新服务器如何部署

本版首选单文件向导，在 Ubuntu/Debian amd64 服务器执行：

```bash
sudo bash Red-Magic-Setup.run --domain api.example.com --user alice
```

按提示提供 Cloudflare API Token 与 Alice 获授权的 Anthropic Console API Key。向导自动创建专属 Tunnel/DNS、严格入口、上游账户和首用户，并输出私有 `.connection.json`；权限、恢复与客户端接入详见 [ONECLICK_zh.md](ONECLICK_zh.md)。现有 Key/账户、额度和停用状态不会因重跑自动覆盖。一个安装计划固定一个首用户，后续扩户按第 4、5 节管理。

以下保留手工分步部署：准备 Linux VPS、Python 3.10+、可用 Docker／Compose、GnuPG、已接入 Cloudflare 的域名和远程托管 Tunnel Token。系统范围、Docker 安装行为及网络要求见主手册。

```bash
unzip Red-Magic.zip
cd red-magic
sudo bash install.sh init --mode tunnel --domain api.example.com
sudo bash install.sh up
sudo bash install.sh enable-multiuser
```

`init` 在 SSH 交互终端隐藏读取 Tunnel Token；自动化可使用权限受限的 `--token-file`。不要把 Token 写进命令参数或共享文档。多用户 API 部署按上述分步命令进行，无需先运行个人订阅登录向导。

在 Cloudflare 为 `api.example.com` 设置 published application route／public hostname：服务类型 **HTTP**，地址 **`edge:8080`**。不要指向 Magpie 管理端口或把源站 3425 端口发布到公网。

所有用户使用同一域名；不需要给每个用户另建 Tunnel、DNS 记录或 Cloudflare 账户。运营者保留 Tunnel Token、SSH 和管理凭证。

## 4. 添加并核对每个获授权的上游账户

一键流程已经完成首用户的账户录入，无需重复添加。其 provider 名形如 `kit-anthropic-随机标识`，模型范围与 `--account` 应采用安装器/`user-audit` 输出的真实 ID；下面 `anthropic/...` 示例仅适用于手工创建且 ID 确为 `anthropic` 的 provider。

### 4.1 使用中文菜单新增 Console API 用户

在服务器用 `sudo red-magic`，先选择 **m“管理已有网关”** 及正确网关，再选择 **“管理用户、额度和连接文件” → “新增用户”**。输入新用户名和日 token、月估计费用、并发、RPM；直接回车保留所示默认值。核对创建计划并确认，再隐藏输入该用户获授权的 Anthropic Console API Key。

任务会保存独立的新增记录，录入并核对该上游账户，固定新用户的账户和模型范围，最后尝试导出私有连接文件。它沿用既有公共域名，不重跑首用户安装、不重建 Tunnel。新的网关 Key 只在私有文件中交付；上游凭证不显示在菜单中。

中断后选择 **“继续未完成的新增用户”**，核对原计划后继续。账户提交的结果不明确时会先读回原身份；无法确认便保持待处理，不猜测接管同名账户，也不再次提交一个新账户。原用户已存在时会核对任务归属及稳定身份，并保留后来更改的 Key、额度和启停状态。`pending`、身份不明或原生权限不一致都不会自动启用；停用和撤销也不会因恢复新增任务而解除。

新增成功而导出失败时，用户身份已经存在；在原用户下重试 **“导出连接文件”**。该功能只对启用用户开放，会核对当前 Key 的真实授权模型列表，再生成 `0600` 私有文件。复制屏幕给出的实际路径，把文件私密交给对应用户导入；不要通过重跑新增取得另一份身份。

该入口用于新增获授权的 Console API 用户，不接受 Pro/Max 订阅 OAuth，也不提供已有 provider 的任意改绑表单。需要使用已存在的获授权上游或精确配置模型白名单时，按下面的高级流程操作。

### 4.2 使用已有上游或手工核对账户

在服务器运行：

```bash
sudo bash install.sh admin
```

在自己的电脑建立管理隧道，保持此 SSH 连接开启：

```bash
ssh -L 3430:127.0.0.1:3430 YOUR_USER@YOUR_SERVER
```

打开 `admin` 命令给出的本机管理链接。在 Magpie 的 Providers／账户／Routing 页面添加你有权使用的 API 凭证，核对其 provider、账户或凭证 ID、可用模型及价格。每个用户应对应已经明确授权给他的上游资源；不要依靠共享个人 Max 登录自动获得多人转供授权。

`--account` 的格式是 `provider/account`。例如 `anthropic/实际凭证ID`：这里的后半部分是 **Magpie 中显示的账户或凭证标识**，不是整串 `sk-ant-...` API 密钥，也不是客户将获得的 `cg_...` 网关 Key。自定义 provider 必须使用它的实际 ID。

创建用户后程序读取 Magpie 保存的稳定账户 ID，并持续按该 ID 核验，不再通过可变显示名重新选账户。需要换上游时，撤销旧用户身份并使用新用户名重新建立绑定，避免把两份历史混为一人。部分上游登录 ID 由账户名确定性生成，同名删除后重新添加可能仍得到相同 ID；这里的“固定”以 Magpie 的账户身份语义为准，不是独立的凭证版本指纹。

## 5. 用高级命令创建 Alice 与 Bob

将示例中的账户 ID 替换为管理页的实际值；`anthropic/*` 用引号包住，避免被 shell 当成文件通配符。

```bash
sudo bash install.sh add-user alice \
  --account anthropic/ACTUAL_KEY_ID_ALICE \
  --models 'anthropic/*' \
  --daily-tokens 200000 --monthly-cost 20 \
  --max-concurrency 2 --rpm 30

sudo bash install.sh add-user bob \
  --account anthropic/ACTUAL_KEY_ID_BOB \
  --models 'anthropic/*' \
  --daily-tokens 200000 --monthly-cost 20 \
  --max-concurrency 2 --rpm 30

sudo bash install.sh list-users
sudo bash install.sh user-audit alice
sudo bash install.sh user-audit bob
```

这些数值也是默认值。模型可以进一步缩小为该 provider 下的具体 ID；不能同时加入另一个 provider 或 `group/*`。用户名以小写字母开头，最长 32 位，只使用小写字母、数字、`_`、`-`。

成功后用户 Key 位于 `/opt/claude-gateway/users/alice.key` 和 `/opt/claude-gateway/users/bob.key`，权限为 `0600`。自定义 `--root` 时路径相应改变。经受控 SSH／SFTP 分发各自的文件，或在私有终端执行 `show-user alice` 查看；不要向用户交付上游 API Key、管理链接或整个 `users/` 目录。

同一用户在两台电脑使用自己的 Key，日／月额度及并发一起计算。新增一台设备不会增加额度。用户名及稳定身份会保留，撤销后也不回收复用；代码最多保留 100 条用户记录，这不是“保证支持 100 人同时运行”的性能承诺。

## 6. 客户端接入和真实验收

先在服务器检查用户权限和入口：

```bash
sudo bash install.sh doctor --user alice
sudo bash install.sh doctor --external --user alice
sudo bash install.sh models --user alice
```

一键 Cage 用户在受支持的 Linux amd64 或 macOS 14+ arm64 电脑，用私有连接文件运行 `bash Red-Magic-Setup.run --client --connection ... --proxy-file ...`。本版不提供 Windows 一键工作台。已有官方 Claude Code 的普通客户端也可继续使用下面的独立配置工具；这不是 Cage 安装命令。

```bash
python3 clients/configure_client.py probe --url https://api.example.com
python3 clients/configure_client.py apply \
  --url https://api.example.com \
  --model '从 probe 复制的完整模型ID'
```

按提示隐藏输入自己的网关 Key，也可用 `--key-file` 读取受限文件。URL 不添加 `/v1`。配置工具备份并合并用户级 Claude Code 设置，不代替安装 Claude Code，也不修改项目或组织受管配置。

最后由管理员显式执行一次小型模型请求：

```bash
sudo bash install.sh smoke --user alice \
  --model '从 models 复制的完整模型ID' --live
sudo bash install.sh user-usage alice --period today
```

`--live` 会产生真实上游调用。模型列表可读并不证明模型调用可用；还应让 Alice、Bob 各自完成一次实际任务，并对照各自用量及固定绑定确认归属。

公共入口仅支持 `GET /v1/models`、`POST /v1/messages`、`POST /v1/messages/count_tokens`。认证头为 Bearer 或 `x-api-key`，二选一；query 只能为空、严格的 `beta=true` 或 `beta=false`。`?key=...`、重复参数及其他 query 返回 400，避免 Magpie 从 query 中接受另一个身份。

**Nginx 版本要求（fix2）**：入口必须使用 Nginx 1.23.0 或更高版本。1.23.0 之前（例如 Debian 12 自带的 1.22.1）只把重复 `x-api-key` 请求头的第一条交给配置，重复头无法被拒绝。因此 `tenant_ingress.render()` 必须显式传入 `nginx_version`，版本低于 1.23.0、未知或无法解析时直接报错且不输出配置；`gateway.py` 在生成多用户入口前读取锁定 edge 镜像的 `nginx -v` 并同样拒绝；`python3 tenant_ingress.py check-nginx [nginx路径]` 与 `vps-preflight.sh` 末尾的 `NGINX_VERSION_CHECK` 给出只读结论（拒绝时退出码 3）。

## 7. 每人限额究竟如何计算

| 配置 | 实际含义 |
| --- | --- |
| `--daily-tokens 200000` | 每自然日 token 总量；包括输入、输出、缓存写入与缓存读取 |
| `--monthly-cost 20` | 每自然月 20 美元的 Magpie 估计费用门槛 |
| `--max-concurrency 2` | 该用户在三条 API 路由上最多 2 个同时处理的 HTTP 请求 |
| `--rpm 30` | 每分钟平均 30 次的漏桶速率，允许小幅突发 |

本包明确设置 Magpie 容器 `TZ=UTC`：每日从 UTC 00:00 开始，每月从 UTC 当月 1 日开始。查看报告的 `today / 7d / 30d / all` 窗口由 Magpie 选择，不等于用户电脑的本地日期。

日和月额度同时生效。Magpie 为在途请求作预估占用，再按请求结束时报告的 usage 结算，可能超出约一次请求的用量。**每月费用不是供应商的绝对扣费封顶**：未知价格的调用不增加估计金额；价格配置变化还可能重算历史估值。需要严格财务预算时，还应使用上游自身可用的额度控制并核对真实账单。

SSE 从开始到结束或客户端取消都占并发；读取模型、计算 token 也占相同并发与频率。Nginx 返回 429 和 `Retry-After`。普通策略变更使用 graceful reload 保留在途计数；旧 worker 最长排空 15 分钟，之后剩余连接可能终止。停机、备份或 `sync-users` 不提供无限流式连接保持。

RPM 不是严格的滑动 60 秒次数窗。允许的额外突发数为 `ceil(rpm / 60)`，最低 1、最高 10；30 RPM 可立即接纳初始请求及 1 个额外突发，但仍受并发限制。改变 RPM 会使用新的漏桶状态。并发数、Key 或启用状态变更仍使用该用户稳定的并发区。

## 8. 日常用户管理

在 `sudo red-magic` 中先选 **m“管理已有网关”** 及对应安装，再选 **“管理用户、额度和连接文件”**，再选定用户，即可查看当前固定账户、模型范围、状态和限额。日常修改使用以下菜单：

| 菜单 | 提交前后行为 |
| --- | --- |
| 调整额度和并发 | 逐项填写、展示原值与新值、确认后提交；保留稳定身份、历史用量和计量窗口 |
| 停用这个用户 | 预览状态变化并确认；拒绝新请求，已经在处理的请求可能继续完成 |
| 启用这个用户 | 只针对可启用的停用用户；核对固定账户和原生授权后放行 |
| 更换网关 Key | 先说明旧 Key 失效，再确认；启用用户随后尝试导出新连接文件，停用用户继续停用 |
| 导出连接文件 | 启用用户专有；读取真实模型授权，私有保存当前 Key，不把 Key 打印出来 |

确认默认取消。程序在写入前会重新核对所选安装、用户稳定身份及预览涉及的配置；期间发生变化会拒绝套用旧预览，请刷新后重新确认。用户菜单不提供永久删除或撤销身份；完整备份恢复另有专门页面和 `sudo red-magic backup` 向导。下面的高级命令保持可用：

```bash
sudo bash install.sh set-user-limits alice \
  --daily-tokens 300000 --monthly-cost 30 --max-concurrency 3 --rpm 60
sudo bash install.sh disable-user alice
sudo bash install.sh enable-user alice
sudo bash install.sh rotate-user-key alice
sudo bash install.sh user-audit alice
```

`set-user-limits` 可以只传需要更改的字段，保留稳定 Key ID、历史用量和日／月窗口。`disable-user` 拒绝新请求、保留历史和绑定；已经转发的调用可以结束。`enable-user` 先重新核对权限、凭证和额度再放行。

`rotate-user-key` 保留原生 ID 和历史，旧 Key 失效；活跃用户会生成新的 `.key` 文件，需要更新该用户全部设备。已停用用户轮换后仍停用。`show-user` 只对活跃用户显示可分发 Key。

永久撤销使用 `sudo bash install.sh remove-user alice`，删除其原生 Key、保留审计身份。撤销用户不能重新启用；`remove-user` 与临时 `disable-user` 不同。

`sudo bash install.sh sync-users` 会短暂停止入口，重新应用全部受控用户的账户、模型、权限及额度。只在恢复、中断修复或需要重新核对时使用；不是每次请求或查询统计都要运行。

## 9. 用量查询与导出

中文菜单中进入用户后选 **“查看用量”**，再选今天、最近 7 天、最近 30 天或全部记录，对应 `today / 7d / 30d / all`。页面显示已结算请求数、成功／失败／取消／成功且曾重试的请求数、已记录 token 总量和已知价格的费用估值；未知价格另列记录数。菜单展示汇总，JSON／CSV 文件导出使用以下命令：

```bash
sudo bash install.sh user-usage alice --period today
sudo bash install.sh user-usage alice --period 7d --format json \
  --output /root/alice-7d.json
sudo bash install.sh user-usage alice --period 30d --format csv \
  --output /root/alice-30d.csv
```

输出文件不能覆盖已存在的文件；选择新的文件名。时间范围仅支持 `today / 7d / 30d / all`，默认 JSON。范围过大时缩短时间再导出。

JSON 包含最终请求数、失败／取消／重试数、各类 token、已知价格小计，以及按模型汇总。归属使用稳定 `caller_key_id`，不通过用户名或当前 Key 字符串猜测。`handed_on` 中间尝试不重复计最终请求数，但它已记录的 token 和费用仍计入。

金额为空／`null` 表示该批记录没有已知价格；部分未知时只给已知部分小计。全零 token 可能是真零，也可能上游未完整记录，不能据此断言未消耗。入口 Nginx 拒绝的请求和仍未结算的调用不在这些 Magpie 完成记录中；这不是所有网络尝试的实时账本。菜单因此不显示精确剩余 token 或美元；估计月费用不能替代供应商账单。

CSV 仅保留安全列，不包含提示词、回复、上游账户标识、主机或会话字段，并防止电子表格公式注入。它仍含 provider／模型标签、网关 Key ID／名称等元数据；自定义名称可能包含内部信息，分享前核对。`user-audit` 输出绑定详情，仅适合管理员，不应作为用户用量报告分发。

## 10. 备份、恢复与后续镜像升级

一键新安装沿用 4.5 的默认 `auto`：每天目标机器本地 03:30，服务端 timer 随机延迟最多 30 分钟。4.9 新任务默认缓存 Magpie、Claude-Cage、AgentRoute、cc-gateway、suyuan-skill、claude-plugins-official 六个仓库，已有明确来源选择保留，并在核验严格用户授权、活动连接、磁盘预算及健康条件后维护升级服务镜像，保留固定账户和用户策略。客户端另管理受托管 CLI 与独立规则导出；Cage 应用／VM、外部 CLI、Docker／Compose／Python 按各自方式维护。工具包自身另由固定签名和分批更新流程管理，需先配置可信发布者与实际发布源，见 [RELEASES_zh.md](RELEASES_zh.md)。

已完成的旧一键安装可从完整 4.5 源码目录运行以下命令，仅添加维护任务，不重建用户或重新录入 Key：

```bash
sudo python3 updates.py --state-dir /opt/claude-gateway.installer/updates \
  init --installer-state /opt/claude-gateway.installer --mode auto
```

维护时可能短暂重启网关；有活动连接、空间不足或检查不通过时会延后或报告失败。候选版本已经开放入口后，恢复不会以旧检查点覆盖新记入的用量。完整运行和回退边界见 [UPDATES_zh.md](UPDATES_zh.md)。

完整备份推荐使用浏览器“备份与恢复”或 `sudo red-magic backup`。它覆盖网关和受控安装记录，备份前预览范围和停机影响，确认后以密码加密。恢复只接受原服务器的同路径、同身份；先解密预览再确认，恢复后服务停止、维护暂停。核对旧凭证可能重新有效的影响后，再选择“核对旧 Key 后启动验收”。外部备份文件在终端向导导入；范围和异常恢复见 [RECOVERY_zh.md](RECOVERY_zh.md)。

下面继续保留旧控制器的显式备份、升级与核验命令。

```bash
sudo bash install.sh backup
sudo bash install.sh upgrade
sudo bash install.sh sync-users
sudo bash install.sh user-audit alice
sudo bash install.sh doctor --external --user alice
```

上述旧 `install.sh backup` 包含用户策略、Key、上游状态和 Magpie 使用记录，但不包含同级 `/opt/claude-gateway.installer`。使用旧备份流程时，其中的 Cloudflare 收据、连接器 Token、连接文件和规则锁定仍需单独私有备份；4.5 完整向导才覆盖受控安装记录。升级镜像的本机检查点未加密，正式 `.gpg` 备份应另存一份、口令分开保存。源码目录也应保留；客户端 Cage 和安装状态另行备份，见 [ONECLICK_zh.md](ONECLICK_zh.md)。

恢复示例：`sudo bash install.sh restore /path/to/backup.tar.gz.gpg --yes`。恢复会让 Key、撤销状态、用户额度和用量回到备份时点，**可能恢复后来已经撤销的访问凭证**。恢复前记录需要继续撤销的用户，恢复后重新撤销、核验绑定和真实供应商账单，再分发任何 Key。

已启用多用户的部署会拒绝恢复无用户策略的 1.0 备份，防止自动降级后重新放行旧 Key。旧备份应先在独立的新部署目录检查，不要让它接入现有公共 Tunnel；完成严格入口启用、用户重建和验收后再考虑迁移。每次恢复和发布入口前，控制器也会核对用户记录与原生账户、模型及限额是否一致；不一致则拒绝发布。

用户控制器通过官方 CLI 修改 Magpie 用户权限，只读核对既定路径 `state/magpie/magpie/caller-keys.json`。首次上游录入通过仅回环访问的受认证管理 API 完成，再只读核对 providers 原生状态与账户身份；它不会直接写 provider JSON。路径中的两层 `magpie` 是当前容器持久化布局。文件布局、字段或接口不符时会停止，不会搜索相似文件或跳过账户限制。

## 11. 故障定位与恢复

一键安装阶段使用持久源码中的 `sudo python3 oneclick.py status --root /opt/claude-gateway` 查看；容器运行状态仍用 `sudo bash install.sh status`。两种 status 都不代替实际入口检查。中断后沿用原命令和 `.installer` 记录继续；Cloudflare/账户创建或 Cage 任务结果不明确时，程序先读回原身份，不能确认便停止，不盲目重复。不要通过删除收据、更换用户名或清空状态强行重装。

`red-magic` 的 **“检查是否能用”** 会返回本次带时区的时间、检查范围、原因及下一步，始终标记未执行模型推理。已定义的认证拒绝、所选模型不在授权列表、profile 不存在或停用、配置安全读取失败、Tunnel／工作台未就绪会有对应提示；未知异常不复制远端正文。底层网络错误合并了域名、TLS、Tunnel 和网络故障，菜单不会假称已定位为其中一种。

本机客户端的“查看安装信息”只读取并核验现有私有 profile，显示当前入口、模型和隐私模式，仍把联网状态标为尚未检查；原安装计划单独标为历史记录。需要判断当前授权时执行实际连接检查，不能依据旧完成记录下结论。

| 现象 | 优先检查 |
| --- | --- |
| 401 | 是否仍用旧设备 Key、Key 已轮换／停用，或同时发送两种认证头 |
| 400 | 是否附带 `key=`、重复 beta 或其他不支持的 query |
| 403 | 固定账户是否存在且可用、模型是否属于允许 provider 和模型范围 |
| 429 | 用户并发、RPM、日／月门槛或上游自己的限制；结合 `user-audit` 与响应判断 |
| Cloudflare 502／入口离线 | `status`、`logs --service edge`、Tunnel 与 `edge:8080` 路由 |
| 用户为 disabled／pending | 查看失败原因和原生 Key，避免重复创建同名用户或直接改状态文件 |

Nginx 语法、reload 或权限核验失败时，程序可能主动停止入口，防止旧的宽松配置继续服务。先定位并修复原因，再按实际状态执行：

```bash
sudo bash install.sh status
sudo bash install.sh logs --service edge
sudo bash install.sh sync-users
sudo bash install.sh enable-user alice
sudo bash install.sh doctor --external --user alice
```

如果整个容器项目已停止，先运行 `up` 恢复服务，再执行 `sync-users` 核对。`enable-user` 仅用于应恢复访问的 disabled 用户；pending 用户需要先核对原生 Key，不能强行启用。策略文件损坏或缺失不会自动退回旧入口，需从完整、可信备份恢复。

源码测试及真实 Nginx 本地测试范围见 `VALIDATION.md`。本包没有替你完成目标 VPS、Cloudflare 账户、真实模型账户及账单的端到端验收，部署后应执行第 6 节。

## 12. 原始资料

- [Magpie MIT 许可证](https://github.com/yetone/magpie/blob/main/LICENSE)：软件本身免费；不包含模型服务、服务器和域名费用，也不代替上游服务授权。
- [Magpie 完整参考](https://github.com/yetone/magpie/blob/main/docs/reference.md)：账户范围、模型范围、Key 限额、预估占用和 usage CSV。
- [Magpie Remote 文档](https://usemagpie.ai/docs/remote)：共享入口、每 Key 统计及管理 API。
- [Magpie Docker 文档](https://usemagpie.ai/docs/docker)：容器部署和持久化。
- [Cloudflare Tunnel 入门](https://developers.cloudflare.com/tunnel/get-started/)：hostname 与服务路由。
- [Nginx 并发限制](https://nginx.org/en/docs/http/ngx_http_limit_conn_module.html)与[请求频率限制](https://nginx.org/en/docs/http/ngx_http_limit_req_module.html)：请求计数与漏桶行为。
- [Claude Code 网关接入](https://code.claude.com/docs/en/llm-gateway)与[使用条款说明](https://code.claude.com/docs/en/legal-and-compliance)：客户端配置和上游使用条件。

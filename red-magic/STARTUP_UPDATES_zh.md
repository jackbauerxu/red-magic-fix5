# Red Magic 4.26.2 · 快速进入会话与后台更新

**已安装且通过本地检查的组件立即进入原有启动流程；全部上游仓库检查不再挡在会话前面。** 每次启动只查看一个很小的调度回执，决定是否需要排入后台任务。不会在这个判断中重新哈希全部源码归档或等待上游网络。

## 默认行为

| 情况 | 会话入口 | 后台检查 |
| --- | --- | --- |
| 第一次安装或组件缺失 | 仍需完成真实安装与验证 | 仓库检查可独立进行，不代替安装 |
| 已有可用组件，上次成功超过 6 小时 | 使用已安装版本 | 排入一次检查 |
| 成功检查后 6 小时内再次打开 | 使用已安装版本 | 复用上次结果，不重复检查 |
| 同一任务仍在运行 | 使用已安装版本 | 复用正在运行的任务，不再开一份 |
| 网络失败、部分失败或工作进程中断 | 使用仍通过本地检查的旧版本 | 退避 30 分钟后，下次符合条件的入口可重新排入 |
| `--startup-updates off` / 只读查询 / 离线诊断 | 原有本地流程 | 不排入本次检查 |
| 明确执行手动更新 | 保留该操作的进度与结果 | 手动操作可立即检查，不受自动检查间隔限制 |

成功间隔与失败退避跨进程保存，关闭再打开程序不会清零。独立工作进程使用校验过的持久工具包，不依赖临时 `.run` 解压目录；普通启动器退出后，已经开始的检查可以继续。系统服务停止、退出系统账户或机器关机仍可能由系统清理后台进程；下一次请求会识别中断并退避重试。原有服务进程组清理规则保持。每类任务使用实际进程锁去重，不靠旧 PID 推断仍在运行。损坏或来源不明的调度回执不会被当作成功。

后台任务是机会式调度：它在下次符合条件的启动请求到来时检查时间是否已到，本修复不会额外创建一个常驻定时服务。已有每日维护计划继续独立运行。`off` 阻止本次新增检查，不取消已经在运行的检查；安装策略在工作进程开始检查前还会重新核对。失败退避不是宣称仓库已最新；没有成功的仓库仍显示失败或待检查。

## 如何让已有入口使用修复

### 旧个人启动器（macOS / Linux）

1. 解压本版完整 ZIP，Mac 双击 `red-magic/Start.command`；Linux 使用本版 `.run` 入口。
2. 首页选择 **“在这台电脑使用”**，按正常个人使用流程进入一次已有项目。
3. 完整安装会复用原固定 CLI、登录目录和记住的项目，同时校验并更新个人持久工具包与原启动器。
4. 以后继续使用原 **Red Magic 个人启动器**；无需每次打开安装包。

不要为了本项修复选择“只准备或更新个人入口”：该选项是明确安装操作，可能重新准备组件。仅下载或解压新 ZIP 不会改写旧的持久启动器。

### 已登记的受管后台

从本版运行与验收中心选择已有安装，在维护窗口使用 **安装 → 登记并启动记录中心／工作区后台**，让服务命令指向本版持久工具包。普通“启动服务”沿用已有服务命令，不能用它代替登记升级。登记可能重启该服务，需先结束正在进行的工作。

### 原生 Mac / Windows 桌面个人模式

4.26.1 桌面个人模式的新建、恢复与发送会话没有调用这套 17 仓库更新器，平时复用已安装 CLI；“准备官方组件”才明确检查和下载组件。本次源码修复保持桌面代码不变，也没有把 `.run` 作为 Windows 安装包。若等待出现在桌面界面，需结合当时显示的阶段与诊断定位；这份修复没有证明该画面的耗时原因。

## 手动操作与记录

```bash
# 完整工具包目录中，明确执行一次全部仓库同步
python3 -m provisioning.startup_updates run

# 只读核验上次仓库结果；它会校验本地归档，可能耗时
python3 -m provisioning.startup_updates status

# 本次跳过自动后台检查，保留本地安全门
python3 oneclick.py personal --action use --startup-updates off
```

仓库记录继续位于系统账号主目录的 `.config/red-magic/startup-updates`；后台调度记录与其分开保管。账号主目录来自操作系统，不跟随临时 `HOME` 或 `XDG_CONFIG_HOME` 改变。调度回执仅代表排队、执行和重试情况；不会将 `started_in_background` 或冷却状态标成仓库最新。

## 全部仓库清单

这里的“最新”按下表的明确渠道确定。业务集成追踪既有主分支；带发布渠道的运行组件追踪上游最新正式发布，不自动选草稿或预发布版本。使用 GitHub latest 接口的组件除了核对 `draft/prerelease` 字段，还拒绝 tag 中的 `alpha/beta/rc/pre/preview/nightly/canary/dev`。Node 使用下述官方完整发布索引，不依赖可能指向 alpha 的 GitHub latest。

| 组件 | 固定仓库 | 启动检查渠道 |
| --- | --- | --- |
| Magpie | `yetone/magpie` | `main` 最新提交 |
| Claude-Cage | `Lee-xeo/Claude-Cage` | `main` 最新提交 |
| AgentRoute | `ryuu-restart/agent-route` | `master` 最新提交 |
| cc-gateway | `motiful/cc-gateway` | `main` 最新提交 |
| 清理技能 | `suyuan2022/suyuan-skill` | `main` 最新提交 |
| 官方消息插件 | `anthropics/claude-plugins-official` | `main` 最新提交 |
| CC Desk Tunnel | `sun168567/cc-desk-tunnel` | `main` 最新提交 |
| Nginx | `nginx/nginx` | 仓库当前默认分支 |
| Cloudflared | `cloudflare/cloudflared` | 最新正式发布 |
| Caddy | `caddyserver/caddy` | 最新正式发布 |
| Docker Engine | `moby/moby` | 最新正式发布 |
| Docker Compose | `docker/compose` | 最新正式发布 |
| Claude Code | `anthropics/claude-code` | 最新正式发布 |
| Python | `python/cpython` | 仓库当前默认分支 |
| Node.js | `nodejs/node` | 官方完整发行索引中语义版本最高的稳定发布 |
| Bun | `oven-sh/bun` | 最新正式发布 |
| Electron | `electron/electron` | 最新正式发布 |

范围从程序的唯一仓库清单生成，本版共 **17 个**。前七个是业务集成仓库，其余是本方案涉及的基础运行组件。仓库内容同步不自动启用原本未安装的角色，也不会替用户安装 Docker 或把个人模式改成多人服务器。

### Node 稳定版发现

Node 默认渠道读取唯一官方地址 <https://nodejs.org/dist/index.json>。该接口是非分页的完整发行目录；程序完整读取并解析数组，逐项验证版本、日期及发行文件列表，排除所有带预发布后缀的版本，再按数值 `(major, minor, patch)` 选择最高稳定版本。它不依赖数组排序、发布时间或 LTS 字段，避免较晚发布的旧维护分支盖过较新的稳定大版本。选中版本必须包含源码发行项 `src`，然后通过 `nodejs/node` 的 GitHub commit 接口固定完整 SHA，继续执行原有归档下载与校验。

响应最多 2 MiB、4096 个发行记录。超限、截断、长度不符、意外分页或范围响应头、重复 JSON 键、重复版本、未知版本格式、无稳定版或最高稳定版缺少源码，都会停止发现；不会只读前几页、静默选更老版本，或者把没有遍历完的候选称为最新。HTTP 304 只有在本地缓存的 URL、Accept、正文 SHA256 和 ETag 全部通过验证时才可复用。源码发现记录包含索引地址、完整记录数、选择依据和完整性标记。

最高稳定源码与 Desk 当前审阅的 Node 24 运行配对是两项独立约束：刷新 Node 源码不会把 Desk 直接切换到新的 Node 大版本。官方索引生成与发布依据见 [Node 发行流程](https://github.com/nodejs/node/blob/main/doc/contributing/releases.md)和 [Node 官方发行索引生成器](https://github.com/nodejs/nodejs-dist-indexer)。

## 如何判断是否真的更新

每个仓库分别记录规范仓库名、渠道、具体提交、归档 SHA-256、字节数和结果。只有重新查询上游并核验该提交完整归档后，才写入 `latest_verified=true`。全部 17 项均通过，本次 `all_repositories_latest` 才为 `true`。

状态查询没有联网，只能说明上次检查当时的情况。因此 `status` 始终显示 `remote_checked_now=false`，以 `all_repositories_latest_at_last_check` 表示过去的核验；它还会重新核对本地归档。如果本地文件损坏，过去的绿色结果也不能继续显示为完整。

超时、无网络、GitHub 限流、归档不完整、路径异常或身份不一致都保留原可用归档，显示失败项。限流等待持久保存，下一次启动不会绕过冷却反复打请求。每个仓库最多保留当前和上一代提交；Desk 在归档表示迁移期间，可为这两个提交分别保留旧、新各一份完整归档，正常保留上限为四份。未知或损坏目录仍保留并报警，不作为可用候选。同步过程没有执行上游安装脚本、npm 生命周期脚本或仓库内任意程序。

### Desk 归档表示迁移

GitHub API 的 `/tarball/<commit>` 通常跳转到 `legacy.tar.gz/<commit>`；它与固定 `tar.gz/<commit>` 可以具有相同相对成员，却因根目录等归档表示不同而有不同的压缩包摘要。4.25 对 Desk 统一使用 `https://codeload.github.com/sun168567/cc-desk-tunnel/tar.gz/<完整 commit>`，与审阅锁文件及运行构建使用同一来源表示。其他仓库的既有下载行为保持。

已有 schema 1 指针和 `generations/<commit>` 继续可读。升级先在独立 `canonical-generations/<commit>` 中完整下载、校验成员边界及 SHA256、持久保存回执，再原子发布 schema 2 指针，明确记录当前和上一提交各自选用的归档表示。旧字节不会被覆盖；迁移失败继续读取旧指针，中断在候选发布之后时可验证并复用候选。回滚按原指针的表示选择旧提交；已选中的 canonical 文件损坏时拒绝运行，不会静默退回另一摘要。

相同 commit 的表示切换也会让旧兼容报告失效，须重新核验。Desk 的已审完整 SHA256 检查没有放宽，成员相同并不成为接受其他归档摘要的条件。旧工具包不能解释 schema 2 时会拒绝该缓存；如需降级旧工具包，应使用升级前的缓存备份，不能手工更改指针伪装格式。

## 源码更新与运行版本切换

**源码已同步，不表示正在运行的组件已经升级。** 会话启动仅排入后台检查；所选网关安装使用 `updates.run_updates(action="check")`，受管 Desk / 记录中心使用 `managed_runtime_updates.run(apply=False)`。这两条后台路径不会执行运行版本切换。既有 `off` / `check` 策略不被改成自动应用。

已有自动维护计划仍按原时刻工作，手动更新仍走原兼容、空闲、签名、健康和回滚门。检查到新版本后，应由受控维护过程完成启用；正在进行的任务不因启动检查被重启。缓存损坏、安装未完成、迁移未完成或数据格式不兼容仍会明确阻止启动，不能把“后台更新不挡会话”当作忽略这些问题。

## 显式公共源码传输

默认直连并忽略环境中的代理变量。需要 CONNECT 中继时，管理员在 GUI 选择“公共源码传输配置”，提交私有 JSON：

```json
{"proxy_url":"http://your-proxy.example:3128"}
```

该文件必须是当前用户持有的普通私有文件，不接受用户名、密码、token、路径、查询参数或其他字段。只作用于本安装允许的公共源码缓存，目标固定为 `api.github.com`、`codeload.github.com`，以及唯一的 `https://nodejs.org/dist/index.json`；不允许 Node 的其他地址、路径、端口或查询参数。HTTPS 证书与主机名验证、禁止任意跳转和固定 commit 校验保持。公开状态只显示 `http_connect_proxy` 或 `direct`，不输出中继地址；不要将私有 `transport.json` 放入公开测试包。

```bash
python3 oneclick.py compatibility --state-dir /绝对路径/安装目录 --scope desk \
  --action transport-configure --transport-file /绝对路径/private/transport.json --no-prompt
python3 oneclick.py compatibility --state-dir /绝对路径/安装目录 --scope desk \
  --action transport-status --no-prompt
python3 oneclick.py compatibility --state-dir /绝对路径/安装目录 --scope desk \
  --action transport-direct --no-prompt
```

默认缓存仍是账号固定的启动目录；`--source-state-dir` 只允许该安装已绑定的维护缓存或同一用户默认启动缓存。此设置不会改变模型、客户消息或 S3 的传输，也不会自动采用环境代理。默认缓存由单独入口登记其 owner，避免首次配置后被启动器误认为陌生目录。

## 验证记录与边界

4.24 的历史记录曾通过正式 updater 的显式无凭据 CONNECT 通道，真实下载并校验 16/17 固定提交归档；该版最终刷新为 15/17：Node `/releases/latest` 返回 `v27.0.0-alpha.0.1.1`，被 `source_release_not_stable` 拒绝；Electron 返回 `github_rate_limited`。这些是该版本当时的结果，不代表 4.25 已完成或未完成本次外网刷新。限流仍须保留缓存并等待上游允许重试，不更换通道绕过限制。Desk 所需的 Node 24 兼容范围保持。此前 Desk canonical 归档已真实完成无 npm 生命周期脚本的安装、TypeScript 和 Vite 构建。

历史逐仓库结果见 `Startup-Repositories-Actual-v4240.json` 与 `Startup-Repositories-Actual-v4240-Pre-Final-Identity-Fix.json`。当前版本的外网结论须以交付包中代码摘要匹配的当次逐仓库报告为准。4.25 的针对性回归覆盖稳定版本选择、完整索引边界、传输白名单、Desk 旧缓存迁移、故障恢复、跨表示回滚及精确摘要拒绝。测试替身不证明当次上游网络成功。`runtime_all_latest` 仍为 false；内核、生产服务、Mac 原生启动、生产签名和真实模型链路要看各自验收记录。

回归测试还以真实私有目录、SQLite、一致快照、flock、原子目录移动和 CAS，覆盖启动开关、候选变化、下载失败、密钥认证失败、崩溃恢复、后台归属及管理员并发更改。隔离／官方签名成功场景中的测试替身明确标出；当前环境的隔离探针实际阻断不被替身结果覆盖。

日常计划、受管组件切换及签名升级规则继续见 [UPDATES_zh.md](UPDATES_zh.md)、[RELEASES_zh.md](RELEASES_zh.md)。

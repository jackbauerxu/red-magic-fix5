# Red Magic 4.26.4 恢复候选版

候选标识：`4.26.4-recovery-20261204`。本次从已核验的 `4.26.2-server-acceptance-20261202` 源码重新构建，并重新实现缺失交付说明中的更新回执校验、个人模式阶段耗时和诊断 JSON 导出、完整桌面升级清单。**这不是原 4.26.3 文件的逐字节恢复，也不沿用它的测试结果。**

工具包和桌面源码版本统一为 **4.26.4**。本次源码、测试指南、安装器和证据有独立的 SHA-256 校验清单；实测结果及未完成条件以本次 `Red-Magic-4.26.4-Verification.json` 为准。当前是未签名的恢复候选，`production_ready=false`。

## 本次修复与保留行为

- 更新状态记录必须具有完整、唯一、互相一致的组件回执，历史结果须与实际归档校验相符；历史成功不代表当前远程最新。
- 个人模式沿用已验证组件缓存，补充阶段耗时及经过字段白名单处理的 JSON 诊断导出。诊断不包含客户对话正文、登录凭据、OAuth 地址或异常堆栈。
- 源码升级白名单与桌面交付文件保持一致，缺失必需资源时拒绝生成或应用不完整升级。
- 继续使用后台更新、跨启动去重、成功冷却和失败退避；新建会话不等待全部 17 个仓库联网同步。
- 保留中央完整可见双向对话、工具记录、自动检查、告警关联、加密备份和恢复。个人诊断文件不能代替中央消息备份。
- 保留回传队列全部确认后清除旧错误的修复，以及 POSIX HTTP 服务关闭后可在原端口重新启动的修复。

## 使用与测试入口

源码包同时包含 Linux 管理工具、Mac / Windows 统一个人模式桌面源码和构建脚本。桌面个人模式依次执行“准备官方组件 → 登录本人账户 → 选择项目文件夹”。本次没有提供新建的 Mac/Windows 原生安装包，也没有执行它们的真机验收或生产签名。

Linux `.run` 是开发候选安装入口。正在使用的 VPS 必须先执行交付包内的只读预检、核验源码与依赖，并在独立普通用户和私有测试目录中运行测试。**不要把一键安装入口当成只读预检；它在依赖缺失时可能调用系统软件包安装。** 不覆盖已有的 22、443、9443 监听服务，不执行服务器重启、硬断电或真实写满磁盘测试。

管理员的中央服务器模板、数据库容量及备份配置只用于管理员部署；服务账号凭据和客户消息不会放入源码交付包。详细功能见 [完整双向对话](TRANSCRIPTS_zh.md)、[个人模式](desktop/PERSONAL_RUNTIME.md)、[后台启动更新](STARTUP_UPDATES_zh.md) 与 [桌面构建](DESKTOP_zh.md)。

以下为保留的历史架构和功能文档。其历史版本号和历史测试数字不作为本恢复候选的验收结论。

## 4.25.0 后端基线与历史说明

下面保留 4.25.0 后端的原始范围和历史记录；其中旧终端个人入口与 Mac 构建套件不是本次桌面使用的必经步骤。

### 4.25.0 运行升级、隔离与迁移切换

版本：4.25.0。交付类别：**未签名的在线源码开发安装包**，另提供 Linux 桌面连接开发包与 Mac 本机构建套件。

## 本轮范围与实际进展

本轮继续启动仓库与运行升级、恶意租户隔离、Claude 客户端分流、Mac 托管与发布、GUI 操作、迁移和异地恢复、生产验收及 Grok 独立复测。中央消息服务器新部署、数据库容量扩展和其他未选定功能按用户要求搁置；现有管理员专属配置、完整可见对话回传和自动检查保留。

**仓库更新。** 正常启动覆盖全部 17 个已纳入来源。Node 从官方完整发行索引选取最高稳定版本，再固定源码提交；Desk 使用与运行适配锁一致的 canonical 归档，旧归档整份保留，迁移中断可以核验后继续。旧兼容报告会随归档表示变化失效，不放宽精确摘要门。每个仓库的当次网络结果、限流和缓存情况以同批 `Startup-Repositories-Actual` 报告为准，4.24 的历史成功数不计作本次结果。源码最新和运行组件已升级分别记录；未知协议或缺少适配契约的组件保持待适配。[启动更新](STARTUP_UPDATES_zh.md) · [运行兼容](UPSTREAM_COMPATIBILITY_zh.md)

**运行升级历史。** 记录中心数据库迁移和工作区引擎升级现有完整的查看、预览、归档及原事务查询入口。每类最多保留 8 份活跃事务和 128 份归档；归档只移动已结束且非最新的完整目录，保留所有数据库、加密密钥、旧程序和恢复材料。实际内容、目录身份、最新指针或归属变化时旧预览失效，结果不明先查询原编号，不重复移动。归档释放事务位置，不释放磁盘空间。[运行历史](RUNTIME_HISTORY_zh.md)

**记录中心迁移切换。** 新增固定 SSH 目标和私有 Caddy 单入口适配。流程持久保存原操作编号，阻止新任务、排空已有完整回传、停用源服务、生成最终加密包、恢复及核验目标，再切换入口。提交前可按原操作回退；目标已开放新写入后，禁止直接启用旧源。客户凭据在恢复时撤销，需要重新登记；该流程迁移记录中心，不搬迁正在运行的 Desk。真实第二台机器、目标服务管理器和公网入口仍需各自验收。[迁移与恢复](CONTINUITY_zh.md)

**统一 GUI。** 安装、维护、运行升级历史、迁移切换、目标接收端点登记、备份恢复和验收使用固定表单。敏感输入只通过私有临时文件传给固定命令，回执保留原编号且不自动重放。页面预览与命令内部都核对归档或切换证据，表单渲染成功不代替目标操作成功。[管理入口](OPERATIONS_CENTER_zh.md)

**客户端分流与桌面。** 42 条 Claude 规则支持实际 Mihomo 加载、命中观察、重启保留和恢复原配置。4.25 桌面包实际运行 Electron 45.4.1 的 14 项检查，真实 Mihomo v1.19.34 的 5 项检查通过；受控本地出口不证明用户公网节点、DNS、IPv6 或 UDP 路径。固定 Desk 源码和实际构建结果单列在同批报告中。[Claude 分流](CLAUDE_ROUTING_zh.md) · [桌面](DESKTOP_zh.md)

**隔离与真实目标。** 执行命名空间、seccomp、固定模型代理、专属 cgroup 和定长磁盘策略保留。独立 VM 使用明确登记的固定工件与执行适配，缺少 KVM、可信工具或硬资源条件时保持阻断；是否已创建客机、运行 SDK、验证隔离及通过生产验收分别报告。工作文件与会话历史通过受限协议回传，断线恢复不重放模型。已有命名空间策略不能直接覆写为 VM 策略。当前开发环境的前置条件和实际探针结果以本版证据为准。[租户隔离](TENANT_ISOLATION_zh.md) · [独立 VM](TENANT_VM_zh.md)

**Mac 与发布。** 普通用户 LaunchAgent 管理及生产签名、公证提交、原编号查询和装订流程保留。Mac 构建套件不等于已经在 Mac 构建或运行；Linux 上不能完成真实 launchd、Developer ID 或 Apple 公证验收。生产签名仍要求当前源码的严格报告。[Mac 后台](MAC_BACKEND_zh.md) · [Mac 发布](MAC_RELEASE_zh.md)

最终源码摘要、全量回归、实际 GUI、构建及剩余条件均列在同批 `Red-Magic-Verification.json`。Grok Bot 的接收与独立复测另记，文件准备好不等于已送达或已通过。以下继续保留既有功能和历史演进，历史数字不能替代本批证据。

## 本版新增：客户与 AI 的完整可见对话回传

受管工作区把客户输入、AI 流式回复、工具请求与输入输出、审批和运行结果送到你指定的 Red Magic 记录服务器。可见片段在产生时先加密持久保存，长内容完整分片；客户输入必须取得中央完整确认和本地规则许可后才交给模型。补传按原编号进行，不重放模型或工具任务。

记录中心首页增加 **“双向会话与自动检查”**，管理员按客户／会话查看原文、连续性和检查结果，关联同客户时间窗的真实授权拒绝及异常转发信号。本地内容规则自动运行；可以明确配置自己的 AI 语义检查服务，客户重新同意后才向该地址发送。未配置、超预算、未闭合或检查失败各有状态，不冒充通过。

**“备份与恢复”** 统一保存中央已收到的完整或未完成对话、已采集附件、检查结论和异常告警，显示同一快照的覆盖数量；远端尚未补传内容单独说明。恢复到新的停止目录，保留历史检查结果，关闭语义检查并撤销旧客户授权。附件当前支持每条一个、最多 96 KiB 的 UTF-8 文本或常见图片；不支持的附件明确阻止提交。范围、实际入口、配置及升级步骤见 [完整双向对话说明](TRANSCRIPTS_zh.md)。

## 继续保留：Claude 专用分流

按用户提供的两张修正规则图，Red Magic 桌面端已内置 **42 条规则（32 条主域名、4 条 IPv4 网段、6 条共享域名）**。域名统一使用 `DOMAIN-SUFFIX`，IP 规则保留 `no-resolve`，最后一项为 `cdn.usefathom.com`。首页“Claude 分流”面板支持出口策略名称、共享条目开关、独立规则片段导入、预览、导出、恢复内置和单步撤销。

既有 AgentRoute 新导出也默认包含这组规则：技术 guard → Claude 专用规则 → 通用规则 → 原 MATCH。旧导出按旧格式校验并保留；新版本另建目录，同上游提交也不会把旧规则冒充为已更新。此功能管理规则和生成配置，**不等于已改变系统代理、Cage 或远端模型出口**。详细使用与边界见 [CLAUDE_ROUTING_zh.md](CLAUDE_ROUTING_zh.md)。

4.20 已交付的启动仓库更新、反代与风险检测、消息回传及加密备份功能继续保留。

## 本版重点

**启动先使用已安装版本，上游检查在后台进行。** 4.26.2 将个人启动器、主菜单、工作区和后台服务入口的全部 **17 个**仓库同步移出会话关键路径。独立工作进程跨启动去重，成功后 6 小时内复用检查结果，部分失败或中断后退避 30 分钟；不会每开一个会话重新下载。检查只记录候选，不替换正在使用的运行组件。安装完整性、未完成事务和数据格式检查继续阻止不安全启动；第一次安装仍需准备实际缺失的组件。自动维护计划和明确更新入口保留。完整行为及升级步骤见 [启动更新说明](STARTUP_UPDATES_zh.md)。

**反向代理健康与疑似转发滥用分别检测。** 配置的公网入口核验 HTTPS 证书、服务身份、匿名访问拒绝、认证以及工作区 WebSocket；本机正常不会直接显示公网正常。疑似共享凭据／未经授权转发采用服务端真实任务与拒绝记录的组合信号、分级和可解释证据；告警提示人工核查，不凭共享 IP 或客户端自报字段认定违规。相关入口与边界见 [反代诊断](PROXY_DIAGNOSTICS_zh.md) 和 [消息记录中心](AUDIT_zh.md)。

**旧结果回执保全继续保留。** 受管管理 **b → 6** 和 `outbox-*` 操作处理旧 `event_id/status` 回执；`.rmo` 不含本版新加密对话队列，也不代替中央 `.rma`。全量可见内容由新的 transcript 通道回传，统一中央备份按实际已接收范围核算；详见 [待回传结果说明](DESK_OUTBOX_zh.md) 和 [完整双向对话说明](TRANSCRIPTS_zh.md)。

**桌面连接与异常手机提醒补齐开发交付。** 新 Linux Electron 连接客户端沿用受管 WebGate 登录和服务端审计；实际二进制已通过沙箱、跨域与会话清理验收。Mac 提供含两种架构官方运行环境的离线构建套件，在 Mac 本机封装和开发签名；未冒认 Mac 真机、正式签名或公证。新增 Telegram 异常摘要连接器，私有导入 Bot 与固定数字目标、持续重试、平台受理验证、限流冷却；本次没有发送真实 Telegram 消息。见 [桌面说明](DESKTOP_zh.md) 与 [Telegram 提醒](TELEGRAM_ALERTS_zh.md)。

**本版实际完成固定源码构建和旧实例升级演练。** 固定上游归档、真实 `npm ci`、TypeScript 与 Vite 构建均有本版记录；4.19→4.20 的真实源码切换保留凭据、项目、历史和待回传测试文件。新增浏览器回归及 CI 构建前置；当前环境的独立 Chromium 启动受 IPC 限制，严格发布门槛仍不通过，不以 Electron 局部验收替代完整浏览器验收。精确结果以同批 `Red-Magic-Verification.json` 为准。

**4.19 到本版的工具包入口：** 旧签名更新器的资源白名单不认识新增桌面文件。先打开本版 `.run`，选择管理已有安装；新入口可保存完整持久工具包并更新管理快捷入口，不重放开户。不要把旧自动更新器的拒绝改成忽略校验。受管工作区的适配源码仍按下面的停止、检查、明确升级流程更新。

## 继续保留的功能

**4.19 把六个日常维护动作接入运行中心。** 在主菜单 **w** 或 **s → 9** 打开页面，核对明确选定的受管工作区／记录中心，再预览并确认启动、停止、停用已登记服务，或立即检查仓库、开启／关闭定期检查。原有状态查询保持只读。启动后分别核验后台进程和本机应用，部分完成会保留实际结果，不以“任务结束”代替成功。第一次安装与服务登记仍使用原准备向导；详见 [运行中心说明](OPERATIONS_CENTER_zh.md)。

**维护结果会留下持久记录。** 页面断线或重开后按原操作编号查询；相同编号不会再次执行。进程中断或无法可靠保存结果时显示待核查，不自动重放。更换所选目录、实例身份或正在运行的程序后，旧页面会拒绝新的修改，需重新打开并核对范围。开启定期检查时才保存校验过的持久工具包，定时器不会指向即将删除的安装器解压目录。

**4.18 建立浏览器“运行与验收中心”。** 主菜单 **w** 或 **s → 9** 打开；受管工作区管理菜单也可选 **w**。首次明确选择自己的安装目录，以后记住选择。页面集中显示受管工作区、消息记录中心和验收待办；后台状态、仓库状态、升级记录、离线诊断及实际连接检查由本人点击执行。首页只读，不扫描其他客户目录，不读取聊天正文。默认地址为 `http://127.0.0.1:17647`，使用一次性登录码；远程电脑通过 SSH 转发查看。4.19 在这个入口加入上述明确确认的维护操作。

**受管工作区有独立的五步验收。** 在 `--desk --action manage` 选择 **a**，依次核对运行条件、实际任务、断线重连、项目文件加密恢复、重启后的服务状态。记录固定绑定客户、机器、源码适配版本、工作区和项目；实际任务、重连和重启保留“本人确认”标签，项目恢复确实执行加密与新目录恢复。程序不替用户调用模型或重启机器，未完成步骤不会自动通过。原有个人四步验收保持独立。详见 [验收说明](ACCEPTANCE_zh.md)。

**可以把同批 ZIP 与核验报告交给自己的 Grok Bot。** [Grok Bot 测试手册](GROK_BOT_TEST_zh.md) 包含可复制的任务说明、包摘要检查、私有目录、环境预检、严格回归与真实工作区步骤。目标机缺少浏览器、系统服务或真实账户时，分别记录阻塞；这份交付尚未连接你的 Grok Bot，也不把官方“云电脑”介绍当作目标机器已通过验收。

**4.17 把受管工作区的常见维护做成菜单。** 在 `--desk --action manage` 选择 **d“一键检查”**，集中查看源码、运行时、客户绑定、后台进程、本机认证、记录中心同意与接收条件；可用 `--offline` 完全跳过网络。检查不调用模型、不创建客户消息，也不会自动修复或重启。

**会话历史可以加密备份，恢复后独立查看。** 菜单 **b** 提供备份、预览和只读恢复；备份从受管数据库选取历史字段，另保留有效原生 JSONL，排除浏览器授权、TOTP、SSH/API/采集凭据和待执行任务。恢复在同客户、同记录中心的已停止环境中新建静态 HTML/JSONL 档案，不覆盖活跃会话、不重放任务。项目代码仍使用项目备份入口。历史文字可能包含曾粘贴的敏感内容，需要保管好口令和文件。

**旧升级记录可明确归档。** 当前记录最多 8 条；核验后可将非最新的已终结记录整目录移入最多 128 条的保留档案，释放升级记录位。程序不删除旧源码，不释放磁盘空间，保留最新和未完成记录。步骤、限制与只读恢复说明见 [DESK_HISTORY_zh.md](DESK_HISTORY_zh.md)。

**4.16 简化受管工作区的浏览器登录。** 打开管理员给本人的工作区地址，选择 `Red-Magic.desk.json`，核对页面显示的客户与环境，再点击登录。文件最多 **16 KiB**，导入时只在当前页面读取，不上传整份文件、不自动登录或跳转；文件中的工作区地址必须与当前页面同源。客户仍须另行在记录中心确认消息记录同意；导入文件不代替服务器鉴权或本人同意。

**同一系统用户固定服务同一客户。** 新保护按“系统 UID＋记录中心地址＋客户 ID”核对，允许同客户的多个环境，拒绝另一客户仅换目录继续部署。登记位置取自系统账号数据库，不随 `HOME` 或 `XDG_CONFIG_HOME` 改变；检查入口是 `--desk --action isolation-check`。这是防误配置规则，**没有把普通目录升级成虚拟机或敌对代码沙箱**；管理员和同 UID 进程仍在可信范围内。

**旧工作区有明确的界面升级入口。** 先显式停止服务，再运行 `upgrade-status` 查看现状、`interface-upgrade` 更新适配界面，成功后用 `service-install` 重新登记并启动。升级重新核验并构建同一固定上游提交，保留旧源码、客户凭据、数据和历史，不自动升级上游分支、不自动启动或重发任务。当前升级记录最多八条，4.17 可明确归档已终结的非最新记录；保留旧源码不等于完整项目备份。步骤见 [DESK_zh.md](DESK_zh.md) 和 [OPERATIONS_zh.md](OPERATIONS_zh.md)。

**正式签名必须绑定严格验收结果。** 发布者新增只读 `preflight`；公开签名入口在询问密码前核对严格报告、当前源码、版本与私有快照，签名后再次核对实际工件字节。普通开发报告不能用于正式签名。流程见 [RELEASES_zh.md](RELEASES_zh.md) 和 [CI_zh.md](CI_zh.md)；本次交付本身仍未签名。

本轮不开发 eSIM，Grok Bot 实机任务保持独立。固定协议的迁移和运行历史流程已经接入 GUI；真实目标、未知上游适配、严格发布门禁及生产身份仍按同批报告分别列出，不承诺任意未来版本都可自动兼容。

**4.15 新增浏览器导入已有 `.rma`、归档整理及恢复后的准备命令。** 管理员在“备份与恢复”选择自己的记录中心加密备份，输入原口令，上传并完整验证后才加入列表；导入成功后再另行预览和确认恢复。服务器不使用上传文件的原名称或路径，密文最多 522 MiB，分块接收；页面 JavaScript 不把文件整份读成内存数组或 Base64。这只接受记录中心备份格式，不能导入项目压缩包或虚拟机镜像。

**可用备份满了可以明确归档，归档仍能下载和恢复。** 本版最多登记 **32 份可用备份、128 份归档、8 个恢复副本**。移入归档释放可用名额，也可放回；永久删除只处理明确选中的已登记归档，先核对另存副本、再勾选确认。文件确已缺失且没有同编号活动文件或待核查现场时，可以只清理失效归档登记，不删除客户数据库或恢复副本。近期滚动保留 32 条详细回执，最多 10,000 个防重放编号；删除备份不删除这些编号。两处同时有文件、暂存残留、摘要不符及未登记文件都保留待核查，程序不自动纳入登记或清理。

**恢复仍生成停止状态的新副本，原记录中心保留。** 副本内全部旧凭据撤销、客户停用并清除旧同意，生成新的管理员文件；原执行占用转为结果未知，过期记录重新清理。成功页可按具体新目录及所选端口生成并复制 `setup` 命令，端口初始值为 17646；**生成命令不表示执行、端口已核验或副本已经启动**。程序不自动切换服务或重发模型任务。项目、原生会话、运行环境、上游 API／订阅凭据、渠道状态、后台登记和通知配置仍需另行备份。

4.15 启动时会保留既有备份、回执和防重放编号，将浏览器登记由 schema 1 迁移到 schema 2。旧二进制不能读取新登记格式，升级后不要直接换回旧版程序。下载大于 50 MiB 的备份仍需要支持流式保存的浏览器，或由管理员从服务器另存；“已交给浏览器下载”仍需本人核对下载列表。详细步骤、固定目录、清单与核查入口见 [AUDIT_zh.md](AUDIT_zh.md) 和 [OPERATIONS_zh.md](OPERATIONS_zh.md)。本轮未完成真实浏览器操作、外部服务器／模型调用或生产签名发布验收，证据见 [VALIDATION.md](VALIDATION.md)。

**4.14 引入的浏览器备份恢复流程继续保留。** 创建备份设置独立口令；恢复先检查完整性并核对新目录，再在同一管理员会话的 600 秒有效期内勾选确认并重新输入口令。程序不保存口令，确认只能使用一次；恢复前核对同一文件的身份、大小和摘要，刷新页面、重启或查询原任务都不自动重新执行。

**4.13 新增记录中心浏览器维护面板、本机鉴权连接检查和固定运行环境修复。** 管理员可在页面检查连接、刷新后台状态、检查七个仓库、启停每日检查；每次操作有持久编号，断线后查询原结果，页面刷新不重新提交。后台启动后增加本机应用协议检查；它不调用模型，也不证明公网、额度和客户同意已验收。运行环境损坏时，明确停止服务后选择修复，新环境先自检再切换，旧环境保留；修复中断则阻止继续启动并提供恢复入口。最短升级与使用方法见 [OPERATIONS_zh.md](OPERATIONS_zh.md)。

**4.12 新增 Linux 后台服务、记录中心／工作区各自的定期仓库检查，以及可选 HTTPS 异常摘要通知。** 安装程序核对实际进程和启用状态；缺少 systemd 时保留进度并给出前台入口。后台服务与维护任务分开控制。仓库检查覆盖七个来源，只保存验证后的源码归档，不直接覆盖运行中的适配器。通知有签名、持久重试和送达状态，不发送客户消息正文。最短操作与升级说明见 [OPERATIONS_zh.md](OPERATIONS_zh.md)。

**从 4.11 升级后，客户需重新确认更新后的记录说明。** 新说明明确列出管理员可启用的外部异常摘要通知；旧同意不会自动当作对新说明的确认。客户未确认时，新受管任务继续被拒绝。

**4.11 新增可选的客户消息记录中心与受管桌面工作区。** 管理员菜单 **a → 4** 准备记录中心、生成客户文件并启动浏览器页面；**a → 5** 为一个客户准备独立 Linux 工作区。客户明确同意后，受管消息先在服务器加密保存，再进入模型执行。新增固定身份校验、独立并发和执行频率、执行回执、异常提醒，以及消息记录中心专用的加密备份和新目录恢复。

| 新入口 | 完成的范围 | 说明 |
| --- | --- | --- |
| `--audit` | 客户同意、加密记录、角色隔离、浏览器查询与告警、备份导入／下载／归档整理及新目录恢复 | [AUDIT_zh.md](AUDIT_zh.md) |
| `--desk` | 固定 CC Desk Tunnel 源码适配、自动准备运行环境、构建 Web 界面、服务端先记录再执行 | [DESK_zh.md](DESK_zh.md) |

原有本机个人、SSH 工作区、消息通道和多人 API 网关继续保留。记录模块只覆盖实际接入的受管消息入口；**不等于所有 Claude 客户端监控或不可绕过的主机沙箱**。Telegram 摘要渠道与 Linux Electron 连接客户端已在 4.20 补入；短信、微信、邮件、正式签名，以及真实 Claude／Cloudflare 与目标机开机恢复仍未验收。启动同步已覆盖全部声明仓库，运行中的桌面审计适配器继续按兼容性核验流程更新。

安装包需要联网下载所选角色的运行环境和上游依赖；较小体积不代表包含完整虚拟机、Node、Electron 和模型。程序完整性、测试与实际环境限制见 [VALIDATION.md](VALIDATION.md)。

**本机第一次使用：启动 → 本人官方登录 → 选择项目。以后启动直接进入上次项目。** 下载 `Red-Magic-Setup.run`，在文件所在目录打开终端运行 `bash ./Red-Magic-Setup.run`，选择 **1“在这台电脑使用”**。安装、登录、选项目和进入官方交互在同一流程连续完成；缺少组件时按需准备，不再要求安装结束后另进一次“开始使用”。个人入口无需域名、Cloudflare Token、Anthropic Console API Key、代理节点 YAML 或虚拟机。

**4.10 新增独立远程工作区。** 主菜单选择 **2“打开我的远程工作区”**，首次导入自己开发机导出的 `.workspace.json`，以后进入同一台机器的固定项目。SSH 负责连接本人系统账户，tmux 保持活动会话；临时断线后可重新连接。目标是自己已有的 Linux VPS 或虚拟机，程序不会自动分配云服务器。准备、连接和边界见 [WORKSPACE_zh.md](WORKSPACE_zh.md)。

**先做单人验收，再决定是否启用多人网关。** 主菜单 **s“设置、备份与验收” → 8** 提供安装、本人的实际任务、断线重连和文件恢复记录。程序检查与本人确认分别显示，未执行项保持待完成。项目备份使用 GPG 加密，恢复写入新目录；详情见 [ACCEPTANCE_zh.md](ACCEPTANCE_zh.md)。本次开发验证不等于你的真实账户和服务器已经验收。

**可选手机消息接入继续保留。** 主菜单 **s → 6** 配置 Telegram／Discord；只有明确“开始”才启动 AI 消息会话，普通个人启动保持本地使用。详情见 [CHANNELS_zh.md](CHANNELS_zh.md)。

**使用前清理继续保留。** macOS 首次检查旧缓存，有目标时显示范围，由本人确认后先备份再清理；明确跳过或完成后不反复执行。手动入口移至 **s → 5**。Linux 显示不适用，详细范围见 [CLEANUP_zh.md](CLEANUP_zh.md)。

| 主菜单 | 适合谁 | 下一步 |
| --- | --- | --- |
| **1. 在这台电脑使用（推荐）** | 自己使用本人获授权的官方账户 | 官方登录、记住项目；见 [PERSONAL_zh.md](PERSONAL_zh.md) |
| **2. 打开我的远程工作区** | 项目在自己的 VPS 或虚拟机上 | 导入自己的 `.workspace.json`，直接连接固定项目 |
| **3. 导入团队连接文件** | 已拿到管理员 API 网关连接文件 | 本机开发或 Cage 独立工作台，导入 `.connection.json` |
| **a. 管理员功能（可选）** | 确实需要 API 接入、限额、统计或准备工作区 | 创建／管理网关，或在当前开发机准备个人工作区 |
| **s. 设置、备份与验收** | 换项目、检查登录、恢复和验收 | 按需打开维护工具，日常启动不用经过此菜单 |
| **w. 运行与验收中心（浏览器）** | 集中看自己明确选择的安装和待办 | 一次性登录，按需诊断；见 [OPERATIONS_CENTER_zh.md](OPERATIONS_CENTER_zh.md) |

普通用户从 **a → 2** 管理已发现的网关或接入；以 root 打开 Linux 服务器菜单时保留 **m“管理已有网关”**。明确提供 `--state-dir` 时仍直接定位原记录，旧安装身份、用户 Key 和维护策略保持原值。

希望跳过主菜单，可用普通用户执行：

```bash
bash ./Red-Magic-Setup.run --personal --simple
```

个人状态保存在 `~/.config/red-magic/personal`，生成独立的 **Red Magic 个人启动器**。默认 `use` 连续完成准备并打开项目，实际开发任务由本人输入；`--action install` 只准备入口。以后启动先重新检查登录，直接打开记住的目录；换项目用 **s → 1**。新版 `use` 会更新持久工具包和启动器，同时保留个人状态及已固定的 CLI 版本。登录检查不证明实时额度或模型生成成功。简单操作见 [SIMPLE_zh.md](SIMPLE_zh.md)。

**管理员的四项配置继续保留。** 主域名自动组成 API 地址；Cloudflare 默认自动配置；API Key 隐藏输入或文件导入；节点 YAML 支持拖入和隐藏粘贴。此流程位于 **a → 1“创建多人 API 网关” → 本地虚拟机**，或显式 `--local-server`，见 [BEGINNER_SETUP_zh.md](BEGINNER_SETUP_zh.md)。网关安装后的日常管理继续使用浏览器后台；个人和 SSH 工作区不需要填写这些材料。

本地虚拟机入口复用 Cage 应用，创建专门承载网关的 Linux profile，再部署多人网关、接入 Cloudflare 并导出首个用户的连接文件。无需已有 `.connection.json`，管理员仍需提供域名、授权 API Key、Cloudflare Token 和代理节点。本流程固定 HTTP/2 和独立本机端口，服务端维护在客机运行；同一入口的 `--action status`／`--action web` 提供状态和管理，见 [LOCAL_GATEWAY_zh.md](LOCAL_GATEWAY_zh.md)。

**沿用 Red Magic 品牌。** 安装器、终端菜单、浏览器管理台和下载文件使用相同名称；主安装文件为 `Red-Magic-Setup.run`，完整源码包为 `Red-Magic.zip`，解压目录为 `red-magic`。日常管理使用 `red-magic` 命令，原 `cgk` 入口继续兼容。已有数据目录、安装身份和协议字段按原格式保留，升级无需搬动原安装。第三方来源与作者许可见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

**4.5.2 改善中断后的继续操作和状态提示。** 浏览器可以重新查询本次登录会话中的任务；断线后先核对原任务，不自动重复提交修改。连接卡片显示最近检查及时间，修改后提示重新检查。安装完成和失败页提供直接进入原安装的管理命令，自定义目录也能准确接续；安装失败时显示对应阶段的处理建议。恢复预览在解密前检查空间，并按可用空间限制输出；备份登记达到容量上限时提前提示，避免新建后整个列表失效。

恢复后仍可先“仅启动管理服务进行复核”，核对旧 Key 后再开放入口；程序切换后的旧管理进程继续拒绝修改。发布维护者使用 [CI_zh.md](CI_zh.md) 的严格验收流程，只有实际完成要求的测试和真实签名演练，才可构建带合格验收记录的候选包。开发交付与正式发布的验证范围见 [VALIDATION.md](VALIDATION.md)。

**4.5 把服务器日常管理放进浏览器，并补齐安装记录恢复和工具包自身的签名更新。** 已有 Linux 严格多用户服务器运行 `sudo red-magic web`，通过本机地址或 SSH 转发打开页面，再输入终端显示的一次性登录码。页面提供用户、额度、连接检查、备份恢复及签名更新操作；管理界面固定监听回环地址。

| 新能力 | 入口与实际范围 |
| --- | --- |
| 浏览器管理 | `sudo red-magic web`；先预览再确认修改，共用现有固定账户和权限控制，见 [WEB_zh.md](WEB_zh.md) |
| 完整加密备份恢复 | 浏览器“备份与恢复”或 `sudo red-magic backup`；覆盖本网关运行数据和受控 `.installer` 安装记录，恢复后停止服务并暂停维护，可先仅启动管理服务复核，待核对旧 Key 后明确启动入口，见 [RECOVERY_zh.md](RECOVERY_zh.md) |
| 工具包签名与分批更新 | 浏览器“工具包签名更新”或服务端 `sudo red-magic releases`；固定发布者指纹、验证签名和源码清单、按稳定安装批次放行，保留旧程序和中断恢复入口，见 [RELEASES_zh.md](RELEASES_zh.md) |

签名更新机制已经具备，**发布源和发布者信任根默认未配置**。管理员独立核对公钥指纹后，才能使用自己指定的 HTTPS 来源或离线签名包；交付包不包含开发私钥，也没有默认开启某个未经确认的在线发布渠道。

**第一次使用先看 [SIMPLE_zh.md](SIMPLE_zh.md)。** 无参数启动打开上述个人优先菜单。个人使用以普通用户运行；独立 Linux 服务端才以 root/sudo 执行。网关及接入角色完成后会尝试创建 `red-magic` 管理入口；个人模式使用自己的独立启动器。Mac 完整 ZIP 另有 Red Magic 启动入口（`Start.command`），在终端显示同一菜单。完整授权输入和高级参数见 [ONECLICK_zh.md](ONECLICK_zh.md)。

**4.4 引入的服务端用户管理菜单继续保留。** 在服务器运行 `sudo red-magic`，先选 **m“管理已有网关”** 及对应安装，再选“管理用户、额度和连接文件”，即可新增获授权的 Console API 用户、查看用量、调整额度及并发、启停用户、换网关 Key 和导出连接文件。修改前显示具体影响，默认取消；执行时重新核对稳定身份、Key 代际和原生权限，确认期间配置改变就停止并要求刷新。浏览器使用同一套控制器；上游账户仍然固定绑定，不会因报错切换到其他人的账户。

| 使用问题 | 本版处理 |
| --- | --- |
| 新用户接入步骤多 | 管理员填用户名、四项限额及隐藏的上游 API Key；成功后生成该用户专用连接文件，客户端拖入导入 |
| 修改错用户、旧页面覆盖新设置 | 先展示目标和变更，再用短时有效的确认记录核对当前身份及配置；任何不一致停止操作 |
| 网络中断后不知道是否已创建 | 私有任务记录在写入前保存归属和身份；恢复仅核验本任务，未知结果不重复创建，不重新启用停用用户 |
| 不知道消耗多少 | 按稳定用户 ID 展示今天、7 天、30 天或全部记录；换 Key 后历史连续，未知价格保持未知 |
| 检查只说失败 | 对可确认的认证、网络连接、模型授权、本机配置和工作台问题显示下一步；无法区分原因时明确说明 |
| 把历史安装参数当成当前设置 | 本机当前入口、模型和隐私模式从实际 profile 读取；旧安装计划另行标为历史记录 |

新操作记录位于安装记录下的 `admin-audit/` 和 `add-users/`；连接文件位于 `exports/`，使用唯一文件名和仅本人可读写权限。操作记录不保存 API Key 或网关 Key，连接文件则包含分配给该用户的网关 Key。费用为估计值，入口拒绝、尚未结算和未定价记录存在各自边界，界面不据此伪造精确剩余额度。浏览器与终端均可管理用户及完整备份恢复；原显式控制器命令继续保留其原有范围。

跨设备导入需使用客户端可达的 HTTPS 入口。`private` 安装导出的回环地址仅供服务器本机使用；菜单会明确这一范围，不把本机检查成功当作另一台电脑可以直接接入。

同一个自解压文件提供本机个人使用、个人远程工作区、团队 API 接入及可选管理员入口。接入可选本机或独立工作台，建网关可选本地虚拟机或 Linux 服务端。服务端默认启用严格多用户入口：一个 HTTPS 域名，每人一个网关 Key，固定绑定获授权的 Anthropic API 账户，同时设置额度、并发、速率与用量统计。

**网关与已有网关接入角色沿用定期更新机制：新任务默认启用 `auto`，每天按目标机器本地时间 03:30 调度。** Linux 增加最多 30 分钟随机延迟，macOS 使用 0–30 分钟固定偏移。新任务默认缓存 Magpie、Claude-Cage、AgentRoute、cc-gateway、suyuan-skill、claude-plugins-official、cc-desk-tunnel 七个仓库的完整提交归档，已有明确保存的四源、五源或六源选择继续保留。源码缓存不会执行清理或替换随包固定的清理脚本；任务按安装角色更新通过核验的受管理镜像、本机 CLI 和独立规则导出。随后检查已配置的工具包签名来源；只有总维护和工具包策略均为 `auto`、此前组件没有失败或未决状态、签名和批次检查通过时才自动切换工具包。未配置来源会单独显示 `not_configured`，不阻塞原组件维护。Cage 应用与 VM 仍手工维护，外部 CLI、Docker／Compose／Python 不被接管。完整范围、状态、停用及旧安装添加任务见 [UPDATES_zh.md](UPDATES_zh.md)。

```bash
# 自己的 Linux / macOS 电脑：打开中文菜单
bash Red-Magic-Setup.run

# 自己登录使用 Claude：无需域名、API Key 或虚拟机
bash Red-Magic-Setup.run --personal --simple

# 管理员在本机专用虚拟机内创建网关，无需预先导入连接文件
bash Red-Magic-Setup.run --local-server

# Ubuntu / Debian amd64 服务器：打开管理员菜单
sudo bash Red-Magic-Setup.run

# Red Magic 本机开发环境，Linux / macOS 普通用户运行
bash Red-Magic-Setup.run --native-client \
  --connection "$HOME/private/alice.connection.json"

# Linux amd64 或 macOS 14+ arm64 客户端，普通用户运行
bash Red-Magic-Setup.run --client \
  --connection "$HOME/private/alice.connection.json" \
  --proxy-file "$HOME/private/proxy-nodes.yaml"
```

服务端默认用受限 Cloudflare API Token 自动创建专属 Tunnel、DNS 和 `edge:8080` 路由，并自动录入首个授权 API 账户、签发用户 Key 和私有连接文件。客户端可安装官方 Cage v0.1.7、创建独立 Ubuntu 工作台、配置代理节点与网关启动器。新客机采用 Cage 默认的 Claude 免逐项确认权限，创建前会打印说明；已有策略不改。

4.1 已融合 [motiful/cc-gateway](https://github.com/motiful/cc-gateway) 的独立启动体验与官方隐私环境设置，4.5 继续提供私有多 profile、真实鉴权、配置回退和本机官方 CLI 安装。其原版单 OAuth 代理没有部署到本系统；用户仍由原有多用户网关授权。详见 [CC_GATEWAY_zh.md](CC_GATEWAY_zh.md)。

管理员创建公网网关时，需要提供域名、Cloudflare 授权和 Anthropic Console API Key；网关可以放在自己管理的 Linux 服务器，或由 `--local-server` 放在本机专用虚拟机。Cage 模式还需要获授权的代理节点。本机开发客户端通过当前网络访问已存在网关，无需 Cage 节点文件。**Claude Pro/Max 订阅 OAuth Token 不作为多人 API Key 录入。** 交付包含完整 ZIP 与 `Red-Magic-Setup.run`；下载安装文件，在目标机器上运行。

日常用户管理、限额口径与从旧版迁移见 [MULTIUSER_zh.md](MULTIUSER_zh.md)；Cage / AgentRoute 的独立维护命令见 [INTEGRATIONS_zh.md](INTEGRATIONS_zh.md)。AgentRoute 规则只校验并导出，不自动写入系统代理或 Cage 受控配置。

管理员一键新建网关支持 **tunnel** 与 **private**；private 输出仅供本机/SSH 诊断，不能直接用于 Cage。旧 **direct** 部署继续使用原控制器。本文后续保留显式 `gateway.py` / `install.sh` 命令和旧个人设备向导；旧部署不会因换用新版脚本自动转成多用户。

验证范围见 [VALIDATION.md](VALIDATION.md)。已做本地回归及离线故障验证，未连接你的 VPS、Cloudflare、Cage 或付费模型账户完成实机端到端部署。向导默认只做非推理检查，不自动发起收费模型调用；完成真实开发验收时再明确运行 `smoke --live` 或客户端小型任务。

## 1. 使用范围与交付内容

本项目支持本人多设备使用，以及基于已获授权上游凭证的多用户接入。多人模式采用共享 Magpie 实例中的固定账户权限隔离；网关安装流程不会在 VPS 为每人建立独立容器或虚拟机。一键客户端向导可以另外安装和准备 Red Magic 独立工作台，原 `plugins.py cage` 命令仍负责已就绪环境的接入维护。各用户调用须符合上游授权范围，网关 Key 不改变订阅或 API 授权。旧个人模式的订阅登录仍由本人完成，不属于新多人 API 录入流程。

网关发给设备的密钥仅代表访问本台网关的权限。它不等同于 Anthropic 官方 API Key，也不意味着额度增加或不限量。是否有独立 API credits、能用于哪些产品以及实际费用，以你的官方账户和当前条款为准。

| 文件 | 用途 |
| --- | --- |
| `Red-Magic-Setup.run` | 自校验、自解包入口；无参数进入个人优先菜单，支持 `--workspace`／`--workspace-host`／`--project-recovery`／`--acceptance`／`--personal`／`--native-client`／`--client`／`--local-server`／`--server`／`--cleanup`／`--channels`／`--audit`／`--desk`／`--operations`／`--desk-acceptance` |
| `CLEANUP_zh.md`、`provisioning/pre_use_cleanup.py`、`integrations/claude_cleanup/` | macOS 使用前扫描、确认、备份与缓存清理；随包保留固定版本的原技能和 MIT 许可 |
| `CHANNELS_zh.md`、`provisioning/channels.py`、`provisioning/channels_plugins.py`、`provisioning/bun_setup.py` | 可选官方消息通道、本人绑定、独立运行时、明确启动与关闭 |
| `PERSONAL_zh.md`、`provisioning/personal_client.py` | 本人官方登录、连续启动、项目记忆及更换、本地登录检查 |
| `WORKSPACE_zh.md`、`provisioning/remote_workspace.py` | 独立 SSH 入口、固定个人项目、tmux 活动会话重连 |
| `ACCEPTANCE_zh.md`、`provisioning/acceptance.py`、`provisioning/project_recovery.py` | 分项单人验收、真实证据类型、项目加密备份与新目录恢复 |
| `AUDIT_zh.md`、`provisioning/audit_recovery.py`、`provisioning/audit_backup_files.py`、`provisioning/audit_backup_portal.py`、`provisioning/audit_backup_ui.py`、`provisioning/audit_backup_lifecycle_ui.py` | 消息记录中心加密备份、导入与下载、归档整理、同会话一次性恢复确认和新副本准备命令 |
| `LOCAL_GATEWAY_zh.md`、`provisioning/local_gateway.py`、`provisioning/cage_gateway.py` | 专用本地虚拟机、客机后台部署、实时检查、断点接续及连接文件导出 |
| `BEGINNER_SETUP_zh.md`、`provisioning/setup_wizard.py`、`provisioning/setup_inputs.py`、`provisioning/setup_checks.py` | 管理员网关四步配置、私有输入、草稿恢复和客机内只读授权预检 |
| `easy.py`、`SIMPLE_zh.md`、`Start.command` | 中文数字菜单、简单使用手册及 Mac 终端启动入口 |
| `provisioning/web_admin.py`、`provisioning/web_ui.py`、`provisioning/web_extensions.py` | 回环浏览器服务、中文管理页面和现有控制器适配 |
| `WEB_zh.md` | 浏览器启动、SSH 转发、一次性登录与日常操作 |
| `provisioning/recovery.py`、`RECOVERY_zh.md` | 服务端运行数据与受控安装记录的完整加密备份、恢复预览和中断处理 |
| `provisioning/toolkit_release.py`、`packaging/release_sign.py`、`RELEASES_zh.md` | 工具包签名发布、固定公钥校验、分批更新、程序回退及发布者演练 |
| `install.sh`、`bootstrap.sh` | 源码入口和依赖自举；无参数进入菜单，`oneclick` 保留服务端向导，`wizard` 保留旧向导 |
| `oneclick.py`、`provisioning/` | 统一编排、Cloudflare/API 账户/Cage 准备、阶段记录与核验恢复 |
| `updates.py`、`provisioning/update_*.py` | 已选择仓库源码缓存（新任务默认七个）、受管理组件更新及系统计划任务的安装、核验与停用 |
| `UPDATES_zh.md` | 定期更新模式、旧安装接入、实际生效范围及故障处理 |
| `packaging/build_oneclick.py` | 从源码白名单构建可复现的单文件安装包 |
| `packaging/verify.py`、`packaging/validate_release.py`、`packaging/build_candidate.py`、`packaging/setup_ci.py` | 严格回归与真实签名演练、验收源码绑定、候选包构建和 CI 工作流生成；见 [CI_zh.md](CI_zh.md) |
| `ONECLICK_zh.md` | 完整一键安装、授权输入、平台范围、状态与备份说明 |
| `gateway.py` | 初始化、启动、登录、设备密钥、诊断、备份、恢复和升级控制器 |
| `multiuser.py` | 固定账户用户、额度、停用、轮换、原生权限读回与命令管理 |
| `tenant_ingress.py` | 精确 Key 白名单、按用户并发和速率限制、路由与认证参数过滤 |
| `usage_report.py` | 按稳定 Key ID 归属用量，输出汇总 JSON 和安全 CSV |
| `clients/configure_client.py` | 在自己的电脑上探测模型、合并 Claude Code 配置、恢复原配置 |
| `plugins.py`、`integrations/` | Red Magic 独立工作台、Red Magic 本机开发环境、官方隐私设置及独立 AgentRoute 规则管理 |
| `provisioning/claude_setup.py`、`CC_GATEWAY_zh.md` | 本机官方 CLI 校验安装、ccg 用法与升级边界 |
| `INTEGRATIONS_zh.md` | 可选插件的实际命令、使用边界和升级恢复流程 |
| `THIRD_PARTY_NOTICES.md` | 核心集成及平台组件的固定审查基线、下载来源与许可说明 |
| `tests/test_client.py` | 客户端配置与凭证处理的离线测试 |
| `tests/test_gateway.py` | 网关访问边界、归档恢复、密钥和升级回滚测试 |
| `tests/test_multiuser.py` | 多用户权限、凭证中断恢复、额度窗口与备份一致性测试 |
| `tests/test_web_admin.py`、`tests/test_recovery.py`、`tests/test_toolkit_release.py` | 浏览器访问与操作边界、完整恢复事务、真实验签和签名更新故障测试 |
| `tests/test_tenant_ingress.py`、`tests/test_nginx_live.py` | 入口配置与可选真实 Nginx HTTP/SSE 集成测试 |
| `tests/test_usage_report.py` | 跨用户数据隔离、重试、缓存、未知价格与 CSV 安全测试 |
| `tests/test_cage_integration.py`、`tests/test_agent_route_integration.py` | 工作台绑定、私有配置与规则同步／回退／导出测试 |
| `config.example.json` | 配置字段示例；实际配置由 init 生成 |
| `VALIDATION.md` | 已通过的验证及尚需目标服务器完成的验收 |
| `README_zh.md` | 本手册 |
| `MULTIUSER_zh.md` | 多用户的完整部署和日常管理手册 |

**网关与接入角色日常操作使用 `red-magic` 中文菜单或服务端 `sudo red-magic web`；高级维护时保留安装输出中的 `toolkit_directory`。** 一键流程把完整源码持久保存到服务端 `/opt/claude-gateway-kit/releases/4.21.0-摘要/`，客户端保存到 `~/.local/share/claude-gateway-kit/releases/4.21.0-摘要/`。ccg 启动器和更新任务引用持久副本，不依赖已经清理的临时解包目录。常用维护由菜单或页面定位；需要显式命令时仍可从该目录调用管理程序。旧显式控制器仍不会自行复制源码，使用旧流程时需保留解包目录。服务端数据默认位于 `/opt/claude-gateway`，同级 `/opt/claude-gateway.installer` 保存一键安装状态，定期维护状态位于其下 `updates/`，签名发布策略位于 `toolkit-updates/`。完整恢复会保留当前程序位置和发布信任记录，具体覆盖及排除项见 [RECOVERY_zh.md](RECOVERY_zh.md)。

已有状态为 `complete` 的旧一键安装，可在完整 4.5 源码目录单独添加更新任务，不重建部署或重新录入 Key：

```bash
sudo python3 updates.py --state-dir /opt/claude-gateway.installer/updates \
  init --installer-state /opt/claude-gateway.installer --mode auto
```

此例使用默认服务端路径；客户端与自定义路径见 [更新手册](UPDATES_zh.md)。任务启用后仍需查看首次 `run` 的实际结果，不能把安装摘要中的调度成功当作升级成功。

## 2. 管理员网关部署前准备

以下材料和服务器要求用于创建网关。个人入口直接按 [PERSONAL_zh.md](PERSONAL_zh.md) 操作，无需准备本节的域名、Cloudflare、API Key 或虚拟机。

### 2.1 服务器

建议准备一台专用或用途明确的 Linux VPS：

- 一键流程首选 Ubuntu 22.04、24.04、26.04，或 Debian 12、13 的 `amd64`。原控制器仍保留具有合适 Docker 与镜像的 `arm64` 部署能力；这不扩展 Cage 一键客户端的平台范围。
- 4GB 以上内存；更多并发、浏览器工具或构建任务需要更多资源。
- 足够容纳 Docker 镜像、持久化数据及完整备份的可用磁盘。备份和检查点可能接近当前数据体积，需另留余量。
- 可用 SSH 连接和 `sudo`／root 权限。
- Python 3.10+。服务端程序使用 Linux 文件锁，不能直接在 Windows 上作为服务器运行。
- Docker Engine 28+ 与 Compose v2；新系统可由脚本经 Docker 官方 APT 仓库安装。
- GnuPG，用于加密备份。

若已有 Docker，程序会检查它，但不会自动升级现有容器平台，也不会删除冲突软件包。若提示现有 `docker.io`、`containerd` 等发生冲突，请根据 Docker 官方文档处理，避免影响服务器上其他业务。

`.run` 不需要 unzip，且会按需安装 Python、CA 证书和 gnupg。以下是选择完整 ZIP 与旧显式命令时可用的手工准备步骤：

```bash
sudo apt-get update
sudo apt-get install -y unzip python3 gnupg
```

### 2.2 账户、域名与网络

默认 Tunnel 模式需要：

1. 一键多用户使用已获授权的 Anthropic Console API 凭证。仅当明确选择旧个人订阅流程时，才使用本人可正常使用 Claude Code 的 Claude 账户及订阅。
2. 自己控制的 Cloudflare 账户，以及已接入 Cloudflare 的域名。
3. 一个专用子域名，例如 `api.example.com`。
4. 一键默认流程使用受限 **Cloudflare API Token**，需要目标账户 Tunnel Edit、目标 Zone DNS Edit 和 Zone Read；或选择 `--cloudflare token` 并提供已配置的远程托管 **Tunnel Token**。

Tunnel Token、Cloudflare API Token 与 Global API Key 是不同凭证。下面第 3 节保留的旧 `wizard` 流程只接收 Tunnel Token，需要手工创建 Tunnel 和 hostname 路由；新 API Token 自动创建流程见 [ONECLICK_zh.md](ONECLICK_zh.md)。

服务器需要正常解析 DNS、保持时间准确，并能访问 Docker 软件仓库、GHCR／Docker Hub 镜像分发服务、Claude 官方下载与认证服务、Anthropic 模型服务以及 Cloudflare Tunnel 服务。网络策略应按供应商官方资料放行相应服务和端口；镜像层下载可能使用 CDN，不宜只允许单个首页域名。客户端需要能访问自己的 HTTPS 网关。

本程序不更改 SSH、UFW、防火墙默认策略、云安全组或其他容器。保留现有 SSH 通道，按所选模式单独配置必需的网络访问。

## 3. 旧个人设备向导：手工 Cloudflare Tunnel

本节专门保留 `install.sh wizard` 的旧个人设备网关流程。新个人官方登录使用 `--personal`，按 [PERSONAL_zh.md](PERSONAL_zh.md) 操作，无需本节的 Cloudflare 或服务器步骤；新多用户部署使用 [一键手册](ONECLICK_zh.md)中的管理员入口。以下 Cloudflare 控制台步骤在自己的浏览器进行，服务端命令在 VPS 的 SSH 终端中进行。

### 第一步：创建远程托管 Tunnel，取得 Token

1. 打开 [Cloudflare 控制台](https://dash.cloudflare.com/)，找到 **Networking → Tunnels**。部分界面版本可能从 Cloudflare One／Zero Trust 的 Connectors 入口进入同一功能。
2. 新建一个 `cloudflared` Tunnel，名称可使用 `claude-personal`。
3. 在连接器安装页面找到带有 `--token` 的安装命令。**只复制 `--token` 后面的完整 Token 字符串**，不要复制整条命令，也不要执行这条控制台安装命令。本项目会运行自己的容器连接器。
4. 已有 Tunnel 的 Token 可从该 Tunnel 的 **Add a replica**／安装连接器页面获取。
5. 暂时保存好 Token，下一步向导会以隐藏输入方式读取。

不要把 Token 放到截图、工单、聊天、Git 仓库或共享文档中。持有 Token 的人可能运行连接到该 Tunnel 的连接器。

### 第二步：上传并运行安装向导

将安装包上传到 VPS 后：

```bash
unzip Red-Magic.zip
cd red-magic
sudo bash install.sh wizard
```

这里不需要 `curl | bash`。请先检查交付包中的脚本，再执行。

按提示输入：

| 提示 | 填写内容 |
| --- | --- |
| 入口模式 | 直接回车，使用 `tunnel` |
| 域名 | `api.example.com`，不带 `https://` 和路径 |
| Cloudflare Tunnel Token | 粘贴上一阶段获得的 Token；输入不显示 |
| 现在登录自己的 Claude 订阅 | 输入 `y` 或回车；也可以稍后单独执行 `login` |
| 首台设备名称 | 例如 `laptop`；只用字母、数字、下划线、短横线 |

向导会初始化数据目录、安装或检查运行时、拉取镜像并锁定摘要、启动自己的 Compose 项目，检查本机调用入口的鉴权与路径边界，然后进入官方登录和设备密钥步骤。

首次官方 Claude Code 安装可能要求确认下载。按屏幕提示，在你自己的浏览器完成 Anthropic 官方授权，再返回终端完成授权码／回调操作。不要把账户凭证或回调地址发给他人。

**向导结束不代表公网已就绪。** 还要在 Cloudflare 中设置下一步的 hostname 路由。

### 第三步：配置 Public Hostname／Published application route

回到 Cloudflare 对应 Tunnel 的 **Routes → Add route → Published application**，或旧界面的 **Public Hostname** 页面，填入：

| 字段 | 值 |
| --- | --- |
| Subdomain | `api` |
| Domain | 你自己的 `example.com` |
| Path | 留空 |
| Service Type | `HTTP` |
| Service URL | `edge:8080`；若界面是单一 URL 输入框，则填 `http://edge:8080` |

保存路由，等待 Tunnel 显示连接正常。使用尚未被其他业务占用的子域名；若已有同名 DNS 记录，应先核对用途。脚本不会擅自删除或覆盖 DNS。

**这里的 `edge` 是本项目 Docker 网络中的入口代理服务名。** 不要填 `localhost:8080`、`magpie:3425`、`magpie:3430` 或服务器管理端口。Tunnel 只接入入口代理；公网允许的模型路径由入口代理控制。

Tunnel 模式无需为本项目开放 VPS 入站 TCP 80／443。客户端通过 Cloudflare 提供的 HTTPS hostname 访问。Cloudflare 到同机 Docker 网络里的 `edge` 使用 HTTP，是这套模式的预期配置。

API 域名不能被仅供浏览器使用的登录页、交互式验证码或挑战页面截断，否则 CLI 会收到重定向／HTML。若需要额外叠加 Cloudflare Access，应另行设计服务令牌请求头与访问策略；本版本未集成 Access 服务令牌。不要因此关闭整个账户的安全策略，只调整此 API 所需的规则。

### 第四步：检查服务器和公网

仍在 VPS 的源码目录运行：

```bash
sudo bash install.sh status
sudo bash install.sh doctor --device laptop
sudo bash install.sh doctor --external --device laptop
sudo bash install.sh models --device laptop
```

`doctor` 默认检查本机入口；Tunnel 模式还检查连接器就绪状态。`--external` 改为从服务器请求所配置的公网域名，检查真实 hostname 路由。它不等同于从所有客户端网络测通，因此随后仍需在自己的电脑上执行 `probe`。

预期检查包括：匿名和无效密钥返回 401，管理路径返回 404，错误方法返回 405，合法设备能取得非空模型列表。这些检查不执行正常模型推理。若账号还没登录或设备模型权限不匹配，合法设备模型列表检查会失败。

## 4. 分步骤部署与中断后继续

本节承接旧个人设备流程；一键安装的阶段记录与断点续跑见 [ONECLICK_zh.md](ONECLICK_zh.md)。手工管理个人部署时，可运行以下真实子命令：

```bash
sudo bash install.sh init --mode tunnel --domain api.example.com
sudo bash install.sh up
sudo bash install.sh login
sudo bash install.sh add-device laptop
sudo bash install.sh instructions
```

`init` 在交互终端隐藏读取 Tunnel Token；非交互执行可使用 `--token-file /path/to/tunnel-token`。该文件应由你通过安全方式创建并设置 `0600` 权限，不要把明文 Token 写进命令行参数。

`init` 不覆盖已有非空部署目录。安装或登录中断后，应根据阶段重新运行 `up`、`login`、`doctor` 等命令；不必删除数据后重来。

如果要使用自定义数据目录，**全局 `--root` 必须放在子命令前**，之后每次管理都使用同一个目录：

```bash
sudo bash install.sh --root /srv/claude-gateway init --mode tunnel --domain api.example.com
sudo bash install.sh --root /srv/claude-gateway up
sudo bash install.sh --root /srv/claude-gateway login
sudo bash install.sh --root /srv/claude-gateway add-device laptop
```

数据目录必须是无空格、无 `..`、不经过符号链接的绝对路径。程序通过该目录确定独立的 Compose 项目名称；不会操作其他 Compose 项目。

`up` 会在启动后验证鉴权边界。如果这部分检查失败，会停止入口相关服务并报告失败，保留内部管理进程供排查。不要通过删掉检查或把整个 Magpie 端口转发公网来绕过失败。

## 5. 取得设备密钥并配置 Red Magic 本机开发环境

以下为旧个人模式的每设备 Key。严格多用户模式使用 `add-user` 与 `users/用户名.key`，同一用户多设备共用其身份和限额；参见 [MULTIUSER_zh.md](MULTIUSER_zh.md)。一键 Red Magic 独立工作台客户端使用服务端生成的私有连接文件。

### 5.1 每台设备创建独立密钥

VPS 上：

```bash
sudo bash install.sh add-device desktop
sudo bash install.sh add-device work-laptop
```

默认只允许 `claude/*` 模型范围，设备密钥关闭管理权限和 MCP 权限。已有设备名称不能直接重复创建。

生成的密钥位于：

```text
/opt/claude-gateway/devices/laptop.key
```

可通过你已有、具备读取权限的 SSH／SFTP 通道取回此文件。若普通 SFTP 账户不能读取 root 管理目录，可在私有 SSH 终端运行：

```bash
sudo bash install.sh show-device laptop
```

这条命令会**主动显示该设备密钥**。只在自己的终端使用，并避免录屏、共享会话和公开粘贴。不要为了取密钥启用 root SSH 登录或放宽整个数据目录权限。

### 5.2 客户端先查询模型

在自己的 Windows、macOS 或 Linux 电脑上安装 Python 3.10+、官方 Claude Code，并复制本安装包的 `clients` 目录。以下命令在**自己的电脑**执行，不使用 `sudo`。

```bash
python3 clients/configure_client.py probe --url https://api.example.com
```

程序会隐藏读取该设备网关密钥，并显示它能使用的模型 ID。也可以读取安全保存的文件：

```bash
python3 clients/configure_client.py probe \
  --url https://api.example.com \
  --key-file /path/to/laptop.key
```

Windows 可把 `python3` 替换成 `py -3`；示例换行方式请按当前 Shell 调整，或把命令写在同一行。密钥文件请放在本人用户目录，并使用适当的 NTFS 权限。

### 5.3 写入客户端配置

从 `probe` 返回值复制一个完整模型 ID，再运行：

```bash
python3 clients/configure_client.py apply \
  --url https://api.example.com \
  --model '替换成probe返回的完整模型ID'
```

不应把示例文字直接作为模型 ID，也不要根据旧教程猜模型名称。`--url` 必须是根地址，**不要加 `/v1`**。

程序默认修改本人 `~/.claude/settings.json`，只合并有关环境变量，保留其他设置，并生成带原配置和校验值的恢复备份。它会设置网关根地址、网关认证令牌和选定模型，移除同一文件中冲突的官方 API Key 及旧云供应商开关。

程序不自动清空当前终端环境，不修改项目级设置或组织受管设置。如果发现冲突，会只显示变量名及清理建议。完成后关闭旧 Claude Code 进程，在新终端启动，使用 `/status` 检查实际配置。受管策略、项目设置、其他认证 helper 或命令行选项仍可能影响结果。

统一网关不会同步各台电脑的 Git 仓库、依赖或所有会话。客户端工具执行、文件修改仍取决于本机 Agent 和其工具配置。

### 5.4 恢复客户端原配置

使用 `apply` 输出的备份路径：

```bash
python3 clients/configure_client.py restore \
  --backup /path/to/settings.json.gateway-backup-时间戳-随机值.json
```

如配置在 `apply` 之后又被修改，程序默认拒绝覆盖。确认要恢复旧配置时再添加 `--replace`。恢复前的当前文件也会另存副本。若原先不存在 `settings.json`，正常恢复会移除本工具新建的文件。

POSIX 系统上的配置和备份按 `0600` 写入；Windows 仍需检查 NTFS ACL。客户端备份可能含旧密钥，应与当前密钥同样保护。

## 6. 完成真实调用与开发工作流验收

VPS 上先确认实际模型 ID：

```bash
sudo bash install.sh models --device laptop
```

然后进行一次小型真实请求：

```bash
sudo bash install.sh smoke \
  --device laptop \
  --model '替换成实际模型ID' \
  --live
```

`--live` 明确表示允许进行一次会消耗订阅／API 额度的测试。没有此参数时程序停止。它要求得到完整模型回复，不把单纯 HTTP 200 当作成功，也不会自动重复失败请求。

这个 smoke 测试为非流式请求，并不能覆盖全部 Claude Code 行为。最后在客户端打开一个无敏感数据的测试项目，让 Claude Code 读取 README、解释目录，再检查流式显示和取消任务是否正常。涉及文件修改或运行命令时，按官方 CLI 的权限提示操作。

验收应分别得到以下结果：

1. `status` 显示所需容器运行，内部健康检查正常。
2. 本机 `doctor` 通过。
3. 公网模式 `doctor --external --device laptop` 通过。
4. 自己电脑上的 `probe` 返回可用模型。
5. `smoke --live` 获得完整模型回复。
6. 官方 Claude Code 在测试项目中可以完成实际任务。

本版本公网仅开放核心模型路径：`GET /v1/models`、`POST /v1/messages`、`POST /v1/messages/count_tokens`，支持流式响应。多用户模式只接受空查询参数或严格的 `beta=true` / `beta=false`，以防 `?key=` 等参数改变身份；原个人模式保留原有查询处理。管理 API、MCP、OpenAI 兼容接口等不通过这个入口公开。将来 Claude Code 新增 endpoint 时，需评估并更新允许列表，不能直接放开所有 `/v1/*`。

## 7. 管理界面：只通过 SSH 隧道进入

先在自己的电脑建立 SSH 转发，并保持终端连接：

```bash
ssh -N -L 3430:127.0.0.1:3430 YOUR_USER@YOUR_SERVER
```

另开一个 VPS 的私有 SSH 终端，进入源码目录：

```bash
sudo bash install.sh admin
```

把显示的 `http://127.0.0.1:3430/?k=...` 地址放到自己电脑的浏览器打开。这个地址含管理密钥；不要发给设备使用者或放进截图。

若本地 3430 被占用，可改为 `ssh -N -L 13430:127.0.0.1:3430 ...`，并把浏览器地址的端口换成 13430。服务器端改过 `--admin-port` 时，两端相应调整。

管理面不通过 Cloudflare hostname 暴露。设备密钥与管理密钥不同。不要为了方便而把 Tunnel 指向管理端口。

若选择使用官方 API，可在此管理界面添加获授权的 provider；实际模型范围由该 provider 的返回 ID 决定。个人模式使用 `add-device NAME --models '实际provider/*'`；多用户模式使用 `add-user` 同时限定账户与模型，启用后不再创建旧式设备 Key。费用来自相应上游账户，不会因新增网关 Key 而增加可用额度。

## 8. 两种可选入口模式

以下保留旧显式 `init` 的入口配置命令；一键新建只支持 tunnel/private，且 private 不能直接用于 Cage。已有部署不要重新执行 `init` 覆盖；如需独立实例，使用新的 `--root` 并设置不同本机端口，公网直连还需避免 80／443 冲突。

### 8.1 direct：Caddy 自动 HTTPS

适合有可达公网 IP、能开放入站 80／443 的 VPS。

先把新子域名的 A 记录指向 VPS IPv4；只有 VPS 的 IPv6 确实可达时才添加对应 AAAA。使用 Cloudflare DNS 时，本模式设为 **DNS only**。在云安全组和现有防火墙中允许所需 TCP 80／443，保留原 SSH 端口和规则；不要关闭整个 UFW，也不要清空防火墙。

在空部署目录初始化：

```bash
sudo bash install.sh init --mode direct --domain api.example.com --email you@example.com
sudo bash install.sh up
sudo bash install.sh login
sudo bash install.sh add-device laptop
sudo bash install.sh doctor --external --device laptop
```

Caddy 负责申请及续期证书。认证失败通常与 DNS 指向、AAAA 可达性、端口被其他服务占用、云安全组或证书颁发限制有关。脚本不会替你停止其他占用 80／443 的网站。

### 8.2 private：仅经 SSH 转发

不需要域名或 Cloudflare Token，服务器模型入口只绑定回环地址：

```bash
sudo bash install.sh init --mode private
sudo bash install.sh up
sudo bash install.sh login
sudo bash install.sh add-device laptop
sudo bash install.sh doctor --device laptop
```

在自己的电脑建立并保持 SSH 隧道：

```bash
ssh -N -L 18080:127.0.0.1:18080 YOUR_USER@YOUR_SERVER
```

客户端使用本机回环地址：

```bash
python3 clients/configure_client.py probe --url http://127.0.0.1:18080
python3 clients/configure_client.py apply --url http://127.0.0.1:18080 --model '替换成实际模型ID'
```

这里的 HTTP 仅到本机 SSH 转发入口，远程传输由 SSH 保护。关闭 SSH 隧道后，这台客户端将无法调用网关。客户端工具会拒绝公网明文 HTTP URL。

## 9. 日常管理命令

以下命令在 VPS 的源码目录执行：

| 操作 | 命令 |
| --- | --- |
| 查看帮助 | `sudo bash install.sh --help` |
| 查看状态 | `sudo bash install.sh status` |
| 启动／恢复运行 | `sudo bash install.sh up` |
| 停止本项目但保留持久化数据 | `sudo bash install.sh down` |
| 重新完成官方登录 | `sudo bash install.sh login` |
| 显示域名和 SSH 使用说明 | `sudo bash install.sh instructions` |
| 显示管理地址，含敏感密钥 | `sudo bash install.sh admin` |
| 新增设备 | `sudo bash install.sh add-device desktop` |
| 查看某设备密钥，敏感 | `sudo bash install.sh show-device desktop` |
| 轮换设备密钥 | `sudo bash install.sh rotate-device desktop` |
| 撤销设备密钥 | `sudo bash install.sh remove-device desktop` |
| 查看网关服务脱敏日志 | `sudo bash install.sh logs --service magpie` |
| 查看 Tunnel 脱敏日志 | `sudo bash install.sh logs --service cloudflared` |
| 查看入口代理日志 | `sudo bash install.sh logs --service edge` |
| 查看 direct 模式日志 | `sudo bash install.sh logs --service caddy` |

轮换后旧密钥失效。取回新的设备密钥，在对应客户端重新运行 `apply`。撤销后的同名设备记录会被保留，以便核查；需要重新创建时先通过管理面核实状态，避免手动删除记录后产生未被追踪的旧密钥。

`logs` 读取最近 200 行，并隐藏已知密钥及常见令牌模式。它不是全面的敏感信息检测器。原始 Docker 日志、管理页面、状态文件以及应用级日志可能包含凭证或业务内容，不应直接公开。

## 10. 加密备份与恢复

**记录中心备份入口位于 `--audit` 页面“备份与恢复”。** 它生成 `.rma` 加密文件，保存的是消息记录中心的数据和受控安装资料。4.15 可以先上传其他位置的同格式备份，完整验证后登记，再单独选择恢复；已登记归档也可下载或恢复。导入和预览校验整个加密包、清单和成员摘要，不落地明文；SQLite 结构与一致性检查在实际恢复中进行。恢复写入 `记录中心目录/restores/预览编号/`，解包前要求目标盘至少有“清单总大小的两倍 + 64 MiB”可用空间；原目录不覆盖。终端入口继续接受受支持的 `.rma` 文件。步骤与精确范围见 [AUDIT_zh.md](AUDIT_zh.md)。

下面的多人 API 网关及原控制器备份是另外两条既有流程，不能替代记录中心、项目或整个虚拟机的独立备份。

**4.5 的完整恢复入口是浏览器“备份与恢复”或 `sudo red-magic backup`。** 它为同一 Linux 严格多用户服务器统一保存网关运行数据和受控安装记录，先解密预览身份与影响，再确认恢复。恢复结束时服务停止、自动维护暂停；4.5.1 可先“仅启动管理服务进行复核”，在入口关闭时停用或更换旧 Key、调整额度，完成后再明确选择启动验收。中断时使用原事务的恢复入口。具体步骤、导入原服务器备份和排除项见 [RECOVERY_zh.md](RECOVERY_zh.md)。

该向导保留当前工具包程序指针、固定发布者信任根、最高已见发布序号及工具包更新登记，不用旧业务备份降级发布策略。客户端 profile、Cage 磁盘、开发项目、操作系统服务定义和 Cloudflare 远端资源仍需各自备份或重建。它目前只恢复相同路径与身份的已有安装，不能作为跨服务器迁移向导。

以下 10.1–10.4 保留原 `install.sh backup/restore` 的运行数据备份流程，其归档范围和恢复入口与完整向导分别管理。

### 10.1 生成可异地保存的加密备份

```bash
sudo bash install.sh backup
```

输入并确认至少 16 字符的加密口令。程序短暂停止本项目当时正在运行的服务，取得文件与 SQLite 等持久化状态的一致快照，然后恢复原本运行的服务，再用 GPG／AES256 加密。

备份位于：

```text
/opt/claude-gateway/backups/claude-gateway-时间戳-随机值.tar.gz.gpg
```

这条原控制器命令的备份包括配置、镜像摘要、持久化应用状态、登录凭证、设备/用户密钥和服务密钥，仍不包含数据根同级的 `.installer` 一键状态。需要一并恢复服务端受控安装记录时，使用上方 4.5 完整向导。两种服务端备份都不代替客户端安装状态、Cage profile/磁盘或开发项目备份；这些内容按 [ONECLICK_zh.md](ONECLICK_zh.md) 和 [INTEGRATIONS_zh.md](INTEGRATIONS_zh.md)另行保存。程序不会自动上传异地，也不会自动清理旧备份。

把 `.gpg` 文件复制到另一台受控机器或你的备份系统，口令与备份分开保存。定期验证能够解密和恢复；没有口令无法恢复。磁盘空间不足时，应在核实可用备份后再决定如何清理旧文件。

非交互备份支持口令文件：

```bash
sudo bash install.sh backup --passphrase-file /root/claude-gateway-backup.pass
```

该文件由你安全创建、权限设为 `0600`，不得放进 Git 或共享目录。不要将口令写在命令行参数中。本项目没有自动建立**加密备份的定时任务**；如需定期备份，可将此命令接入自己的调度系统，并监控失败和备份空间。自 4.2 引入的仓库与组件更新计划独立管理，不能代替加密备份。

### 10.2 恢复到当前部署

先核对备份文件、备份时间和将被覆盖的数据。停止当前开发任务后执行：

```bash
sudo bash install.sh restore /path/to/claude-gateway-backup.tar.gz.gpg --yes
```

或使用口令文件：

```bash
sudo bash install.sh restore /path/to/claude-gateway-backup.tar.gz.gpg \
  --passphrase-file /root/claude-gateway-backup.pass --yes
```

程序先解密并验证归档路径和结构，再替换状态；当前状态会移到本机恢复检查点。恢复后重新运行 `doctor`，公网模式再运行 `doctor --external --device NAME`，并做真实模型调用测试。

**恢复会恢复备份当时的密钥与登录状态。** 在备份之后撤销的密钥可能重新有效，之后创建的设备可能消失，已过期或被官方撤销的登录也不一定仍有效。重新核对设备列表、撤销废弃／泄露密钥，必要时重新登录或轮换 Token。

### 10.3 迁移到新服务器

在新服务器保留相同源码版本，安装 Python 与 GnuPG，然后用空数据目录执行：

```bash
sudo bash install.sh init --mode private
sudo bash install.sh restore /path/to/claude-gateway-backup.tar.gz.gpg --yes
sudo bash install.sh up
```

`restore` 会验证备份、安装或检查 Docker，再写入恢复后的配置。首次恢复前服务没有运行，所以恢复后由你执行 `up` 启动。无需为了初始化新机器重新创建 Tunnel Token；恢复后使用备份内的模式、域名及密钥配置。

迁移前应安排维护窗口，避免旧、新两台主机同时使用同一套状态工作。direct 模式需更新 DNS 指向；Tunnel 模式需确认连接器和 Token 仍有效。`restore` 不会替你修改 Cloudflare 控制台、DNS 或云安全组。

### 10.4 本机检查点与加密备份的区别

`checkpoints` 用于升级／恢复时快速回退，**其中内容是本机明文**。目录权限为 `0700`，文件可能包含 OAuth 登录、设备密钥和数据库。

它不能替代加密异地备份。服务器磁盘丢失时，同机检查点也会丢失；把检查点直接发给他人会泄露状态。需要离机保存时使用 `backup` 生成的加密文件。

## 11. 升级、回滚与版本锁定

首次拉取时使用配置中的发布渠道，例如 Magpie 的 `stable`；真正运行的镜像随后锁定到 `sha256` 摘要。重新运行 `up` 会使用现有摘要，不会因 `latest` 或 `stable` 标签改变而默默更换容器镜像。

自 4.2 起，一键安装另有默认 `auto` 更新任务，在维护时刻检查新摘要并通过运行适配器切换。它会检查活动连接、磁盘预算和多用户策略；不足或不就绪时返回 `deferred`。任务的账本保护与恢复范围见 [UPDATES_zh.md](UPDATES_zh.md)。下面保留原显式控制器的手工命令，它们不是定期任务入口。

升级镜像：

```bash
sudo bash install.sh upgrade
```

程序先解析并拉取目标镜像，再建立完整数据检查点，然后更新并检查服务。检查失败时会尝试恢复旧镜像与检查点状态。检查点采集与切换会有短暂停机，请选维护窗口；自动回滚也不替代事后的 `doctor` 和真实调用验收。

Magpie 内部历史个人订阅桥接所用 Claude Code 的进程自动更新仍关闭，需要显式更新时使用下面命令。本机 `ccg` 的受管理 CLI 由独立更新器验证 `stable` 并切换，见 [CC_GATEWAY_zh.md](CC_GATEWAY_zh.md)。

```bash
sudo bash install.sh upgrade-cli
```

这会先创建检查点，再调用 Magpie 的官方 Claude Code 安装／更新流程，可能需要交互确认。完成后执行 `smoke --live`。

手动回到最近一次升级前的完整检查点：

```bash
sudo bash install.sh rollback --yes
```

回滚会恢复当时的登录、密钥和使用记录，并可能使后续撤销的密钥重新有效。回滚后按恢复流程重新核对。不要在尚未有检查点时运行 `rollback`。

如果要从一个发布渠道改为指定上游版本，可在维护窗口审阅部署目录的 `config.json` 中 `images` 字段，再运行 `upgrade`。程序只接受既定仓库的合法 tag 或 digest。不要直接编辑生成的 `compose.json`、Nginx 配置或 Caddyfile 作为长期配置，它们会在 `up` 等操作中重新生成。

## 12. 常见故障

| 现象 | 优先检查 |
| --- | --- |
| `init` 提示目录非空 | 已有部署请用 `up`；新实例请选择空目录，别删除旧数据硬装 |
| Docker 版本不足或 Compose 缺失 | 按 Docker 官方文档维护现有运行时；本项目不自动升级已有平台 |
| Tunnel 已连接，但域名 502／不可达 | Public Hostname 是否映射到 `HTTP edge:8080`；域名是否正确 |
| 公网返回 HTML、验证码或重定向 | Cloudflare Access／WAF 是否要求浏览器交互；CLI 不会代替你完成网页认证 |
| `doctor` 的匿名／无效密钥检查未返回 401 | 鉴权边界不符合预期；停止使用公网入口，检查版本与代理配置 |
| 合法设备取得 401／403 | 设备密钥是否有效、是否轮换过；入口层是否额外限制 |
| 合法设备模型列表为空 | 是否完成 `login`；设备模型范围是否匹配实际 provider |
| 模型名不存在 | 使用 `models --device NAME` 或客户端 `probe` 返回的完整 ID |
| Claude Code 仍走旧 endpoint／旧账号 | 查看 `/status`，检查终端变量、项目配置、受管设置和认证 helper |
| 请求中途断流或长等待超时 | 检查入口、Tunnel 与上游日志；内部 600 秒读超时并不取消 Cloudflare 或上游自身限制 |
| 429／额度耗尽 | 查看官方用量和上游返回；新增网关 Key 不增加订阅额度 |
| OAuth 到期或授权被撤销 | 在自己的交互 SSH 终端重新执行 `login` |
| private 模式突然不通 | 本机 SSH 转发终端是否关闭；18080 是否被其他进程占用 |
| direct 模式无法申请证书 | A／AAAA、80／443、已有网站占用、云安全组与 Caddy 日志 |
| 客户端拒绝符号链接或无效 JSON | 先核对现有配置与路径；程序不会静默覆盖不安全或无法解析的文件 |
| 备份恢复后某设备失效／旧设备重新有效 | 恢复使用的是备份时的设备状态，重新核对并轮换或撤销 |

调查问题时优先提供错误码和脱敏日志。不要提供账号密码、OAuth 回调、设备 `.key` 文件、完整 `devices/*.json`、管理链接或原始备份。

## 13. 功能边界与实际运维责任

| 程序自动处理 | 仍由你完成 |
| --- | --- |
| 本项目数据目录、Compose 配置和权限 | 购买并管理 VPS、域名及获授权的上游服务 |
| 新系统上的 Docker 官方仓库安装或已有运行时检查 | 已有容器平台的升级与冲突处理 |
| 镜像摘要锁定、内部健康检查；一键 API 模式创建专属 Tunnel/DNS | 提供 Cloudflare 授权；旧 wizard/Token 模式手工配置 Tunnel 与 hostname |
| 严格用户 Key、固定账户、限额及统计；一键录入授权 API Key | 提供有效上游凭证；仅旧个人订阅流程由本人完成 OAuth |
| 本机边界诊断、可选公网诊断 | 真实开发工作流、流式输出和取消行为的验收 |
| 一键安装/准备受支持 Cage；或独立客户端配置合并 | 提供节点、完成系统权限和项目共享选择；维护既有组织策略 |
| 完整向导中的运行数据与受控安装记录一致快照、GPG 加密、恢复预览及中断处理 | 加密文件异地保存、客户端／VM／项目独立备份、恢复演练和旧 Key 复核 |
| 记录中心 `.rma` 加密备份与导入、下载、归档整理、一次性确认、新目录停止恢复和旧凭据撤销 | 独立保管口令与离机副本；核查后明确删除归档；执行副本准备命令、重新配置运行环境并逐个客户重新授权；保留异常现场与防重放编号 |
| 每日按维护策略同步仓库源码（新任务默认七个来源）、受管理组件更新、签名工具包分批更新与真实任务状态核验 | 配置并核验工具包发布者与来源；维护 Cage 应用／VM、外部 CLI 和系统平台包；检查延后和失败结果 |

固定主机让部署更容易管理，但它不会把 VPS 自动变成 ATT 商业宽带，不会改变你实际使用地区的规则，也不保证账号永不受限。模型调用内容会经过本台网关；服务器管理员和所用供应商的访问权限、日志与数据政策仍需由你评估。

当前官方 Claude Code Remote Control 对自定义 `ANTHROPIC_BASE_URL` 有限制。接入本网关的会话不能假定同时获得官方 Remote Control 能力。需要跨设备继续同一个工作区时，可以选择自己控制的 SSH／远程开发环境，或按官方 Remote Control 文档使用直接连接配置。

本项目支持基本 Claude Code 模型调用，不代表 Magpie 提供的全部界面、API、插件、MCP 或跨模型功能都已对外开放。新的上游版本可能改变 CLI 格式、鉴权方式或路由需求，升级后应复核。

## 14. 离线验证

全部测试可在 Linux、Python 3.10+、GnuPG 环境执行，无需真实账户或 Docker：

```bash
python3 -W error::ResourceWarning -m unittest discover -s tests -v
```

测试使用临时目录、本地 HTTP 服务和模拟 Docker/Magpie 状态；相关加密及公开签名夹具调用真实 GnuPG。工具包更新事务使用的签名替身，以及本环境新密钥生成／签名演练的限制，见 [RELEASES_zh.md](RELEASES_zh.md)。真实 Nginx 集成测试需另设置 `GATEWAY_TEST_NGINX=/绝对路径/nginx`，未提供时明确跳过；测试不会安装或下载软件。详见 [VALIDATION.md](VALIDATION.md)。本地结果不能证明某个账户、网络出口或云端服务当前可用。

查看当前程序帮助，以实际参数为准：

```bash
python3 gateway.py --help
python3 oneclick.py --help
python3 clients/configure_client.py --help
```

## 15. 原始资料

以下为实现和使用边界所依据的上游资料。后续版本变化应以这些官方／项目维护者页面为准。

- [Magpie Docker 部署、端口、数据目录及 Claude Code 安装](https://usemagpie.ai/docs/docker)
- [Magpie CLI 参考](https://github.com/yetone/magpie/blob/main/docs/reference.md)
- [Magpie 远程网关与设备密钥](https://usemagpie.ai/docs/remote)
- [Cloudflare Tunnel 创建与发布应用](https://developers.cloudflare.com/tunnel/get-started/)
- [Cloudflare Tunnel Token 获取与管理](https://developers.cloudflare.com/tunnel/reference/tunnel-tokens/)
- [Cloudflare `token-file` 等运行参数](https://developers.cloudflare.com/tunnel/reference/run-parameters/)
- [Docker Engine：Ubuntu 安装](https://docs.docker.com/engine/install/ubuntu/)
- [Docker Engine：Debian 安装](https://docs.docker.com/engine/install/debian/)
- [Docker 发布端口的网络行为](https://docs.docker.com/engine/network/port-publishing/)
- [Caddy 自动 HTTPS](https://caddyserver.com/docs/automatic-https)
- [Claude Code 官方安装与系统要求](https://code.claude.com/docs/en/setup)
- [Claude Code 官方法律与凭证使用说明](https://code.claude.com/docs/en/legal-and-compliance)
- [Claude Code 官方 Remote Control](https://code.claude.com/docs/en/remote-control)


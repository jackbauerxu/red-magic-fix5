# Red Magic：定期仓库同步、组件更新与签名更新

适用版本：Red Magic 4.25.0。

**本版正常启动默认自动同步全部 17 个已纳入仓库。** 这一层独立于下面的定时计划，覆盖管理菜单、个人／受管工作区及记录中心实际启动；只读状态和明确离线入口不联网。所选已完成安装的 `auto` 策略还会在打开管理菜单时执行既有运行组件更新，签名或忙碌检查未通过时保留旧版本。具体清单、每次启动的结果、限流重试和未支持自动迁移的组件见 [STARTUP_UPDATES_zh.md](STARTUP_UPDATES_zh.md)。

**下文的 `updates.py` 定时维护适用于网关及已有网关接入角色：`server`、`local-server` 的客机服务端、`native-client` 和 `client`。** 4.24 的 `audit`／`desk` 另由身份固定的受管运行协调器执行启动升级，GUI 的 `runtime-configure/runtime-status` 配置和查询 `auto/check/off`；它们的日常源码维护也扩为全部 17 仓库。`personal`／`workspace`／`workspace-host` 的启动源码同步不安装 Magpie、Cage 或 AgentRoute，不接管原网关的维护策略。个人客户端与工具包的更新方式见 [PERSONAL_zh.md](PERSONAL_zh.md)。

上述角色沿用定期更新机制，会保存可长期运行的更新程序，并注册目标机器上的计划任务。新任务默认使用 `auto` 模式，每天按**目标机器本地时间 03:30** 调度。安装结束时会核验任务是否真正启用；第一次仓库同步和组件升级的结果由后续任务或手动运行产生。工具包自身另有固定发布者验签和分批更新机制，默认没有配置发布源或信任根，不会因总维护默认 `auto` 就自动信任在线代码。

**日常操作可以直接用 `red-magic` 中文菜单。** 先选 **m“管理已有网关”** 及对应安装，再用“立即更新”“只检查新版本”或“自动更新设置”，无需手工填写版本目录和更新状态路径。服务端立即更新会先提醒可能短暂重启，也可选本次只检查。服务端浏览器 `sudo red-magic web` 可配置、检查和应用工具包签名发布，也可通过 `sudo red-magic releases` 终端向导操作；客户端使用其普通用户的 `red-magic releases`。Mac 或旧安装暂无 `red-magic` 时，重新打开新版安装包的菜单；用法见 [SIMPLE_zh.md](SIMPLE_zh.md)、[WEB_zh.md](WEB_zh.md) 和 [RELEASES_zh.md](RELEASES_zh.md)。以下保留完整更新机制和显式命令，便于运维与自动化。

## 1. 更新范围

同一个更新任务区分源码、运行程序和网络规则。源码缓存用于保存上游变化和精确版本；运行中的软件通过各自的适配器升级。

| 来源或组件 | 定期处理 | 生效范围 |
| --- | --- | --- |
| [yetone/magpie](https://github.com/yetone/magpie)，`main` | 同步完整提交对应的源码归档；服务端另检查已配置的官方镜像渠道 | 镜像候选通过授权、健康和恢复检查后，才切换运行版本 |
| [Lee-xeo/Claude-Cage](https://github.com/Lee-xeo/Claude-Cage)，`main` | 同步源码归档 | Cage 应用与工作台虚拟机升级单独报告为手工维护 |
| [ryuu-restart/agent-route](https://github.com/ryuu-restart/agent-route)，`master` | 同步源码归档；另检查 `release` 提交并验证规则数据 | 更新独立导出目录及当前版本指针；不自动写入代理客户端或 Cage 网络配置 |
| [motiful/cc-gateway](https://github.com/motiful/cc-gateway)，`main` | 同步源码归档 | 本工具包中的 ccg 适配代码随工具包版本交付；上游源码缓存不会直接替换它 |
| [suyuan2022/suyuan-skill](https://github.com/suyuan2022/suyuan-skill)，`main` | 同步完整仓库的源码归档，组件 ID 为 `claude_cleanup` | 仅保留更新信息和缓存；不执行清理、不替换随包固定的技能或脚本 |
| [anthropics/claude-plugins-official](https://github.com/anthropics/claude-plugins-official)，`main` | 同步源码归档，组件 ID 为 `claude_channels` | 只检查和缓存；不替换审核的插件代码，不读取 Bot Token，不启动消息会话 |
| 本机受管理的官方 Claude Code | 检查官方 `stable`，验证受支持发行物的签名、摘要及运行能力 | 核验指定 ccg profile 代际后切换其二进制路径；已运行的会话继续使用原进程，下次启动使用新版本 |
| 网关其他镜像 | 按该部署现有镜像配置检查官方来源及不可变摘要 | 新候选仍须配对的协议验收适配器；缺少时 `needs_adapter`，不从镜像下载成功推断可启动 |
| Desk 配对源码与私有 Node | 启动或 GUI 受管协调器执行已审源码构建和现有运行时事务 | 明确允许旧 `e5386a8…`→`abee9d0…`；保留旧源、实例记录和运行时，失败回滚 |
| Desk 官方 Claude CLI | 官方签名稳定通道、2.1 系列契约、真实隔离探针 | 只更换私有实例的 CLI 选择器；边界策略同步 CAS 迁移，失败恢复原选择器与策略，不接管外部 CLI |
| audit 私有运行时及数据库 | 固定运行时事务；仅 schema 1→2 的一致副本迁移与密钥／计数／完整性验证 | 候选验证后切换目录，保留旧加密数据；未知 schema 阻断，本轮不扩大 512 MiB 上限 |
| Docker Engine、Compose、Python、宿主系统 | 检查公共源并列出管理边界 | 系统包仍由系统或用户原有安装方式维护，不从源码缓存直接替换 |
| 本工具包 | 对管理员配置的 HTTPS 发布源验证固定公钥签名、版本序号、有效期、源码清单和安装批次；也支持离线签名包 | 条件通过后事务化切换管理入口、维护任务和安装记录的程序路径；默认来源及信任根未配置 |

4.24 新建任务默认选择全部 17 仓库；重新登记历史默认七仓库任务时扩展到 17。已有明确保存的四源、五源或六源选择继续按原选择运行；统一启动同步始终覆盖 17。所有模式、时刻及安装身份保持原值，维护配置显示实际来源。`--skip-network` 会停用 AgentRoute **运行数据导出**，已选择仓库的源码同步仍保留。

新增的 `claude_cleanup` 缓存与使用前清理相互独立。定期任务只检查／缓存来源，不操作用户的 `~/.claude`、废纸篓或备份，不运行上游清理命令，也不从最新 `main` 直接换入执行代码。4.8 随包固定审核版仅随经过审查的 Red Magic 工具包更新交付，见 [CLEANUP_zh.md](CLEANUP_zh.md)。个人模式和消息接入仍不创建本节的周期任务。Channels 使用官方插件的固定审核版本；Bun 在首次准备时锁定具体发行物，后续不会跟随 latest 自动执行新代码。

源码同步使用固定提交的 GitHub HTTPS 归档，记录提交 SHA 和本地 SHA-256，核查归档结构、大小和完整性，保留当前与前一代缓存。源码归档不解包执行，不运行其中的安装脚本，不合并进本工具包。归档 SHA-256 用于检查下载后内容是否改变，不代表上游发布者签名。

### 工具包更新的顺序与条件

同一轮维护先处理已选择仓库的源码，再处理当前角色的运行组件，最后检查工具包发布。整轮使用独立协调锁避免重叠；进入工具包阶段前释放原更新策略锁，再由签名更新事务按需锁定并重新配置维护任务，避免在持有策略锁时嵌套切换程序。

自动应用工具包必须同时满足：**总维护策略为 `auto`、工具包策略为 `auto`、此前源码与运行组件没有失败或未决状态、签名与版本检查通过，并且当前安装已进入发布批次。** 前面的组件失败或延后时仍可检查工具包，但不会自动切换。`check` 仅检查；`sync` 只同步已选择仓库，不进入运行组件或工具包阶段。通过独立工具包向导预览后明确应用，是另外一项人工操作。

首次配置需要管理员提供公钥，并独立核对完整指纹。未配置时，报告中可见 `toolkit_release.status: not_configured`，此项不发起网络请求、不写入工具包更新状态，也不会把其余正常维护变成失败。只登记离线信任但没有 HTTPS 地址时，定期任务同样报告未配置在线来源；离线包在独立向导中提供。发布、批次推进和回退步骤见 [RELEASES_zh.md](RELEASES_zh.md)。

## 2. 网关及接入角色的新任务：默认启用

默认服务端入口可直接使用；其他必需的域名、授权和用户输入仍按安装向导提供：

```bash
sudo bash ./Red-Magic-Setup.run --server
```

明确指定维护时刻：

```bash
sudo bash ./Red-Magic-Setup.run --server \
  --updates auto --update-hour 3 --update-minute 30
```

本机客户端由实际使用者运行：

```bash
bash ./Red-Magic-Setup.run --native-client \
  --connection "$HOME/private/alice.connection.json" \
  --updates auto --update-hour 3 --update-minute 30
```

Red Magic 独立工作台客户端沿用 `--client` 及其连接文件、代理节点参数，也支持相同的三个更新选项。完整安装输入见 [ONECLICK_zh.md](ONECLICK_zh.md)。

| 选项 | 行为 |
| --- | --- |
| `--updates auto` | 定期同步已选择仓库（新任务默认 17 个），应用通过检查的受管理组件更新；工具包还须满足其独立 `auto` 策略及批次条件 |
| `--updates check` | 已选择仓库与运行组件只检查；已配置的工具包渠道可下载清单、签名和合格候选源码包用于验证，所有组件均不切换运行版本 |
| `--updates off` | 停用本安装的定期任务，保留软件、私有配置和手动更新入口 |
| `--update-hour 0..23`、`--update-minute 0..59` | 目标机器本地时间的调度基准 |

新任务省略选项时采用 `auto`、03:30；已有任务重复运行安装器时，省略这些选项会保留此前模式和时刻。`check` 可以写入检查结果、HTTP 元数据缓存及受管理的状态记录。工具包检查对已进入批次且版本更新的候选实际下载并缓存签名源码归档，执行签名、摘要、文件白名单和 Python AST 检查；这一阶段不执行候选代码，也不切换运行软件。上游仓库的检查不会下载新的完整源码归档，运行组件的检查不会安装候选二进制。

### 调度平台

| 安装角色和系统 | 计划任务 | 真实运行条件 |
| --- | --- | --- |
| Linux 服务端，root | systemd 系统 timer | 系统 systemd 管理器可用；基准时间后随机延迟最多 30 分钟；支持遗漏后的补跑 |
| Linux 普通用户客户端 | systemd 用户 timer | 用户管理器及用户总线可用；同样随机延迟最多 30 分钟并支持补跑；用户管理器停止时不能运行 |
| macOS 普通用户客户端 | launchd GUI LaunchAgent | 对应用户的 GUI 会话可用；安装身份确定 0–30 分钟固定偏移，状态显示实际时刻；注册及登录加载时也会运行检查 |

macOS 的计划并非 Linux `Persistent` 的完全等价物：登录用户代理会在退出登录时卸载，关机期间不能执行。日历任务支持唤醒后处理错过的时刻，`RunAtLoad` 在代理再次加载时执行更新器。它不能提供无人登录时的后台服务保证。

程序不会自动开启 Linux 用户 lingering，也不会改成 cron 或创建 root GUI 任务。缺少管理器、用户总线或 GUI 会话时返回 `action_required`，安装输出包含原因和手动运行命令；保留已完成的运行环境。

安装任务使用绝对 Python 路径、`-E -s` 和持久安装目录内的 `updates.py`，不依赖临时解包目录或 shell 当前目录。命令行只有程序及状态路径，不携带用户 Key 或上游 Token。各安装状态路径派生独立任务名称；更新器用文件锁防止同一目标任务并发执行。

## 3. 已完成的旧安装：添加维护或升级旧任务

如果已有一键安装记录且状态为 `complete`，使用完整 4.5 安装包中的 `updates.py init` 即可添加定期维护，或让旧任务使用本版程序，无需重建部署或重新录入用户 Key。此命令会把完整 4.5 程序保存到持久目录，再注册计划任务；发布者信任仍需另外配置。

**旧 4.4 任务必须先登记新版维护程序，才会定期调用新增的签名更新钩子。** 只打开新版 `red-magic` 或配置发布者公钥不会改写旧任务使用的 `updates.py`。优先在新版 `red-magic releases`（服务端运行 `sudo red-magic releases`）中选择 **5“让定期任务使用本版程序（旧版升级）”**，预览确认后执行初始化。浏览器显示迁移状态，这一步目前从终端完成；下面提供等价高级命令。

以下假设已进入解包后的 4.5 源码目录，服务端数据使用默认 `/opt/claude-gateway`：

```bash
sudo python3 updates.py \
  --state-dir /opt/claude-gateway.installer/updates \
  init --installer-state /opt/claude-gateway.installer
```

已有本机客户端 `alice`，由其普通用户运行：

```bash
python3 updates.py \
  --state-dir "$HOME/.config/claude-gateway-native-installer/alice/updates" \
  init --installer-state "$HOME/.config/claude-gateway-native-installer/alice"
```

这些命令省略 `--mode`、`--hour`、`--minute`，因此已有任务的模式和时刻保持不变，原 `off` 任务不会被顺便启用。尚无策略的新任务才采用默认 `auto`、03:30；需要另行改变设置时使用下文的明确模式调整命令。

已有 Red Magic 独立工作台客户端的默认安装记录目录是 `~/.config/claude-gateway-installer/alice`，对应更新状态为其下的 `updates`。自定义过 `--root` 或安装 `--state-dir` 时，使用实际安装记录路径。

`init` 只接受完整的一键安装记录。仅由旧版显式 `gateway.py` 或插件命令部署、没有该记录的环境，不能直接用此命令猜测目标身份。请先按对应安装或迁移流程形成受支持的一键记录。

初始化成功不代表已经执行首次更新。可继续运行一次 `run`，或等待计划任务；结果用 `status` 查看。

工具包状态另外显示 `scheduler_version` 和 `scheduler_upgrade_required`，依据同一身份的维护策略版本判断签名钩子是否已经登记。低于 4.5.0 或未登记时，需要先完成本节；已配置发布者但仍使用旧维护程序，会显示 `action_required`。登记支持版本后也仍需核验 `schedule.scheduler_active`，不能从版本字段推断定期任务已成功运行。

## 4. 日常命令

安装摘要提供两个关键路径：

- `toolkit_directory`：持久程序目录。默认服务端在 `/opt/claude-gateway-kit/releases/4.10.0-摘要/`，客户端在 `~/.local/share/claude-gateway-kit/releases/4.10.0-摘要/`。
- `updates.state_dir`：此安装的更新状态目录，通常为一键安装记录下的 `updates`。

下面两行请替换为安装摘要中的实际值；变量只用于方便手动输入，不会写入任务：

```bash
RED_MAGIC_TOOLKIT='/opt/claude-gateway-kit/releases/4.10.0-实际摘要'
CGK_UPDATES='/opt/claude-gateway.installer/updates'
```

服务端命令：

```bash
# 查看真实任务状态、缓存版本和最近一次执行结果
sudo python3 "$RED_MAGIC_TOOLKIT/updates.py" --state-dir "$CGK_UPDATES" status

# 查看全部来源、适配器基线及运行组件的更新边界
sudo python3 "$RED_MAGIC_TOOLKIT/updates.py" --state-dir "$CGK_UPDATES" sources

# 本次只检查版本
sudo python3 "$RED_MAGIC_TOOLKIT/updates.py" --state-dir "$CGK_UPDATES" check

# 本次同步已选择仓库源码，不切换运行组件
sudo python3 "$RED_MAGIC_TOOLKIT/updates.py" --state-dir "$CGK_UPDATES" sync

# 按当前保存模式运行一次；off 模式会直接跳过
sudo python3 "$RED_MAGIC_TOOLKIT/updates.py" --state-dir "$CGK_UPDATES" run

# 本次明确同步源码并尝试应用受管理组件更新
sudo python3 "$RED_MAGIC_TOOLKIT/updates.py" --state-dir "$CGK_UPDATES" apply
```

客户端使用其实际路径并去掉 `sudo`，由安装客户端的同一用户运行。

`check`、`sync`、`apply` 是明确的一次性操作，不受 `off` 的定时开关阻止；其中 `apply` 会执行运行组件升级。这个总更新命令也不会绕过工具包的独立授权：经维护钩子切换工具包仍要求总策略和工具包策略同时为 `auto`。计划任务只调用 `run`，始终服从保存的 `auto`、`check`、`off` 模式。需要人工应用某个已验证工具包候选时，使用 `red-magic releases` 或浏览器中的预览确认流程。

### 调整或停用

```bash
# 每天本地 04:15，使用自动模式
sudo python3 "$RED_MAGIC_TOOLKIT/updates.py" --state-dir "$CGK_UPDATES" \
  enable --mode auto --hour 4 --minute 15

# 保留已有时刻，只定期检查
sudo python3 "$RED_MAGIC_TOOLKIT/updates.py" --state-dir "$CGK_UPDATES" \
  enable --mode check

# 停用此安装的定期任务，保留软件和状态
sudo python3 "$RED_MAGIC_TOOLKIT/updates.py" --state-dir "$CGK_UPDATES" disable
```

`enable` 省略 `--mode` 时使用 `auto`。小时和分钟省略时分别保留已有值。使用 `enable` 可在修复用户总线或 GUI 会话后重新尝试登记任务。

停用操作会先保存 `off` 策略，再停止并核验计划任务。如果系统管理器不可用，仍返回 `action_required`，不会声称任务已经停用；此后按保存策略启动的新 `run` 会跳过更新。Linux 停 timer 不强制杀掉已经运行的更新服务；macOS 卸载代理可能中断当前更新，状态会报告这一点。

## 5. 如何判读状态

`status` 不发起远端更新，也不以安装记录代替系统任务状态。它读取并核对调度器、源码缓存和最近一次执行报告。

| 字段或状态 | 表示什么 |
| --- | --- |
| 顶层 `status: configured` | 更新策略已登记；不能单凭这一项认定任务或升级成功 |
| `schedule.status: enabled` 且 `schedule.scheduler_active: true` | 系统管理器确认该计划已启用并处于活动状态 |
| `schedule.status: action_required` | 当前无法证明计划正常工作；查看 `reason` 及 `manual_command` |
| `sources.status: not_synced` 或 `last_run: null` | 尚未同步源码，或尚无执行记录；刚安装任务时正常 |
| 源码条目 `updated` / `unchanged` / `cached` | 对应源码归档已缓存或未变化；该条目 `runtime_applied: false` |
| 运行组件 `updated` | 该组件适配器完成其明确范围的更新；仍需按组件理解生效位置 |
| `available` | 检查到候选，尚未切换运行版本 |
| `deferred` / `busy` | 有活动连接、目标不就绪或前次失败版本被暂缓等；本次未完成该项升级 |
| `manual_runtime_upgrade` | Cage 应用或工作台需要受支持的手工升级流程 |
| `external_managed` | 当前 CLI 由用户或其他工具管理，本更新器没有接管它 |
| `toolkit_release.status: not_configured` | 工具包发布者或在线来源未配置；单独可见，不阻塞原组件维护 |
| 工具包状态 `scheduler_upgrade_required: true` | 原维护策略尚未登记支持签名更新的程序版本；按第 3 节让旧任务使用本版更新器，保留原模式及时刻 |
| 工具包 `deferred`、原因 `rollout_deferred` | 此安装尚未进入签名清单允许的批次；后续仍按稳定安装身份判断 |
| 工具包 `deferred`、原因 `release_blocked` | 该工件曾失败或被回退，扩大批次不会解除暂停 |
| 工具包 `action_required`、原因 `interrupted_update` 或 `rollback_failed` | 程序指针事务未完整结束，需先在工具包向导处理恢复中断 |
| `rolled_back` | 候选升级失败且进行了恢复；不算本次升级成功 |
| `partial` / `failed` / `error` | 至少有对应范围内的步骤未成功；查看各组件安全原因代码 |
| `last_run.status: running` | 此次任务尚未写入完成结果，也可能曾被中断；不能据此认定更新成功 |

`last_run.status: completed` 表示本次选定步骤结束，不保证所有软件都有新版本，也不消除 Cage 手工维护项。检查 `action`、`source_only`、`check_only` 以及各 `components` 后再判断实际效果。

所有默认验证都是非推理检查，报告的 `inference_tested` 为 `false`。定时任务不会自动发起收费模型推理；模型实际可用性和开发任务验收仍按主手册执行。

命令退出码通常为：`0` 表示操作已按所示状态结束，`10` 表示需要用户处理调度条件，`1` 表示失败或部分失败，`130` 表示用户中断。`deferred`、手工升级提示和只读 `status` 可返回 `0`，因此监控还应读取 JSON 状态。

## 6. 升级失败与运行影响

### 网关镜像

镜像升级会核查当前严格多用户授权策略、运行服务集合和入口活动连接。下载候选镜像前后都检查活动连接；保留连接也可能导致本次延后。通过后才进入有检查点的维护重启，因此应把调度时间设在可以接受短暂中断的时段。

后台尚未向任何入口开放候选版本时，失败恢复可使用停机时创建的完整检查点。一旦入口已经开放，恢复保留当前用量和账本，仅尝试回退镜像，避免用旧账本覆盖维护期间新记录的用量。如果旧镜像无法读取新数据，程序会关闭入口并报告需要进一步恢复。失败过的同一镜像摘要会暂缓自动重试。

这套流程提供检查与恢复控制，不提供零中断或任意数据库迁移都能自动逆转的保证。已有正常备份仍应按主手册维护。

### 本机 CLI

只升级由此工具包安装并登记为受管理的 CLI。Claude 进程自身的后台更新仍禁用，独立更新器检查官方 `stable`，沿用平台发行物的签名、摘要和能力校验。候选通过后，在 profile 代际一致时切换启动路径，保留当前 Key、模型和默认 profile；用户同时修改配置时会保留其修改并延后重试。已有会话不重启。失败过的同一 CLI 版本会暂缓自动重试，后续新版本可继续检查。

安装重跑优先采用已验证的更新收据，不会将受管理 CLI 降回首次安装版本；同次初始下载中断后仍沿用其固定版本。外部 CLI 继续按用户原有方式管理。发行签名在 Linux 与 macOS 上的验证范围详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

### AgentRoute 和 Cage

AgentRoute 更新的是已验证的独立规则导出，结果中的 `client_applied`、`cage_applied` 仍为 `false`。默认仍校验发布新鲜度，同一 SHA 已过期也会报告 `route_publication_stale`。如果要让运行中的代理使用新规则，应继续按 [INTEGRATIONS_zh.md](INTEGRATIONS_zh.md) 的明确流程检查和应用。Cage 源码同步不会升级已经安装的 Cage 应用或客机；应用、虚拟机生命周期按平台支持的升级流程处理。

### 工具包管理程序

工具包只接受管理员固定指纹签署的有界发布清单与源码包。版本或发布序号倒退、同一序号内容变化、过期清单、错误签名、额外文件、链接或路径穿越都会停止检查。候选源码完全验证后，应用阶段才执行其版本入口及对应安装的非推理健康检查。程序保留前一套源码和事务记录，再切换 `red-magic`、定期任务及安装记录中的程序位置。

切换失败时尝试恢复各自原有程序指针；恢复不完整会保留事务，要求执行“回退管理程序或恢复中断”。回退预览绑定当前状态，后来发生的身份、模式、维护时刻或其他配置修改不会被旧确认覆盖。工具包回退不回滚用户 Key、额度、用量、项目或网关数据；相应业务恢复使用 [RECOVERY_zh.md](RECOVERY_zh.md) 的独立流程。

应用、回退或部分切换后，旧浏览器管理进程需要关闭并重新运行 `sudo red-magic web`，再用新登录码进入；页面在需要重启时阻止继续修改。终端操作台也需重新打开以载入新版。正在运行的 Claude 会话不由这个程序切换流程重启。

### 调度配置被改动

安装器只覆盖自身收据中完整匹配的任务文件。同名但来源不明、被手动修改或附加了 systemd drop-in 的任务会拒绝接管。修复时先确认现有文件与任务归属，再重新运行 `enable`；不要把错误中的未知文件当作可随意删除的临时文件。

## 7. 记录、恢复和磁盘空间

更新状态目录保存：

- `policy.json`：角色、固定目标、模式、时刻及持久程序位置。
- `scheduler/`：任务归属和调度状态。Linux 运行输出由 journald 管理；macOS 使用其中的私有日志文件。
- `sources/`：已选择仓库的固定提交归档、元数据、校验记录及前一代缓存。
- `runtime/`：镜像更新事务、受管理 CLI 版本及 AgentRoute 的已验证导出。
- `last-run.json` 与 `history/`：最近一次执行状态和最多 30 份完成报告。
- `toolkit-registration.json`：已明确配置签名更新时，绑定原安装记录、角色、身份和目标；不能用它把更新改绑到另一用户。

签名发布的私有公钥、策略、最高已见版本／序号、稳定批次身份、候选与程序切换事务保存在安装记录下的 `toolkit-updates/`，与 `updates/` 同级。4.5 完整业务备份排除这组发布信任记录及 `updates/toolkit-registration.json`；恢复旧业务快照时保留它们的当前值，同时保留当前工具包位置并暂停总维护，避免备份恢复降低防降级状态。服务数据与受控安装记录的备份步骤见 [RECOVERY_zh.md](RECOVERY_zh.md)。

源码缓存按每个仓库保留当前与前一代已验证版本。运行组件的旧版本、检查点、AgentRoute 导出和 macOS 日志没有统一的自动保留上限，应纳入磁盘监控；不要在更新运行时手工清理其事务或当前版本。

### 更新前的磁盘预算

| 运行组件 | 升级前检查 |
| --- | --- |
| AgentRoute 导出 | 所在文件系统至少有 256 MiB 可用空间 |
| 受管理本机 CLI | 按单个二进制的 1 GiB 上限，再加 256 MiB 余量 |
| 网关镜像 | 拉取前每个有新摘要的镜像预算 2 GiB；另按受管理快照的未压缩体积分别估算快照和恢复临时空间，各加 256 MiB |
| 工具包源码 | 发布工件最多 16 MiB、解压内容最多 64 MiB；发布到持久目录前需有源码内容两倍加 64 MiB 的可用空间 |

镜像更新分别检查 Docker 数据目录、快照目录和网关目录所在文件系统；同一文件系统的预算累计。拉取后再次核查快照、恢复预算及 Docker 侧 512 MiB 余量，通过后才进入停机步骤。空间不足返回 `deferred`、原因 `insufficient_disk`；无法确定可用空间返回 `deferred`、原因 `disk_space_unknown`。这些情况不会先停止入口。

上述数值是提前检查使用的预算，不是磁盘配额或文件系统空间预留；其他程序仍可能并发消耗磁盘。检查不会自动删除历史二进制、规则导出或检查点来腾空间。

任务中断时 `last-run.json` 保留 `running`，不会继续把旧的成功结果当作本次成功。下一次实际运行重新核对持久事务；状态为失败、延后或回退时，以对应组件的具体结果为准。网络暂时不可用或 GitHub 限流时保留旧缓存和运行版本，不执行无法验证的下载。

## 8. 调度机制参考

本工具包的任务生成和核验对应下列官方说明：

- [systemd.timer](https://www.freedesktop.org/software/systemd/man/latest/systemd.timer.html)：日历时间、随机延迟、持久补跑和同一服务运行中的触发行为。
- [systemctl](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html)：`enable --now`、`disable --now`、`is-enabled`、`is-active` 和用户管理器。
- [Apple：Creating Launch Daemons and Agents](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html)：用户代理、日历任务及登录会话生命周期。

本地验证使用真实配置文件、模拟系统管理器和故障注入，并用真实 `systemd-analyze verify` 检查生成的 Linux unit 语法。交付测试没有在用户机器上实际启用任务、替换网关镜像或升级 Cage；目标机器的首次实际运行仍需通过 `status` 核验。

## 4.21：Claude 规则版本与旧导出兼容

本地 Claude 预设与 AgentRoute 上游提交分别记录版本。导出身份加入预设 SHA256、渲染器版本和共享规则选择，同一上游提交也可能出现新的本地导出。旧 schema1 活动记录继续按原渲染方式校验；新版程序不会用新增42条后的内容去错误判定旧导出损坏。

只检查模式会报告本地分流可更新但不切换活动记录；自动或显式立即更新在生成并核对新目录后原子切换。旧目录和上一代预设身份保留。候选失败或活动指针写入失败保留旧配置；规则文件被修改后即使重算本地自带摘要也不能冒充原预设。程序原有 auto/check/off 选择不变。

这些动作更新的是 Red Magic 独立配置导出；不自动接管系统代理、Cage 或远端模型进程。实际加载仍需部署侧验证。新桌面资源超出4.20旧版签名更新器白名单时，使用新版 Red-Magic-Setup.run 重新打开管理入口，不放宽旧校验器。

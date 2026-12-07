# Red Magic：工作台、网络规则与本机开发集成

本手册负责网关、已有网关接入与可选集成。只是自己登录使用 Claude，请选择 `--personal`，按 [PERSONAL_zh.md](PERSONAL_zh.md) 操作；个人入口无需这些网关组件、规则或虚拟机。

网关及接入角色的新安装使用 [ONECLICK_zh.md](ONECLICK_zh.md)中的单文件向导；原 `python3 plugins.py` 独立命令继续用于已有环境和日常维护。两条入口共用账户绑定与规则适配器，保留网关的额度、并发和统计。仅解压新版不会改变已上线部署；一键流程会按所选角色明确执行安装和配置。

网关与已有网关接入角色的一键安装默认登记 `auto` 任务，每天目标机器本地 03:30，Linux 随机延迟最多 30 分钟、macOS 固定偏移 0–30 分钟。新任务默认把七个来源仓库的完整提交归档保存为缓存：Magpie、Claude-Cage、AgentRoute、cc-gateway、suyuan-skill、claude-plugins-official、cc-desk-tunnel。已有明确保存的四源、五源或六源选择继续保留；运行中的镜像、受管理本机 CLI 和独立 AgentRoute 导出另经适配器检查后升级。随后检查工具包签名发布；其发布源和信任根默认未配置，只有管理员核验并启用独立策略后才能应用。Cage 应用／VM 仍手工升级，外部 CLI 和系统平台包不接管。旧完整安装通过 `updates.py init` 添加任务；具体命令、调度状态和 `auto/check/off` 模式见 [UPDATES_zh.md](UPDATES_zh.md)。

4.4 引入的中文菜单继续支持导入连接文件、选择已有安装、检查当前能力和维护更新；本机客户端另可选择项目文件夹后启动 Red Magic 开发会话。4.5 增加服务端浏览器管理、包含受控安装记录的完整备份恢复，以及工具包签名发布向导。简单操作见 [SIMPLE_zh.md](SIMPLE_zh.md)、[WEB_zh.md](WEB_zh.md)、[RECOVERY_zh.md](RECOVERY_zh.md) 和 [RELEASES_zh.md](RELEASES_zh.md)。界面沿用原适配器，不自动应用网络规则，也不把 Red Magic 独立工作台检查当作真实网关推理；本手册保留独立高级命令。

**4.9 消息接入：** 主菜单 s → 6 配置官方 Telegram／Discord Channels，使用独立个人状态、本人允许名单和 Bun。详细流程见 [CHANNELS_zh.md](CHANNELS_zh.md)。

需要客户消息记录或受管桌面时，普通用户在主菜单选择 **a → 4“客户消息记录与告警中心”** 或 **a → 5“接入受管桌面工作区”**，分别见 [AUDIT_zh.md](AUDIT_zh.md) 和 [DESK_zh.md](DESK_zh.md)。这两种可选角色有自己的安装和维护记录，不会把个人 CLI、SSH 或 Channels 的输入自动纳入同一账本。

## 1. 各模块分别负责什么

普通界面统一显示 Red Magic 多人网关、Red Magic 本机开发环境和 Red Magic 独立工作台。以下表格保留底层第三方项目及 CLI 名称，便于核对来源、许可证和高级维护命令。

| 模块 | 本版落地内容 | 关键边界 |
| --- | --- | --- |
| 一键 `personal` | 本人官方登录、独立状态与个人启动器 | 不走以下网关和规则流程，不登记网关周期维护 |
| 使用前清理 `pre_use_cleanup` | Mac 普通用户的个人及客户端／本地虚拟机流程首次使用前检查宿主旧缓存，备份核验后移入废纸篓；可独立审计、查看记录 | 随包原技能固定提交，保留一次本人 `CONFIRM`；不注销登录、轮换身份、改时区或运行模型测量，见 [CLEANUP_zh.md](CLEANUP_zh.md) |
| Cloudflare／Nginx／Magpie | 共用域名、身份鉴权、固定授权账户、限额、统计 | 用户身份仍由网关 Key 决定 |
| 一键 `client` | 缺失时下载固定 Cage v0.1.7；准备独立 profile、Ubuntu 工作台和节点；安装网关启动器 | Linux amd64 / macOS 14+ arm64；需用户提供网关连接及节点，不导入个人订阅登录态 |
| 一键 `local-server` | 复用 Cage 应用，新建专用 Linux profile，在客机部署网关和定时维护，导出首用户连接文件 | 初次不需已有网关；仍需域名、Cloudflare 授权、Console API Key 和节点；不复用日常开发 profile，见 [LOCAL_GATEWAY_zh.md](LOCAL_GATEWAY_zh.md) |
| 一键 `native-client` / `plugins.py cc-gateway` | 本机官方 Claude Code、独立 ccg 启动器、私有多 profile、实际鉴权、原子配置及回退 | 继续使用网关用户 Key；不部署原版单 OAuth 代理；不伪造系统或工作目录 |
| `plugins.py cage` | 绑定已有独立 profile；检查就绪状态；向 Linux 客机安装网关启动器；更新和回退配置 | 该独立命令本身不下载 Cage、不创建 VM |
| `cc_privacy` | 两种启动器共享 minimal / strict / off 官方环境设置 | strict 影响自动更新和部分后台功能；仅为进程配置，不是整机网络隔离 |
| AgentRoute | 同步、完整性校验、回退、独立 Mihomo 导出与内置 Claude 规则 | 不自动修改客户端、宿主 DNS、TUN、防火墙或浏览器，也不写入 Cage 受控规则 |
| `updates.py` | 已选择仓库源码缓存（新任务默认七个）、按角色检查及升级受管理组件、核验计划任务，再调用已配置的工具包签名更新 | 上游源码缓存不会执行或合并进适配器；工具包有独立发布信任和批次条件；已启用任务不等于已完成升级 |

4.8 随包保留 `suyuan2022/suyuan-skill` 的 `claude-cleanup` 原始技能、脚本、参考文件、测试与 MIT 许可，审核固定提交为 `5a6848ffd3c2b4f6705aa18547117ed1b1bf05cb`。Red Magic 用独立适配器调用其中的扫描、备份和白名单移动功能；原脚本保持原文，默认不进入它的可选身份重置、桌面数据重置、时区或上下文模型测量路径。来源、摘要和版权见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。周期源码缓存只保留新来源，不替换随包执行版本。

示例对应关系：

| 用户 | 客户端环境 | 调用凭证 | 服务端允许的上游 |
| --- | --- | --- | --- |
| Alice | Alice 自己的 Cage profile／客机 | Alice 的网关 Key | 创建 Alice 时固定授权的账户 |
| Bob | Bob 自己的 Cage profile／客机 | Bob 的网关 Key | 创建 Bob 时固定授权的账户 |

两人仍访问同一个 `https://api.example.com`。Cage profile 名称、代理组名称或客户端传入的账户参数都不会成为服务端选择上游身份的依据。插件也不会给已有 Key 增加模型、额度或管理权限。

Red Magic 本机开发环境 的安装、真实管理命令、隐私设置与从 4.0 更新说明见 [CC_GATEWAY_zh.md](CC_GATEWAY_zh.md)。运行 `python3 plugins.py cc-gateway --help` 可查看独立模块入口；一键安装无需先手工安装这个模块。

### 两个项目的兼容性边界

经固定提交源码核对，Cage 的代理导入只提取节点；其受控生成器自行生成 `MATCH,CAGE`，不会保留导入文件里的 `rules`、`rule-providers`、DNS 或监听端口。直接编辑 Cage 生成的 YAML 还可能被下一次 apply 覆盖。

因此，`network export` 生成的规则用于**独立管理的 Mihomo 客户端**。本版没有把 AgentRoute 规则嵌进 Cage 内核，也不声称把导出文件导入 Cage 后会生效。如果以后要做 Cage 内部规则支持，需要维护其受控生成器、资源验证和打包流程的源码扩展。

AgentRoute 普通模式有国内／私网直连规则。默认 `strict` 导出包含常见 WebRTC/STUN 条件阻断、本版 Claude 专用代理规则、拒绝列表和代理兜底；`standard` 另外包含上游完整五类业务分流。这里的 strict 是**导出片段的路由结构**，不是对整台设备网络隔离的证明。

## 2. 准备工作与升级

### 2.1 全新工作台的一键入口

只需要本机官方 Claude Code 时，使用 `bash Red-Magic-Setup.run --native-client --connection "$HOME/private/alice.connection.json"`；下面的 Cage 流程适用于需要独立工作台的场景。

服务端成功生成用户私有连接文件后，在受支持的客户端上以普通用户运行：

```bash
bash Red-Magic-Setup.run --client \
  --connection "$HOME/private/alice.connection.json" \
  --proxy-file "$HOME/private/proxy-nodes.yaml"
```

连接文件与节点 YAML 均需由当前用户持有且为 `0600`。新 profile 使用私有保存的随机 Cage 保险箱密码和稳定 `cgk_…` 本地账户名；它们不是 Anthropic 登录凭证。多节点需明确选择，自动化可传 `--node-name`。新建 Linux 客机遵循 Cage 自身的 Claude 免逐项确认权限，向导创建前打印此行为；既有 profile 和组织 managed settings 不改写。

`--cage-config` 可指定已有 profile；已有应用先检查实际 Agent 能力，不自动替换。已停止的工作台或暂停的网络，只有显式加 `--resume-workspace` 才允许恢复。未知创建结果先查询原任务或身份，不能确认便停止，不重复开户、导入来源或重建客机。默认新建 Ubuntu 22.04，已有 Debian 13/Ubuntu 22.04 须通过就绪检查；不提供 Windows 一键安装或通用 Cage 云镜像。

一键客户端必须能访问 HTTPS 网关。服务端 private 模式生成的回环 HTTP 连接文件只供本机/SSH 诊断，不能直接交给 Cage。权限、持久源码、状态和完整命令见 [ONECLICK_zh.md](ONECLICK_zh.md)。

### 2.2 已就绪环境的独立插件命令

先按 [MULTIUSER_zh.md](MULTIUSER_zh.md) 完成网关部署、授权账户录入和用户创建，保存各人的 Key。已有 2.0 部署使用同一个数据根，保持原管理方式即可；这次客户端插件更新不需要重建用户或迁移用量。

在需要管理客户端／工作台的机器解压完整项目目录。下面假设终端位于 `Red-Magic.zip` 所在目录，使用一个尚不存在的解压目录：

```bash
unzip Red-Magic.zip -d "$HOME/Red-Magic-Source"
cd "$HOME/Red-Magic-Source/red-magic"
python3 plugins.py list
python3 plugins.py sources
```

`sources` 显示审查提交、默认规则提交和摘要。Python 版本要求 3.10+，无需额外 pip 包。权限检查按 POSIX 文件权限设计；本次执行环境为 Linux，macOS 安装分支有离线检查但未完成真实机器安装验收，不将 Windows NTFS ACL 或原生 Windows/macOS 客机列入本适配器验证范围。

**插件命令以持有客户端环境的普通用户运行。** 不要把服务端 `sudo install.sh` 的操作习惯直接搬到本地插件命令。对于远程 Cage，登录保存该 profile 和运行后端 CLI 的服务器，以该环境所属的 SSH 用户执行；桌面上选中远程主机不等于本地 CLI 自动作用于那个服务器。

## 3. Red Magic 独立工作台：接入已就绪环境

### 3.1 环境前提

Cage、其中的 Linux 客机和官方 Claude Code 应先通过 Cage 自身的受支持流程安装并准备好。本版检查 Agent 协议 1，以及 `status`、`proxy.status` 能力；缺少 Agent 命令的旧公开构建会明确失败。当前适配器接受上游 `debian-13` 与 `ubuntu-22.04` 两种 Linux 客机标识，不能据此推断任意 Linux 发行版或原生 Windows/macOS 客机均可使用。

每位用户使用独立的 profile 目录。不能在同一个目录下改成 `alice.json` 和 `bob.json`，也不能仅在同一 Cage 配置里建立两个项目就当作租户隔离。Cage 同一 profile 中的项目共享客机系统、账户与文件系统。

对于互不信任的多人，使用独立操作系统用户及各自的 VM／rootless 运行环境，并按需单独授权项目目录。注册表用于防止意外复用，不替代操作系统访问控制，也不会远程核验本地 `NAME` 与网关用户名称的归属。

示例假设：

- 当前操作系统用户是 Alice。
- 已有 profile 为 `$HOME/.claude-cage/config.json`，配置目录为 0700，配置文件为 0600，由当前用户持有。
- Linux 后台 CLI 为 `/usr/bin/claude-cage`。macOS 的官方后台路径通常为 `/Applications/Cage.app/Contents/Resources/cage`，仍需具备本适配器所要求的 Linux 客机能力。
- 客机内真实 Claude CLI 位于 `$HOME/.local/bin/claude`。插件会检查它存在且可执行，拒绝退回 Cage 的订阅账户 shim。

### 3.2 绑定与检查

```bash
python3 plugins.py cage bind alice \
  --config "$HOME/.claude-cage/config.json" \
  --cage-bin /usr/bin/claude-cage

python3 plugins.py cage status alice
```

默认本机状态目录为 `~/.config/claude-gateway-integrations`。自定义目录时，全局参数放在 Cage 子命令之前，并在以后操作中沿用：

```bash
python3 plugins.py cage --state-dir "$HOME/.config/my-gateway" status alice
```

绑定保存 profile 的绝对路径、解析后的 CLI 路径及随机绑定 ID，不保存 Key。同名且相同路径可重复绑定；同名指向其他 profile 会被拒绝；不同名字共享或嵌套 profile 目录也会被拒绝。

`status` 只输出必要的能力／就绪摘要，不启动环境，不输出上游账户状态或 Key。`usable: true` 要求 Linux 客机、环境就绪、VM／容器运行、Cage 网络已放行，且没有正在执行的维护任务、客机识别／环境更新错误或网络错误。它**不验证**网关域名可达、Key 有效或模型获授权。

### 3.3 安装网关启动器

先用原客户端工具查询该用户可用的真实模型 ID；这一步在执行命令的机器上检查网关，不等于客机已经测通：

```bash
python3 clients/configure_client.py probe --url https://api.example.com
```

再安装到已绑定的工作台。示例模型必须换成上一步返回的完整 ID：

```bash
python3 plugins.py cage install alice \
  --url https://api.example.com \
  --model 'anthropic/ACTUAL_MODEL_ID'
```

省略 Key 参数时使用隐藏输入；自动化可读取私有文件：

```bash
python3 plugins.py cage install alice \
  --url https://api.example.com \
  --model 'anthropic/ACTUAL_MODEL_ID' \
  --key-file "$HOME/private/alice.key"
```

Key 文件必须由当前用户持有且权限为 0600。另支持 `--key-stdin` 或 `--key-file -`，从私有管道输入；不要把明文 Key 写进 shell 历史或命令参数。

安装器先确认环境就绪，再通过 Cage `run` 的标准输入传递私有 JSON。就绪探测与后续执行不是原子操作，上游 `run` 自身包含 Prepare／Start 逻辑；操作期间不要同时迁移或停启该 profile。适配器不调用初始化或 setup 命令。Key 不出现在子进程命令参数、本机注册表和正常状态输出中。客机写入：

| 客机路径 | 用途 |
| --- | --- |
| `~/.local/bin/claude-gateway` | 独立启动器；直接调用真实官方 Claude CLI |
| `~/.config/claude-gateway-cage/owner.json` | 本机绑定 ID 与客机的对应关系 |
| `~/.config/claude-gateway-cage/generations/` | 含 Key 的私有分代配置，文件 0600 |
| `~/.config/claude-gateway-cage/active.json` | 原子切换的当前／上一代指针 |
| `~/.config/claude-gateway-cage/claude/` | 独立 Claude 配置、会话及本地状态 |

这些目录中存在凭证，应按私有数据备份，不提交到 Git。当前安装器保留历史 generations，可能包含多代旧 Key；回退仅切换上一代指针，不会自动删除旧凭证。启动器清除继承的冲突认证／provider 环境变量，固定独立设置文件与配置目录，限制从启动参数重新指定 endpoint、Key、模型或设置来源。切换模型或地址使用同一个 `install` 命令重新配置。

为了避免项目配置重新注入接入参数，启动器限定 `--setting-sources user`，因此项目 `.claude/settings.json` 和 `.claude/settings.local.json` 中的设置不会自动加载；这也影响项目级 hooks、权限及其他设置。需要这些功能时应在专用配置中逐项审查后配置。系统 managed settings 仍由 Claude Code 执行；插件不修改组织策略。`CLAUDE.md` 等项目内容不属于这些 settings 文件，仍可能被官方 CLI 读取。

Cage 自带账户终端有订阅调度 shim，会清理第三方网关认证变量，所以请使用 `claude-gateway`，而不是把网关 Key 填到 Cage 订阅账户列表中。

### 3.4 验收与实际开发

不调用模型的检查：

```bash
python3 plugins.py cage run alice -- --version
```

Cage 的 `run` 通过无远端 TTY 的通道执行，且默认目录不一定是项目目录。本版不把它当作交互终端。实际开发请打开该用户的 Cage 项目终端，切换到已授权的项目目录后执行：

```bash
claude-gateway
```

有意进行一次真实模型调用时，可用：

```bash
python3 plugins.py cage run alice -- -p '只回复 OK'
```

这会消耗所绑定上游的用量。应同时在服务端核对：

```bash
sudo bash install.sh user-audit alice
sudo bash install.sh user-usage alice --period today --format json
```

核对授权账户、模型、额度及本次记录归属。Alice 与 Bob 各自验证，不能只测其中一个用户就推断租户隔离正确。

### 3.5 Key 轮换与回退

服务端 `rotate-user-key alice` 后，把新 Key 安全交给 Alice，再执行相同的 `cage install alice ...`。旧 Key 会由网关拒绝；插件不会自动切换其他账户。

回退本次客机配置：

```bash
python3 plugins.py cage rollback alice
```

回退只切换客机中保留的上一代设置，不撤销服务端 Key 轮换，不改额度、不恢复账户权限。若上一代含已撤销的 Key，调用会失败，必须重新安装当前有效 Key。运行中的旧 Claude 进程已读取自己的环境，更新配置后需重新启动该会话才能使用新 Key。

本机注册表 `cage-bindings.json` 与 Cage 完整 profile 应一起保留。客机安装记录了随机绑定 ID；丢失注册表后重新 `bind` 会生成新 ID，不能把它当作接管原客机的恢复方法。本版没有自动解除绑定或跨用户接管命令。

### 3.6 云端 Cage 的部署边界

本节的独立插件只接入已就绪环境。4.0 一键客户端新增本地官方应用与 Linux 客机准备，不自动在 VPS 部署 Cage 云端后端。审查版本的云目录提供构建材料与桌面 SSH 部署流程，不能直接当作可加入本项目 Compose 的通用云端镜像。

上游已验证的云端基线为 Linux x86_64、rootless Docker、cgroup v2、systemd 用户服务、subordinate UID/GID，以及 `/dev/fuse`、`/dev/net/tun` 等前提。资源硬上限、项目挂载和用户服务持久化应依照[固定提交的云部署文档](https://github.com/Lee-xeo/Claude-Cage/blob/df4984ce03923bb36adce31faeb38ec80f0003f1/deploy/cloud/README.md)准备。

Cage 上游的环境安装脚本包含 Claude managed permission 设置。独立 `plugins.py cage` 只接入已有环境，不执行 setup 或改变策略；4.0 新工作台向导会调用 Cage 自身的环境准备流程，因此采用其默认免逐项确认权限。网关 Key 的账户限制与客机开发工具、终端和文件系统权限分别管理。

## 4. Red Magic 网络规则插件

### 4.1 同步与本地校验

```bash
python3 plugins.py network sync
python3 plugins.py network status
python3 plugins.py network verify
```

默认状态目录为 `~/.config/claude-gateway-integrations/network`，自定义方式与 Cage 类似：

```bash
python3 plugins.py network --state-dir "$HOME/.cache/my-agentroute" sync
```

上面独立 `plugins.py network sync` 命令默认固定发布提交 `8f42b5cf023c51bb04f62cea505bfb6eea9a49e1`，并额外固定其 manifest 摘要。所有资源从该 SHA 下载；忽略索引中的浮动 `release` URL。这个独立命令本身不注册任务，也不自动追踪最新分支；定期策略由 `updates.py` 单独管理。

自 4.0 引入的一键首次规则准备会通过官方 GitHub API 解析当时的 `release` 完整 SHA，再保存为该安装的 `network/release-pin.json`；初次准备中断后仍使用这一代。可在首次运行指定 `--route-release-sha`。定期更新器另外在 `updates/runtime/routes` 保存新发布的已验证数据、导出及当前／前一代指针，安装重跑优先使用该有效更新结果。导出始终标记 `client_applied: false`、`cage_applied: false`。`--skip-network` 同时跳过首次规则准备和定期规则导出，已选择仓库的源码缓存仍会同步，新任务默认七个来源。

定期规则更新不使用安装器的 `--allow-stale-rules` 放宽新鲜度，即使发布 SHA 未变化，已过期数据也会报告 `route_publication_stale`。它不会因为归档同步成功就宣称代理已应用。手工复现历史版本、换代和回退仍可使用下面的独立 `network` 命令；独立插件状态与更新器状态各自保存。

同步验证包括 manifest／index 的 schema、同代时间、路径、摘要、预期业务语义、规则条数与数据形状，并保存全部来源与许可材料。每文件上限 16 MiB，整代上限 64 MiB，禁用重定向。校验完整后才原子切换当前指针；当前缓存损坏会停止，不能假装已经修复。

首次同步会取得五类业务规则、WebRTC guard、索引与许可。默认 strict 导出只选其中两个规则资源。`status` 和 `verify` 不联网，也不改任何实际客户端配置。

### 4.2 发布新鲜度与明确更新

独立插件默认拒绝超过 48 小时的发布及异常未来时间。因此此交付包固定版本在以后运行时可能报告 `publication_stale`，需要明确选择其他版本或明确允许历史数据。定期更新器则按已选择的更新策略解析最新 `release`，同样校验新鲜度，不沿用过期数据假装更新成功。

为复现实测过的历史版本，可明确允许过期数据：

```bash
python3 plugins.py network sync --allow-stale
```

它仍校验所有摘要与语义，数据确已过期时在输出中标记 `stale: true`；只放宽发布时间，不放宽完整性检查。生产更新时先在上游核对 release 的完整 40 位提交 SHA，再运行：

```bash
python3 plugins.py network sync --release-sha ACTUAL_40_HEX_COMMIT
```

其他 SHA 会标记 `audited_release: false`，因为它不属于本包已审查的默认发布。校验哈希不等于已人工审计全部规则。上游 release 分支会重新发布，旧 SHA 未必永久可下载，因此保留本地当前和上一代缓存很重要。

### 4.3 导出默认 strict 配置片段

`PROXY` 必须换成自己独立 Mihomo 客户端中真实存在的代理策略组名称。目标目录必须是新目录：

```bash
python3 plugins.py network export \
  --mode strict \
  --proxy-group 'PROXY' \
  --output "$HOME/agentroute-export-v1"
```

导出包含 `mihomo.fragment.yaml`、被引用的 `mihomo/` 规则、原始 index／manifest、`LICENSE`、`NOTICE.md`、`sources.json`、全部 `licenses/`，以及记录实际输出文件摘要的 `export.json`。

默认规则结构为：

```yaml
rules:
  - RULE-SET,agentroute-webrtc-guard,REJECT
  - RULE-SET,agentroute-reject,REJECT
  - MATCH,PROXY
```

这是规则片段，不包含节点、订阅、凭证、DNS 或 TUN 配置。导出会明确返回 `client_applied: false`、`cage_applied: false`、`proxy_group_validated: false`。

要用于自己的客户端，先复制当前有效配置作为候选配置，合并对应 `rule-providers` 与 `rules`，保留实际节点、代理订阅、策略组、端口和所需技术规则。不要把 YAML 粗暴追加到文件末尾产生重复键。确保相对 `mihomo/` 路径按该客户端的工作／配置目录解析，必要时显式调整路径。

检查真实代理组及其整条依赖链没有 DIRECT 回退，检查位于本片段前面的规则和订阅覆写机制，再使用已安装核心的原生配置检查，例如：

```bash
mihomo -t -d /absolute/client-workdir -f /absolute/candidate.yaml
```

原生配置检查通过后再按自己的客户端方式应用，并验证实际规则命中和出口。插件不会把“导出成功”当作“客户端已应用”。

### 4.4 可选 standard 与回退

确实需要普通国内／私网直连时，显式选择：

```bash
python3 plugins.py network export \
  --mode standard \
  --proxy-group 'PROXY' \
  --output "$HOME/agentroute-standard-v1"
```

顺序为 WebRTC guard、本版 Claude 专用规则、private→DIRECT、reject→REJECT、proxy→代理组、direct→DIRECT、cn-ip→DIRECT，最后代理兜底。不要用此模式描述 Cage 的全代理边界。

已有前一代缓存时可回退：

```bash
python3 plugins.py network rollback
python3 plugins.py network status
```

回退交换当前／上一代，标记刚撤销的发布为 held，下一次请求同一发布不会自动切回。显式再次回退可交换回来。缓存回退不会自动回退实际客户端配置；必须重新导出至新目录、检查和应用。旧代过期会被标明。

### 4.5 能验证什么

`webrtc-guard` 只覆盖上游列出的常见 STUN 端口和域名条件。自定义 STUN/TURN、未被核心接管的流量、浏览器 profile 和 IPv6/UDP 仍需实际核验；这些阻断还可能影响会议、通话或 P2P。

本版没有修改浏览器扩展或托管策略，没有完成真实设备的 DNS／WebRTC 泄漏测试，也不承诺账户不会被平台限制。Cage 改变的是工作台的网络执行环境；Cloudflare Tunnel 负责入站，Magpie 到模型服务的出站仍属于网关服务器的网络配置。

## 5. 备份、故障恢复与验证范围

**4.5 完整向导**通过浏览器“备份与恢复”或 `sudo red-magic backup`，统一保存该服务器的网关运行数据和受控 `.installer` 安装记录，包括相应安装收据、服务端任务记录及私有连接文件。它按同一安装身份与路径恢复；预览确认后停止服务、暂停维护，再由管理员复核旧 Key 并明确启动验收。程序位置、发布者信任根、最高已见发布序号及工具包更新登记保留当前值，不随旧业务快照回退；下载缓存、程序源码、操作系统服务定义与 Cloudflare 远端资源另行处理。详细范围及中断恢复见 [RECOVERY_zh.md](RECOVERY_zh.md)。

原 `gateway.py`／`install.sh backup` 和 `restore` 仍只管理服务端运行数据根；这些旧命令不会因为升级工具包就自动包含同级 `.installer`。两种备份格式及恢复入口分别管理。只继续使用旧运行备份时，受控服务端安装记录仍需另行私有备份。

完整服务端向导也不覆盖客户端与开发环境。应另外保留：

1. 完整加密备份的异地副本及独立口令；当前发布者公钥、独立核验记录和维护程序按各自流程保留。
2. Red Magic 独立工作台客户端 `~/.config/claude-gateway-installer/用户名/` 中的保险箱密码、节点材料与任务收据；Cage 完整 profile／持久环境和本机 `cage-bindings.json`，按上游停止／备份流程处理。
3. Red Magic 本机开发环境 的私有 profile、独立 Claude 状态，以及 `~/.config/claude-gateway-native-installer/用户名/` 的安装记录。
4. 客户端 AgentRoute 状态与导出目录、独立 Mihomo 的实际配置、项目目录及其他开发数据。

服务端恢复仍可能恢复旧 Key、额度和撤销状态，沿用多用户手册的复核流程。插件回退与服务端账户权限是不同层面的操作。

安装或更新未返回明确成功标记时，先查现有状态，不自动重复创建环境。CLI 能力不符、profile 复用、旧绑定 ID 丢失、许可缺失或哈希失败时应保留证据并处理原因，不能删掉检查来继续。

已执行验证和可复现测试命令见 [VALIDATION.md](VALIDATION.md)。本次没有连接用户 Cage、VPS、Cloudflare 或模型账户。目标环境最后仍需验证客户端、网关和真实模型调用的整条链路。

## 6. 固定审查来源

- [Cage v0.1.7 官方发行说明与附件](https://github.com/Lee-xeo/Claude-Cage/releases/tag/v0.1.7)，固定发行源码 `9ade09f52981262916aacf404de34b018b602942`；一键下载摘要见 `provisioning/cage_setup.py`。运行时仍检查实际协议，版本号本身不替代能力探测。

- [Cage README](https://github.com/Lee-xeo/Claude-Cage/blob/df4984ce03923bb36adce31faeb38ec80f0003f1/README.md)
- [Cage Agent 协议与命令](https://github.com/Lee-xeo/Claude-Cage/blob/df4984ce03923bb36adce31faeb38ec80f0003f1/docs/guide/agent.md)
- [Cage 节点导入边界](https://github.com/Lee-xeo/Claude-Cage/blob/df4984ce03923bb36adce31faeb38ec80f0003f1/internal/managedproxy/import.go)
- [Cage 受控代理配置生成](https://github.com/Lee-xeo/Claude-Cage/blob/df4984ce03923bb36adce31faeb38ec80f0003f1/internal/managedproxy/store.go)
- [AgentRoute 客户端契约](https://github.com/ryuu-restart/agent-route/blob/08f0258ecb2035ca7e11170d1845611071b84a27/docs/CLIENTS.md)
- [AgentRoute 同步契约](https://github.com/ryuu-restart/agent-route/blob/08f0258ecb2035ca7e11170d1845611071b84a27/docs/SYNC.md)
- [AgentRoute WebRTC guard](https://github.com/ryuu-restart/agent-route/blob/08f0258ecb2035ca7e11170d1845611071b84a27/docs/WEBRTC-GUARD.md)
- [Claude Code 官方 CLI 参数](https://code.claude.com/docs/en/cli-reference)
- [Claude Code 设置来源与优先级](https://code.claude.com/docs/en/settings)

许可说明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。上游软件开放源码不等于模型调用、服务器、域名或网络服务免费。

## 4.21：内置 Claude 专用规则

新导出默认按技术 guard → Claude 42 条 → 通用规则 → 原 MATCH 排列；`--exclude-shared` 排除六个共享域名，`--without-claude` 显式保留旧版规则结构。上游 manifest 和许可保持原件，本地预设单独绑定原始摘要与渲染器版本。schema1 活动记录按 legacy renderer 重建验证；schema2 记录当前与上一代上游提交、对应本地预设身份。旧版活动导出不会被报告为已纳入本版预设；自动更新或立即更新另建目录后才切换导出记录。

新的纯离线入口 `python3 plugins.py network claude show` / `export --format mihomo` 与桌面“Claude 分流”共用同一份预设。图中 `Claude` 是出口策略名称占位符，并不创建节点；真实代理链和运行加载需在部署端核验。所有生成回执仍明确 `client_applied: false`、`cage_applied: false`。具体42条、可选共享范围、导入格式与使用方法见 [CLAUDE_ROUTING_zh.md](CLAUDE_ROUTING_zh.md)。

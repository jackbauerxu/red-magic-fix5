# Red Magic 4.10.0：单文件安装与个人优先入口

**手机消息接入（可选）：** 在主菜单选择 **s → 6**。Telegram 默认通过本人发送随机绑定码完成允许名单设置；Discord 使用本人的数字用户 ID。配置与正式开始分开，完整步骤和在线要求见 [CHANNELS_zh.md](CHANNELS_zh.md)。

**普通用户推荐第一项“在这台电脑使用”。** 首次连续完成安装、本人登录、选择项目；以后直接进入上次项目。各入口如下：

| 主菜单 | 命令入口 | 所需配置 |
| --- | --- | --- |
| **1. 在这台电脑使用** | `--personal --simple` | 本人完成官方登录；无需域名、Cloudflare、Console API Key、YAML 或虚拟机 |
| **2. 打开我的远程工作区** | `--workspace` | 自己的 Linux 开发机导出的 `.workspace.json`；见 [WORKSPACE_zh.md](WORKSPACE_zh.md) |
| **3. 导入团队连接文件** → 本机开发 | `--native-client` | 管理员给你的连接文件，或获授权的网关地址和 Key |
| **3. 导入团队连接文件** → 独立工作台 | `--client` | 连接文件与节点 YAML；使用 Cage 工作台 |
| **a → 1. 创建多人 API 网关** → 本地虚拟机 | `--local-server` | 管理员的四项材料；创建专用 Cage Linux profile |
| **a → 1. 创建多人 API 网关** → Linux 服务器 | `--server` | 自己管理的 Linux 服务器与授权接入材料 |
| **a → 3. 在这台开发机准备个人远程工作区** | `--workspace-host` | 在已有 Linux 开发机运行，本人系统账户、项目及官方登录 |
| **s → 7. 项目备份与恢复** | `--project-recovery` | 本人项目及加密口令，恢复写入新目录 |
| **s → 8. 首次使用验收** | `--acceptance` | 在真正使用的机器逐项完成实际任务、重连和恢复 |

个人入口先做适用的使用前检查，再准备官方客户端、独立配置和登录，不安装 Magpie、Cage 或 AgentRoute，不创建网关维护任务。完成后生成个人启动器，默认 `use` 在同一次操作中继续打开项目；实际提示词由本人输入，`--action install` 只准备入口。详细步骤、版本门槛和维护边界见 [PERSONAL_zh.md](PERSONAL_zh.md)。

**4.8 的使用前清理已接入个人与本机开发流程。** Mac 检查旧缓存后保留一次终端 `CONFIRM`，先备份核验，再把缓存／日志移入废纸篓；完成或明确跳过后不在日常重复执行。Linux 不适用，没有旧数据则无需清理。Mac 独立工作台及本地虚拟机安装入口也执行同一宿主检查；主菜单 **s → 5** 可手动打开；细节见 [CLEANUP_zh.md](CLEANUP_zh.md)。

管理员选择本地虚拟机时，仍使用原有 **四步简单配置**：访问地址、Cloudflare、用户 API、节点配置。隐藏粘贴、文件拖入、原地纠错与草稿恢复继续保留，见 [BEGINNER_SETUP_zh.md](BEGINNER_SETUP_zh.md)。本地网关状态使用 `--action status`，浏览器后台使用 `--action web --open-browser`，见 [LOCAL_GATEWAY_zh.md](LOCAL_GATEWAY_zh.md)。非交互自动化继续使用原有显式参数。

服务端创建共用 HTTPS 入口、录入首位用户获授权的 Anthropic API 账户、固定用户 Key 与账户的对应关系，并启用限额与统计。客户端可选择 Red Magic 本机开发环境，在当前电脑运行开发工具；或选择 Red Magic 独立工作台，准备独立 Linux 环境。两种模式使用同一种私有用户连接文件。

交付包含 `Red-Magic-Setup.run` 和完整源码包 `Red-Magic.zip`，后者解压后为 `red-magic` 目录。`.run` 自带源码并自动校验、解包，不需要用户先安装 unzip。请下载本次交付的安装文件，上传到目标机器后运行。

**简单操作先看 [SIMPLE_zh.md](SIMPLE_zh.md)。** 无参数运行 `.run`、`install.sh` 或 `bootstrap.sh` 打开个人优先菜单。发现旧网关或接入安装时，普通用户从 **a → 2** 管理，root 服务器菜单保留 **m“管理已有网关”**，不会自动跳入旧维护页；显式 `--state-dir` 仍直接打开指定记录。Mac 完整 ZIP 中的 Red Magic 启动入口（`Start.command`）在终端打开同一菜单；它不是签名 App，也不改变系统安全检查。

4.5 提供服务端浏览器管理台、包含安装记录的完整备份恢复向导，以及工具包签名发布与分批更新。用户管理继续支持新增获授权 Console API 用户、恢复新增任务、限额修改、启停、换 Key、连接文件和用量。永久撤销仍使用明确高级命令。

网关与已有网关接入角色的新任务默认启用 `auto` 更新：每天目标机器本地 03:30，新任务默认缓存 Magpie、Claude-Cage、AgentRoute、cc-gateway、suyuan-skill、claude-plugins-official 六个仓库，已有明确来源选择保留，并按角色更新通过检查的受管理组件。Linux 随机延迟最多 30 分钟，macOS 为安装身份固定偏移 0–30 分钟。使用 `--updates check` 改为只检查，`--updates off` 明确停用，`--update-hour`／`--update-minute` 调整时刻。个人入口不参加这一机制；清理来源的缓存不会执行清理或替换固定审核脚本。完整范围见 [UPDATES_zh.md](UPDATES_zh.md)。

## 1. 个人使用、接入网关和管理员入口

### 1.1 个人使用，推荐从这里开始

普通用户在自己的 Linux / macOS 电脑执行：

```bash
bash ./Red-Magic-Setup.run --personal --simple
```

已有官方 CLI 会按实际版本检查并复用；最低版本为 `2.1.268`，旧版需通过原安装渠道升级。没有 CLI 时使用既有签名校验下载流程。使用独立状态 `~/.config/red-magic/personal`，本人完成官方登录，原有登录凭据不复制到这里。安装成功生成 `Red-Magic-Personal.command`，并继续选择项目与打开官方交互，由本人提交模型任务。下次主菜单第一项直接打开上次项目；换项目和维护在 **s“设置、备份与验收”**；详见 [PERSONAL_zh.md](PERSONAL_zh.md)。

### 1.2 接入已有网关与管理员部署

管理员把 `.run` 文件放到受支持的 Linux 服务器，在 SSH 终端直接执行：

```bash
sudo bash Red-Magic-Setup.run --server
```

服务端成功后，把输出的私有连接文件安全交给对应用户。在该用户自己的电脑运行 `bash Red-Magic-Setup.run`，选择 **3“导入团队连接文件”**，再选本机开发或独立工作台，并导入连接文件。支持把文件拖入终端；程序只对用户选定且归属正确的普通文件收紧权限到 `0600`，不显示其中的 Key。以下保留两种客户端的显式参数入口。

**Red Magic 本机开发环境**：保留当前操作系统、终端和项目目录，不安装 VM；缺失官方 CLI 时自动下载并校验。

```bash
bash Red-Magic-Setup.run --native-client \
  --connection "$HOME/private/alice.connection.json"
```

**Red Magic 独立工作台**：准备独立 Linux 工作台及代理节点。

```bash
bash Red-Magic-Setup.run --client \
  --connection "$HOME/private/alice.connection.json" \
  --proxy-file "$HOME/private/proxy-nodes.yaml"
```

两种客户端均使用普通用户，不加 `sudo`。安装系统依赖或 Cage 软件包时，系统可能单独要求 sudo 密码或操作系统授权。显式参数传入的输入文件须由当前用户持有、权限 `0600`，所在私有目录建议 `0700`；连接文件含网关 Key，Cage 节点 YAML 可能含节点密码。本机模式不需要节点 YAML。

`bash Red-Magic-Setup.run --help` 只显示帮助，不解包、安装依赖或改动配置。服务端可显式写 `--server`，菜单可显式写 `--menu`；角色标志只能放在开头。后续高级参数原样交给对应程序。无交互终端时菜单会在解包或依赖安装前停止；自动化明确选择 `--personal`、`--native-client`、`--client`、`--local-server` 或 `--server`。原来只传服务端参数的调用保持兼容。

远程个人项目使用独立的 `--workspace`／`--workspace-host`，不导入 API 网关连接文件，完整准备与连接见 [WORKSPACE_zh.md](WORKSPACE_zh.md)。项目恢复及单人验收使用 `--project-recovery`／`--acceptance`；其成功范围和证据分类见 [ACCEPTANCE_zh.md](ACCEPTANCE_zh.md)。这些角色均以普通用户运行。

### 1.3 只检查或清理旧 Claude 缓存

以当前普通用户在 Mac 终端执行：

```bash
# 安全清理：显示目标，等待本人输入 CONFIRM 后才备份与移动
bash ./Red-Magic-Setup.run --cleanup

# 只读审计，不移动文件
bash ./Red-Magic-Setup.run --cleanup --action audit

# 查看已经保存的清理记录
bash ./Red-Magic-Setup.run --cleanup --action status
```

`CONFIRM` 必须由本人在真实终端输入，不提供自动确认参数。输入 `SKIP` 可保存跳过决定；在个人、本机开发、独立工作台或本地虚拟机命令中指定 `--pre-use-cleanup skip` 只跳过本次清理，不等于免确认执行，也不生成已经清理的结果。完整备份、部分完成与恢复范围见 [CLEANUP_zh.md](CLEANUP_zh.md)。

## 2. 支持的平台与准备材料

| 用途 | 本版一键安装范围 |
| --- | --- |
| Red Magic 多人网关 | Ubuntu / Debian，Linux `amd64`，具有 sudo/root 权限 |
| Red Magic 本地虚拟机网关 | Linux amd64 或 macOS 14+ Apple Silicon 宿主；专用 Linux 客机内逐项检查系统、Docker、镜像和公网入口，ARM 组合尚未实机验收 |
| Red Magic 独立工作台 | Ubuntu / Debian `amd64`，或 macOS 14+ Apple Silicon `arm64` |
| Red Magic 个人使用与本机开发环境 | 官方 CLI 支持的 Linux x64/arm64（含对应 musl 资产）、macOS 13+ x64/arm64；按实际平台、签名和版本能力检查 |
| Red Magic 远程工作区接入端 | Linux／macOS，系统 OpenSSH，可访问本人 Linux 开发机 |
| Red Magic 远程工作区主机 | 已有 Linux VPS／虚拟机，普通开发用户、SSH 服务、tmux 及受支持的官方 CLI；不自动购买或创建服务器 |
| Red Magic 项目备份与验收 | Linux／macOS 普通用户；加密恢复需要 GnuPG；验收在实际持有项目的机器执行 |
| Red Magic 使用前清理 | macOS 普通用户；实际清理要求真实终端；Linux 返回不适用 |
| 新建客机 | Cage 提供的独立 Ubuntu 22.04 Linux 工作台 |
| 已有客机 | 能力检查通过、已就绪的 Ubuntu 22.04 或 Debian 13 Linux 工作台 |
| 软件版本 | Cage 缺失时下载官方 `v0.1.7` 固定附件；既有 Cage 先检查实际 Agent 协议和能力 |

本版不提供 Windows 一键安装，不安装原生 macOS/Windows 客机，也不提供可直接加入网关 Compose 的 Cage 云端 Docker 镜像。服务器上的 Magpie 用户隔离与客户端上的 Red Magic 独立工作台是两个独立层面；安装网关不会自动在 VPS 为每位用户建立 VM。

服务端需要自己控制的服务器、Cloudflare 域名和**已获授权的 Anthropic Console API Key**。新用户的自动录入只接受 Console API 凭证，不接受 Claude Pro/Max 订阅 OAuth Token，不自动把一个个人订阅转换成多人 API 服务。软件不会代办购买、注册或授予上游服务权限。

Red Magic 独立工作台客户端还需要自己有权使用、当前可连接的代理节点 YAML。本机客户端须能通过自身正常网络访问网关和官方下载站。节点、域名、服务器及模型服务可能产生各自的费用。缺失必要凭证、网络或系统权限时，向导会明确停在相应步骤。

服务端应能访问官方系统软件源、Docker 镜像仓库、Anthropic 与 Cloudflare；客户端主机应能下载官方 Cage、客机和工具材料，并访问网关 HTTPS 地址。安装器不会替你调整云安全组、SSH 或系统防火墙。

## 3. 管理员网关：Cloudflare 选择与权限

个人官方登录及导入已有网关连接文件，不需要创建本节资源。

### 默认：API Token 自动创建

准备一个已处于 `active` 状态、由 Cloudflare 完整管理的 Zone，以及未被其他业务使用的一级子域名，例如 `api.example.com`。本版不使用 Zone 根域名；不会覆盖已有同名 DNS 记录或跨越其他 NS 委派。多级子域名还涉及证书覆盖条件，首次部署优先使用一级子域名。

为目标账户和 Zone 创建受限 API Token：

| 范围 | 权限 | 本版用途 |
| --- | --- | --- |
| Account，目标 Cloudflare 账户 | Cloudflare Tunnel：Edit | 创建本部署专属 Tunnel、设置 ingress、读回状态与取得连接器 Token |
| Zone，目标域名 Zone | DNS：Edit | 创建并核验指向该 Tunnel 的代理 CNAME |
| Zone，目标域名 Zone | Zone：Read | 发现及核验 Zone、账户和域名归属 |

Cloudflare API 文档中可能使用 `Cloudflare Tunnel Write`、`DNS Write` 等对应名称；以该 API 的实际权限要求为准。[Cloudflare 官方 API 创建流程](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/get-started/create-remote-tunnel-api/)列出了 Tunnel 与 DNS 写入权限；默认自动发现域名还会调用 [Zone 列表接口](https://developers.cloudflare.com/api/resources/zones/methods/list/)，因此本手册统一推荐以上三条权限，无需另加 Account Read。

首次向导隐藏读取 API Token，并自动创建：专属远程托管 Tunnel、`https://api.example.com` 到 `http://edge:8080` 的路由、末尾 404 规则及带安装身份标记的 DNS 记录。所有用户共用这套域名和 Tunnel，用各自网关 Key 区分身份。

传统独立服务器入口的 Cloudflare API Token 仅供本次调用，程序不另行保存；返回的 Tunnel 连接器 Token 写入私有安装状态和服务端 secrets。4.10.0 的本地虚拟机四步向导会把使用者输入的 Token 和 API Key 保存为当前用户的 `0600` 私有文件，以支持断点继续及明确的凭据更换；非秘密草稿和日志不记录值。已经存在的其他 Tunnel、DNS 或业务路由不会被接管、覆盖或删除。

### 可选：沿用自己准备的 Tunnel Token

```bash
sudo bash Red-Magic-Setup.run \
  --cloudflare token --domain api.example.com
```

向导隐藏读取现有 Tunnel Token。该模式不创建 Cloudflare 资源；你仍需在该 Tunnel 的 Published application / Public Hostname 中配置 `HTTP edge:8080`，并确认 DNS。Tunnel Token、Cloudflare API Token 和 Global API Key 是不同凭证，不能混用。

API 域名应允许 CLI 的 API 请求，不能被浏览器登录页或交互验证码截断。本版没有集成 Cloudflare Access 服务令牌；管理页面继续仅经 SSH 隧道访问。

## 4. 服务端向导做什么

默认输入为域名、首个用户名和所需授权凭证。还可以预先给出非敏感参数：

```bash
sudo bash Red-Magic-Setup.run \
  --domain api.example.com --user alice \
  --daily-tokens 200000 --monthly-cost 20 \
  --max-concurrency 2 --rpm 30
```

执行顺序包括保存可维护的完整程序、Cloudflare 配置、严格多用户网关初始化、Docker 与容器启动、授权上游录入、固定用户权限、本机与公网检查、生成连接文件、独立 AgentRoute 规则包准备，以及更新任务的安装和实际状态核验。

Linux 缺少 Python 3.10+、CA 证书或 gnupg 时，bootstrap 使用 Ubuntu/Debian APT 安装。Docker 缺失时由原控制器通过 Docker 官方 APT 源安装；已有 Docker 不会被本向导自动升级、卸载或替换。既有运行时不满足条件时应先处理具体冲突。

API 账户通过 Magpie 本机管理 API 录入并读回核对，不要求首次安装后再去管理页面手填。每个新用户获得独立的随机 provider 标识；Key 固定到该 provider 的单一稳定账户，模型范围限于同一 provider，关闭跨账户回退。不要把 `anthropic/*` 硬套到自动生成的 provider 上。

用户的默认限制如下，详细口径见 [MULTIUSER_zh.md](MULTIUSER_zh.md)：

| 默认值 | 计算口径 |
| --- | --- |
| 200000 tokens/日 | UTC 自然日；包含输入、输出、缓存写入和缓存读取 |
| 20 USD/月 | UTC 自然月的 Magpie 估计费用门槛；未知价格不计入估计金额，不能代替供应商账单封顶 |
| 并发 2 | 同一用户全部设备在三条模型 API 路径上共同计数；SSE 持续到结束或取消 |
| 30 RPM | 平均漏桶速率，允许少量突发，不是严格的滑动 60 秒次数窗 |

额度有在途预估和结束结算，可能超出约一次请求的用量。读取模型与计算 token 也占入口并发和频率。Key 轮换保持稳定身份和历史统计；增加设备不增加额度。

默认从真实授权模型列表选择首项。服务端 `--model` 可指定短模型名，由程序补上实际随机 provider；也可提供完整 `provider/model`，两者都须通过真实列表核验。模型不会凭示例名称猜测。

成功输出包含 `endpoint`、用户、模型、`connection_file`、`toolkit_directory`、`updates`、连接范围与 `inference_tested: false`。`updates` 中调度启用成功不代表已完成首次源码同步或运行升级；以之后的 `updates.py status` 为准。默认连接文件为：

```text
/opt/claude-gateway.installer/clients/alice.connection.json
```

只向 Alice 交付 Alice 的这个文件，不交付上游 API Key、Cloudflare Token、管理链接、整个状态目录或其他用户文件。通过已有受控 SSH/SFTP 通道转交，并在接收机器保持私有权限。

### 私有模式

```bash
sudo bash Red-Magic-Setup.run --mode private --user alice
```

该模式不需要 Cloudflare，入口仅供服务器本地或普通客户端的受控 SSH 转发诊断。输出会标记 `connection_scope: local_server_only`、`cage_client_ready: false`。其回环 HTTP 连接文件不能直接交给 Cage 客机；Red Magic 独立工作台客户端会要求可访问的 HTTPS Tunnel 入口。旧 `direct` 部署继续使用原控制器，不属于此次一键创建范围。

## 5. 客户端向导与工作台

### 5.1 Red Magic 本机开发环境

`--native-client` 先查询 Key 的实际模型列表，复用现有官方 Claude CLI，或首次解析官方 `stable` 并固定精确版本、平台资产和 SHA256。Linux 验证固定 Anthropic GPG 身份的 manifest 签名；macOS 验证固定 Anthropic 签名身份及 Gatekeeper，没有 GPG 时会明确记录未做 manifest GPG 验证。整个流程不会执行在线 shell 安装脚本。程序校验策略与官方渠道见 [来源说明](THIRD_PARTY_NOTICES.md)。

新 profile 默认 `minimal` 隐私模式。`--privacy strict` 另外关闭部分后台功能；`--privacy off` 只撤掉本工具管理的隐私变量，不覆盖用户已有选择。向导会显示模式影响。由本工具下载的私有 CLI 仍禁止**进程自身**后台更新；独立更新器可检查官方 `stable`，验证签名、摘要与能力，并在 profile 代际仍匹配时切换二进制路径。它保留当前 Key、模型和默认 profile，不重启已有会话。

安装重跑优先采用有效的更新收据，不会把已经升级的受管理 CLI 降回首装版本。初次下载尚未完成时仍沿用已锁定版本。使用 `--claude-bin /absolute/path/to/claude` 可在首次明确选择已有程序，`--claude-version X.Y.Z` 用于首次指定下载版本；已有计划不会因新参数隐式改绑。复用的外部官方 CLI 保留其管理方式，定期更新器不会接管。隐私模式 `off` 与更新策略 `--updates off` 是不同选项。

完成摘要给出 `start_command`。默认入口为：

```bash
"$HOME/.local/bin/ccg" --ccg-profile alice
```

每个 profile 使用独立的 Claude 配置和会话目录；同一个操作系统账户中的 profile 方便切换，不构成互不信任用户之间的操作系统隔离。此模式使用 Claude 正常权限流程，不改写真实系统、工作目录或提示词，也不把 Cage 的权限方式带入本机。

默认状态为 `~/.config/claude-gateway-ccg`，安装记录为 `~/.config/claude-gateway-native-installer/alice`。维护命令、多 profile、回退与保留会话的卸载见 [CC_GATEWAY_zh.md](CC_GATEWAY_zh.md)。本机模式可以访问已由用户另行建立的回环 SSH 转发入口；安装器不创建 SSH 转发，也不会把服务器的 `127.0.0.1` 自动映射到客户端。

### 5.2 Red Magic 独立工作台

客户端首先用网关 Key 查询实际授权模型，然后安装或复用 Cage。缺失 Cage 时校验官方 `v0.1.7` 附件、文件大小和固定 SHA256；Linux 通过包管理器安装 `.deb`，macOS 校验应用签名和 Gatekeeper 后安装到用户应用目录。已有应用只做能力检查，不自动覆盖或升级。

Mac 缺少 Python 时，bootstrap 下载固定的 Python.org Python 3.14.10 PKG，核验官方 SHA256 与 `Python Software Foundation (BMM5U3QVKW)` 签名身份，再调用系统安装器。没有 Homebrew 安装，也没有把网络脚本直接管道交给 shell。[Python 发布页](https://www.python.org/downloads/release/python-31410/)和[签名说明](https://www.python.org/downloads/)是固定值来源。

默认新 profile 位于 `~/.config/claude-gateway-cage-profiles/alice/config.json`。向导生成并私有保存本地 Cage 保险箱密码，使用稳定的 `cgk_…` 本地账户名；它与网关用户名、Anthropic 身份分别管理，无需用户自行编造 VM 登录账户。多个代理节点会要求选择；自动化可用 `--node-name '实际唯一节点名'`。

向导通过 Cage 原生 Agent 接口完成账户、节点、客机启动与网络检查，随后绑定 profile，写入独立 `claude-gateway` 启动器，并检查客机 Claude CLI 的版本。**新建工作台采用 Cage 自身默认的 Claude 免逐项确认权限；这一行为会在创建前打印。** 已有 profile、客机策略和主机组织 managed settings 不会由本安装器改写。共享项目范围仍由用户在 Cage 中明确选择，不会自动共享整个主目录。

已有 profile 可通过 `--cage-config /absolute/path/config.json` 指定；需要时隐藏输入已有保险箱密码。`--cage-password-file` 接受权限受限的 UTF-8 文件，并逐字节保留密码内容，不能用普通 `echo` 意外增加换行。新 profile 默认自动生成密码，无需此参数；使用文件时应通过受控隐藏输入准备，或准确使用 `printf` 写出已在安全变量中的内容。

已有停止的环境或暂停的网络不会被默认恢复。确认要启动原工作台并重新检查网络时，在同一客户端命令增加 `--resume-workspace`。能力不符、操作系统权限、出口检查失败或版本不匹配会保留状态并给出原因，不会通过重建账户或关闭系统校验继续。

完成后，在 Cage 中选择同一 profile、打开已授权的项目终端，运行：

```bash
claude-gateway
```

这是客机内的独立网关启动器，不是把网关 Key 填入 Cage 的 Claude 订阅账户列表。宿主机项目、会话和 Git 仓库不会因为共用网关而自动同步。具体启动器设置来源和手动维护命令见 [INTEGRATIONS_zh.md](INTEGRATIONS_zh.md)。

## 6. Red Magic 网络规则准备

一键流程首次从官方 GitHub API 解析 AgentRoute `release` 的完整提交 SHA，并保存到安装状态；初次准备的断点续跑沿用这一代。可用 `--route-release-sha` 在首次安装指定完整 SHA。定期更新器另外校验新发布并生成独立导出，保存当前／前一代指针；安装重跑优先复用已验证的更新导出。它与旧 `plugins.py network sync` 使用审查固定版本的默认行为不同。

下载校验通过后导出独立 Mihomo `strict` 规则片段和来源、许可材料。结果明确标记 `client_applied: false`、`cage_applied: false`：**规则只导出，不自动改系统代理、DNS、TUN、浏览器或 Cage 的受控配置。** Cage 的代理导入只提取节点，不能把它当作完整 AgentRoute 规则导入接口。

如只需先完成网关或客户端，可增加 `--skip-network`；已有安装也可用此参数继续并记录跳过规则准备，同时关闭该安装的定期规则导出，已选择仓库的源码同步仍保留，新任务默认六个来源。默认新鲜度检查可能因版本超过 48 小时而停止；明确复现历史数据时，初次准备可加 `--allow-stale-rules`，独立插件可用其 `--allow-stale`。定期更新器仍使用新鲜度检查，同一 SHA 已过期也不会当作正常最新数据。手工换代或回退见 [插件手册](INTEGRATIONS_zh.md)，定期数据更新见 [更新手册](UPDATES_zh.md)。

## 7. 断点续跑、状态与后续管理

本节介绍网关与已有网关接入角色。个人模式使用自己的独立菜单和目录，继续安装、登录检查及个人启动方式见 [PERSONAL_zh.md](PERSONAL_zh.md)。

新安装完成后会尝试安装持久 `red-magic` 中文操作台。服务端在 root 会话运行 `red-magic`，普通 sudo 终端运行 `sudo red-magic`；客户端由原普通用户运行。命令目录不在 `PATH` 时，完成页给出可复制的绝对路径。快捷命令创建失败会单独提示，不把已经可用的运行环境改成失败，也不会覆盖其他同名程序。

普通用户的 **a → 2“管理已有网关及接入”**（root 服务器菜单为 **m**）列出当前用户可管理的默认网关与接入安装，可检查实际接入、立即更新、调整自动更新、继续未完成安装和生成本地诊断。本机客户端另可启动 Red Magic；服务端选择“管理用户、额度和连接文件”进入用户管理。自定义安装记录可在完整源码目录用 `python3 easy.py --state-dir /实际安装记录目录` 指定，服务器命令加 `sudo`。

服务器还可直接运行 `sudo red-magic web` 打开管理页面。在自己电脑用 `ssh -N -L 17644:127.0.0.1:17644 USER@SERVER` 建立同端口转发后，浏览器打开 `http://127.0.0.1:17644/`，输入服务器终端显示的十分钟一次性登录码。管理进程和 SSH 转发需保持运行；退出登录后重启管理进程取得新码。页面固定监听回环地址，详细操作见 [WEB_zh.md](WEB_zh.md)。

`sudo red-magic backup` 打开完整备份恢复向导，外部备份文件也从这里导入；`red-magic releases` 打开签名更新菜单，服务端命令加 `sudo`。工具包默认没有配置实际发布源或可信发布公钥，先按 [RELEASES_zh.md](RELEASES_zh.md) 建立信任和发布来源，再检查合格批次。版本切换成功后重新启动管理界面。

用户管理中选择“新增用户”，填写用户名和四项限额、核对计划、确认后隐藏输入其获授权的 Console API Key。程序保存独立任务并建立固定账户授权，不修改首次安装计划，也不重建 Tunnel。中断后选择“继续未完成的新增用户”，核对原任务后继续；无法确认的账户创建、未知身份或 `pending` 不会自动启用，后来更改的 Key、额度和停用状态保留。用户已创建而连接文件导出失败时，在原用户下单独重试导出。

选定已有用户后可查看用量、调整额度与并发、启停、换 Key；启用用户还可导出连接文件。修改会先展示影响和前后值，默认取消，确认提交前重新核对当前身份与配置；状态已变化时要求重新查看。换 Key 后旧 Key 失效，全部设备须更新连接；停用用户换 Key 后仍停用。用户菜单不提供删除或永久撤销；备份恢复使用独立页面或向导。

用量支持今天、最近 7 天、最近 30 天及全部记录，采用 Magpie 计量窗口。金额只是已知价格的估计值，入口拒绝和未结算请求不在汇总内，不能据此显示精确剩余额度；完整口径和高级管理流程见 [MULTIUSER_zh.md](MULTIUSER_zh.md)。

软件已准备好、只有更新任务待处理时，菜单仍可核验接入或启动本机客户端。选择继续安装会先检查实际接入，再补维护任务和管理入口，保留当前 Key、模型和隐私配置。

简单成功页按角色显示必要信息和下一步，不打印完整技术 JSON。显式高级 CLI 默认仍保留 JSON；直接调用 `oneclick.py` 时可通过 `--simple` 选择简洁完成页。诊断文件只导出允许的安装和更新状态，不含 Key、原始日志或提示词，保存为本机 `0600` 文件，不自动发送。

安装时的完成记录与本次检查分开展示。“查看安装信息”会只读核验已存在的本机 profile，并列出当前入口、模型和隐私模式；历史安装计划有单独标签。它不联网，也不把本机配置可读当作鉴权成功。“检查是否能用”才读取实际鉴权和授权模型证据，显示检查时间、范围、原因及下一步，仍保持 `inference_tested: false`；Cage 检查的范围仅为工作台。

认证拒绝（401／403）、所选模型未授权、profile 不存在或停用、配置读取失败和工作台未就绪分别给出可解释提示。底层无法进一步区分的网络／TLS 错误维持合并说明；未知错误不推测原因、不显示原始远端正文。

同一部署重跑原命令时，会核对已有资源与记录，继续可验证的步骤。它不会重置额度、覆盖现有 Key、把用户绑定到其他账户，或自动重新启用被停用/撤销的用户。域名、数据根、用户名、模型或原计划限额不一致时会停止；日常调整通过用户管理菜单或 `set-user-limits` 等命令完成。

外部创建提交后断线，不代表创建失败。Cloudflare 的待确认 Tunnel/DNS、Magpie 的已提交账户、Cage 的任务与节点导入都会先查询原身份或任务。无法唯一确认时保持待处理状态，要求核对，不盲目重复创建。保留收据和错误阶段；删除安装状态再运行可能产生新的资源身份，不能当作恢复方式。

安装摘要中的 `toolkit_directory` 是后续可维护源码目录：

| 角色 | 持久源码位置 | 默认安装状态 |
| --- | --- | --- |
| 服务端 | `/opt/claude-gateway-kit/releases/4.10.0-摘要/` | `/opt/claude-gateway.installer/` |
| Red Magic 独立工作台 | `~/.local/share/claude-gateway-kit/releases/4.10.0-摘要/` | `~/.config/claude-gateway-installer/alice/` |
| Red Magic 本机开发环境 | 同上，使用持久完整源码 | `~/.config/claude-gateway-native-installer/alice/`；profile 另在 `~/.config/claude-gateway-ccg/` |

实际摘要取自文件清单，使用安装输出的完整路径。服务端数据根不能与 `/opt/claude-gateway-kit/releases` 相互包含。自定义 `--root /srv/gateway` 的安装状态位于 `/srv/gateway.installer`，是数据根的同级目录。

将下例 `RED_MAGIC_TOOLKIT` 换成服务端实际输出路径，再查看安装阶段和服务状态：

```bash
RED_MAGIC_TOOLKIT='/opt/claude-gateway-kit/releases/4.10.0-实际摘要'
sudo python3 "$RED_MAGIC_TOOLKIT/oneclick.py" status --root /opt/claude-gateway
sudo bash "$RED_MAGIC_TOOLKIT/install.sh" --root /opt/claude-gateway status
sudo bash "$RED_MAGIC_TOOLKIT/install.sh" --root /opt/claude-gateway user-audit alice
sudo bash "$RED_MAGIC_TOOLKIT/install.sh" --root /opt/claude-gateway user-usage alice --period today
sudo python3 "$RED_MAGIC_TOOLKIT/updates.py" --state-dir /opt/claude-gateway.installer/updates status
```

安装 `status` 是只读的阶段记录，不展示 Key，也不把旧的 `complete` 记录当作实时健康检查。客户端相应用本机持久源码执行：

```bash
RED_MAGIC_CLIENT_TOOLKIT="$HOME/.local/share/claude-gateway-kit/releases/4.10.0-实际摘要"
python3 "$RED_MAGIC_CLIENT_TOOLKIT/oneclick.py" status \
  --state-dir "$HOME/.config/claude-gateway-installer/alice"
python3 "$RED_MAGIC_CLIENT_TOOLKIT/plugins.py" cage status alice
```

`install.sh` 无参数或 `menu` 进入三类中文菜单；`cleanup`／`--cleanup` 进入使用前清理；`personal`／`--personal` 进入本人官方登录，`native-client`／`--native-client` 进入本机网关接入，`client`／`--client` 进入独立工作台接入，`local-server`／`--local-server` 进入本地虚拟机网关，`oneclick`／`--server` 进入 Linux 服务端向导。`install.sh wizard` 保留旧个人设备网关向导，与新 `personal` 入口分开。`install.sh status`、`backup`、`add-user` 等显式命令继续交给原控制器。原控制器的全局 `--root` 放在子命令前；`oneclick.py server/status` 的 `--root` 放在角色后。

已有个人设备部署须先按 [多用户升级手册](MULTIUSER_zh.md)备份并显式启用严格多用户入口。一键向导不会直接撤销旧设备。一个安装计划只负责选定的首用户；后续用户由管理员在用户菜单中录入获授权 Console API Key，或按高级流程核对上游后使用 `add-user` 创建，不通过修改首次安装计划自动扩户。

### 7.1 更新任务的实际状态与旧安装接入

Linux 服务端使用 systemd 系统 timer，Linux 客户端使用用户 timer，macOS 客户端使用 GUI LaunchAgent。缺少相应管理器或用户会话时返回 `action_required`，保留已经安装的环境，不能把生成了配置文件当作任务已启用。修复后使用 `updates.py enable` 重试，或明确 `--updates off` 保留手动维护。

已完成的旧一键安装可在完整 4.5 源码目录单独注册任务：

```bash
sudo python3 updates.py --state-dir /opt/claude-gateway.installer/updates \
  init --installer-state /opt/claude-gateway.installer --mode auto
```

这一步不重跑开户或重新录入 Key。客户端以普通用户和其实际安装状态路径执行，详见 [UPDATES_zh.md](UPDATES_zh.md)。受管理镜像、CLI、独立 AgentRoute 导出可自动升级；Cage 应用／VM、外部 CLI、系统平台包继续按原方式维护。工具包没有配置远程发布源，新适配器通过新的完整安装包交付。

`status` 中的 `configured` 只证明策略存在；还需检查 `schedule` 和 `last_run`。`last-run.json` 的 `running` 可能来自未结束或中断的任务，不能当作成功。空间不足会返回 `deferred`，镜像在进入停机步骤前检查预算并在拉取后复查；历史 CLI、规则导出和检查点不会自动清除。

## 8. 备份与验收

4.5 推荐用浏览器“备份与恢复”或 `sudo red-magic backup` 创建完整加密备份。它同时处理网关运行数据和受控安装记录，包括原先需要另行保存的同级 `.installer` 内容。取得一致快照时可能短暂停机；预览先说明范围，确认后隐藏输入并核对至少 16 字符的密码。完成后把加密文件和密码分开保管，详细范围和排除项见 [RECOVERY_zh.md](RECOVERY_zh.md)。

完整恢复限定原服务器的同路径、同身份。先输入密码解密并预览，确认时再次输入密码；恢复后服务保持停止、维护暂停。先选择“仅启动管理服务进行复核”，可在入口和 Tunnel 关闭时停用旧用户、换 Key 或调整额度；核对完成后再明确启动入口验收。复核失败可重试；这一步中断后的恢复处理保留已完成的用户修正。网页只恢复已登记文件；外部文件通过 `sudo red-magic backup` 导入。

旧 `install.sh backup` 命令继续保留，只加密网关数据根，**不包含同级 `.installer` 目录**。使用旧命令时仍需另备安装收据、连接文件、规则锁定和未完成任务中的临时材料。保留对应源码版本。Cloudflare 实际资源关系须另行核对，恢复本机记录不等于恢复远端 DNS 或 Tunnel 资源。

客户端分别备份安装状态目录（含保险箱密码及节点材料）、`~/.config/claude-gateway-integrations` 绑定注册表、Cage 完整 profile 与实际持久磁盘、授权项目以及独立代理客户端配置。它们不在服务端网关备份内。用上游支持的停止/快照方式取得客机一致备份；不要只复制 `config.json` 就认为 VM 和项目已备份。

网关恢复可能恢复旧 Key、撤销状态和历史额度。恢复之后重新核验用户、账户、真实账单和入口，撤销应保持撤销的身份。丢失 Cage 绑定注册表时不能通过创建同名新绑定无条件接管旧客机。

向导执行本机鉴权、合法模型列表、公网 HTTPS、Cage 能力/网络与 CLI 检查；**不自动执行收费模型推理**。成功摘要保留 `inference_tested: false`。需要完整开发链路验收时，在你准备好的小型测试项目内有意发起一次真实任务，再检查服务端固定账户和该用户用量。

交付前的本地与离线验证见 [VALIDATION.md](VALIDATION.md)。本次没有连接你的 VPS、Cloudflare、Cage 或付费模型账户完成实机部署；Mac PKG、系统权限和目标机器实际网络条件仍须安装时验证。

## 9. 从源码运行或重建单文件

完整 ZIP 解包后也可使用：

```bash
sudo bash install.sh
bash install.sh client --connection "$HOME/private/alice.connection.json" \
  --proxy-file "$HOME/private/proxy-nodes.yaml"
```

维护者在源码与 `SHA256SUMS` 全部定稿后执行：

```bash
python3 packaging/build_oneclick.py --output ../Red-Magic-Setup.run
```

构建输出包含完整文件和压缩载荷的 SHA256。运行前按可信交付渠道提供的完整文件摘要校验；内置载荷摘要能检查损坏，不能单独证明发布者身份。归档只含白名单源码、文档、测试和示例，不包含本机密钥或运行状态；解包前拒绝危险路径、链接及特殊文件，临时目录权限为 `0700` 并在退出时清理。

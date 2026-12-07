# Red Magic：本机开发环境与中文操作菜单

本页用于主菜单 **3“导入团队连接文件” → 1“直接在这台电脑使用（推荐）”**。只是自己登录使用官方账户，选择主菜单第一项或 `--personal`，见 [PERSONAL_zh.md](PERSONAL_zh.md)；个人入口不需要管理员连接文件或本页的网关 Key。

**Red Magic 本机开发环境（`--native-client`）**在当前 Linux/macOS 普通用户下准备官方开发 CLI，安装保留兼容的 `ccg` 启动器，再接入原有多用户网关。底层 CLI 来源为 Anthropic 官方 Claude Code，授权与发行验证见 [来源说明](THIRD_PARTY_NOTICES.md)。4.2 加入独立的定期更新器，继续保留 4.1 的本机多 profile 与隐私设置。服务端仍使用 Cloudflare、Nginx 和 Magpie，用户 Key 对应的授权账户、限额、并发和用量统计由服务端控制。

已有 Red Magic 独立工作台继续使用 `--client` 和客机内的 `claude-gateway`。两种客户端使用同一种服务端连接文件，可以按用户分别选择。

普通用户无参数打开 `.run`，选择 **3“导入团队连接文件” → 1“直接在这台电脑使用（推荐）”**，导入管理员发来的连接文件即可按提示继续。Mac 可解压完整 ZIP 后，打开其中 `red-magic/Start.command` 终端菜单。已有接入记录从主菜单 **a → 2“管理已有网关及接入”** 打开，带明确 `--state-dir` 的命令仍直达。Mac 首次本机开发流程会先检查旧 Claude 缓存，保留一次本人确认，完整范围见 [CLEANUP_zh.md](CLEANUP_zh.md)。完整简单流程见 [SIMPLE_zh.md](SIMPLE_zh.md)；下列显式命令继续可用。

4.5 的浏览器管理和完整备份恢复向导用于 Linux 严格多用户网关服务器，见 [WEB_zh.md](WEB_zh.md) 与 [RECOVERY_zh.md](RECOVERY_zh.md)。本机用户继续通过 `red-magic` 维护自己的接入，并可从 `red-magic releases` 配置和操作工具包签名更新。服务端完整备份不包含这台电脑的 ccg profile、会话或项目；客户端数据需另行备份。

## 1. 最短安装流程

管理员先按 [ONECLICK_zh.md](ONECLICK_zh.md) 完成服务端部署，并把该用户自己的 `.connection.json` 安全交给本人。默认服务端导出位置为 `/opt/claude-gateway.installer/clients/alice.connection.json`。这个文件包含网关 Key，应由客户端当前操作系统用户持有，权限设为 `0600`。

把单文件安装器放在本机，以实际使用 Claude Code 的普通用户执行：

```bash
chmod 600 "$HOME/private/alice.connection.json"

bash Red-Magic-Setup.run --native-client \
  --connection "$HOME/private/alice.connection.json"
```

客户端命令不要加 `sudo`。安装器缺少系统依赖时会单独处理依赖安装；客户端 profile、会话和启动器属于当前普通用户。

安装完成后，在实际项目目录运行：

```bash
cd "$HOME/projects/my-project"
"$HOME/.local/bin/ccg" --ccg-profile alice
```

如果 `~/.local/bin` 已在 `PATH`，可直接使用 `ccg`。安装器不改 shell 启动文件。首次安装的 profile 会成为默认 profile，因此单用户也可以直接运行 `ccg`。

本版另尝试创建 `red-magic` 中文操作台，旧 `cgk` 命令继续兼容；它用于检查连接、更新和选择接入，`ccg` 则启动实际 Claude 会话。菜单中的“启动 Red Magic”会询问项目文件夹，支持拖入目录，回车使用当前目录。命令目录不在 `PATH` 时，完成页会给出可复制的绝对路径。快捷命令未就绪可重新打开安装包菜单，不影响已有 `ccg` 配置。

### 本机安装器实际做什么

1. 读取该用户的私有连接文件，查询网关真实授权模型列表；检查所选模型可用。
2. 复用已有官方 Claude Code，或在缺少时下载官方发布的私有副本；验证发布资料和二进制，并执行 `--version`。
3. 保存完整维护程序，创建当前用户的私有 ccg profile、独立 Claude 配置目录和可回退的配置代。
4. 生成默认 `~/.local/bin/ccg`，通过该 profile 连接原网关。
5. 再检查网关鉴权和模型列表。默认还准备独立 AgentRoute 规则包；该规则包不会自动套用到本机代理、Cage、DNS 或防火墙。
6. 默认登记 `auto` 定期更新，核验系统任务实际启用。每日基准为目标机器本地 03:30；Linux 随机延迟最多 30 分钟，macOS 按安装身份固定偏移 0–30 分钟。
7. 尝试创建持久中文操作台入口；简单完成页显示启动方式、当前安装和维护状态及下一步。

这些检查不发起模型推理。完整开发会话从用户随后启动 `ccg` 开始。

只安装客户端、不准备独立规则包时加 `--skip-network`：

```bash
bash Red-Magic-Setup.run --native-client \
  --connection "$HOME/private/alice.connection.json" \
  --skip-network
```

这不是关闭网络，也不改变原有代理配置。

### 平台与下载方式

Red Magic 本机开发环境 支持 Linux/macOS 的普通用户；原生 Claude 发布分支支持 x86_64 和 arm64，macOS 分支要求 13 或更高版本。Linux 缺少基础依赖时，bootstrap 的自动依赖安装支持 Ubuntu/Debian；其他 Linux 需先具备 Python 3.10+、CA 证书及相应签名检查工具。当前工程的跨平台分支经过离线验证，未把它等同于所有平台的真实安装验收。

默认先寻找已有 Claude CLI。需要明确复用某个安装时，提供其绝对路径：

```bash
bash Red-Magic-Setup.run --native-client \
  --connection "$HOME/private/alice.connection.json" \
  --claude-bin "$HOME/.local/bin/claude"
```

没有已有 CLI 时，首次解析官方 `stable`，并把具体版本写入安装记录；这次下载的断点续跑沿用该版本。首次也可用 `--claude-version` 指定完整三段版本号。定期更新器产生有效的升级收据后，安装重跑优先采用该受管理版本，不降回首装版本。已保存计划的身份和首次参数仍受核验；复用已有 CLI 时保留其稳定符号链接，后续检查当前目标。

本套件自行下载的 CLI 使用私有版本目录，并设置 `DISABLE_AUTOUPDATER=1`，禁止 **Claude 进程自身**后台修改二进制。这项设置独立于下面的隐私模式，即使 `--privacy off` 也保留。独立更新器可检查官方 `stable`，验证受支持发行物的签名、摘要和运行能力，再以 profile 代际比较后切换二进制路径；当前 Key、模型和默认 profile 保留，已有会话不重启，下次启动使用新版本。用户同时修改 profile 时会延后，避免覆盖较新的配置。

复用用户已有 CLI 时，不额外强加上述托管版本设置，定期更新报告 `external_managed` 并保留原管理方式。`--updates check` 只检查，`--updates off` 停用计划任务；这些选项与 `--privacy` 分别控制更新策略和启动进程环境。新自动任务默认缓存 Magpie、Claude-Cage、AgentRoute、cc-gateway、suyuan-skill、claude-plugins-official、cc-desk-tunnel 七个仓库源码，已有明确选择继续保留，并更新通过校验的独立 AgentRoute 导出。Cage 应用／VM、外部 CLI、平台包不被接管。详见 [UPDATES_zh.md](UPDATES_zh.md)。

工具包自身已经支持签名发布和稳定批次放行，默认发布源及信任根尚未配置。管理员或本机安装所有者独立核对公钥后，才可登记 HTTPS 发布源或检查离线签名包。自动切换要求总维护和工具包策略同时为 `auto`，并在此前源码、运行组件处理符合条件后执行。`check` 可下载合格工具包候选做签名与源码检查，但不执行候选程序或切换版本。工具包回退只恢复管理程序位置，保留用户当前 Key、模型、隐私模式和会话；这里的语义与下文 ccg 配置代回退不同。完整流程见 [RELEASES_zh.md](RELEASES_zh.md)。

已有完整的本机安装记录可从本版解压后的 `red-magic` 源码目录添加任务，无需重新提供 Key：

```bash
python3 updates.py \
  --state-dir "$HOME/.config/claude-gateway-native-installer/alice/updates" \
  init --installer-state "$HOME/.config/claude-gateway-native-installer/alice" \
  --mode auto
```

## 2. 网关服务端与两种接入角色的关系

| 项目 | Red Magic 本机开发环境（兼容 `ccg`） | Red Magic 独立工作台（兼容 `claude-gateway`） |
| --- | --- | --- |
| 一键入口 | `--native-client` | `--client` |
| Claude 进程位置 | 当前操作系统、实际项目目录 | 用户的独立 Linux 客机 |
| 本地状态 | 当前用户的独立 ccg profile | 客机内的独立网关配置代 |
| 环境准备 | 官方 CLI 检查／私有下载 | Cage 应用、工作台和节点准备 |
| 运行权限 | 官方 Claude Code 正常权限流程 | 新工作台遵循 Cage 自身的权限设置 |
| 账户、模型和限额 | 原网关用户 Key 的授权 | 原网关用户 Key 的授权 |

Alice 和 Bob 可以访问同一个 `https://api.example.com`，但各自使用自己的 Key。ccg profile 名称和 `--ccg-profile` 只用于选择本机已安装配置；它们不会扩大 Key 的服务端授权，也不会替代 Magpie 的账户绑定。

同一操作系统用户可以保存多个已获授权的 profile。它们分别保存会话和配置，便于避免误用账户；同一操作系统用户仍能读取自己名下的私有文件。互不信任的多人应使用独立操作系统用户或独立运行环境，并分别授权项目目录。

本机模式在用户实际的工作目录启动官方 CLI，保留正常提示词和用户输入，不伪造 cwd、系统提示词或 `device_id`。普通 `claude` 命令和原有登录配置不被替换。

## 3. 三种隐私模式

新本机安装和新 Cage 一键安装默认使用 `minimal`。通过 `--privacy` 明确选择：

```bash
bash Red-Magic-Setup.run --native-client \
  --connection "$HOME/private/alice.connection.json" \
  --privacy strict
```

| 模式 | 此启动进程由套件配置的变量 | 行为与影响 |
| --- | --- | --- |
| `minimal` | `DISABLE_TELEMETRY=1`、`DISABLE_ERROR_REPORTING=1`、`CLAUDE_CODE_ATTRIBUTION_HEADER=0` | 关闭遥测、功能旗标拉取和错误报告，并通过官方开关省略 attribution block；依赖功能旗标的功能可能受影响 |
| `strict` | `minimal` 全部变量，加 `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` | 还关闭自动更新、反馈、发布说明、部分可用性检查，以及部分插件 command 来源的后台活动 |
| `off` | 不强加上述隐私变量 | 保留用户原有环境选择；不使用 `0` 或 `false` 假装关闭 `DISABLE_*` 变量 |

这些是**启动进程的配置**。状态中的 `configured_only: true` 和 `network_isolation: false` 表明它们不构成整台机器的网络隔离。组织管理策略、CLI 版本及第三方插件仍可能影响具体行为；这里不承诺隐藏设备身份、消除所有网络请求、降低费用或获得某个缓存收益。

对 `DISABLE_TELEMETRY`、`DISABLE_ERROR_REPORTING`、`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`，非空值可能已经启用该开关，因此模式回退通过省略套件管理的相应变量完成。`off` 不会删除用户本来就在 shell 中设置的隐私变量。`CLAUDE_CODE_ATTRIBUTION_HEADER=0` 是另一项具有明确含义的官方开关。

本版清理继承的冲突认证配置及关闭 TLS 校验的环境设置。自定义可信 CA 路径仍可通过官方支持的方式提供，例如 `NODE_EXTRA_CA_CERTS`；不把跳过证书校验当作代理兼容办法。

环境变量含义参见 [Claude Code 官方环境变量文档](https://code.claude.com/docs/en/env-vars)。本套件采用固定映射，不修改用户、项目或组织 settings 文件。

## 4. 日常使用与多 profile

```bash
# 列出当前操作系统用户已登记的 profile
"$HOME/.local/bin/ccg" profiles

# 明确选择默认 profile；会检查其网关授权
"$HOME/.local/bin/ccg" use alice

# 在当前项目使用指定 profile
"$HOME/.local/bin/ccg" --ccg-profile alice

# 不调用模型的 CLI 版本检查
"$HOME/.local/bin/ccg" --ccg-profile alice --version

# 查看配置并检查实际网关鉴权与模型列表
"$HOME/.local/bin/ccg" --ccg-profile alice status

# 使用该 profile 的独立会话记录
"$HOME/.local/bin/ccg" --ccg-profile alice --resume
```

新增 Bob 时，使用 Bob 自己的连接文件运行同一个一键入口。已有默认 profile 不会因新增 Bob 自动切换；只有显式使用 `--make-default` 或 `ccg use bob` 才切换默认选择。

普通 Claude 参数交给官方 CLI，但接入、认证、模型和设置来源覆盖参数受保护，例如 `--settings`、`--model`、`--api-key`、`--base-url`。需要改变模型或连接配置时，通过安装管理命令写入新配置代，不能靠临时参数绕过绑定。

启动器使用 `--setting-sources user` 和专用配置目录，因此项目 `.claude/settings.json`、`.claude/settings.local.json` 中的设置不会自动加载；项目级 hooks、权限及其他 settings 也受此限制。项目内容、`CLAUDE.md` 和实际 cwd 仍由官方 CLI 按正常规则处理。组织 managed settings 继续适用，安装器不重写这些文件或绕过已知认证冲突。

需要进行一次真实模型验收时，可在自己的项目目录主动执行：

```bash
"$HOME/.local/bin/ccg" --ccg-profile alice --print '只回复 OK'
```

这一步会产生模型用量。管理员应在原网关核对该用户的授权账户、模型和用量归属；客户端的 `ready` 只说明已通过其声明的非推理检查。

## 5. 私有文件、Key 更新与回退

默认路径如下；自定义路径时，以安装摘要返回的路径为准。

| 路径 | 保存内容 |
| --- | --- |
| `~/.local/bin/ccg` | 当前安装拥有的启动器；包含程序和状态路径，不嵌入 Key |
| `~/.config/claude-gateway-ccg/` | 私有注册表、归属标记和全部 profile |
| `~/.config/claude-gateway-ccg/profiles/alice/generations/` | 私有 `profile.json` 和 `settings.json`；含当前和历史 Key |
| `~/.config/claude-gateway-ccg/profiles/alice/claude/` | Alice 专用的 Claude 配置、会话和本地状态 |
| `~/.config/claude-gateway-native-installer/alice/` | 一键计划、阶段记录及套件管理的 CLI 下载记录 |
| `~/.config/claude-gateway-native-installer/alice/updates/` | 更新策略、任务归属、已选择仓库的缓存、受管理 CLI 更新收据与运行结果 |
| `~/.local/share/claude-gateway-kit/releases/` | 持久维护程序；不要把仍被启动器使用的版本目录删掉 |

私有目录按 `0700` 管理，凭证文件按 `0600` 管理，启动器为 `0700`。配置与会话应按私有数据备份；历史 generations 中也可能保留旧 Key。

### 独立管理命令

在完整源码包或安装摘要中的 `toolkit_directory` 下，可以直接维护已有客户端。以下安装命令使用当前已有的官方 CLI，且会实际检查网关授权：

```bash
python3 plugins.py cc-gateway install alice \
  --connection "$HOME/private/alice.connection.json" \
  --claude-bin "$HOME/.local/bin/claude" \
  --privacy minimal
```

这里的 `--claude-bin` 必须替换为目标 profile 使用的官方 CLI 路径；一键下载的私有副本路径可从安装摘要或 `status` 得到。明确更换已有 profile 的 CLI 路径时，独立安装命令要求加 `--replace-binary`。套件下载的版本化副本通过 `--managed-cli` 登记管理归属；一键入口会自动传递该信息，独立更新器据此决定是否管理升级。

自定义 ccg 状态目录时，全局 `--state-dir` 放在子命令前，并在后续维护中沿用：

```bash
python3 plugins.py cc-gateway \
  --state-dir "$HOME/.config/my-private-ccg" \
  status alice --offline
```

`status --offline` 只检查本机配置，不宣称网关或 Key 当前可用。默认 `status` 会访问模型列表。

管理员轮换用户 Key 后，把新 Key 保存为当前用户持有的 `0600` 文件，再运行：

```bash
python3 plugins.py cc-gateway update-key alice \
  --key-file "$HOME/private/alice-new.key"
```

`update-key` 保留 profile 的隐私模式、模型和 CLI 路径，先检查新 Key，再原子启用新配置代。也可使用更新后的连接文件重跑原一键命令；安装计划不会把 Key 写入摘要或命令行。

回退最近一次配置变化：

```bash
"$HOME/.local/bin/ccg" --ccg-profile alice rollback
```

回退恢复此前配置代中的 Key、模型、隐私模式和 CLI 路径，并先核对旧配置是否仍可用。若旧 Key 已在服务端撤销，回退会停止；它不会恢复被撤销的服务端授权。回退保持同一个独立 Claude 状态目录，因此会话记录保留。

运行中的 Claude 进程已经读取了自己的环境。切换模式、Key 或配置代后，应退出并重新启动对应会话；需要时用 `--resume` 读取已有会话。

## 6. 卸载保留会话和历史配置

停用 Alice 的本机 profile：

```bash
"$HOME/.local/bin/ccg" --ccg-profile alice uninstall
```

也可以从完整维护程序调用：

```bash
python3 plugins.py cc-gateway uninstall alice
```

卸载把指定 profile 标记为停用，并保留其私有配置代和会话。只在没有任何启用 profile 时移除 `ccg` 文件，而且只有该文件完整内容仍属于本安装才会删除。其他 profile 不被删除；如果卸载的是默认 profile，系统不会擅自改选其他身份，可显式 `ccg use bob`。

卸载不会撤销服务端 Key，不删除用户已有的官方 Claude CLI，也不清理套件管理的历史程序或会话。需要撤销访问权时，由管理员在原网关撤销对应用户／Key。保留数据仍含凭证，继续按私有数据保管。

重新启用时，使用同一状态目录、同一 profile 名称与入口，以及当前有效的连接文件重新安装。不能把卸载当作允许同名 profile 改绑另一个服务器的步骤；新入口应使用明确的新 profile。

## 7. Cage 的隐私配置与 4.0 升级

一键 Cage 入口现在同样接受 `--privacy`。新建安装默认 `minimal`；已有 4.0 安装记录缺少隐私字段时，省略参数会保留原配置。需要明确启用时运行原命令并加 `--privacy minimal` 或 `strict`。

已有就绪 Cage 的独立插件命令也支持该参数：

```bash
python3 plugins.py cage install alice \
  --url https://api.example.com \
  --model 'anthropic/ACTUAL_MODEL_ID' \
  --key-file "$HOME/private/alice.key" \
  --privacy minimal

python3 plugins.py cage status alice
python3 plugins.py cage rollback alice
```

模型值应使用该 Key 实际返回的完整 ID。独立 `cage install` 省略 `--privacy` 时保留当前代；显式 `off` 在新代中不再强加本套件的隐私变量。Cage 隐私字段保存在客机的 settings 配置代中，回退恢复对应旧代。

升级支持 4.0 的三项接入环境变量 schema。只有精确匹配已知 4.0 启动器内容、且既有 owner 与绑定一致时，才会原子更新旧启动器；未知或被改动的文件会被拒绝。配置切换失败时保留旧代并恢复原启动器，不借升级接管其他用户文件。

`cage status` 的 `usable` 仍是工作台就绪状态，不能代替网关鉴权测试；新增隐私状态仅反映私有客机配置，不承诺网络级隔离。Red Magic 独立工作台和 AgentRoute 的其他边界见 [INTEGRATIONS_zh.md](INTEGRATIONS_zh.md)。

## 8. 与上游 cc-gateway 的融合范围

本版参考并固定审查了 [`motiful/cc-gateway` 的 447fad19b2b98602058951cad53895ed56e5ea84 提交](https://github.com/motiful/cc-gateway/tree/447fad19b2b98602058951cad53895ed56e5ea84)。落地内容是独立启动器、每个本机 profile 的持久配置，以及官方环境变量支持的隐私选项，并把这些能力接入原一键流程。

上游的单 OAuth 中转代理没有部署进本套件。用户的个人订阅 OAuth、刷新令牌和浏览器登录态不被导入；原始请求改写、虚构设备／工作目录信息及关闭证书校验的路径也没有启用。授权账户仍由原有 Nginx／Magpie 网关管理。

AgentRoute 仍以独立规则包方式整合，Cage 仍负责可选的独立工作台。三项客户端能力不会把一个个人订阅自动变成多人共享账户，也不改变上游产品的使用条款或计费方式。

本版的验证包括临时文件中的安装、模式切换、旧 Cage 升级、回退、失败恢复、密钥不出现在正常输出、TLS 配置处理，以及实际执行生成启动器的离线测试。测试未使用真实模型额度或创建真实 Cage VM。第三方许可、原声明及来源记录见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) 和随包保留的许可文件。

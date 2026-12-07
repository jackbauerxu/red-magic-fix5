# Red Magic：手机消息接入

这个可选入口把官方 Claude Code Channels 接到 Red Magic 的个人工作区。你在 Telegram 或 Discord 给自己的机器人发消息，运行中的官方 Claude Code 会话可以处理任务并通过同一渠道回复。它使用当前个人目录中的官方订阅登录；原多人 API 网关的账户、限额和统计继续按原路径工作。

普通个人使用保持原来的入口。想从手机接入时，主菜单选 **s“设置、备份与验收” → 6“手机消息接入”**。首次先配置，以后选择“开始消息会话”。配置过程中可只读查询 Telegram 来确认机器人和本人身份；配置结束不会自动发起 AI 任务或发送测试消息。

## 1. 推荐先使用 Telegram

1. 在 Telegram 打开官方 [BotFather](https://t.me/BotFather)，发送 `/newbot`，按提示创建自己的机器人并取得 Bot Token。
2. 打开 Red Magic → **s“设置、备份与验收” → 6“手机消息接入” → 1“Telegram” → 1“配置或更新入口”**。若个人入口尚未完成，先按官方页面完成本人的订阅登录；Mac 使用前清理沿用原流程。
3. 把 Bot Token 粘贴到隐藏输入处。向导检查机器人信息和现有 Webhook；如果已被其他 Webhook 服务使用，会停下说明，不替你删除原服务。
4. 向导显示 `/status RM-…` 形式的随机绑定指令。用本人 Telegram 账号私聊机器人，完整发送这条指令，回到终端按提示确认账号。向导只读取绑定消息，保存本人允许名单。
5. 配置完成后，再选择 **开始消息会话**，选定项目文件夹。保持这个会话运行，之后在手机私聊机器人即可使用。

绑定码仅用于本次配置，不要交给别人。已有本人数字 ID 的高级用户可用 `--owner-id`，无需等待随机码。无法读取或不能唯一确定本人消息时，向导停止，不自动选择其他用户。

安装与启动分开：显示“已配置”表示本地组件和本人绑定记录已准备，实际组织许可、通道注册和消息往返仍以启动后的官方提示及本人实际使用为准。

首次开始时，官方插件可能处理本人先前尚未处理的消息。绑定指令会被本次审核的官方插件识别为状态指令，不会作为开发任务发送给模型；启动后可能收到机器人的状态回复。配置向导本身不清空消息队列，也不发送回复。

## 2. Discord

在 [Discord Developer Portal](https://discord.com/developers/applications) 创建应用和 Bot，取得 Bot Token，并启用 **Message Content Intent**。按[官方 Channels 步骤](https://code.claude.com/docs/en/channels)为机器人设置所需权限并邀请到自己的服务器。

在 Discord 的设置中开启开发者模式，复制**自己的数字用户 ID**。然后在 Red Magic 的消息接入菜单选择 Discord，按提示输入 Token 和本人 ID。不是输入机器人 ID，也不是服务器 ID。本版默认只开放本人私聊，不开放群组或整个服务器。

Red Magic 直接按官方插件支持的格式保存私有配置。不要再用 `/discord:configure` 或 `/discord:access` 管理这个入口：本次审核版的这些官方技能仍指向全局 Claude 目录；Red Magic 的向导使用独立目录，并在启动时明确传入路径。

## 3. 运行条件

| 条件 | 实际要求 |
| --- | --- |
| Claude 认证 | 本版复用 Red Magic 个人入口的官方 `claude.ai` 订阅登录；不把网关 Key 当作个人登录 |
| 官方组件版本 | Channels 安装流程要求 Claude Code 2.1.287 或更新版本；较旧的现有安装需要先通过原安装方式升级，再返回配置 |
| 组织开关 | Team／Enterprise 等组织仍需按官方政策允许 Channels；安装器不改组织管理策略 |
| 官方预览接入 | 本版按已审核的官方预览插件接入；实际允许列表、账户与组织条件以启动时官方结果为准 |
| 运行机器 | Linux 或 macOS，以本人普通用户运行；机器及会话需要保持在线 |
| Bun | 向导核验已有 Bun，缺少时可准备到 Red Magic 的私有运行目录；保存明确版本和摘要 |
| 网络 | 运行机器需要访问相应聊天平台和官方模型服务；Telegram／Discord 通过主动连接接收消息，无需为此配置 API 域名或 Cloudflare |
| 操作权限 | 保留官方工具权限确认；不追加免确认执行或开发通道绕过参数 |

合上电脑导致休眠、关闭终端或关闭虚拟机后，消息会话不能继续工作。本版使用明确启动的前台会话，没有自动创建全天候后台服务。若需要长期在线，可在本人管理的持续运行环境中保持会话，并保留必要的权限确认方式。

模型任务使用当前个人登录账户的额度，渠道消息不提供额外模型额度。原 API 网关的每人限额只约束经过网关的请求，不能把个人 Channels 会话当作已由网关预算控制。

## 4. 常用操作

```bash
# 打开平台和操作菜单
bash ./Red-Magic-Setup.run --channels

# 配置 Telegram；输入和本人绑定由向导完成
bash ./Red-Magic-Setup.run --channels --action setup --provider telegram

# 开始消息会话；再选择项目
bash ./Red-Magic-Setup.run --channels --action start --provider telegram

# 仅查看本地配置状态，不启动消息服务
bash ./Red-Magic-Setup.run --channels --action status --provider telegram

# 阻止之后的新启动；保留配置以便恢复
bash ./Red-Magic-Setup.run --channels --action disable --provider telegram
```

Discord 把 `--provider telegram` 改为 `--provider discord`。配置还可从本人持有、权限为 `0600` 的纯文本文件导入 Token：`--token-file /完整路径/bot-token.txt`；命令行不接受明文 Token。

已运行的会话要在原终端正常退出或按提示停止。停用菜单会显示已有会话情况，不把“阻止新启动”说成“旧进程已关闭”。同一当前用户的同一个 Bot Token 不允许同时打开多个 Red Magic 会话或绑定向导。Telegram 若遗留了仍对应活动进程的记录，会提示先处理原会话；不会按模糊进程名称自动终止其他程序。

## 5. 数据与隔离

默认个人目录为 `~/.config/red-magic/personal`；自定义 `--state-dir` 时，以下内容都随该个人目录移动。

| 相对个人目录的位置 | 用途 |
| --- | --- |
| `channels/telegram/state/` | Telegram 的私有 `.env` 和 `access.json` |
| `channels/discord/state/` | Discord 的私有 `.env` 和 `access.json` |
| `channels/<平台>/config.json` | 本人绑定、启停、固定审核版本和入口校验记录 |
| `channels/<平台>/Red-Magic-Channels.command` | 配置成功后生成的该平台启动入口 |
| `channels/runtime/` | Bun 选择、完整性记录与私有运行时 |

目录权限为仅本人访问，凭据文件为仅本人读写。普通个人会话显式关闭本版管理的两个消息插件；明确开始消息会话时只启用选中的官方插件。两种插件都收到明确的独立 `*_STATE_DIR` 和静态允许名单设置，避免采用外部 shell 的其他账号目录。

这是当前操作系统用户下的个人接入。给互不信任的多人提供运行环境时，仍需要各自的系统账户或隔离环境，不能把一个共享用户的私有目录当作完整租户隔离。

## 6. 版本与维护

官方插件审核来源为 [anthropics/claude-plugins-official](https://github.com/anthropics/claude-plugins-official)，固定内容提交 `b5b01ac4f889fec0c4c6bb89f27ca7c8574473f6`。安装器核对来源、插件身份、关键文件摘要及默认禁用状态；不修改官方插件 ID，不通过开发标志绕过允许列表。已有同名非官方市场、未知安装内容或内容不匹配会停止。

网关维护的新任务默认检查或缓存七个源码来源，其中包括本页的 `claude-plugins-official` 和受管工作区的 `cc-desk-tunnel`；旧四源、五源或六源的明确选择继续保留。来源清单见 [UPDATES_zh.md](UPDATES_zh.md)。源码日更不启用消息通道，不自动执行缓存中的新插件代码。当前审核的官方插件源码变化需要新的工具包兼容审查；Bun 的具体选择也不会在启动时静默跟随最新版本。

官方插件启动时会按其自身逻辑准备 npm 依赖。本版固定校验的是官方插件源码和所选 Bun 运行时，未把依赖安装说成完整的冻结依赖或发布签名验证；已有 `node_modules` 也不在逐文件源码摘要保证内。

配置出现中断时保留状态，重新进入“配置或更新入口”按提示继续；无法核验的陌生文件不会被自动接管。Token、允许名单或启动器被修改后，程序要求重新配置，不把旧的“已配置”记录当作当前可用证明。

本次自动测试使用合成 CLI、Bun 和聊天 API 响应，没有使用真实 Bot Token，也没有替你发送消息或运行模型。完整结果和实际验收边界见 [VALIDATION.md](VALIDATION.md) 与 `Red-Magic-Verification.json`。

本页是本人用手机向开发会话发送任务的入口。记录中心的异常告警使用独立的 HTTPS Webhook 配置；配置这里的 Telegram／Discord 机器人，不会自动把它变成告警接收器。记录中心同样不会自动采集本页个人消息会话的全部输入，范围见 [AUDIT_zh.md](AUDIT_zh.md)。

官方参考：[Channels](https://code.claude.com/docs/en/channels)、[Channels reference](https://code.claude.com/docs/en/channels-reference)、[插件命令](https://code.claude.com/docs/en/plugins/cli-reference)、[Bun 安装](https://bun.com/docs/installation)。

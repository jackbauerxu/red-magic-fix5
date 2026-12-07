# Red Magic：第三方来源与许可说明

Red Magic 是本工具包的统一对外品牌。下列第三方项目、作者、许可证、签名身份及官方来源保留其真实名称；既有协议字段和目录名也按兼容要求保留。界面品牌统一不改变这些组件的来源、权利归属或服务授权。

Red Magic 4.11.0 的 `integrations/` 和 `provisioning/` 通过公开 CLI、受认证本机 API 与公开数据格式整合上游。交付 ZIP 和 `.run` 不内嵌 Cage、Mihomo、Claude Code 或 Python 安装包，也未复制 AgentRoute 同步器源码或整套规则数据；一键运行时按需从相应官方渠道下载。4.8 随包包含下文注明的 claude-cleanup 原始技能、Python 脚本、参考文件、上游测试与 MIT 许可。自 4.2 引入的定期任务在目标机器缓存所选择仓库的源码归档；4.9 新任务默认六个来源，已有明确来源选择保留，缓存范围和运行升级范围分别报告。本文件记录来源、兼容性与许可边界，不改变上游许可。

4.10 的远程入口调用系统 OpenSSH 和 tmux，项目加密恢复调用系统 GnuPG。安装包不内嵌这些程序的二进制或源码；依赖通过使用者系统原有的软件管理渠道提供，各自许可随其安装包分发。工作区身份绑定不改变 SSH 系统账户的权限，也不构成独立虚拟机隔离。

4.3 引入的中文操作台在 4.10.0 使用 Red Magic 名称，并提供 `red-magic` 主入口；原 `cgk` 快捷入口继续兼容。它们调用本包现有安装与管理接口，不改变上游许可、模型授权或计费方式。`Start.command` 仅是在 macOS 终端打开菜单的脚本，不是重新签名的 Cage 或 Claude App。菜单诊断只导出本包允许的本地状态，不附带上游原始日志、用户 Key 或提示词；没有自动上传流程。

4.4 新增的用户管理菜单、操作确认、恢复任务和分类诊断继续调用本包已有控制器与上游公开接口。新增用户要求其获授权的 Anthropic Console API Key；界面不会把订阅 OAuth 转成多人 API 服务，也不改变供应商授权或计量规则。导出的连接文件包含本网关分配给该用户的 Key，供管理员自行私密交付。

4.5 新增的回环浏览器管理台、完整备份恢复和工具包签名发布继续沿用这些授权边界。浏览器界面调用原有控制器；完整备份保存该服务器运行数据及受控安装记录，不重新授权其中的凭证或第三方数据。工具包签名仅标识管理员固定的 Red Magic 发布密钥，不代表任何上游厂商为本工具背书。

## claude-cleanup

- 仓库：[suyuan2022/suyuan-skill](https://github.com/suyuan2022/suyuan-skill)
- 审核固定提交：`5a6848ffd3c2b4f6705aa18547117ed1b1bf05cb`
- [原 SKILL.md](https://github.com/suyuan2022/suyuan-skill/blob/5a6848ffd3c2b4f6705aa18547117ed1b1bf05cb/claude-cleanup/SKILL.md)、[原清理脚本](https://github.com/suyuan2022/suyuan-skill/blob/5a6848ffd3c2b4f6705aa18547117ed1b1bf05cb/claude-cleanup/scripts/claude_cleanup.py)
- [原 LICENSE](https://github.com/suyuan2022/suyuan-skill/blob/5a6848ffd3c2b4f6705aa18547117ed1b1bf05cb/LICENSE)：MIT，`Copyright (c) 2026 Suyuan`
- 原始文件与完整许可保存在 `integrations/claude_cleanup/`，来源、提交与各文件 SHA-256 记录在同目录 `source.json`。原脚本保持原文，其 SHA-256 为 `82ab27aa14c83773a1d7246667f3d2f7019a2bba8ea2d5e59c859050171ad7de`。

Red Magic 的 `provisioning/pre_use_cleanup.py` 是单独的使用前适配器。它在核对随包源码后，调用原模块的扫描、备份与窄白名单缓存移动功能，增加逐文件内容与符号链接清单核验、进程检查和私有结果记录。此集成保留真实终端最终一次 `CONFIRM`，不自动回答上游风险选项，也不执行原脚本的 `--measure`、`--probe` 等模型调用。

默认范围不包括注销登录、重置身份、删除 Keychain、桌面应用或桌面数据、修改系统时区。原技能的完整说明按许可随包保留，不代表它的全部操作都加入了 Red Magic 的默认流程。清理用于本人设备的缓存维护，不承诺匿名、规避限制或避免封号；实际清理与恢复范围见 [CLEANUP_zh.md](CLEANUP_zh.md)。

源码摘要用于核对固定交付内容，不是独立发布者签名。定期维护中的 `claude_cleanup` 来源仅缓存 `suyuan-skill` 的完整仓库归档；不会执行新脚本、移动用户文件或替换上述固定审核版。更换执行基线需要随 Red Magic 工具包审查和发布。

## cc-gateway

- 仓库：[motiful/cc-gateway](https://github.com/motiful/cc-gateway)
- 审查固定提交：`447fad19b2b98602058951cad53895ed56e5ea84`，源码版本 `0.2.0`（Alpha）
- [原 LICENSE](https://github.com/motiful/cc-gateway/blob/447fad19b2b98602058951cad53895ed56e5ea84/LICENSE)：MIT，`Copyright (c) 2026 whiletrue0x`
- 本包保留完整原文于 `integrations/cc_gateway_LICENSE.txt`
- [原 README](https://github.com/motiful/cc-gateway/blob/447fad19b2b98602058951cad53895ed56e5ea84/README.md)的 Disclaimer 另外写有教育用途、非商业使用等限制；本记录保留该差异，不据此给出商业再分发的法律结论。

本次按固定源码审查后，将独立 `ccg` 客户端体验、进程级隐私开关和健康检查思路实现为本套件适配器。没有复制并运行原 TypeScript 代理服务器，没有部署原单 OAuth 共享上游结构，没有采用其系统/路径身份重写。Key 继续交给已有严格多用户网关鉴权，不由 ccg 本地名字决定服务端账户。

原客户端脚本中的关闭 TLS 证书验证、把 Key 写进启动器、自动改写 shell 等路径未沿用。新适配器始终通过经证书校验的连接探测实际模型权限，使用私有配置和原子切换。真实环境数据仍以实际 Claude 进程为准，不承诺匿名、防封号或缓存费用降幅。

官方隐私环境变量及其副作用依据 [Claude Code 环境变量文档](https://code.claude.com/docs/en/env-vars)。`DISABLE_TELEMETRY` 等禁用开关的非空值会生效，因此 off 从工具私有设置中移除这些值，而不写入字符串 `"false"`。严格模式的非必要流量开关影响自动更新和部分后台功能；它不是防火墙或全进程流量阻断。

## 本机官方 Claude Code

`provisioning/claude_setup.py` 依据 [官方安装文档](https://code.claude.com/docs/en/setup)，从 `https://downloads.claude.ai/claude-code-releases` 首次解析 stable（或接受显式精确版本），固定版本、manifest、平台资产、大小和 SHA256；同次下载的重试不切换到新 stable。独立更新器可以另外解析官方 stable，为受管理 CLI 下载并核验新版本。CLI 二进制不内嵌在交付包中，其使用由官方条款和用户授权决定。

Linux 下载需用独立临时 GPG keyring 验证 manifest 签名及固定主指纹 `31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE`。macOS 下载还验证 Anthropic PBC Team ID `Q6L2SF6YDW`、严格代码签名与 Gatekeeper；没有 GPG 时依靠经验证 HTTPS 的 manifest 摘要与 macOS 发布者签名，并在结果中明确记录 manifest GPG 未验证。原有 CLI 只做路径、权限、策略及版本能力检查，不将任意既有文件称为已重新核验官方发布签名。

本工具管理的下载保存在用户私有版本目录，禁用 Claude 进程自身的后台更新；独立更新器仍可在上述签名与完整性检查通过后，以 profile 代际比较切换新二进制。它保留当前 Key、模型和默认 profile，不重启运行中的会话。安装重跑优先采用有效升级收据，不把已升级程序恢复成首次下载版本。用户原有全局 Claude CLI 不被替换；复用时保留稳定启动路径，不把当前符号链接目标误当永久固定版本，也不将其登记成更新器可接管的下载。

## Claude-Cage

- 仓库：<https://github.com/Lee-xeo/Claude-Cage>
- 原已就绪环境适配器审查提交：`df4984ce03923bb36adce31faeb38ec80f0003f1`
- 4.0 一键安装固定发行：[v0.1.7](https://github.com/Lee-xeo/Claude-Cage/releases/tag/v0.1.7)，发行源码提交 `9ade09f52981262916aacf404de34b018b602942`
- 一键下载范围：`Cage-0.1.7-linux-amd64.deb` 与 `Cage-0.1.7-macos-arm64.dmg`；单文件摘要、大小及官方 `SHA256SUMS` 摘要固定在 `provisioning/cage_setup.py`
- [主项目 MIT 许可证](https://github.com/Lee-xeo/Claude-Cage/blob/df4984ce03923bb36adce31faeb38ec80f0003f1/LICENSE)
- [第三方 NOTICE](https://github.com/Lee-xeo/Claude-Cage/blob/df4984ce03923bb36adce31faeb38ec80f0003f1/NOTICE)
- [完整第三方许可材料](https://github.com/Lee-xeo/Claude-Cage/blob/df4984ce03923bb36adce31faeb38ec80f0003f1/THIRD_PARTY_LICENSES)

Cage 主项目的 MIT 许可不代表完整分发包中的所有组件都是 MIT。上游注明独立 Mihomo 进程为 GPL-3.0、noVNC 为 MPL-2.0，另有 Apache、BSD、LGPL 等组件。安装及再分发 Cage 时应随其官方包保留对应说明与许可材料。

原 `plugins.py cage` 继续调用用户已准备好的后台 CLI；4.0 客户端向导可下载并安装上述官方包，然后通过原生 Agent 接口准备 Linux 工作台。程序保留发行包内许可材料，不重新打包其中组件。已有 Cage 不自动覆盖/升级，实际二进制必须通过能力探测；源码审查 SHA 不等于对任意既有二进制的身份认证。

Cage 仓库的定期源码缓存不会替换已安装应用或升级 VM；运行时仍通过平台支持的手工维护流程升级。新缓存提交不改变上面的固定审查基线。

一键支持 Ubuntu/Debian amd64 客户端与 macOS 14+ arm64；不由上游存在其他平台发行包推导出本套件支持 Windows、原生 macOS/Windows 客机或通用云端 Docker 镜像。新工作台遵循 Cage 自身的 Claude 免逐项确认权限，向导会明确打印；已有环境策略不改写。

## AgentRoute

- 仓库：<https://github.com/ryuu-restart/agent-route>
- 审查源码：`08f0258ecb2035ca7e11170d1845611071b84a27`
- 独立 `plugins.py network sync` 的默认规则发布：`8f42b5cf023c51bb04f62cea505bfb6eea9a49e1`
- [主项目 GPL-3.0 许可证](https://github.com/ryuu-restart/agent-route/blob/08f0258ecb2035ca7e11170d1845611071b84a27/LICENSE)
- [来源与聚合数据说明](https://github.com/ryuu-restart/agent-route/blob/08f0258ecb2035ca7e11170d1845611071b84a27/NOTICE.md)
- [规则发布清单](https://github.com/ryuu-restart/agent-route/blob/8f42b5cf023c51bb04f62cea505bfb6eea9a49e1/manifest.json)

规则数据的各项来源与许可，以同一发布代中的 `sources.json`、`LICENSE`、`NOTICE.md` 和 `licenses/` 为准。同步器校验并保存这些文件；导出包继续附带这些材料。不要从导出目录中删除许可说明后重新分发，也不要把聚合规则笼统标成 MIT。

4.0 一键向导首次从官方 GitHub API 解析 `release` 完整提交，再持久锁定该 SHA；显式 `--route-release-sha` 可选择另一代。其实际规则许可材料随该代保留，不把新发布称为已经人工审计的默认版本。导出规则不自动应用到 Cage、系统代理或独立客户端。

定期更新器可定期解析新 `release`，通过新鲜度、摘要和语义检查后保存独立导出与当前／前一代指针；相关来源及许可材料随导出保留。安装重跑优先复用有效更新结果，`client_applied` 和 `cage_applied` 仍为 `false`。

固定 Git 提交和 SHA-256 校验用于锁定来源及检查内容完整性，不是独立发布者签名，也不是对所有规则内容的安全审计。显式选择其他提交时，不代表该提交已经经过本交付包的源代码审查。

## 原有服务端组件

Magpie、Nginx、cloudflared、Caddy、Docker 与官方 Claude Code 均由各自的官方发行渠道提供，本包通过既有控制器或客户端调用它们。镜像摘要锁定、使用授权及来源边界继续以 `README_zh.md`、`MULTIUSER_zh.md` 和供应商官方许可为准。

4.0 Anthropic API 账户录入对照 [Magpie 固定提交](https://github.com/yetone/magpie/tree/a8fa771a63d1b337d52c5376544c4ea11236da76)的本机管理接口与原生账户结构实现，运行时验证能力和读回结果。Magpie 的 [MIT 许可](https://github.com/yetone/magpie/blob/a8fa771a63d1b337d52c5376544c4ea11236da76/LICENSE)不包含免费模型调用或多人转供授权；本流程不把 Claude Pro/Max OAuth 作为 Anthropic Console API Key。

## 定期来源同步与运行升级（4.2 引入）

新一键任务默认 `auto`，每天目标机器本地 03:30 调度，Linux 随机延迟最多 30 分钟、macOS 固定偏移 0–30 分钟。4.9 新任务默认缓存六个来源；已有明确保存的来源选择继续保留。默认来源是：

| 仓库 | 源码渠道 |
| --- | --- |
| [yetone/magpie](https://github.com/yetone/magpie) | `main` |
| [Lee-xeo/Claude-Cage](https://github.com/Lee-xeo/Claude-Cage) | `main` |
| [ryuu-restart/agent-route](https://github.com/ryuu-restart/agent-route) | `master` |
| [motiful/cc-gateway](https://github.com/motiful/cc-gateway) | `main` |
| [suyuan2022/suyuan-skill](https://github.com/suyuan2022/suyuan-skill) | `main`，仅源码缓存；执行技能仍固定为上述审核提交 |
| [anthropics/claude-plugins-official](https://github.com/anthropics/claude-plugins-official) | `main`，仅源码缓存；Channels 执行内容仍固定为审核提交 |

缓存固定到完整提交，记录 SHA-256，验证归档结构并保留当前和前一代。归档不解包执行，也不合并进适配器；下载得到的新提交不自动成为本包已审查基线，传输与内容校验不等于发布者签名。上游源码内的许可和声明保留在完整归档中，再分发时仍需依相应上游材料处理。

服务端运行镜像、受管理本机 Claude CLI 和独立 AgentRoute 规则由各自适配器检查后升级，不能从源码缓存成功推断运行版本已改变。Cage 应用／VM 手工维护，外部 CLI、Docker Engine、Compose、Python 和宿主系统不由定期任务接管。4.5 已提供工具包自身的签名更新机制，发布源与发布者信任根默认未配置；经管理员独立核验后可使用指定 HTTPS 源或离线签名包。旧完整安装的 `updates.py init`、调度核验和故障边界见 [UPDATES_zh.md](UPDATES_zh.md)。

## 工具包自身的签名发布（4.5 引入）

`packaging/release_sign.py` 调用标准 GnuPG 创建发布者身份并对 Red Magic 源码发布清单生成 OpenPGP 分离签名；`provisioning/toolkit_release.py` 使用管理员明确固定的公钥指纹验证签名，再核对工件摘要、源码白名单、版本序号和发布批次。私钥由发布者在源码及输出目录之外保管，不打入 ZIP、`.run` 或签名源码包；客户端不从同一个更新地址取钥后自动信任。

**Red Magic 的发布签名不替代上游的发行签名、平台签名、原始许可或用户使用授权。** Claude Code 仍按上述 Anthropic 发布验证流程核验；Cage、Mihomo、AgentRoute、镜像和 Python 各自保留原有来源、验证范围及许可材料。签名过的 Red Magic 适配器也不能使缓存的新上游提交自动成为已经人工审查的基线。

首次信任依赖管理员通过独立渠道核对发布者完整指纹。自建密钥签名只能证明相应密钥签署了文件，不能自行证明第三方身份或官方认可。此交付没有建立公网发布服务，没有预置开发私钥或自动信任开发签名；发布、验证、10%→50%→100% 分批开放与本次验证范围见 [RELEASES_zh.md](RELEASES_zh.md)。GnuPG 的工具协议参考其[机器可读输入输出文档](https://www.gnupg.org/documentation/manuals/gnupg/GPG-Input-and-Output.html)及[状态格式说明](https://github.com/gpg/gnupg/blob/master/doc/DETAILS)。

## Python 自举

Linux 缺失依赖由系统 APT 源提供 Python、CA 证书和 gnupg。Mac 缺少 Python 3.10+ 时，下载 [Python.org Python 3.14.10](https://www.python.org/downloads/release/python-31410/)官方 PKG，固定 SHA256 为 `286c7018aa2730f6747ca433dccdc2b31be45f078a9ea0ffa44d5f06368fd2d7`，验证官方公布的 PSF Developer ID `BMM5U3QVKW` 与系统信任检查。Python 使用其发行包附带的 [PSF 许可及相关许可材料](https://docs.python.org/3/license.html)。本套件不重新授权或去除这些材料。

各项下载校验、协议探测和本地测试不代表已经在用户服务器、Cage 或模型账户完成部署。真实执行范围与待验收条件见 [VALIDATION.md](VALIDATION.md)。


## Claude Code Channels 与 Bun（4.9）

消息接入通过官方 Claude Code 的插件管理命令安装 [anthropics/claude-plugins-official](https://github.com/anthropics/claude-plugins-official) 中的 Telegram／Discord 插件。审核提交为 `b5b01ac4f889fec0c4c6bb89f27ca7c8574473f6`，关键文件摘要保存在 `provisioning/channels_plugins.py`。本安装包不重新分发这些插件源码，也不修改其官方插件 ID、许可证或原作者信息；原插件的许可和依赖声明随上游安装内容保留。

[Bun](https://github.com/oven-sh/bun) 作为独立运行时按其官方发行物与随附许可使用。本包不包含 Bun 二进制：优先核验已有运行时，缺失时可将明确版本安装到个人私有目录，并保存官方 ZIP 摘要和本地二进制摘要。它的官方发行物摘要用于核对下载完整性，不等同于 Red Magic 的发布签名。

Channels 的功能、认证方式和组织控制以[官方 Channels 文档](https://code.claude.com/docs/en/channels)与[官方插件命令文档](https://code.claude.com/docs/en/plugins/cli-reference)为准。Red Magic 的菜单名称不替代第三方账户、服务名称或官方插件标识。
## Red Magic 4.11 新增组件说明

- **CC Desk Tunnel**：`https://github.com/sun168567/cc-desk-tunnel`，审核版本 `v0.3.17`，固定提交 `e5386a8f4e105a0c13a4ba1ff791e99c7ede17b7`。Apache-2.0 原文与 NOTICE 保存于 `integrations/cc_desk/`；源码在明确选择此角色后下载并核对固定归档 SHA256。Red Magic 对消息入场、回执、受限入口和界面名称的修改在安装后的 `RED_MAGIC_CHANGES.md` 记录。原作者及许可证身份不因产品名称替换而删除。
- **Node.js 24.22.3**：可选受管桌面运行时，按需从 `nodejs.org` 下载 Linux x64／arm64 官方归档，内置固定 SHA256；程序与归档内许可证保留。并未把 Node 二进制伪称为 Red Magic 自研组件。
- **PyCA cryptography 50.0.2、cffi 2.1.1、pycparser 3.0、typing_extensions 4.16.0**：消息记录与备份的可选 Python 运行依赖。在私有虚拟环境按固定版本与 wheel SHA256 安装，许可证随各自软件包保留；不修改系统 Python。`typing_extensions` 仅在 Python 3.11 以下按条件安装。

上文原有来源、许可和兼容性说明继续适用。


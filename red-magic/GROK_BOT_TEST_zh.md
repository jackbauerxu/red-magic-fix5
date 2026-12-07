# Red Magic：交给 Grok Bot 的真实环境测试手册

**你只需要把同一批次的安装资料交给自己的 Grok Bot，再复制文末的任务说明。** Bot 先检查包和环境，再运行本包已有的严格验收。环境不满足或缺少本人授权资料时，返回具体的阻塞项；这份手册本身不表示已经连接 Grok Bot，也不表示已经在其电脑上测试通过。

## 4.25 本轮固定测试范围

只继续启动仓库与运行升级、租户隔离、Claude 规则实际应用、Mac 后台／生产发布、GUI、迁移与异地备份及本环境独立复测。中央服务器真实部署和数据库容量扩展等未选项搁置；不要因旧计划描述自动扩大任务。使用新的私有目录，保留旧安装及历史证据。

重点复测：Node 官方完整发行索引选取稳定版，Desk legacy→canonical 保留旧字节并使旧报告失效；运行升级历史的当前／归档容量、预览变化、原编号查询及不确定移动结果；记录中心 SSH＋Caddy 切换、源停写排空、回退后再次迁移、目标提交回执丢失与禁止启用旧源；独立 VM 固定协议及资源检查不允许宿主回退；真实 Mihomo 重载、恢复和重启后的只读查询。GUI 的实际执行数、全量回归及仓库当次刷新结果应从同批报告读取。Mac 原生生命周期、签名和公证需真实 Mac 与已有钥匙串身份；第二台机器与公共 S3 验收需要明确目标。

本轮未授权在测试中发送客户消息、真实 Telegram 通知、重启主机或替换现有生产服务。生产外部步骤应使用原已授权的明确目标和范围，不能用生成的测试身份冒认发布者。测试包准备与浏览器连接状态要单列，未看到接收或运行回执不能称为已送达 Grok。

## 1. 你需要提供什么

| 文件 | 用途 |
| --- | --- |
| `Red-Magic.zip` | 本次完整源码包，解压后的顶层目录是 `red-magic` |
| `Red-Magic-Verification.json` | 同批交付的文件大小、SHA-256、源码摘要和已有验证范围 |
| `Red-Magic-Setup.run`，可选 | 如需检查正式入口的帮助和菜单，另附同批安装器；严格源码验收只需要前两个文件 |

不要混用不同批次。Bot 应读取交付文件中的实际版本与摘要，不应根据聊天里的“最新版”、文件名或旧截图判断版本。若核验文件缺失、格式不符、出现多个同名记录，或 SHA-256、长度不匹配，就先停止运行包内代码，返回 `blocked: package_verification_failed`。

交付核验文件中的历史测试结果属于原环境。**Grok Bot 必须在当前电脑重新产生自己的报告。** SHA-256 用于核对传输内容；随包附带的摘要文件不能单独证明发布者身份。是否已经正式签名，以本次交付说明和独立可信的发布者验签结果为准。

## 2. 先确认 Grok Bot 的电脑适合做哪一层测试

官方说明：Grok Bot 提供带浏览器、终端和文件的持久云电脑；同一账号的多个 Bot 共享这台电脑、文件、浏览器登录状态及命令行凭据。单独开一个 Bot、一个屏幕或一个文件夹，都不构成客户之间的系统隔离。参见 [Computer and Apps](https://docs.x.ai/grok-bot/computer-and-apps) 和 [FAQ](https://docs.x.ai/grok-bot/faq)。

因此，先用一个新建的私有目录测试本包。不要搜索其他 Bot 的文件、浏览器登录、密钥或生产安装。需要真实登录时，由本人使用平台提供的接管或安全凭据方式完成；普通聊天不接收密码、一次性验证码和 API Key。

以下条件须由 Bot 在目标电脑读取，不能从官方功能介绍推断：

| 只读检查 | 结果如何影响测试 |
| --- | --- |
| 操作系统、架构、Python 版本、当前 UID | 严格完整回归使用 Linux 普通用户；本包 CI 参考环境为 Ubuntu 24.04、Python 3.12。只有 root 时先记录阻塞，不能用 root 完整回归冒充普通用户验收 |
| 允许的工作目录、可用空间、当前用户写权限 | 在该目录新建 `0700` 私有测试目录，源码、依赖和报告分别存放；不覆盖旧安装 |
| `gpg`、`gpgconf`、`nginx`、`node` 的实际路径和版本 | 严格验收需要实际工具；不能用同名空脚本或模拟返回值替代 |
| Python Playwright、Chromium 路径与可执行性 | 现有浏览器和自动化依赖必须能在当前环境实际工作；只发现文件不算页面验收通过 |
| 本机回环端口、浏览器启动和进程权限 | 程序测试需要真实本机服务与浏览器。被平台禁止时返回阻塞，不修改安全策略或用远端截图代替 |
| `systemctl --user` 与用户会话条件 | 影响受管工作区后台服务和开机观察；没有 systemd 不一定阻止源码严格回归，但不能宣称后台开机验收完成 |
| 所需依赖站点的 DNS、TLS 与下载可达性 | 只检查本次依赖的正常下载地址，不扫描外网。网络受限时列出具体依赖和失败原因 |

读取版本和工具位置即可，不需要打印完整环境变量、进程命令行、浏览器配置或机器凭据。只读预检结束后，实际测试会创建私有临时文件、启动测试自己的本机进程，并在签名专项中创建临时测试密钥；这些行为与“只读检查环境”分开记录。

## 3. 校验并安全解压

下面的操作由 Bot 在其获准工作目录完成：

1. 确认收到的 ZIP 与核验 JSON 都是当前任务提供的普通文件；保留原文件，不执行 `.run`。
2. 从 JSON 的 `files` 列表读取唯一的 `name == "Red-Magic.zip"` 记录，对 ZIP 的实际字节数和 SHA-256 逐项比较。附带 `.run` 时同样核对其对应记录。
3. 使用 `mktemp -d` 建立新的私有测试目录，权限为 `0700`。不要修改系统 `HOME` 或现有项目目录来迁就测试。
4. 解压前检查 ZIP 目录项：顶层只能是 `red-magic`；拒绝绝对路径、`..`、反斜线歧义、重复路径、符号链接及设备条目。只向新建空目录解压，不覆盖任何文件。
5. 进入新目录里的 `red-magic`，核对随包 `SHA256SUMS`，阅读 [CI_zh.md](CI_zh.md) 和当前 `packaging/verify.py`。首次运行前确认操作范围仅为本包测试。

核对外层文件摘要之后，源码内部清单用于发现遗漏或损坏；它不替代可信来源判断。不要通过重新生成 `SHA256SUMS`、改写核验 JSON 或删除不匹配文件来“修好”一次失败的校验。

可记录这些路径，以下命令中的变量均由 Bot 填入实际值：

```bash
red_magic_test_root="/实际的新建私有测试目录"
red_magic_source="$red_magic_test_root/red-magic"
red_magic_python="/实际使用的普通用户Python路径"
red_magic_nginx="/实际nginx路径"
red_magic_chromium="/实际Chromium路径"
```

以上是路径示例，不能原样执行占位内容。测试报告应位于源码之外，例如 `$red_magic_test_root/strict-report`；该目录不能包含源码，且必须为空、属于当前用户、权限为 `0700`。

## 4. 正常准备依赖，不降低验收门槛

优先使用当前环境已有、来源可核验的工具。若允许安装测试依赖，在测试目录建立独立 Python 虚拟环境；不要更改共享系统 Python。参考当前 `packaging/setup_ci.py` 中的 CI 配方，并保持它指定的依赖版本。

本版 CI 使用 `playwright==1.65.1` 与对应 Chromium，系统侧需要 Nginx、GnuPG、Node.js 及浏览器运行库。完整固定项以这份源码里的 CI 配方为准。可选记录中心的密码学运行依赖使用 `provisioning/audit-requirements.txt` 中的版本和哈希；如实际测试需要补装，保留 `--only-binary=:all:` 和 `--require-hashes`，不能为了下载成功随意替换版本或删除哈希。

典型的私有 Python 依赖准备如下，前提是预检已确认平台允许这些普通依赖下载：

```bash
python3 -m venv "$red_magic_test_root/venv"
red_magic_python="$red_magic_test_root/venv/bin/python"
"$red_magic_python" -m pip install --disable-pip-version-check 'playwright==1.65.1'
"$red_magic_python" -m pip install --only-binary=:all: --require-hashes \
  -r "$red_magic_source/provisioning/audit-requirements.txt"
PLAYWRIGHT_BROWSERS_PATH="$red_magic_test_root/browsers" \
  "$red_magic_python" -m playwright install chromium
```

若使用上面的独立浏览器目录，后续查询 Chromium 路径时也传入同一个 `PLAYWRIGHT_BROWSERS_PATH`，再把实际可执行文件路径交给 `CGK_TEST_CHROMIUM`。不要把平台自带浏览器界面当作本包的 Playwright 依赖已经齐全。

CI 在可管理的 Ubuntu 机器上通过系统包管理器安装 `nginx gnupg libatomic1 nodejs`，并用 Playwright 正常准备浏览器依赖。Grok Bot 的共享电脑未必允许这些系统操作。缺少库或权限时，报告具体阻塞，由用户选择具备条件的测试环境；不要自行更改宿主机安全策略、取得额外权限、重启共享电脑或启动系统 Nginx 服务。严格测试使用自己的临时本机 Nginx 实例。

## 5. 在当前电脑真实运行严格验收

在新解压的源码目录运行，使用实际工具路径：

```bash
cd "$red_magic_source"
GATEWAY_TEST_NGINX="$red_magic_nginx" \
CGK_TEST_CHROMIUM="$red_magic_chromium" \
  "$red_magic_python" packaging/verify.py --strict \
  --report-dir "$red_magic_test_root/strict-report"
red_magic_exit_code=$?
```

需要保存控制台输出时，在测试目录另建仅本人可读写的日志，不放进预期为空的报告目录。原样保留退出码；不要用 `|| true`、关闭浏览器项目、删除失败用例或改成普通模式后继续报严格通过。运行过程中可以汇报进度，但不要并行修改这份源码。

只有同时满足以下条件，才可以说“本次 Grok Bot 环境的严格源码验收通过”：

- 命令确实在当前电脑执行，退出码为 `0`。
- 新生成的 `report.json` 中，`status == "passed"`、`strict == true`、`strict_required_passed == true`。
- `verified_source_unchanged == true`，`source.digest` 及逐文件清单能对应本次解压的源码。
- 浏览器、Nginx、密码学和真实签名专项实际执行，所有必需项目满足程序自己的门槛；报告完整保留失败、错误与跳过列表。

普通用户模式按程序现有规则单独记录 root 拒绝启动专项的跳过；这不等于该专项已执行。只有目标环境本身允许对应管理员检查时，才按 [CI_zh.md](CI_zh.md) 独立执行该项。不要为了减少跳过数量把整个测试套件改成 root 运行。

签名专项自动使用临时 **TEST ONLY** 身份；通过表示真实签名机制经过本次测试，**不表示安装包已获得正式发布签名**。本任务不创建正式发布者身份、不发布候选包、不启用远端自动更新，也不购买任何资源。

若环境阻止套件启动，能生成严格失败报告时保留该报告；连报告都无法生成时，单独说明“验收未运行／未产生报告”及原始原因。不要手写一个 `report.json` 充当程序结果。修复代码必须另建副本、重新计算摘要并重新验收，原失败证据保留。

## 6. 再检查本版入口与真实工作区

严格源码回归与实际客户工作区验收是两层结果。前者使用测试数据，不能代替真实 Claude 任务、真实消息回传、公网登录、客户隔离或机器开机测试。

### 运行与验收中心

普通用户菜单 **w**，或 **s → 9**，打开本机浏览器中心。源代码入口是：

```bash
"$red_magic_python" oneclick.py operations \
  --state-dir "$red_magic_test_root/operations" --action status
```

这里明确使用本次测试专属的运行中心配置目录，避免读取共享账号下其他任务保存的目录选择。没有选择过目录时，应显示尚未配置；不能把空页面当作工作区健康。确有本次任务授权的受管工作区时，明确提供其原目录：

```bash
"$red_magic_python" oneclick.py operations \
  --state-dir "$red_magic_test_root/operations" \
  --desk-state-dir "/实际受管工作区状态目录" --open-browser
```

只选择本人授权的实例。可用目录参数还有 `--audit-state-dir`、`--acceptance-state-dir`（个人四步验收）和 `--desk-acceptance-state-dir`（受管五步验收）。默认回环端口为 `17647`，使用终端的一次性登录码。页面显示状态、诊断和待办，不自动执行服务变更或人为验收。4.19 另提供六项需要预览和明确确认的维护动作；测试时只对本次授权的测试实例操作，记录实际服务结果及持久操作编号，断线后查询原编号，不通过新建任务重试未知结果。原 `.run` 入口对应 `--operations`；受管维护菜单 **w** 也会带入当前实例。更多说明见 [OPERATIONS_zh.md](OPERATIONS_zh.md)。

### 受管工作区五步验收

只有已经准备好、客户与专属系统用户绑定正确、且本次获准测试的 Linux 工作区，才继续：

```bash
"$red_magic_python" oneclick.py desk-acceptance \
  --desk-state-dir "/实际受管工作区状态目录" --action status --json

"$red_magic_python" oneclick.py desk-acceptance \
  --desk-state-dir "/实际受管工作区状态目录" \
  --action begin --project "/实际测试项目目录"
```

原 `.run` 入口对应 `--desk-acceptance`，受管维护菜单 **a** 可打开交互向导。验收记录默认放在原工作区的 `acceptance` 子目录；自定义时每步带同一个 `--state-dir`。项目恢复记录默认另存于该验收目录的同级目录，名称为原目录名加 `-project-recovery`，例如 `acceptance-project-recovery`；也可为 `drill` 明确指定 `--recovery-state-dir`。

| 步骤 | 能记录通过之前必须实际完成的事 |
| --- | --- |
| `begin` | 对该实例检查运行条件并绑定本次项目 |
| `record-task` | 本人使用该工作区的真实 Claude 会话完成提示中的任务与实际开发小任务；Bot 不能手写标记文件替代模型任务 |
| `record-reconnect` | 本人实际断开再连接同一工作区，并确认原项目可继续操作 |
| `drill` | 明确停止该测试实例后，使用隐藏口令或 `0600` 私有口令文件完成真实加密备份与新目录恢复 |
| `prepare-reboot` / `record-reboot` | 先留存检查点，由机器所有者按正常管理流程安排真实重启，再核对重启后状态；两个入口都不会执行重启 |

`--confirm` 仅用于真实任务、重连和重启的本人声明。Bot 不得为了让记录变绿自动加上此参数。记录标注 `user_attested` 的部分包含本人确认，并不独立证明模型供应商、公网访问或无人值守开机。

**本次 Grok Bot 测试不要自动重启其共享电脑。** 没有安全安排实际重启时，重启项保持未完成；没有本人 Claude 授权、专属客户用户、项目或公网资料时，对应项明确 `blocked`。其他可独立执行的源码检查仍继续，不必因为公网资料缺失就取消全部测试。多个共享同一系统用户的 Bot 不能用来宣称已完成多客户系统隔离测试。

## 7. Bot 最后应交回什么

1. 当前机器实际运行产生的 `report.json`；如未生成，直接写“未生成”，不得用上传时已有的 Verification 替代。
2. 本次文件名、版本、ZIP 长度和 SHA-256、`source.digest`、开始与结束时间、实际 Python／工具版本和命令退出码。
3. 通过、失败、错误、跳过数量及具体列表，严格门槛是否通过；将依赖、权限或网络阻塞与程序断言失败分别解释。
4. 本版菜单／页面的实际检查范围，真实工作区步骤哪些做过、哪些待本人操作，以及重启、公网、多客户、真实通知、正式签名等未验收项。
5. 如需协助修复，附最小脱敏诊断片段。原始日志留在私有测试目录；不附其他客户消息、令牌、连接文件、浏览器 Cookie、测试私钥或生产凭据。

完整原始报告不应被改成“脱敏后的成功报告”。如报告含必须遮盖的机器路径，保留私有原件，另外输出明确标为“脱敏副本”的文件，说明遮盖范围。成功和失败都要保留原始事实。

## 8. 直接复制给 Grok Bot

```text
请在你的真实云电脑中测试我本次上传的 Red Magic。附件包括同批 Red-Magic.zip 和 Red-Magic-Verification.json；如有 Red-Magic-Setup.run，也只使用这同批文件。不要仅根据附带报告说已经通过。

先只读检查：Linux/架构、Python、普通用户 UID、获准工作目录和空间、gpg/gpgconf、nginx、Node.js、Playwright/Chromium、systemd 用户管理器及必要依赖下载网络。只检查本任务范围，不搜索其他 Bot 的文件、会话、凭据或环境变量；同一账号 Bots 共享电脑不算客户隔离。

从 Verification 的 files 中核对 ZIP 的唯一记录、长度和 SHA-256。失败就停止运行包内代码。在新的 0700 私有目录安全解压，顶层应为 red-magic；拒绝路径穿越、重复路径、链接和异常文件，不能覆盖旧安装。核对 SHA256SUMS，并读包内 GROK_BOT_TEST_zh.md、CI_zh.md 和严格验收实现。

优先使用已有依赖。确有需要且环境正常允许时，可在本任务私有 venv 中按当前 CI 固定版本及哈希准备测试依赖。缺少系统权限、真实工具或依赖网络就明确 blocked；不绕过平台安全限制，不修改安全策略，不用替身工具或旧报告。

以普通用户，在本次原样源码上真实运行 packaging/verify.py --strict。GATEWAY_TEST_NGINX 与 CGK_TEST_CHROMIUM 指向实际可执行文件；报告目录放在源码之外的新空 0700 目录。保留真实退出码、全部失败和跳过。不要删测试、改严格门槛、伪造结果或把普通模式称为严格通过。修改源码须另存副本并重新验收。

随后按现有 oneclick.py operations 与 desk-acceptance 入口说明检查本版范围。operations 的 --state-dir 使用本次测试的新私有配置目录，避免读取共享账号已有选择；有我明确授权的实际实例才读取其状态。真实 Claude 登录、模型任务、断线重连由本人完成；不要伪造任务标记或自动加 --confirm。没有凭据、专属客户用户、公网资料或重启安排时，把相应验收留为 blocked。不要自动重启共享电脑，不发送消息给第三方，不发布、不购买、不充值，不启用生产自动更新。

返回当前机器新生成的 report.json（没有则说明未生成）、包与源码摘要、实际工具版本、退出码、通过/失败/错误/跳过列表，以及仍未做的真实环境步骤。原始日志私有保存，只向我提供脱敏的必要诊断；不要上传密钥、客户消息、连接文件、Cookie 或测试私钥。请区分：严格源码测试结果、包含本人声明的真实使用记录、以及仍未完成的生产验收。
```

这份任务说明可以直接交给你的 Grok Bot；Red Magic 不会代替你发送它。Grok Bot 是否能接受附件、运行命令和完成上述步骤，应以你账号的实际功能与当次执行结果为准。产品范围参见官方 [Overview](https://docs.x.ai/grok-bot/overview)。

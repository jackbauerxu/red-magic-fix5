# Red Magic：Mac 托管后端与 LaunchAgent

Mac 可以运行消息记录中心，以及由本人普通系统用户持有的受管工作区。后台管理沿用 `service-install`、`service-start`、`service-stop`、`service-disable`、`service-status` 接口。Linux 使用原 systemd 后端；Mac 使用当前用户的 LaunchAgent。

## 运行条件与范围

- 使用已有 Python 3.10 或更高版本，且该 Python 支持 `venv` 和 `ensurepip`。不会改动系统 Python。
- 受管工作区按本机架构取得固定 Node 24.22.3；Apple Silicon 与 Intel 使用各自的官方归档和固定 SHA-256。Linux 运行时不能直接搬到 Mac 继续用。
- 消息记录中心继续使用独立 Python 环境和有摘要约束的加密依赖；依赖或加密自检失败会阻止启动。
- 后台入口需要当前普通用户已经登录 Mac 桌面，且 `gui/<UID>` 的 launchd 域可用。SSH 登录并不保证这个域存在。
- 每个受管工作区继续遵守原客户与系统账号绑定。LaunchAgent 是进程管理能力，不能单独作为恶意租户隔离证明。

Apple 的用户代理会在用户登录时载入、注销时终止。关闭启动用的终端不会停止已登记进程；退出该 Mac 用户、机器休眠、断网或关机仍会影响服务。本入口不自动安装 root LaunchDaemon，不宣称无人登录开机服务或断电恢复已经验收。[Apple 文档](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html)

## 准备后启用后台

先通过完整的 Red Magic 安装向导准备记录中心或受管工作区，完成所需依赖、客户绑定和工作区构建。用同一个普通用户管理原状态目录。下面的路径都需换成自己的原目录：

```bash
bash ./Red-Magic-Setup.run --audit --state-dir /自己的/记录中心 --action service-install
bash ./Red-Magic-Setup.run --desk --state-dir /自己的/工作区 --action service-install
```

安装成功必须观察到实际运行进程，随后现有管理入口再检查本地应用协议。写出 plist、launchctl 返回成功、进程有 PID、本地应用接受连接是不同的事实；其中任何一步未确认都会保留未完成状态。

| 操作 | 当前行为 |
| --- | --- |
| `service-install` | 登记本实例的 LaunchAgent、启用登录启动、启动并核验进程；相同已就绪配置不会重启 |
| `service-status` | 只读检查登记文件、归属、实际 launchd 状态和 PID，不创建实例或下载依赖 |
| `service-stop` | 卸载当前实例的已核验 job，停止当前进程；保留下次登录的启用设置 |
| `service-start` | 启动已登记实例；如果原来停用了登录启动，本次手动启动不会永久改回启用 |
| `service-disable` | 停止本实例，并关闭它的登录启动；保留配置、项目与消息记录 |

每个角色和状态目录有独立名称，配置位于当前系统账号的 `~/Library/LaunchAgents/com.red-magic.<角色>.<身份>.plist`。身份由状态目录、角色和 UID 计算；不会采用客户端输入的任意服务名或任意命令。

## 服务文件和状态核验

plist 为当前用户所有、权限 `0600`。现有同名服务、被改写的配置、符号链接、共享写权限和不匹配的启动参数都不能被接管。实际启动使用固定持久源码、固定解释器及 `env -i`，不继承调用者的模型 Key、代理密码、`NODE_OPTIONS` 或 Python 注入环境。

后台输出不写入公共日志文件；对话内容继续进入各自经过鉴权的中央记录与加密待传队列。崩溃重启使用 launchd 的受控节流；失败的首次安装会尝试关闭本实例的自动重启，而不是把已写文件称作运行成功。更新已有服务失败时，会尝试恢复先前登记和先前运行状态，并保存实际恢复结果。

运行状态核验解析 `launchctl print` 的当前 job 路径、程序、完整参数和进程状态，并读取该 GUI 域的禁用记录。未知、重复、缺失或不受支持的输出格式会阻止成功声明；将来 macOS 改变诊断格式时，应重新适配和原生验收。

## 仓库定期检查

Mac 受管工作区与记录中心可通过原更新管理入口登记本人 LaunchAgent 定期检查。源码检查和缓存、实际运行组件切换仍按各自验证条件执行；定时任务存在不证明全部上游任意新版本都兼容。

## Mac 原生验收

完整工具包和 Mac 构建套件都提供 `packaging/validate_macos_backend.py`。在 Mac 上对已经登记的实例执行：

```bash
python3 packaging/validate_macos_backend.py \
  --toolkit /自己的/完整Red-Magic程序目录 \
  --state-dir /自己的/记录中心 \
  --role audit \
  --output /自己的/新验收记录.json
```

默认只读，结果是 `observed`；即使应用可连接，也不会声称完成服务生命周期验收。原报告文件不能覆盖，每次需要新的输出路径。

选择空闲实例，显式增加 `--exercise-lifecycle` 后，才进行启用启动、停止、再次启动、停用、保留停用状态的一次启动，以及恢复原运行和登录启动设置。`--role desk` 使用工作区实例。此操作会短暂影响该实例；已配置的记录中心检查、通知或备份后台任务可能随服务运行。

验收报告绑定实际工具包输入和验证器摘要。只有真实 Mac、实际 launchctl 操作、稳定进程及本地应用协议检查全部完成，并恢复原状态后，才记录 `status=passed`、`lifecycle_verified=true`。Linux、root、未登录桌面会话、未登记实例或未完成配置都会明确返回待目标环境处理。测试中的 launchctl 协议替身不构成真机通过。

本验收不提交模型任务，也不把已配置后台任务的外部效果宣称为已核验；真实模型、通知接收、异地备份目的端、公开入口和重启恢复仍有各自证据。Mac 构建套件中的 ad-hoc 开发签名也不等同于 Developer ID 生产签名或 Apple 公证。

Node Darwin 归档摘要来自 [Node.js 24.22.3 官方签名摘要](https://nodejs.org/en/blog/release/v24.22.3)。

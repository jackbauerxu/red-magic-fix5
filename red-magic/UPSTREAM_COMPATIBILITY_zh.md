# 上游候选与兼容迁移

Red Magic 的默认启动入口继续同步全部 17 个公共仓库的最新源码。每次同步后会生成兼容清单，固定每个候选的完整提交 SHA、压缩包 SHA256、内容树 SHA256 和适配契约摘要。源码下载成功只代表缓存更新；运行版本、服务健康和生产验收分别记录。

## 实际调用链

`startup_updates.run` 完成 17 仓库同步后，调用 `upstream_compatibility.check` 和 `validate`。只读 `status` 不访问网络、不启动进程、不创建目录。源码缓存轮转、文件摘要改变、契约或适配器文件改变，都会使原候选记录失效；必须重新固定候选，不会悄悄改用另一份源码。

已绑定运行更新策略的安装，仍由 `updates.run_updates` 接受启动入口、定时器和显式更新命令。它的 `_runtime` 统一进入 `upstream_compatibility.coordinate_runtime`，因此定时器不会绕过兼容门。协调器读取并核对同一个已持久化策略，保留 `off`、`check` 和自动模式的既有含义。

4.24 为记录中心与托管工作区加入 `managed_runtime_updates`。安装身份固定到同一状态目录、系统用户和客户绑定；首次实际启动登记 `auto`，已有 `off`／`check` 保留。服务尚未开始处理请求时，以及明确的 GUI 兼容运行／维护任务，调用同一组受控适配器。其他 PID 正在运行、无法证明服务归属或仍有未完成事务时，不停止服务抢占升级。正在启动的受管服务只能在本进程确实拥有该服务 PID 的临时上下文中更新，环境变量和磁盘回执不能伪造此授权。

源码缓存和运行策略现在是两份记录。兼容 `check/validate` 仍只证明来源；`run` 绑定到 `audit`／`desk` 的真实运行协调器，不再永久返回“仅源码”。停用运行更新也不取消未完成事务的启动守卫。

### 4.25 的发现与归档修复

Node 的默认最新发布发现改为完整读取官方 `https://nodejs.org/dist/index.json`，在 2 MiB、4096 条记录的硬上限内验证所有条目，按语义版本选择最高稳定版本，再固定 GitHub 提交。任何完整性或格式问题、超限、无稳定版及最高版本缺少 `src` 都阻断；不使用分页前缀冒充完整结果。官方完整索引的依据是 [Node 发布流程](https://github.com/nodejs/node/blob/main/doc/contributing/releases.md)及 [Node 发行索引生成器](https://github.com/nodejs/nodejs-dist-indexer)。Node 24 的 Desk 运行适配范围没有扩大。

Desk 的缓存下载与已审构建统一为固定完整 commit 的 codeload `tar.gz`，避免 GitHub API 返回 `legacy.tar.gz` 时只因归档表示不同而被准确的摘要门阻断。现有 schema 1 缓存可直接读取；迁移在独立目录完整校验新归档之后，原子切换包含表示映射的 schema 2 指针，保留当前和上一提交的旧归档。中断可恢复，回滚选择对应表示，损坏不会触发摘要降级。

`upstream_compatibility` 继续要求 Desk 的压缩包 SHA256 精确匹配审阅锁。它不接受任意摘要，也不以内容树或相对成员相同替代压缩包身份。同一提交切换归档表示后，旧兼容记录因候选摘要变化而失效；重新 `check/validate` 才能获得 `source_verified`，仍保留 `runtime_validation_passed=false`。新来源字节满足审阅契约，才解决实际阻断原因。

## 各类候选的边界

| 组件 | 本版契约与运行更新行为 |
| --- | --- |
| Magpie | 固定仓库候选与已审阅提交；镜像另按发布者和不可变 digest 发现。新的镜像应用协议尚没有完整候选隔离验收适配器，返回 `needs_adapter`，保留现有镜像。 |
| Claude Cage | 固定审阅提交；应用和虚拟机迁移需要受支持的平台流程，不执行新仓库脚本。 |
| AgentRoute | 源码提交与规则发布提交分开。实际数据更新先发现并固定发布 SHA，再交给现有适配器校验 manifest、index、规则内容、许可与 strict 导出；验证完成后原子切换导出指针。 |
| cc-gateway | 仓库新代码须随审阅后的工具包适配器发布；不会把下载的反向代理代码直接并入控制面。 |
| claude-cleanup | 审阅固定源码随受信任工具包更新；候选缓存不会触发清理客户数据。 |
| Claude Channels | 已审阅插件与固定 Bun 配对；未知插件提交需要新适配器。 |
| cc-desk | 固定 `abee9d0ffa62130664f9e97f70d8efb81a6b2bd1` 和归档 SHA256 `6e48dc5c3ed514d7c0e45c6a8387674e297ad98fb5be377013d31bda5975852d`。允许已审旧提交 `e5386a8…` 的源码／元数据事务迁移，候选实际 `npm ci --ignore-scripts`、TypeScript 和 Vite 构建通过后切换。启动和 GUI 自动调用；未知提交仍待适配。 |
| nginx、cloudflared、Caddy | GitHub 源码提交不证明 Docker 二进制身份。镜像候选固定 digest，但新的运行候选在缺少协议验收适配器时保持 `needs_adapter`。 |
| Docker Engine、Docker Compose、Python | 系统包或用户安装保持原所有权；本版没有任意新版本的系统级自动迁移适配器。 |
| Claude Code | 官方 `stable` 渠道，限 `>=2.1.0,<2.2.0` 并保留签名版本下限。原生客户端继续使用 profile CAS 和网关健康事务；Desk 新增独立私有每版本目录、实例选择器 CAS、签名和隔离复验、失败回滚。外部手动指定 CLI 不自动接管。 |
| Node、Bun、Electron | 保持工具包已审阅的精确工具链版本；未知新版本须提供配对适配器和目标平台验证，不直接替换。 |

原生 Claude 的契约是有明确范围的无推理验收：签名、精确版本响应、配置迁移和网关可用性。它不保证未来每个 2.1 补丁版本的所有交互功能，也不表示执行过真实模型对话。新 minor/major、未知应用协议或不能满足当前检查的候选都会保持阻断。

`stable` 是官方稳定通道，可能晚于 GitHub 最新正式发布；状态同时保存实际候选版本，不把它称作所有渠道的绝对最新。Desk 引擎的健康契约是签名、隔离版本响应、选择器与边界策略一致；其升级不发起模型推理，也没有借用 native-client 的网关验收结果。

## 受管数据与边界迁移事务

- **记录中心：** 当前仅实现 SQLite schema 1→2。先通过 SQLite backup API 制作一致副本，保留原始加密密钥，在固定私有 Python 中实际打开候选 `AuditStore`、认证原密钥、运行完整性检查，并核对客户、事件及 token 计数。验证通过后再以目录 inode 和阶段日志切换 `data`，原目录保留。启动后再次验证；失败恢复原目录。旧版本同意记录按现有 schema 规则重确认。未知 schema 保持 `needs_adapter`，不做猜测迁移；本轮未扩大原 512 MiB 数据库上限。
- **工作区源码：** 候选构建不读取连接文件或模型密钥。实例记录只允许版本、已审 commit、构建结果和源码摘要变化；客户、端口、凭据位置及项目历史保持原值。旧源码和旧实例 JSON 都保留，恢复时比较磁盘目录身份和精确元数据摘要。
- **工作区引擎：** 从官方签名元数据固定候选，下载到独立版本目录；隔离验证完成后只更换 `claude_path`。更新期间不修改 provider Key、不重放会话、不重启其他 PID。进程中断后继续原候选，不重新浮动查询另一版本；健康失败恢复原选择器并暂停同一失败版本的自动重试。
- **执行边界：** 已配置的严格边界在源码／CLI 事务内同时迁移。持有实例真实 `flock`，先保存旧、新 policy 和 launcher 字节及 SHA，再调用确定性的预览与 CAS 迁移；客户 identity、资源策略绑定和资源文件都保留。真实 namespace／资源探针失败即回滚。崩溃发生在 policy 和 launcher 两次写入之间也只能恢复已保存的候选。管理员在两次运行之间改变策略时，事务停止，不覆盖其变更。

这三个事务都有停止／空闲检查、独立锁、磁盘余量保护和有界历史。每种事务最多保留 8 次；满额时明确停止创建候选，保留已有代际，不自动删客户历史。audit `check/off` 模式不会让新服务随后绕过协调器，在 live DB 上自行升级旧 schema；须先完成已验证的迁移或继续使用原程序。

数据更新的 `runtime_applied` 指 Red Magic 已激活新的规则导出代际；`client_applied` 和 `cage_applied` 仍为 `false`。它不表示已替用户修改任意代理客户端配置。

## 候选执行隔离

原生自动更新使用与严格租户执行边界相同的固定 Linux namespace/seccomp 构件：用户、PID、网络、IPC、UTS、cgroup 命名空间，清空能力与环境、只读系统目录和根目录、独立临时 HOME、禁止嵌套 user namespace、父进程退出时结束沙箱。只挂载通过文件描述符固定的候选二进制，不挂载真实 HOME、控制状态、宿主容器 socket 或凭据文件。

先运行真实的空沙箱探针，确认命名空间与宿主不同、`NoNewPrivs=1`、能力为空、真实 HOME 不可见。随后在相同边界里运行经过签名校验的候选 `--version`，重新核对制品摘要和返回的精确版本。候选输出限制长度，不作为命令、日志正文或提示词处理。中断、超时或异常都会清理仍存活的探针进程组。

工具归属、内核条件或探针证据不满足要求时，返回 `blocked`，没有宿主执行降级。Mac 的托管后台与 launchd 管理已经有独立实现；本版没有 Mac 上的候选执行强隔离适配器，所以此处不会把 Mac 普通进程启动当成同等隔离验证。

这是共享内核的边界，不宣称 VM 隔离或宿主级内存配额。首次安装已有的显式官方组件安装流程保持原行为；只有通过本协调器的自动运行更新被要求使用新的隔离探针，不能把首次安装日志当成强隔离验收记录。

实现参考官方 bubblewrap 文档，其说明实际保护范围由调用方构造的参数与策略决定：

- <https://github.com/containers/bubblewrap/blob/main/README.md>
- <https://github.com/containers/bubblewrap/blob/main/bwrap.xml>

## 签名工具包升级与恢复

已有受信任的签名工具包升级可能正是获得新适配器的途径。因此只有明确满足以下全部字段的兼容拒绝，才允许继续原有签名工具包事务：`status` 为 `needs_adapter` 或 `blocked`，同时 `runtime_applied=false`、`mutation_started=false`、`pending_transaction=false`、`recovery_required=false`。未配置发布来源或发布者信任的安装仍不会因此获得新信任。

失败、回滚、未完成事务、恢复中、目标变化、用户忙碌或其他延迟仍不允许切换工具包。需要恢复的事务先走原适配器的恢复逻辑，不能用兼容报告跳过。新候选失败时保留旧运行代际；现有 native 和镜像事务各自保留健康失败、回滚和失败版本暂停重试记录。

## GUI 与命令

GUI 对记录中心或工作区使用安装目录，兼容报告保存在该目录的 `compatibility` 子目录；默认源码来自同一系统用户的统一 17 仓库启动缓存。

```bash
python3 oneclick.py compatibility --state-dir /绝对路径/安装目录 --scope desk --action status --no-prompt
python3 oneclick.py compatibility --state-dir /绝对路径/安装目录 --scope desk --action check --no-prompt
python3 oneclick.py compatibility --state-dir /绝对路径/安装目录 --scope desk --action check --sync --no-prompt
python3 oneclick.py compatibility --state-dir /绝对路径/安装目录 --scope desk --action validate --no-prompt
python3 oneclick.py compatibility --state-dir /绝对路径/安装目录 --scope desk --action run --no-prompt
python3 oneclick.py compatibility --state-dir /绝对路径/安装目录 --scope desk --action runtime-status --no-prompt
python3 oneclick.py compatibility --state-dir /绝对路径/安装目录 --scope desk --action runtime-configure --mode check --no-prompt
```

`audit` 使用相同动作。`check` 默认只固定已缓存候选；加 `--sync` 才刷新。`validate` 验证已固定来源的归档结构与审阅身份，输出 `source_verified` 仍保留 `runtime_validation_passed=false`。`run` 自动同步全部 17 仓库并验证；只有安装确实绑定既有运行策略时，才调用对应运行更新事务。`--component` 可用于单项 check/validate，不能把部分仓库冒充完整 run。

外部 CLI 也支持已完成的 `server`、`client`、`native-client` 安装。显式 `--updates-state-dir` 必须与原安装记录中的角色、身份、目标完全一致。`--source-state-dir` 只能选择统一启动缓存或该安装已绑定的维护缓存。不能传任意程序、仓库、URL 或密钥映射。

Python 接口：

```python
check(state_dir, source_state_dir, *, components=None, synchronize=False, progress=None)
status(state_dir)
validate(state_dir, *, component=None, progress=None)
run_auto(state_dir, source_state_dir, *, target=None, progress=None)
```

`target` 是已拥有的 updates 策略目录，或严格形状的 `{role: "audit"|"desk", state_dir: 绝对路径}`；安装绑定由 CLI/GUI 层复核。执行层会再次读取并核对策略。已保存的报告不能授权绕过下一次真实性、隔离或事务检查。`runtime-configure` 必须明确选择 `auto/check/off`，不接受 component 选择或任意运行更新目录。

## 证据与未通过项

源码记录包含完整候选身份、契约摘要、静态验证层级和逐组件阻断原因。运行策略目录的 `compatibility-runtime` 保存有界历史与当次 `running`/完成记录，候选应用目录另外保存实际隔离验证摘要；它们不保存客户对话、API Key 或子进程原始错误输出。

4.24 历史公开源码记录曾通过管理员登记的无凭据 CONNECT 配置接通，早前 16/17 固定提交归档下载和完整校验成功，该版最终刷新为 15/17。失败原因分别是 Node GitHub `latest` 指向 alpha，被稳定版本门拒绝，以及 Electron 触发 GitHub 限流。4.25 修复稳定版发现及 Desk 归档表示；当前版本的逐仓库外网成功数须以交付包内代码摘要匹配的当次报告为准，不能沿用旧版本成功数。此前 Desk 真实 canonical 归档、`npm ci`、TypeScript 和 Vite 构建已通过；Electron 45.4.1 官方归档和客户端运行另有证据。这些结果与运行中的客户服务升级分别记录。

本次开发环境的真实空沙箱探针仍返回 `blocked / sandbox_system_tool_untrusted`。因此原生候选没有在此环境执行或自动激活；没有 namespace／Mac 原生／生产模型／生产发布者身份验收结论。事务回归使用真实私有目录、SQLite、文件锁、重命名、CAS、故障与中断注入；官方制品签名及 namespace 成功场景使用明确测试替身，不替代目标机器验收。证据须按交付报告中的当前代码摘要复核。

官方依据：SQLite 在线备份接口 <https://www.sqlite.org/backup.html>；Node 版本和生产稳定通道 <https://nodejs.org/en/about/previous-releases>；Claude CLI 接口 <https://code.claude.com/docs/en/cli-reference>。这些资料说明基础接口，不构成 Red Magic 全链路生产验收。

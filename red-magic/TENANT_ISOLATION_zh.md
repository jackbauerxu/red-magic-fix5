# Red Magic 4.25：命名空间隔离、租户资源硬限制与独立 VM 执行

本页保留原 Linux namespace／seccomp 后端的配置、资源准备和验收说明。4.25 另增固定 Firecracker／KVM 后端 `firecracker-vsock-v1`；完整 GUI 流程、严格运行配置、guest 镜像契约、双树回传和恢复边界见 [TENANT_VM_zh.md](TENANT_VM_zh.md)。两个后端不能通过覆盖策略自动互换。

## 已实现的执行边界

原有“一客户一系统用户”登记继续防止普通入口错绑客户。新增严格执行模式把 **SDK 启动的原生 Claude CLI 与其工具子进程** 放入 Linux 用户、进程、挂载、网络、IPC、UTS 和 cgroup 命名空间；工作区 HTTP/WebSocket 控制程序、记录接入凭据、原文队列密钥和模型 API Key 留在宿主控制面。

这是使用 bubblewrap 和 seccomp 建立的**共享内核执行隔离**。4.24 新增可绑定的 cgroup v2 资源策略和独占定长执行卷检查：配置这项策略后，每次启动必须核验内核 CPU、物理内存、swap 和进程数限制，以及三个可写树的实际文件系统容量。它仍没有虚拟机的独立内核。仅凭配置成功、单元测试通过或下面的本机探测，不能宣布恶意租户生产隔离已经验收。

客户使用受管界面，不应同时获得运行控制面的宿主系统用户 SSH、终端或其他代码执行权限。宿主管理员和同 UID 的其他宿主进程仍在信任范围内。为多个不互信客户部署时，原有独立系统用户要求不变。4.25 的 VM 后端另提供独立 guest 内核，并对宿主 VMM 继续施加 jail 和资源限制；这项代码能力仍须在真实 KVM、审阅镜像和实际攻击场景中验收。尚未登记资源策略的旧命名空间模式继续明确报告资源硬限制未启用。

## 命名空间模式的实际启动链路

以下描述 namespace 后端。启用该严格策略后，`cc_desk.start()` 在工作区启动前验证策略、CLI 内容摘要、适配代码和系统工具，再运行真实命名空间探测。探测必须证明 user/pid/net/mount 命名空间与宿主不同、`NoNewPrivs=1`、有效 capabilities 为空、控制目录在沙箱内不存在。

验证通过后，SDK 的执行路径固定到 Red Magic 受控 launcher。这个 launcher 对每次原生运行重新核对策略和固定 CLI，把以下内容挂入隔离环境：

| 内容 | 挂载与限制 |
| --- | --- |
| 本次原生会话工作目录 | 仅 `instance/data/native/<会话>`，不接受父目录、其他客户目录或链接路径 |
| 该客户 CLI home 与原生历史目录 | 仅 `instance/home` 和 `instance/claude-config`；不挂载 `secrets`、控制源码、中央原文队列或整个状态目录 |
| 原生 Claude CLI | 校验过的单个 Linux ELF 文件，只读；不接受任意解释器脚本或整个 npm 前缀 |
| 系统工具与运行库 | 固定系统目录只读挂载，系统工具须由 root 持有且没有普通用户写入或 setuid 权限 |
| 模型连接 | 一个只接受限定 Anthropic API 请求的 Unix socket；不是 Docker、D-Bus、SSH agent 或其他宿主服务 socket |

已有宿主 socket、FIFO、设备文件或硬链接不能通过可写目录带入。目录使用打开的文件描述符挂载，校验目录身份，避免仅校验字符串后再跟随另一目录。全部挂载完成后，根目录最后改为只读，写入范围限制在明确登记的客户目录与有容量限制的临时目录。每次运行清空继承环境；中央凭据、真实模型 Key、代理环境和 SSH 认证信息不会进入 CLI。

launcher 随 SDK 控制进程死亡而终止，bubblewrap 随 launcher 死亡而终止其命名空间；正常中止转发终止信号并清理进程。原文记录仍由命名空间外的受管适配器采集和回传。严格模式不会跳过 4.22 的客户输入中央确认、完整性校验和断线补传流程。

## 固定模型代理

该受限宿主代理也由 VM 后端复用。namespace 通过其限定 Unix socket 使用；VM guest 通过自己的回环桥接和固定 vsock 模型端口使用，不把真实 Key 放入执行侧。

宿主模型代理只连接 `https://api.anthropic.com` 的固定端口，验证 TLS 和固定主机名，解析结果必须为公网地址，并连接同一次解析选中的 IP。它不继承 `HTTP_PROXY`、`HTTPS_PROXY` 等环境代理，不接受 HTTP CONNECT、不接受客户端指定目标 URL，也不跟随重定向。

当前只支持 `POST /v1/messages`、`POST /v1/messages/count_tokens`（各可带固定 `?beta=true`）和 `GET /v1/models`。中央管理 API、记录 API、任意路径、任意查询参数及其他供应商地址都不可经此入口访问。客户端的 Authorization、x-api-key、Host 和转发头不会原样送到上游；真实模型 Key 由宿主代理加入。代理不向客户返回上游响应的认证、重定向或 Cookie 等头部。

请求和响应分别有 8 MiB、32 MiB 的上限，代理最多四条并行处理和每分钟 60 次请求，具有头部、正文与响应时限。上述限制独立于客户消息的 RPM、并发和内容规则，不代表计费额度或滥用检测已经被完整替代。不会因为上游错误而改走直连或把真实 Key 交给 CLI。

沙箱内的一般互联网访问和宿主 SSH 代理目前不开放。需要下载依赖、访问外部项目或连接客户设备的任务，会受到这个边界约束。未来新增出口必须有独立、明确的协议与授权边界，不能把宿主网络直接共享给严格模式。

## 配置、状态和探测接口

管理程序使用以下 Python 接口，参数是已准备好的工作区 `instance` 目录，而不是记录中心目录：

```python
from provisioning import tenant_boundary

tenant_boundary.resource_requirements(instance_dir)  # 只读：卷标记、租户组名和配置示例
tenant_boundary.configure(instance_dir, claude_path=None, resources=None)
tenant_boundary.status(instance_dir)
tenant_boundary.probe(instance_dir)
tenant_boundary.vm_target_status(instance_dir)       # 只读：KVM、已绑定 VM 工件与资源条件
```

`configure` 持久保存严格执行意图，并登记原生 CLI 摘要；不安装系统软件、不联网、不启动模型。缺少 CLI 或可信系统工具时，策略仍保持阻断，不自动恢复可信用户模式。配置需要工作区停止运行并获得原有实例锁。CLI 或适配代码变化后须重新核对并登记，不能沿用旧摘要冒充已经验收。

`status` 只读现有策略，`configured` 只表示配置已登记；只有 `probe` 的 `runtime_verified=true` 才表示本次命名空间探测实际通过。单独读取内核限额不证明进程已加入该组，`status` 因此不会把 `host_resource_quotas_enforced` 标成 true。只有资源准备、实际子进程加入和命名空间探测都完成，`probe` 才报告本次资源限制已施加；它仍不代表资源耗尽测试、独立 VM 或完整生产验收通过。策略目录存在而文件缺失、格式错误、客户错绑或执行文件改变，都会阻断，不会静默降级。

当前没有通过 GUI 自动关闭严格策略的接口。管理员应先完成部署与数据保全流程，再明确处理策略变更。已有 namespace 策略不能直接由 `sandbox-vm-configure` 覆盖；VM 也不会因工件或运行条件缺失而回退为 namespace 或宿主执行。macOS 的受管后端和 launchd 是另一项能力；本版严格命名空间模式限 Linux，不会把普通 Mac 后端运行描述为恶意租户隔离。

## 资源策略的管理员准备

`resource_requirements(instance_dir)` 不修改文件、cgroup 或挂载。返回的 `resource_config` 是登记格式，`volume_marker` 是必须由宿主管理员放到独占执行卷根目录的准确身份标记。身份摘要绑定绝对实例路径、UID、客户 ID 和绑定 ID，不能跨客户或迁移后的新路径复用。

```json
{
  "cgroup_path": "/sys/fs/cgroup/red-magic/red-magic-<本实例32位身份摘要>",
  "disk_volume": "/var/lib/red-magic/execution-volumes/<本实例32位身份摘要>",
  "cpu_millis": 1000,
  "memory_mib": 1024,
  "pids": 128,
  "disk_mib": 2048
}
```

尖括号仅用于说明，实际登记必须使用只读计划生成的完整路径。`cpu_millis=1000` 表示合计一个 CPU 的公平调度带宽；128 个 PID 限额也约束该执行组中的线程。内存包括匿名内存、页缓存及内核记账的相关分配，不使用虚拟地址空间大小代替物理内存控制。

管理员应在独立测试租户上完成以下准备，再登记策略：

1. 在已有 cgroup v2 委派子树下准备专属租户叶组，并在父级开启 cpu、memory、pids 控制器。叶组名必须与计划一致，组内不能再启用子树委派。运行 Red Magic 的可信控制用户必须能写该组的限额文件、`cgroup.procs` 及迁移要求的共同祖先 `cgroup.procs`。执行沙箱内不挂载 cgroup 文件系统，也不会继承可写 cgroup 文件描述符。
2. 准备本租户独占、容量不大于 `disk_mib` 的 ext4 或 XFS 文件系统，挂载在 `disk_volume`。它不能只是普通目录、符号链接、同一大磁盘上的子目录或没有内核容量限制的扫描预算。卷根由 root 持有、普通用户不可写；根目录文件 `.red-magic-volume.json` 由 root 持有，内容精确等于计划中的 `volume_marker`。
3. 在该卷内准备 `home`、`claude-config`、`native` 三个由租户控制 UID 持有的 0700 目录；将它们分别 bind mount 到实例的 `home`、`claude-config`、`data/native`。确认原有数据已迁移并保有恢复副本，再切换挂载。程序不会自动移动已有数据、覆盖挂载点、格式化磁盘或执行 sudo。
4. 实例控制目录、中央回传队列、密钥和操作日志必须位于另一个文件系统；填满执行卷不得填满控制面。程序核对实际设备、inode 和 mountinfo，拒绝额外嵌套挂载、错误卷标记、同一控制卷或容量超标。
5. 将 JSON 保存为仅管理员可读写的文件，再通过 GUI 的资源配置输入或 `sandbox-configure --resource-policy-file <文件>` 登记。该动作只保存策略；后续 `sandbox-probe`/运行才会在专属空叶组写入并回读核验限额。正在运行的组若限额不同，明确阻断，不在运行中改变预算。

内核设置固定为 `cpu.max=<cpu_millis×100> 100000`、`memory.max=<MiB换算字节>`、`memory.swap.max=0`、`pids.max=<pids>`、`memory.oom.group=1`。每个固定 launcher 在执行客户 CLI 前写 `0` 到已核验的 `cgroup.procs`，回读其中的当前 PID，并核对 `/proc/self/cgroup` 的实际路径，随后关闭描述符；之后的全部子进程继承此组。`probe` 还必须从只供固定 preexec 使用、在客户代码执行前关闭的短管道收到本次随机标识及实际成员证据，不能仅凭命令退出码为零宣布加入成功。任何写入、回读或加入失败都阻断本次执行，部分写入不会触发放宽限制或宿主回退。未配置资源策略的原有模式仍保持独立状态，不会伪称已有硬限制。

磁盘核验记录三个根目录的实际设备和 inode，最终送入 bubblewrap 的 `bind-fd` 必须再次匹配；会话目录也必须位于同一受限卷，并重新核对 `data/native` 根。管理员拥有的卷根和挂载父目录不能由租户修改；执行侧根目录只读，不挂载控制父目录。这个设计防止仅验证路径后再挂载另一个对象；宿主 root 和同 UID 的可信控制程序仍属于管理信任范围，不能一边执行租户任务一边更换这些挂载。

`resources.json` 摘要绑定在执行策略中。重新登记 CLI 时不省略或取消已有资源策略；删除文件、篡改限额或只删除绑定会阻断。受控升级事务可以在完成源码和 CLI 验证后迁移旧 helper 摘要，保留身份和资源策略；没有完成这一事务的升级仍须明确重新登记边界。

内部升级接口 `preview_verified_policy`、`migrate_verified_policy` 和 `restore_migrated_policy` 都要求本进程已经持有实例 `.installer.lock` 的排他 flock，并通过 `/proc/locks` 的当前 PID、设备和 inode 核验。预览返回确定性的候选 policy/launcher 字节和摘要，调用方必须把旧字节、候选字节和阶段先保存进升级日志。迁移使用原策略 SHA 比较交换，可同时固定预览的候选 SHA；回滚只接受当前策略仍匹配本事务候选摘要的情况，不覆盖其他管理员修改。这些接口不执行 CLI、不改变卷或 cgroup，也不授予未验证上游代码信任；调用方须在整体源码/CLI事务中做真实探测及失败回滚。

## 4.25 的 VM 执行后端与真实验收边界

固定 SDK／vsock guest 适配、guest PID 1 agent、VMM launcher、宿主运行日志、双树文件镜像、取消和断线恢复已经实现。工作区启动与 SDK 原生执行入口按已登记的 `firecracker-vsock-v1` 策略分流，不再只有旧版 `adapter_required` 占位检查。实现详见 [TENANT_VM_zh.md](TENANT_VM_zh.md)。

GUI 的“租户隔离”分组提供“检查独立 VM 目标”“登记独立 VM 执行策略”和“运行独立 VM 固定自检”。对应 CLI 为 `sandbox-vm-status`、`sandbox-vm-configure --vm-policy-file <私有JSON>`、`sandbox-vm-probe`；它们使用原工作区状态目录的 `instance`，不接受任意执行命令或模型凭据。

`sandbox-vm-status`／`vm_target_status` 仍是只读检查：Linux 上打开真正的 `/dev/kvm` 并查询 KVM API，读取固定工件及已登记的盘和 cgroup 条件；没有实际创建 VM。完整运行配置需要 14 个严格字段，包括三项 root 持有的固定工件及 SHA256、固定数据盘与容量、专属 cgroup、CPU／内存／PID／vCPU 数和 guest CLI 摘要。原六字段工件清单只能做内部只读条件检查，不能当作可运行策略。完整字段和管理员准备要求以新文档为准。

`sandbox-vm-probe` 才会尝试实际启动 Firecracker、guest 固定握手和实际 VMM／内核／资源证据检查，再停止并确认清理。只有这些动作真正成功时，才返回本次 `runtime_verified=true` 与 `guest_stopped=true`。它不执行客户 CLI，不调用模型，`production_acceptance_passed` 仍为 false。缺少 KVM、可信镜像、专属限额或正确版本的 helper 时保持 `target_required`／阻断，不使用宿主执行来假报成功。

目前没有随交付提供已构建并审阅的 guest 镜像，也没有完成真实 KVM 上的 SDK、客户任务、取消、断线、资源耗尽和逃逸攻击端到端验收。当前开发环境缺少这些真实目标条件；协议、固定测试 CLI 和模拟组件不能替代实际 VM 证据。

原 namespace 策略不能一键覆写为 VM，存在 VM runtime 或 pending 运行记录时也不能重配。VM 的固定镜像、guest CLI、helper 和持久盘布局升级需要独立审阅与目标验证，不能把 17 个仓库的源码刷新表述为这些系统工件已自动兼容部署。客户在新实例、跨机器或另一执行后端间移动时，应另外完成数据保全和身份绑定迁移。

## 实际资源验收边界

子进程继续设有 core 文件禁用、文件描述符数、进程数、单文件大小、CPU 时间限制，以及 256 MiB 的私有 `/tmp` 和 8 MiB 的私有 `/run`，并清除提升实时调度和 nice 优先级的继承额度。Bun 会保留较大的虚拟地址空间，因此没有用 `RLIMIT_AS` 伪装物理内存配额。配置资源策略后，临时文件系统的内存分配和执行子树也受同一 cgroup 约束。专属定长卷是整个可写执行数据的合计硬容量；当前不提供独立到每一个项目的 XFS project quota，也不自动准备宿主 cgroup 或文件系统。

本次开发环境缺少通过真实目标验收所需的 namespace／Unix socket 运行条件、可信系统工具、专属可写 cgroup、root 准备的定长卷以及 KVM／审阅 guest 镜像。功能保留这些阻断，没有改文件归属、关闭沙箱或使用 TCP 替换 Unix 通道来假报成功。自动测试区分模拟内核控制文件的攻击回归、真实 Unix 连接、真实 namespace/cgroup/文件系统与 VM 验收。模拟写入测试不会记录成真实配额生效。固定上游源码的补丁与 TypeScript 检查可以独立完成，但没有调用真实模型。

目标 Linux 环境至少应实测：客户进程无法读取中央密钥、控制目录及其他客户数据；无法访问宿主网络、容器 socket 或进程；无法通过新增命名空间、ptrace、挂载和文件句柄越界；控制进程死亡后执行子树终止；原文回传和审批仍保持完整；资源耗尽只影响目标租户；模型流、工具输入输出、断线和重启恢复均使用真实结果。

实现参考：[bubblewrap 安全模型](https://github.com/containers/bubblewrap/blob/main/README.md)、[bubblewrap 参数定义](https://github.com/containers/bubblewrap/blob/main/bwrap.xml)、[Linux cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)、[KVM API](https://docs.kernel.org/virt/kvm/api.html)、[Firecracker 入门及生产边界](https://github.com/firecracker-microvm/firecracker/blob/main/docs/getting-started.md)。bubblewrap 的实际安全模型取决于调用方的参数与挂载策略；内核资源控制的实际执行条件应以目标机探测和攻击验收为准。

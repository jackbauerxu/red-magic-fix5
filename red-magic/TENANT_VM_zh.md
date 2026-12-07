# Red Magic 4.25：客户独占 MicroVM 执行

4.25 已实现固定的 Firecracker／KVM 执行后端，模式名为 `firecracker-vsock-v1`。工作区 SDK 的原生 Claude CLI 与工具进程可以通过受控 launcher 进入独立 guest 内核；宿主仍负责客户身份、消息准入、完整对话采集回传、运行日志和模型认证。

**本次交付包含宿主控制器、guest agent、固定协议及 GUI 入口，没有附带已经构建并审阅的 guest 镜像，也没有完成真实 KVM 客户任务端到端验收。** 当前开发环境缺少可用的真实目标条件，不能把协议测试、socketpair、固定测试 CLI 或模拟内核文件称为真实 VM 运行通过。生产验收字段保持单独状态。

原 Linux namespace／seccomp 后端继续保留，见 [TENANT_ISOLATION_zh.md](TENANT_ISOLATION_zh.md)。已有 namespace 策略不能直接覆盖成 VM 策略；改变执行后端需要独立的数据保全和迁移流程，或准备新的客户实例。VM 配置、镜像摘要、宿主路径和恢复日志都属于管理员资料。

## 1. 两个执行面与固定通道

```mermaid
flowchart TB
    subgraph HOST["宿主控制面"]
        A["Desk / SDK / 记录适配器"]
        B["固定 launcher / 原运行日志"]
        C["固定模型 API 代理"]
        A --> B
    end
    subgraph GUEST["客户独占 MicroVM"]
        D["PID 1 root agent"]
        E["UID 1000 CLI 与工具"]
        F["定长 ext4 数据盘"]
        D --> E
        E <--> F
    end
    B <-->|"vsock 4050：SDK 流与双树"| D
    E -->|"guest 回环代理 / vsock 4051"| C
    C -->|"固定 HTTPS"| G["api.anthropic.com"]
```

宿主控制面不把中央接入凭据、原文队列密钥或真实模型 Key 交给 guest。guest 环境中的 `ANTHROPIC_API_KEY` 是固定占位值；真实 Key 仅由宿主的受限模型代理加入上游请求。该代理复用已有的固定 Anthropic API 路由、TLS 校验、请求大小与并发限制，不提供 CONNECT、任意 URL、任意代理或重定向出口。

Firecracker 配置不添加 NIC，不共享宿主网络，不把宿主工作区、home、源码或控制目录挂入 guest。guest 只有自己的回环接口和固定 vsock 通道：guest CID 为 3，宿主 CID 为 2，SDK 端口为 4050，模型端口为 4051。客户代码仍可在 guest 内执行获准的工具命令，但协议本身没有宿主 shell、任意 executable、mount、URL 或密钥操作接口。

宿主 VMM 也放在现有 namespace／seccomp jail 中，并加入专属 cgroup；系统目录和固定工件只读挂载。受控 launcher 使用 `NoNewPrivs`、父进程死亡保护和受限文件描述符。启动后还检查真实 VMM 的 executable inode、cgroup 成员、进程启动代际、空 capabilities、`NoNewPrivs=1` 和内核创建的 `anon_inode:kvm-vm` 文件描述符，不能仅凭 API 返回 Running 宣布隔离成立。

实现：[tenant_vm.py](provisioning/tenant_vm.py)、[tenant_vm_launcher.py](provisioning/tenant_vm_launcher.py)、[tenant_boundary.py](provisioning/tenant_boundary.py)、[tenant_api_broker.py](provisioning/tenant_api_broker.py)。

## 2. GUI 操作顺序

从运行与验收中心进入“安装、升级与全部验收”，在“租户隔离”分组选择正确的工作区状态目录。

| GUI 操作 | 实际作用 | 不代表什么 |
| --- | --- | --- |
| 查看租户资源准备要求 | 读取原客户／实例身份，提供资源准备信息 | 不创建 cgroup、不格式化或挂载磁盘；原 namespace 示例不是 VM 完整配置 |
| 检查独立 VM 目标 | 读取已登记 VM 策略、KVM、固定工件和资源条件 | 不启动 VM、不执行客户 CLI；`configured` 不是启动验收 |
| 登记独立 VM 执行策略 | 导入下面的严格 JSON，持有实例锁，绑定客户身份、工件与 helper 摘要、数据盘身份 | 不下载或自动信任镜像；不自动补齐宿主权限和资源 |
| 运行独立 VM 固定自检 | 真正启动登记的 guest，检查固定握手、VMM 和配额实态，再同步、停止及确认清理 | 不执行客户 CLI、不调用模型，不等于生产攻击验收 |

首次尚未登记 VM 时，“检查独立 VM 目标”的返回中可取得本实例 `tenant_sha256`。该身份绑定绝对 `instance` 路径、宿主 UID、客户 ID 和绑定 ID。使用其前 32 位构造专属数据盘名称与 cgroup 叶组名称，不能跨客户、UID 或新路径照搬。

管理员先准备并审阅固定工件、guest 镜像、独占数据盘和专属 cgroup，再在停止的工作区登记策略。缺少条件时会保存或报告阻断状态；要继续执行，应先补齐并重新核对实际条件，不能因配置写入成功而跳过自检。已有 `vm-runtime.json` 或 `vm-pending-run.json` 时不能重配；先核查原运行和恢复状态，不能手工删除日志来伪装空闲。

已有 namespace 策略直接登记 VM 会返回 `vm_existing_boundary_migration_required`。反方向也不会静默降级。当前没有把现有客户一键转换成 VM、自动搬走全部持久数据或关闭严格策略的 GUI 操作。

GUI 对应的固定 CLI 为：

```sh
python3 oneclick.py desk --state-dir /home/redmagic/desk --action sandbox-vm-status --no-prompt
python3 oneclick.py desk --state-dir /home/redmagic/desk --action sandbox-vm-configure --vm-policy-file /home/redmagic/private/vm-policy.json --no-prompt
python3 oneclick.py desk --state-dir /home/redmagic/desk --action sandbox-vm-probe --no-prompt
```

CLI 的 `--state-dir` 是工作区状态目录，实际实例是其 `instance` 子目录。Python 接口 `tenant_vm.configure/status/probe` 则直接接收 `instance` 目录。VM 策略文件只用于 `sandbox-vm-configure`，不能混入模型密钥、连接文件、恢复参数或任意执行命令。运行控制程序使用该客户专属的普通系统用户，不以宿主 root 启动客户任务。

入口定义：[operations_workflows.py](provisioning/operations_workflows.py)、[desk_cli.py](provisioning/desk_cli.py)。

## 3. 严格 JSON 配置

运行策略**精确要求下面 14 个字段**。不接受额外的 `schema`、`mode`、命令、环境变量、网络接口或挂载字段；模式与身份由程序保存到内部策略。示例中的摘要和身份占位值必须换成实际值，原样示例不能登记。

```json
{
  "vmm_path": "/opt/redmagic-vm/pinned/firecracker",
  "vmm_sha256": "<实际VMM的64位小写SHA256>",
  "kernel_path": "/opt/redmagic-vm/pinned/kernel",
  "kernel_sha256": "<实际内核的64位小写SHA256>",
  "rootfs_path": "/opt/redmagic-vm/pinned/rootfs.ext4",
  "rootfs_sha256": "<实际只读rootfs的64位小写SHA256>",
  "data_disk_path": "/var/lib/red-magic/vm-disks/<本实例身份摘要前32位>.ext4",
  "disk_mib": 4096,
  "cgroup_path": "/sys/fs/cgroup/red-magic/red-magic-<本实例身份摘要前32位>-vm",
  "cpu_millis": 2000,
  "memory_mib": 2048,
  "pids": 128,
  "vcpu_count": 2,
  "cli_sha256": "<guest内固定Claude原生CLI的64位小写SHA256>"
}
```

| 字段 | 校验与意义 |
| --- | --- |
| `vmm_path` / `vmm_sha256` | 绝对、规范路径与固定 SHA256；实际 Firecracker 普通文件必须可执行 |
| `kernel_path` / `kernel_sha256` | 经审阅、匹配目标架构及 VMM 的 guest 内核文件和摘要 |
| `rootfs_path` / `rootfs_sha256` | 经审阅的只读 guest 根镜像文件和摘要；内含下一节固定启动契约 |
| `data_disk_path` | 固定 `/var/lib/red-magic/vm-disks/` 下、本实例摘要前 32 位命名的 `.ext4` 普通文件 |
| `disk_mib` | 256–65536 的整数；数据盘文件必须精确等于该 MiB 数换算的字节数 |
| `cgroup_path` | `/sys/fs/cgroup/` 下的专属 domain 叶组，名称精确为 `red-magic-<摘要前32位>-vm` |
| `cpu_millis` | 100–16000 的整数；1000 表示一颗 CPU 的调度带宽额度 |
| `memory_mib` | 768–65536 的整数；是宿主 VMM cgroup 的总内存上限 |
| `pids` | 32–512 的整数；宿主 cgroup 的进程／线程数量上限 |
| `vcpu_count` | 1–16 的整数；guest 虚拟 CPU 数量，不能代替宿主 CPU 带宽上限 |
| `cli_sha256` | guest 中 `/opt/redmagic/claude` 的固定 SHA256，由 guest 启动握手重新核对 |

整数不能用字符串或布尔值代替。所有 SHA256 都要求 64 位小写十六进制。工件路径不得带空白、控制字符、`..` 或链接绕转。`instance` 路径当前仅支持 `/home/`、`/workspace/`、`/srv/` 下的规范 ASCII 路径，不支持空白、非 ASCII 字符、`/tmp` 或 macOS `/Users` 路径。

管理员导入的是这个完整运行配置。只含 VMM／kernel／rootfs 路径和摘要的六字段工件清单，仍可供内部只读目标检查使用，但不会形成可运行 VM 策略。

配置校验来源：[tenant_vm.py](provisioning/tenant_vm.py) 的 `RUNTIME_FIELDS`／`validate_config`；路径与传输契约见 [tenant_vm_protocol.py](provisioning/tenant_vm_protocol.py)。

## 4. 宿主管理员必须准备的条件

### 固定工件与 Linux 支持

宿主需具备受支持架构的原生 Linux、实际可打开的 `/dev/kvm`、支持的 KVM API、cgroup v2、可信的 `/usr/bin/bwrap` 与 `/usr/bin/python3`，以及 namespace、seccomp、pidfd 和实际进程观察条件。平台检查接受 x86_64／amd64 与 aarch64／arm64；这不替代对所选 VMM、内核与 CLI 架构组合的启动验收。

VMM、kernel、rootfs 及其路径祖先都必须由 root 持有，不能由普通用户写入，不接受 setuid／setgid 或符号链接。程序实际读取工件计算 SHA256，核对读取前后的文件身份；启动时持有已验证的文件描述符，以只读方式交给 jail。程序不自动下载工件、不改文件归属、不执行 sudo，也不会接受摘要变化后继续运行旧授权。

运行 Red Magic 的源码工具包必须位于客户可写／回传树之外，不能放在该实例的 `home`、`claude-config` 或 `data/native` 内。否则返回 `vm_control_tree_overlap`，不能让客户文件回传覆盖控制代码。

### 专属定长 ext4 数据盘

管理员为这个客户单独准备已格式化的 ext4 普通文件，精确符合 `disk_mib`，并在格式化后核对它仍是完整预分配文件。用 `truncate` 产生的稀疏文件、共享大目录、软链接、硬链接或可增长的普通临时文件都不符合要求。

盘文件由 root 持有，GID 必须等于运行 Red Magic 的有效 GID；管理员必须为客户独立分配该组，并给予所需读写权限，不能让其他客户共享组权限。程序核对当前 GID、禁止 other 权限与 setuid／setgid、要求单硬链接、精确长度及实际分配块数。盘文件和父目录不能由租户重命名或替换；父目录由 root 持有、普通用户不可写。

策略记录数据盘的设备、inode、长度和预分配状态。每次启动重新核对，独占锁住同一文件，并以 `RLIMIT_FSIZE` 限制 VMM 不得把它增长到登记长度之外。guest 使用第二块盘 `/dev/vdb`，挂载为 `/tenant`；不能用另一块同名盘冒充已登记对象。

首次 guest 初始化时，ext4 根目录须由 root 持有且非组／其他用户可写，盘内除 `lost+found` 外应为空。guest 随后创建 root 私有的 `tenant.json` 身份标记和 `control` 日志目录，以及 UID/GID 1000 的客户数据目录。已有标记必须匹配原协议、完整实例路径和租户摘要；不允许把其他客户的盘、换 UID 后的旧盘或另一实例路径的盘直接复用。

### 已配置的专属 cgroup

VM 后端要求管理员提前设置正确的限额，启动前只核对该专属叶组并把执行进程加入。它不会修改宿主全局配置，也不会在运行时替管理员重配限额。叶组须为 cgroup v2 的 `domain`，没有继续委派的 subtree controller；启动时不得已有进程或处于 populated 状态。

| cgroup 文件 | 必须匹配的值 |
| --- | --- |
| `cpu.max` | `<cpu_millis × 100> 100000` |
| `memory.max` | `memory_mib × 1024 × 1024` |
| `memory.swap.max` | `0` |
| `pids.max` | `pids` |
| `memory.oom.group` | `1` |

可信控制用户需要符合现有 cgroup 委派和进程迁移要求的权限。启动子进程加入后还核对实际组成员关系；不会仅凭可读取限额文件就声称限制已施加。Firecracker 的 guest 内存设为 `memory_mib - 256` MiB，为宿主 VMM 开销保留空间，SMT 关闭。容量和 vCPU 数须在实际负载下验收；示例数字不代表已经测得客户任务的资源需求。

资源实现：[tenant_resources.py](provisioning/tenant_resources.py)、[tenant_vm.py](provisioning/tenant_vm.py)。

## 5. Guest 镜像的固定启动契约

本仓库提供 Python agent 与协议模块源码，**没有提供可直接部署的、已构建 guest 镜像**。管理员应审阅镜像构建、内核、固定 CLI 及其依赖，产生最终不可变 rootfs 后再计算摘要。

宿主 boot 参数固定使用只读根设备 `/dev/vda` 和 `init=/sbin/red-magic-guest-init`。这个入口必须直接成为 **PID 1 且 UID 0** 的 guest agent；普通用户进程、PID 1 下的另一个未 exec 子进程，或仅在 shell 中运行 agent 都不满足检查。

一种符合当前导入契约的镜像布局是：

| Guest 路径 | 内容与权限要求 |
| --- | --- |
| `/sbin/red-magic-guest-init` | root 持有的固定可执行入口，使用镜像内 `/usr/bin/python3 -I` |
| `/opt/redmagic/provisioning/__init__.py` | 空的可信 package 初始化文件 |
| `/opt/redmagic/provisioning/tenant_vm_guest.py` | 与已登记宿主 helper 摘要匹配的 agent 源码 |
| `/opt/redmagic/provisioning/tenant_vm_protocol.py` | 与已登记宿主 helper 摘要匹配的协议源码 |
| `/opt/redmagic/claude` | 匹配 `cli_sha256`、目标架构和 SDK 契约的固定原生 CLI |
| `/usr/bin/python3` 及标准库／运行库 | 支持所用 socket、vsock、ctypes、resource、线程和文件系统操作 |
| `/bin/mount`、`/sbin/ip` | agent 启动时调用的固定工具；客户不能替换 |
| `/proc`、`/sys`、`/dev`、`/run`、`/tmp`、`/home`、`/workspace`、`/srv`、`/tenant` | 在只读 rootfs 中预建的挂载点 |

入口示例用于**镜像构建**，不是宿主启动脚本：

```python
#!/usr/bin/python3 -I
import sys
sys.path.insert(0, "/opt/redmagic")
from provisioning.tenant_vm_guest import main
main()
```

`-I` 使用隔离的 Python 导入环境；应把整个可信 `provisioning` package 放在固定位置并显式加入这个只读路径。仅复制 `tenant_vm_guest.py`、假设当前目录可导入，或依赖 `PYTHONPATH` 都不符合此契约。路径及其中内容应随 rootfs 一起只读、由 root 持有，不允许客户写入的路径参与导入。

agent 的 root 权限仅用于 guest 内初始化、挂载、身份与子进程管理。它挂载 proc/sys/devtmpfs、若干有固定大小的 tmpfs、只属于本客户的数据盘，并只启用 guest 回环接口。固定 CLI 及工具以 **UID 1000、GID 1000、无 supplementary groups、`NoNewPrivs=1`** 启动，设置父进程死亡保护、core／文件描述符／进程数限制。客户代码不能靠 setuid 或 file capability 恢复 guest controller 身份；实际 guest 提权、进程回收与越界攻击仍需目标测试。

为了保持 SDK 与原生历史所依赖的 cwd，guest 会在其自己的 `/home`、`/workspace` 或 `/srv` tmpfs 中重建原宿主绝对实例路径，再把 guest 数据盘中的 home、claude-config、native 绑定到这个 guest 路径。**同名路径不代表挂载了宿主目录。** CLI 的 home 保存在 guest 数据盘，既不导入宿主 home，也不通过下面的双树协议回传。

启动握手绑定协议、随机 nonce、租户摘要、CLI 摘要、guest agent 摘要和 wire 摘要。镜像内 agent、协议或 CLI 与登记版本不一致，直接拒绝执行。

实现：[tenant_vm_guest.py](provisioning/tenant_vm_guest.py)、[tenant_vm_protocol.py](provisioning/tenant_vm_protocol.py)。

## 6. 文件传输、原生历史和中央对话记录

每次原生运行只交换两棵由宿主选定的目录树：

| 协议 scope | 宿主固定目录 | 说明 |
| --- | --- | --- |
| `work` | `instance/data/native/<本次会话>` | 该会话的工作文件；会话名称受固定字符与长度限制 |
| `history` | `instance/claude-config/projects` | 该客户的原生项目历史；不等于整个 claude-config |

不传入或回传宿主 secrets、回传队列密钥、控制源码、整个状态目录、整个 home 或任意客户指定根目录。guest 的 home、`/tenant/control`、其他数据盘内容以及 tmpfs 不在双树镜像范围内；这不是整个 VM 的磁盘备份或跨机器镜像迁移。

协议先核对相对路径、对象类型、数量和总量，再逐文件核对长度及 SHA256。只允许目录与单硬链接的普通文件，拒绝符号链接、硬链接、socket、FIFO、设备文件、绝对路径、`..`、反斜杠、非法控制字符、setuid／setgid 和任意属主／权限值。目录和文件通过逐级 `O_NOFOLLOW` 的目录描述符访问，不把 guest 字符串当宿主路径使用。

| 当前传输限制 | 数值 |
| --- | --- |
| 每棵树对象总数，包括目录 | 4096 |
| 单个文件 | 64 MiB |
| 每棵树文件内容总量 | 256 MiB |
| 相对路径 | UTF-8 最多 1024 字节、最多 32 层 |
| 普通协议帧 | 1 MiB |
| 文件／stdin／stdout／stderr 数据块 | 64 KiB |
| 单次 SDK 输入 | 256 MiB |
| 单次 stdout 与 stderr 合计 | 256 MiB |
| 一次协议运行时限 | 3600 秒 |

SDK 参数是有界字符串列表：最多 256 项，每项最多 65536 字节，合计最多 128 KiB，不允许 NUL。执行文件始终是镜像内固定 CLI，不提供 shell 拼接；这些长度限制不是“所有上游参数或未来 SDK 协议均已兼容”的承诺。

接收方先在同一父目录的私有 staging 树中完整验证内容。发布前再次核对原树快照；外部改动会拒绝覆盖。单棵树使用原子交换并同步目录，恢复时可识别已经应用的相同内容。**两棵树逐一发布，不是跨两棵树的单次文件系统事务**；中间断连由原运行日志继续核对和恢复，不能把第一棵已完成当作全部完成。

中央对话记录仍由 guest 外的受管适配器按原协议采集、检查和回传。文件镜像成功、原生 CLI 退出或 VM 同步都不能代替中央对话回执；`audit_completion_asserted` 保持 false。消息完整性与中央备份边界见 [TRANSCRIPTS_zh.md](TRANSCRIPTS_zh.md)、[AUDIT_zh.md](AUDIT_zh.md) 和 [CONTINUITY_zh.md](CONTINUITY_zh.md)。

## 7. 取消、断线和恢复

宿主在发送原运行前保存身份、策略摘要、固定 `run_id`、会话及两棵原始树快照。guest 在 root 私有日志中保存对应运行代际与阶段。宿主 SDK 的 SIGINT／SIGTERM 转为固定 cancel 协议；guest agent 负责终止客户 UID 的活动进程及后代，并在确认停止后处理允许回传的文件。关闭标准输入不等于已取消执行。

输出管道阻塞、协议超时、取消清理失败、文件摘要或目录身份变化时，保持失败或待恢复状态，不切回宿主 CLI，不重放模型请求。原运行结果不明确时，管理员需要核对原运行及中央记录，不能用恢复日志中的文件成功代替任务成功。

若有 `vm-pending-run.json`，下一次进入固定 launcher 时先处理该**原编号**。有可恢复文件则只取回 `work`／`history`；原运行尚未开始时只记录其未开始状态。**本次调用只做恢复并以 78 退出，不接着执行本次传入的 SDK 参数，也不将中断前的 exit 0 晋升为任务成功。** 后续执行必须来自新的用户准入。正常取消使用 130；其他执行或文件传输失败使用 78。

恢复结果保存在管理员私有的 `vm-last-recovery.json`，明确 `recovered_history_only` 和 `audit_completion_asserted=false`。若只完成一棵树、guest 运行状态矛盾或源树发生外部变化，原 pending 保留，不能通过删除记录或重绑盘来跳过。

工作区退出或探针结束时，控制器尝试固定 stop／sync 握手，再停止 VMM；需要时通过已绑定的 pidfd 终止实际 VMM，并核对专属 cgroup 已无进程。清理失败不能报 `guest_stopped=true` 或成功验收。

## 8. 状态含义、升级和验收

| 状态或字段 | 应如何解释 |
| --- | --- |
| `sdk_guest_adapter_implemented=true` | 固定 SDK／vsock 适配代码已经存在，不是“镜像已构建”或“真实 VM 已运行” |
| `target_required` | 当前缺少或未通过实际目标条件；保持阻断 |
| `blocked` | 指定工件格式、归属、摘要等检查不通过 |
| `configured` / `reason=real_guest_probe_required` | 工件与登记资源满足静态条件，还需要实际启动自检 |
| `ready` / `reason=real_guest_probe_passed` | 仅指本次固定探针实际启动、核验并清理通过 |
| `vm_isolation_verified` / `host_resource_quotas_enforced` | 只能在实际 guest、VMM、命名空间和 cgroup 证据齐全时报告，不能由静态状态推定 |
| `customer_code_executed=false` / `model_called=false` | 固定探针没有执行客户 CLI，也没有调用模型 |
| `production_acceptance_passed=false` | 即使固定探针成功，生产攻击与真实业务验收仍须另做 |

工件、helper、CLI、盘 inode、实例身份或策略摘要发生变化时，旧绑定不能继续使用。VM 后端不借用 namespace 策略迁移接口自动信任新的镜像，也不在不兼容时降级为 namespace 或宿主执行。

**17 个已登记仓库的启动刷新，与固定 VMM／kernel／rootfs／guest CLI 的构建、审核、部署和兼容启用是不同的验收项。** 拉到最新源码不等于已生成新 guest 镜像，也不等于任意上游版本、SDK 协议和持久盘布局都能自动迁移。当前需要对新工件和 helper 的固定组合重新审阅、登记并真实自检；镜像与现有数据盘的自动兼容迁移没有通用适配承诺。

目标环境仍应完成真实 KVM 启停、SDK 流与审批、CLI 工具后代取消、输入 EOF 后的取消、阻塞输出、断线与重启恢复、两棵树的冲突恢复、客户资源耗尽、宿主／其他客户数据不可达和 guest 逃逸边界测试。需同时核对真实模型和中央双向记录回执；固定探针没有做这些业务调用。本次没有把模拟证据记作这些外部验收已经完成。

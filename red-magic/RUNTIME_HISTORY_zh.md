# 运行升级历史归档：记录中心数据库与 Desk 引擎

本功能供管理员维护安装历史。它管理数据库结构迁移与 Desk 引擎升级留下的旧事务，使活动历史达到 8 份后，可以先保留归档，再继续下一次受管升级。归档只移动符合条件的完整事务目录；原有数据库快照、密钥、实例配置和边界恢复文件逐字节保留。

这些历史操作已接入「历史与备份」GUI。客户对话页面不需要展示容量、归档路径或管理员操作说明。

## 1. 容量按类型分别计算

| 类型 | 活动历史目录 | 归档目录 | 活动上限 | 归档上限 | 归档实际作用 |
| --- | --- | --- | ---: | ---: | --- |
| 记录中心数据库结构迁移 | `runtime-updates/schema-transactions` | `runtime-updates/schema-archived-transactions` | 8 份 | 128 份 | 释放一个活动事务名额，保留旧数据库、原加密密钥及迁移记录 |
| Desk 引擎升级 | `runtime-updates/desk-engine/transactions` | `runtime-updates/desk-engine/archived-transactions` | 8 份 | 128 份 | 释放一个活动事务名额，保留前后实例选择记录及边界迁移快照 |
| Desk 界面源码升级 | `instance/source-upgrades/transactions` | 既有源码升级归档目录 | 沿用既有策略 | 沿用既有策略 | 继续使用原来的源码升级历史入口；不与上述两个容量池混算 |

活动历史数量达到 8 时，原升级器继续停止新增事务。管理员成功归档一份后，活动数量变为 7，下一次真实升级可以重新产生一份事务。最新事务始终保留在活动目录，不能归档。活动列表中的未完成或损坏记录仍占用名额，不能通过归档绕过恢复检查。

**归档释放的是活动历史名额，磁盘回收量为 0。** 归档在同一文件系统内执行原目录的不覆盖重命名，不复制后删除，也不清除旧文件。返回结果明确包含 `storage_reclaimed_bytes: 0` 和 `automatic_deletion: false`。

记录中心现有 512 MiB 数据库保护上限保持有效。增加磁盘、改变归档目录或归档旧迁移，均不会扩大这个上限。每代保留的数据库与日志仍消耗实际磁盘空间；容量估算应包括当前数据库、所有活动和归档的旧数据库快照、SQLite 日志以及独立备份。预览会报告所选事务的 `retained_bytes` 与 `retained_file_count`。

Desk 引擎的版本应用位于 `runtime-updates/desk-engine/applications`。它们位于事务目录之外，本功能不移动或删除这些应用；当前引擎路径、旧应用字节和客户配置保持原样。事务名额恢复不代表应用存储空间已经回收。

归档达到 128 份后，新归档会返回 `archive_full`，保留全部现有文件。按原编号查看和重新核查已归档事务仍然可用。本版不提供自动淘汰、删除旧档案或无限保留策略；不能依靠归档功能永久消除所有容量限制。

## 2. GUI 操作

在对应安装的「历史与备份」分组中，记录中心和 Desk 各有四个入口：

1. **查看运行升级历史**：查看活动历史、归档历史、最新事务编号、可归档状态和剩余活动名额。列表只检查必要元数据与文件属性，不读取历史数据库或密钥内容，也不创建维护锁。
2. **核对旧运行升级归档**：选择原升级事务编号。系统验证所选完整目录并计算稳定摘要，展示归档效果、保留文件数及字节数。预览只读。
3. **归档旧运行升级**：GUI 对实际将归档的事务重新生成原生预览，并把摘要与该次确认绑定。确认后，固定 CLI 在新进程中重新生成完整预览；安装、最新事务、源目录、文件或目标归档目录变化时拒绝执行。用户不用手工输入摘要。
4. **核查原运行归档结果**：仍使用原升级事务编号，查看它位于活动目录还是归档目录。发生超时、关闭窗口或存储响应不确定时，先使用此入口。

对应固定操作编号为：

| 记录中心 | Desk |
| --- | --- |
| `audit-runtime-history` | `desk-runtime-history` |
| `audit-runtime-archive-preview` | `desk-runtime-archive-preview` |
| `audit-runtime-archive` | `desk-runtime-archive` |
| `audit-runtime-archive-status` | `desk-runtime-archive-status` |

执行归档前，需要停止对应服务或满足受管更新器已经核实的安全启动阶段。归档不会自行停止、启动或重启服务。无法确定服务状态、维护锁被占用、原安装身份不一致、Desk 系统用户尚未绑定当前客户与记录中心时，操作会停止；它不会自动登记或改绑客户。

## 3. 可独立复测的固定 CLI

以下参数中的安装目录、事务编号及摘要应替换为真实预览返回的值。事务编号固定为 32 位小写十六进制字符。`--scope` 只允许此功能使用 `audit` 或 `desk`。

```bash
python3 oneclick.py compatibility --state-dir /绝对路径/记录中心 --scope audit --action runtime-history --no-prompt

python3 oneclick.py compatibility --state-dir /绝对路径/记录中心 --scope audit --action runtime-archive-preview --transaction 原事务编号 --no-prompt

python3 oneclick.py compatibility --state-dir /绝对路径/记录中心 --scope audit --action runtime-archive --transaction 原事务编号 --expected-preview 预览摘要 --confirm --no-prompt

python3 oneclick.py compatibility --state-dir /绝对路径/记录中心 --scope audit --action runtime-archive-status --transaction 原事务编号 --no-prompt
```

Desk 使用同样四个 action，将安装目录与 `--scope desk` 对应到实际工作区。服务器、个人客户端及原生客户端不能借用此入口管理其他安装目录。

`runtime-archive` 必须带 `--confirm`。`--expected-preview` 是可选的旧预览比较条件；GUI 会自动传递。直接 CLI 不提供它时，也会先生成当前进程的完整预览，再持锁重检；这种调用没有绑定到先前单独运行过的预览。需要跨进程比较旧预览时，应传入之前返回的摘要。

### 主要输出

| 动作 | 成功状态 | 关键字段 |
| --- | --- | --- |
| `runtime-history` | `ready` / `not_prepared` / `recovery_required` | `active`、`archived`、`latest_transaction_id`、`active_count`、`archived_count`、`available_active_slots`、`capacities` |
| `runtime-archive-preview` | `previewed` | `transaction_id`、`role`、`phase`、`location`、`preview_digest`、`retained_bytes`、`retained_file_count`、`effect` |
| `runtime-archive` | `archived` / `already_archived` | 原事务编号、`archive_path`、两类数量、`moved_now`、`durability_reverified: true` |
| `runtime-archive-status` | `archived_observed` / `not_archived` | 原事务编号、`location`、`archive_present`、`moved_now: false`、`durability_reverified: false` |

完整预览中的 `contents_fingerprinted: true` 表示读取并摘要了本次选中历史中的全部允许文件，不能据此推断生产模型调用、上游签名、数据库业务内容或当前运行环境已经验收。归档历史不会激活历史代码或恢复历史数据库。

CLI 不返回内部 `ticket`。原生接口提供：

```python
inspect_preview(state_dir, role, transaction_id) -> dict
preview(state_dir, role, transaction_id) -> dict
archive(state_dir, role, confirmation, *, confirmed=False, expected_preview=None) -> dict
archive_status(state_dir, role, transaction_id) -> dict
snapshot(state_dir, role) -> dict
```

`inspect_preview` 无进程内登记和文件写入，适合 GUI 预览及执行前重新检查。`preview` 额外登记最长 10 分钟的进程内确认对象，最多同时保存 32 个；这个对象仅供同一进程调用 `archive`。摘要只是变更检测条件，不是权限凭据，不替代身份、文件权限、客户绑定、停止状态和真实维护锁。

## 4. 保护与一致性

可归档事务必须属于当前安装，处于 `complete`、`failed` 或 `rolled_back` 终态，并且不是最新事务。原日志结构、角色、安装身份、客户及绑定、历史配置、数据库目录身份和边界快照必须通过检查；陌生格式、私有权限异常、符号链接、硬链接、特殊文件、越界路径及重复事务编号会阻断归档。

稳定摘要包含当前安装文件、最新指针及其日志代际、父目录身份、所选事务目录 inode、每个保留文件的身份和内容摘要、归档目录身份。即使把文件替换成完全相同的字节，只要 inode 变化，旧预览也会失效。仅凭一个旧摘要，不能绕过角色或客户归属检查。

实际执行使用与受管更新器相同的协调锁、服务锁、数据库管理锁或 Desk 实例及引擎锁。取得全部锁后，再检查安装身份、服务状态、未完成恢复、最新代际、历史完整内容及目标目录。不支持安全原子不覆盖移动的系统或文件系统会保留源目录并报错；不回退到可能覆盖目标的普通重命名。

成功移动后同步活动目录、归档目录及其父目录，再核查保留字节与目录身份。记录中心保存的旧加密密钥也作为历史文件保留，输出只包含摘要汇总，不包含密钥、客户对话正文或备份数据库内容。

## 5. 不确定结果必须使用原编号核查

如果移动后的同步、关闭文件描述符、释放维护锁或存储响应无法确认，CLI 返回：

```json
{
  "status": "blocked",
  "reason": "archive_result_unknown",
  "mutation_started": true,
  "transaction_id": "原来的32位事务编号",
  "query_action": "runtime-archive-status",
  "runtime_applied": false,
  "all_runtimes_latest": false
}
```

这表示不能宣告归档成功，也不能认定它没有移动。保留现场，使用原编号执行 `runtime-archive-status`。只读状态会重新校验所选目录及全部保留文件，但不会再次移动，也不会把观察结果说成重新完成过磁盘同步。

如果原编号已在归档目录，新的预览和明确确认只重新校验并同步该位置，返回 `already_archived`；不会产生第二份记录或重复移动。如果活动目录和归档目录同时出现同一编号，则返回 `archive_conflict`，不覆盖任何一份。进程被直接终止而没有返回 JSON 时，也可以在新进程按原编号核查。

## 6. 本地验证范围

`tests/test_runtime_upgrade_history.py` 使用合成客户与记录，覆盖真实 SQLite 迁移历史、真实私有目录、实际文件锁、Linux 原子不覆盖移动、跨进程摘要与原编号查询、容量恢复、目录和文件代际变化、链接与权限拒绝、服务状态重检、移动后的同步及锁释放故障。Desk 下载签名、运行探针和服务管理器是明确的测试替身；这些测试不代表生产签名、真实模型调用或目标机器的沙箱验收。

Darwin 的原子移动入口及排他标志具有接口契约测试；原生 Mac 的文件系统、`launchd` 与整条 GUI 流程仍需在目标 Mac 上单独验收。上述接口测试不替代真机结论。

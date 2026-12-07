# Red Magic：迁移、自动异地备份与远端恢复

本页说明受控数据的加密归档、恢复，以及 4.25 新增的记录中心迁移切换。功能和目标资料只向管理员提供。新消息服务器实际部署、容量扩展在本轮搁置；已有服务器、原回传协议和客户同意要求保留。

## GUI 入口

从主菜单 w 打开运行与验收中心，选择“安装、升级与全部验收”，进入“迁移与异地备份”。先核对选定的原记录中心目录。工作流支持配置／停用自动异地备份、立即备份、查看作业，以及跨机器迁移包导出、核验和新目录恢复。

4.24 增加：

| 操作 | 读取内容 | 实际结果 |
| --- | --- | --- |
| 从远端下载并完整核验备份 | 原已上传／归档作业及其原目标 | 真正 GET 全部密文，核对大小、SHA256 和加密认证；不发布副本 |
| 下载指定异地密文备份 | 同一原作业 | 核验后独占写入新文件，不覆盖已有文件 |
| 从异地备份恢复到新目录 | 同一原作业 | 核验完整密文及数据库内容，再原子发布到新目录；保持停止 |

下载不复用原本机密文缓存。删除本地缓存不会被误判为远端丢失；远端对象被替换、摘要不符、认证失败或配置代际变化时拒绝恢复。即使停用了自动上传，也能明确核验原代际作业；改变目的端或凭据后，不会将旧作业发送到新地址。

## 所需原始信息

目前远端恢复从原状态目录读取作业记录和配置。作业编号绑定原对象键、预期大小、SHA256、目标配置代际，以及保存在私有凭据文件里的原目标和备份口令。仅知道一个 S3 URL 并不能恢复。

因此，另行妥善保存备份口令、目标资料和作业清单。整个原机及这些资料都丢失时，本入口不能凭空重建它们。可将已经核验的密文文件和原口令移交第二台机器，使用“核验跨机器迁移包”和“恢复迁移包到新目录”；真实第二台机器仍须执行恢复验收。

## 恢复内容和停用状态

迁移包包含已接收的中央记录，明确选择的项目，以及符合条件的受控历史。程序、运行环境、上游模型凭据、待执行任务和自动外部计划不混入迁移包。记录中心恢复后撤销原客户与采集凭据，停用客户、语义检查和外部自动计划；不重放模型或工具任务。管理员重新核对、轮换凭据并完成必要同意后再启用目标安装。

迁移模式要求源服务已经停止，备份模式可使用一致 SQLite 快照。导出不停止远端机器、不更改公共 DNS，也不撤销仍在原机的凭据。单独使用“迁移包导出／恢复”时，仍需明确停用源机并切换入口。4.25 的“记录中心迁移切换”工作流可在下列固定组合中完成停用、最终导出、传输、恢复、入口切换与提交前回退。

## CLI 等价操作

以下路径与作业编号均须换成真实值；口令不放入命令参数。

    python3 oneclick.py offsite --state-dir /自己的/原状态目录 \
      --action remote-verify --job-id 原作业编号 --no-prompt

    python3 oneclick.py offsite --state-dir /自己的/原状态目录 \
      --action remote-download --job-id 原作业编号 \
      --backup-file /自己的/新备份.rmm --no-prompt

    python3 oneclick.py offsite --state-dir /自己的/原状态目录 \
      --action remote-restore --job-id 原作业编号 \
      --restore-dir /自己的/新恢复目录 --confirm --no-prompt

上述操作通过账户独有、固定依赖且实际加密自检通过的私有 Python 运行环境执行。下载文件父目录要求私有权限，目标文件／目录必须不存在。预览与查询不会自动重跑已结束或结果未知的操作。

## 4.25：记录中心迁移切换

### 支持的具体组合

源端是当前普通系统用户持有、已启用且正在运行的受管 audit 记录中心。目标是管理员预先登记的普通 SSH 账号和专用迁移端点目录；SSH 主机密钥与私钥明确固定。公共入口限于同一管理员持有的 Caddy 私有 Unix 管理 socket 中，一个独占、只有一个静态 upstream 的 `reverse_proxy` handler。目标数据恢复到该端点登记的父目录下，目录名使用原迁移操作编号，不能从 RPC 参数指定任意远端路径。

入口从一个已登记的 `source_dial` 改为已登记的 `target_dial`。目标 dial 可以是管理员已经配置好的本机安全隧道端口；使用非回环地址时，现有 Caddy handler 必须配置校验服务器证书的 TLS transport。程序不会关闭证书校验、放宽 SSH 主机密钥校验、创建任意 SSH 命令或猜测 DNS／其他负载均衡器的接口。

Caddy 必须已由管理员配置 API 持久化，并保证其现有服务在重启时恢复 API 保存的配置，例如使用其受管的 `--resume` 启动方式。此工作流不替换 Caddy 的生产启动单元，Caddy 重启后实际入口保持仍是目标环境验收项。Caddy 对 GET 范围返回 ETag，配置修改使用 If-Match；本实现只 PATCH 登记的 handler，并回读确认，不调用全局 `/load`。接口依据：<https://caddyserver.com/docs/api>。

**迁移范围是记录中心，包含已经接收的完整双向记录与审查数据。** 不迁移正在运行的 Desk，不重放模型／工具任务，不复制源服务的活跃客户或采集凭据。目标恢复仍生成新管理员凭据、撤销原客户与采集凭据、停用客户和外部自动计划；管理员需在目标重新登记客户，发放新连接文件，由客户重新同意后启用。此前的离线客户端尚未回传的数据不等于已经进入中央快照。

### 管理员按这个顺序操作

所有工作流入口均位于 GUI 的“迁移与异地备份”分组；无须向客户展示服务器配置、SSH 资料或迁移状态。

1. **源机查询身份。** 选择原记录中心目录，执行“查询当前或指定迁移切换”，不填写操作编号。尚未登记时返回 `status=not_started`、`source_id`。复制这个实际的 64 位身份摘要，不从域名或目录名称推算。
2. **目标机登记。** 在目标机器 GUI 选择一个独立的迁移端点目录，不能选择已有 audit 安装目录。导入下方目标配置，将 `allowed_source_id` 设为源机刚返回的值，执行“准备新机迁移接收端点”。用“查看新机接收端点”取得实际的 `endpoint_id` 和 `generation`。固定 helper 安装在目标账号的 `~/.config/red-magic/migration-target/Red-Magic-Migration.command`。
3. **源机登记目标和入口。** 在原记录中心 GUI 导入源配置，填入目标返回的 ID／代际、该 SSH 账号的私有密钥与已核验 known_hosts 文件，以及独占 Caddy handler 的精确路径。两端分别保管同一个备份口令文件，不将口令写进命令参数。
4. **预览。** 执行“核对迁移切换条件”。检查源安装身份、当前服务、实际源进程的迁移能力、公共 HTTPS 身份、Caddy handler 与排空计数。预览返回 `preview_id`，GUI 将它绑定到执行。该操作不停止服务、不创建迁移事务、不发送模型请求。
5. **执行。** 执行 GUI 中的迁移切换。控制器先保存唯一 `operation_id`，验证原目标登记后，才对源端设置围栏。全过程围绕同一个编号继续。源配置、源数据身份、进程 `boot_id`、目标代际或预览对应的入口发生变化时，旧预览失效。
6. **等待原事务。** 出现 `pending` 或 `needs_attention` 时，通过“查询当前或指定迁移切换”找到原编号，再选择“继续原迁移切换”。GUI/进程失联时先查询当前事务，不再次创建迁移。续查只观察已经发送但结果未知的原远端步骤；不会另造编号、盲目重新导入或重放模型消息。
7. **需要撤回时。** 提交前可以“回退未提交的迁移切换”。它先确认目标停止且禁止再次启动，再用原 ETag／事务标记恢复入口，最后恢复源服务并核验就绪。入口有第三方变更、目标未确认停止或提交状态未知时保留围栏，显示需要管理员处理。目标已提交后，必须通过新的反向迁移处理，不直接启用过时的原源数据。

源机运行的进程必须真正包含本版围栏。仅更新磁盘源码或仅看到旧进程 PID／普通健康状态，不满足要求。进程启动时保存迁移协议、围栏实现摘要和随机 `boot_id`；管理员鉴权、随机挑战的健康协议返回这组能力，控制器同时验证实际服务登记的固定 toolkit。4.24 等不具备该协议的旧进程会返回 `source_upgrade_required`，应先在 GUI 升级并重启源记录中心，再重新预览。目标固定 helper 也校验登记时的完整 toolkit 和实现摘要。

### 两端私有配置示例

示例中的路径、SSH 地址、`source_id`、目标 ID／代际均须替换为管理员真实登记的值。文件应为当前账号拥有的私有普通文件。SSH 主机密钥必须已通过管理员认可的独立途径核对；程序不会接受陌生主机密钥或自动更新 pin。

目标登记配置：

```json
{
  "schema": 1,
  "allowed_source_id": "替换为源查询返回的64位source_id",
  "restore_parent": "/home/redmagic/private-migrations",
  "audit_port": 18765,
  "public_origin": "https://audit.example.com",
  "passphrase_file": "/home/redmagic/private/migration.passphrase"
}
```

源登记配置（示例目标 dial 是管理员已准备好的本机安全隧道端口）：

```json
{
  "schema": 1,
  "target": {
    "host": "target.example.com",
    "user": "redmagic",
    "port": 22,
    "identity_file": "/home/redmagic/private/migration_ed25519",
    "known_hosts_file": "/home/redmagic/private/migration_known_hosts",
    "endpoint_id": "替换为目标返回的32位endpoint_id",
    "generation": "替换为目标返回的32位generation"
  },
  "ingress": {
    "kind": "caddy-unix-v1",
    "socket_path": "/home/redmagic/private-run/caddy-admin.sock",
    "handler_path": "/config/apps/http/servers/audit/routes/0/handle/0",
    "source_dial": "127.0.0.1:17645",
    "target_dial": "127.0.0.1:28765",
    "exclusive_handler": true
  },
  "passphrase_file": "/home/redmagic/private/migration.passphrase",
  "drain_timeout_seconds": 300
}
```

只接受这些固定字段。RPC 不接收私钥、口令明文、shell 片段、额外命令行选项或任意目的路径。目标端口只由目标登记配置决定；最终目标仍由公共 HTTPS 的鉴权与安装身份核验。

### 实际执行顺序和失败处理

| 阶段 | 实际动作 | 尚未满足时的行为 |
| --- | --- | --- |
| 登记与预览 | 固定源身份、SSH pin、目标代际、Caddy handler 和源进程能力 | 拒绝不匹配，不停源 |
| 排空 | 阻止新事件、新执行和管理员数据修改；允许已开始事件的原 transcript／finish 回传 | 保持源运行，返回 pending；超过登记时限变为 needs_attention，不宣称完整 |
| 最终停机快照 | 确认没有待受理／执行中／结果未知事件、未闭合／不完整回传及缺失正文；停用源受管服务，确认 PID 为零、服务锁空闲；再次检查并加密导出 | 不满足任一条件时不导出；已经停用的源保持围栏 |
| 传输与恢复 | 严格 SSH 固定 helper 接收有界密文流，核对原 size／SHA256，使用现有加密认证与数据库语义恢复，独占发布新目录 | 保留原编号和证据；拒绝损坏、重绑或覆盖 |
| 目标就绪与入口 | 配置受管目标运行环境、启动目标并核验本机鉴权健康；目标仍禁止业务写入；原子 PATCH 独占入口并回读 | 目标启动慢时按原账本身份和服务实态续查就绪，不重复启动；ETag 冲突时不提交，也不覆盖别人更改的入口 |
| 提交 | 目标从原公共 HTTPS 域名核验自己的安装身份；确认源仍停用后开放目标受理 | 公网身份暂未就绪时，只对原检查意图续查，不重复 PATCH；提交回执丢失只查原编号；目标已开放而最后 checkpoint 中断时，按原围栏／代际／身份及本机、公网就绪证据补记原回执 |
| 提交前回退 | 停用目标 → 核验其停止 → 恢复事务自己的入口 → 恢复源并验收 | 不确认停用就不启源；已提交目标必须反向迁移 |

源围栏保留到原事务明确结束；普通前台启动、后台 start/install 和重启不能绕过。已有 CLI 写入与 HTTP 接收持有同一准入锁，最终围栏不会跨过仍在途的写入；未配置迁移时守卫只读，不创建新状态目录。目标恢复后直至提交，管理员 CLI 与 API 写入同样被阻止。排空允许迟到的原记录回传，但不会给未开始的事件创建新执行资格。

目标按操作编号保留独立 journal。回退后的旧编号保留取消 tombstone，迟到 reserve/import/activate 不会复活旧目标；固定目标可为新的源事务再次登记 reserve。原文件、加密包和回退后的目标目录保留供管理员核对，不自动删除。

### CLI 等价操作与状态

GUI 使用以下固定入口；`target-rpc` 仅供受控 SSH helper 使用，不提供普通 GUI 命令输入框。

```sh
python3 oneclick.py migration-cutover --state-dir /原记录中心 --action status --no-prompt
python3 oneclick.py migration-cutover --state-dir /目标专用端点 --action target-prepare --config-file /私有/目标配置.json --no-prompt
python3 oneclick.py migration-cutover --state-dir /目标专用端点 --action target-status --no-prompt
python3 oneclick.py migration-cutover --state-dir /原记录中心 --action configure --config-file /私有/源配置.json --no-prompt
python3 oneclick.py migration-cutover --state-dir /原记录中心 --action preview --no-prompt
python3 oneclick.py migration-cutover --state-dir /原记录中心 --action apply --expected-preview 实际64位preview_id --confirm --no-prompt
python3 oneclick.py migration-cutover --state-dir /原记录中心 --action status --operation-id 实际cutover编号 --no-prompt
python3 oneclick.py migration-cutover --state-dir /原记录中心 --action resume --operation-id 实际cutover编号 --no-prompt
python3 oneclick.py migration-cutover --state-dir /原记录中心 --action rollback --operation-id 实际cutover编号 --confirm --no-prompt
```

`operation_id` 格式为 `cutover-` 加 32 位小写十六进制。`preview_id` 为 64 位小写 SHA256。`apply` 只能由系统生成新编号，不能让调用方复用一个任意编号。未结束的原事务存在时禁止新建。

安全返回字段包含 `status`、`stage`、`reason`、`operation_id`、`generation`、`scope=audit_center_only`、`source_fenced`、`source_stopped`、`destination_restored`、`destination_ready`、`ingress_switched`、`public_identity_verified`、`target_committed`、排空计数和 `customers_require_reregistration`。不返回私钥、口令、管理员 token、完整 Caddy 配置或合成对话正文。`pending`、`needs_attention` 和尚需目标环境验收的结果使用退出码 10，让 GUI 保留原编号并显示部分完成；不是成功退出。

## 验收边界

加密迁移与异地备份已有实际本地 HTTP/SigV4、密文完整回读、认证失败拒绝、停止恢复、凭据停用和内容一致性证据。4.25 新增的迁移测试在同一工作区的两个独立状态目录中执行真实加密归档、目标固定 RPC 解析、数据库恢复、完整双向合成文本逐条校验、围栏持久保存、回执丢失恢复、提交前回退和回退后重用目标；本机 TCP 上实际验证管理员鉴权、随机挑战和源进程能力。

这些测试的 SSH 远端传输、系统服务管理器、公共 TLS 及 Caddy 进程使用明确的测试替身。此执行环境拒绝 Unix socket 创建，对真实 Unix HTTP transport 的用例因此跳过。测试替身的通过不代表实际 Caddy、真实 SSH 或第二台物理机器验收。具体证据与限制列在 `Migration-Cutover-Actual-v4250.json` 及迁移定向测试日志。

真实 S3 账户、第二台机器、生产 Caddy Unix socket、目标安全隧道／TLS、真实服务启停、断连恢复及入口重启持久性仍需在管理员登记的真实环境验收。生产发布签名、Apple 签名／公证和任意未发布上游版本自动兼容，也不由这份迁移结果代替。


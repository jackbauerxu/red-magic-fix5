# Red Magic · Telegram 异常提醒

记录中心现在可以把**新的异常提醒摘要**发送到管理员明确配置的 Telegram 数字聊天目标。使用你自己创建、持有并已获准向该目标发消息的 Bot。现有 HTTPS webhook 仍可使用；一个记录中心一次选择一种外部通知渠道。

这项功能与个人 Claude Telegram Channels 会话分开：它只发送记录中心告警摘要，不接收 Telegram 命令，不启动模型任务，也不提供账号登录或聊天扫描。

## 1. 准备私有配置文件

在记录中心所在机器创建由当前系统用户持有、权限为 `0600` 的 JSON 文件。文件只接受以下四个字段：

```json
{
  "schema": 1,
  "kind": "red-magic-alert-telegram",
  "bot_token": "替换为你自己持有的 Bot Token",
  "chat_id": "替换为已经核对的数字聊天 ID"
}
```

示例中的中文是占位文字，必须替换。`chat_id` 接受整数或规范的数字字符串；私人聊天通常为正数，群或频道可能为负数。必须使用你已经核对且有权发送的固定数字 ID；不接受 `@用户名`、小数、零、前导零或加号。不要把 Bot Token 写进命令参数、截图、公开仓库或聊天消息。

目标必须已经具备接收条件，例如你已经在 Telegram 中主动联系自己的 Bot，或已把 Bot 加入获授权的群并授予必要权限。Red Magic 不会自动邀请成员、改变群权限、寻找接收者或试发消息。Bot Token 的本地格式检查不能证明 Token 当前有效或目标允许接收。

## 2. 明确导入

记录中心菜单选择 **配置服务器异常通知 → 导入 HTTPS 或 Telegram 通知配置文件**，选择上述私有文件。也可以使用既有命令入口，并明确填写当前记录中心目录：

```bash
bash Red-Magic-Setup.run --audit --action notification-configure \
  --state-dir /private/red-magic-audit \
  --notification-file /private/red-magic-telegram.json
```

导入需要现有的本机记录中心管理员凭据。客户、采集凭据或伪造管理员信息不能配置通知。配置操作只保存本地设置，**不访问 Telegram、不解析 DNS、不验证真实账号，也不发测试消息**。查询通知状态同样不访问网络。

Bot Token 单独保存在私有密钥目录，目标记录只保存固定聊天 ID 和密钥摘要。状态页只显示 Telegram 渠道及 `api.telegram.org`，不显示 Token 或聊天 ID。请同样保护你创建的原始配置文件；导入不会替你删除它。

## 3. 什么情况下发送

当前记录中心服务运行时，现有后台通知工作线程按计划读取新的待投递告警。首次启用、停用后重新启用、更换 Bot Token、更换聊天 ID 或从 HTTPS webhook 切换过来时，都以当时的最大告警编号作为起点，**不会把此前积累的历史告警批量发给新目标**。

再次导入完全相同、仍启用的配置保持原状态，已有待重试告警继续使用原来的投递编号。导入、查看状态或启动菜单本身不会创建告警。

消息只包括：

- 固定客户代号、异常类型和需核查的级别；
- 告警编号、累计次数、首次及最近发生时间；
- 稳定的投递编号，便于识别重试；
- 回到记录中心核查的提示。

不会携带客户消息正文、附件、凭据、API Key、Bot Token、原始证据对象、浏览器内容或任意服务器路径。消息不启用 HTML/Markdown 解析，关闭链接预览，启用 Telegram 的内容保护，并明确关闭付费广播。

## 4. 成功、重试与可能重复

程序只连接固定的 `api.telegram.org` Bot API，使用系统信任根验证 TLS 证书和主机名。DNS 返回的所有地址都须为公开地址，再连接经过核验的数字 IP；不使用环境代理、不跟随重定向，也不降低证书验证要求。

**HTTP 200 本身不算成功。** 程序还要求响应是有效且有大小限制的 JSON，`ok` 为真正的 `true`，`result.chat.id` 与配置的数字目标完全一致，并且 `message_id` 为正整数。只有取得上述回执并把投递结果写入本地账本，才标记为已受理。这个状态说明 Telegram 平台接受了消息，**不代表接收者已经阅读**。

断网、超时、无效响应、目标不一致或平台拒绝时，告警保持待投递并使用现有持久重试记录。重启原记录中心后继续依据该记录重试。当前记录中心 `.rma` 备份不包含通知目标、Bot Token 和通知回执；从备份恢复到新目录后，外部通知保持未配置，需要管理员重新导入，且从重新配置时的新告警起点开始。

Telegram 返回有效的 `429 retry_after` 时，程序优先采用该等待秒数，上限为 24 小时，同时保存整个 Telegram 渠道的冷却时间。在冷却结束前，其他待投递告警也不会继续向同一个渠道发送。等待时间先保存到私有回执，数据库暂时写入失败也不能直接绕过该等待。冷却结束后，仍按原告警编号和原投递编号继续。

**此渠道可能出现重复通知。** Telegram `sendMessage` 不接受 Red Magic 的投递编号作为服务端幂等键。若平台已接受消息，但网络断开或本地账本未能保存成功，重试可能再次发送同一条；消息中的投递编号保持一致。程序不会为了避免重复而把未知结果伪装成成功。

## 5. 查看、停用与换目标

在记录中心查看通知状态，或运行：

```bash
bash Red-Magic-Setup.run --audit --action notification-status \
  --state-dir /private/red-magic-audit
```

需要停用时，从相同菜单选择 **停用外部通知**，或明确执行：

```bash
bash Red-Magic-Setup.run --audit --action notification-disable \
  --state-dir /private/red-magic-audit
```

停用不删除本地异常记录。更换 Token 或目标时，编辑私有配置并重新导入；不要直接修改通知内部文件。新的配置从新的告警起点生效。配置更新和投递共用操作锁，不能在一次投递中途把目标或 Token 替换成另一组。

HTTPS webhook 继续使用原来的内部配置格式。Telegram 使用新的内部格式；切回不支持 Telegram 的旧版程序时，旧版会把该通知配置视为不可用，不会继续投递。软件回退不会把 Telegram 自动转换成 webhook。

## 6. 本次验证范围

自动验证使用真实私有文件、权限检查、SQLite 告警账本和进程重开；外部传输使用明确的 DNS、Socket、TLS 与响应夹具。覆盖配置无发送、管理员身份、私有文件与字段限制、切换水位、持久重试、限流冷却、错误目标、失败回执、JSON/HTTP 限长、证书失败和敏感内容不进入通知状态。

没有使用真实 Bot Token，没有向 Telegram 发消息，没有证明实际账号权限、真实网络可达或手机收到通知。真实渠道验收应在管理员明确配置自己的 Token 和目标后，使用新产生的授权测试告警完成。

参考：[Telegram Bot API · sendMessage](https://core.telegram.org/bots/api#sendmessage)、[Telegram Bot API · ResponseParameters](https://core.telegram.org/bots/api#responseparameters)。

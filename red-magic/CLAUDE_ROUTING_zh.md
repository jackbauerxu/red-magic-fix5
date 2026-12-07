# Red Magic 4.25.0 · Claude 专用分流

本版把用户提供的两张修正规则图纳入 Red Magic 的桌面规则库与独立路由导出流程。两张图片的内容一致：**32 条主域名 + 4 条 IPv4 网段 + 6 条可选共享域名，共 42 条**。

## 1. 在 Red Magic 桌面客户端使用

打开客户端首页的“Claude 分流”面板。内置规则已经随程序提供，无须把帖子 URL 当作订阅地址，也不需要再手抄 42 条规则。

1. 查看内置规则及来源。默认包括全部 42 条；若共享验证或统计服务已有单独线路，可关闭共享域名，只生成 36 条主规则。
2. 填写出口策略名称。图中的 `Claude` 是示例名称，应替换为实际配置中存在、绑定所需固定节点的策略名。
3. 查看完整清单与配置预览，选择 Clash/Mihomo 或 Shadowrocket 格式。
4. 保存一个新的独立规则片段，或复制到自己的配置合并流程。取消保存不会产生新文件，程序不会覆盖已有代理配置。
5. 如需导入外部规则，只选择独立 `rules:` / `[Rule]` 片段。导入失败保留当前规则；恢复内置规则或撤销上一次变更也可在面板完成。

规则编辑、共享规则开关、策略名称及上一版可撤回状态现在保存在本用户的 `RedMagicRouting` 私有目录，重启后保留。目录权限为 0700、文件为 0600，原子写入并核对上一次摘要；并发客户端不能覆盖其他进程刚保存的状态。规则库更新时，内置模式迁移到新预设并保留策略名称与共享开关，用户导入模式保留已验证的规则。规则偏好不包含控制器密钥、节点订阅、上游 API Key 或工作区会话记录。

**“已载入规则”“已生成配置”“已回读内核规则”与“已观察实际连接”分别记录。** 桌面端不内置或自动启动 Mihomo 核心，不因打开面板而切换系统代理、TUN、DNS、Cage 或远端模型进程的出口。

### 应用到已启动的本机 Mihomo

1. 在原代理客户端启动 Mihomo，选择规则模式，并启用数字回环控制器，例如 `http://127.0.0.1:9090`。当前适配器要求 `/version` 返回 Meta 标识，不支持任意远端控制器或非 Mihomo 协议。
2. 将 `Claude` 策略组固定到一个节点。允许普通 Selector 链；自动测速、自动回退、负载均衡、直连及未知节点类型会拒绝。
3. 在 Red Magic 填写控制器地址和密钥，再点击“选择活动配置并预览”。文件必须是当前内核正在使用、由本用户拥有、其他用户不能写入的 YAML/JSON；不接受符号链接或硬链接。
4. 预览会比对控制器地址、密钥、规则模式、代理监听端口、LAN/IPv6/TUN 开关及完整运行规则。复杂 YAML 多文档、引用、标签、复杂逻辑规则或内联 rules 列表会拒绝；请先在原客户端导出展开引用的普通单文档配置，或转换为等价 JSON 并由原客户端加载。
5. 点击“确认应用到内核”，核对原生确认窗口。程序保存私有原配置备份，将选中规则放在现有规则前面，原子替换活动文件，再通过 Mihomo `/configs` 重新加载。规则列表会规范化为单行字符串，其他顶层配置保持原有内容；不会自动修改模式、监听端口或 TUN 开关。
6. 程序回读完整规则列表和固定策略链。验证失败时尝试恢复原配置并核对回滚；网络结果不明时记录“需要查询或恢复”，不重复发出应用请求。重启只加载事务记录，用户点击“查询应用结果”后才重新确认当前内核。
7. 访问相关服务后点击“检查活动连接命中”。此操作只显示命中数量和策略链一致性，不显示连接地址、其他网站记录或消息内容。

输入框密钥不单独保存为偏好，只保留在本次会话内存中。原配置私有备份可能包含配置原有的控制器密钥和节点凭据，应按凭据文件保护。最多保留 32 份原配置备份；达到上限时暂停新的应用操作，由管理员核验后整理。恢复按钮只恢复最近一次事务，且拒绝覆盖已被其他软件修改的新配置。应用和恢复都经过原生确认，不会在重启时重放。

固定策略链、当前连接命中和公网出口 IP 是独立证据。此版本不会把 `/rules` 回读或控制器报告的节点名宣称为公网出口 IP 已验证；DNS、IPv6、UDP、实际出口及真实用户客户端仍需目标环境验收。Shadowrocket 继续通过独立片段导入，不宣称可远程修改其应用配置。

## 2. 与既有 Red Magic 路由流程的联动

Red Magic 的 AgentRoute 导出默认加入这份预设，顺序是：

1. 原有 WebRTC/STUN 技术阻断规则；
2. 本次 Claude 专用规则，全部绑定同一个指定策略；
3. 原有通用规则；
4. 原有最终 `MATCH`。

上游 `manifest.json`、`index.json`、许可和通知保持原件。Claude 规则作为独立的本地预设记录摘要、版本和来源，不混入上游的签名或审核声明。

旧版导出仍按旧版渲染方式校验。新版导出目录同时包含上游提交和本地规则版本标识：即使上游提交没有变化，加入本次 Claude 预设也会生成不同的目录。原目录保留；候选失败或指针写入失败不会切走旧的活动记录。只检查模式只报告可更新，不发布新版导出。

原有 `auto/check/off` 维护设置继续生效。旧活动导出会明确显示尚未包含本版 Claude 规则；自动更新模式或管理员的“立即更新”流程可生成新导出。生成导出仍不等于已经加载进运行中的代理。

## 3. 命令行入口

在源码目录运行，可离线查看预设和来源：

```bash
python3 plugins.py network claude show --policy 'Claude'
```

向标准输出生成 Clash/Mihomo 规则片段：

```bash
python3 plugins.py network claude export --format mihomo --policy '你的固定出口策略'
```

生成 Shadowrocket 规则片段：

```bash
python3 plugins.py network claude export --format shadowrocket --policy '你的固定出口策略'
```

以上命令加 `--without-shared` 可排除六个共享域名。标准输出可以由自己的受控保存流程写入新文件；命令本身不寻找或覆盖运行中的配置。

已有经过校验的 AgentRoute 缓存可导出整组规则：

```bash
python3 plugins.py network --state-dir /你的规则缓存目录 export \
  --output /尚不存在的导出目录 \
  --proxy-group '你的固定出口策略' \
  --mode strict
```

该命令默认包含全部 42 条。`--exclude-shared` 只排除共享六条；`--without-claude` 可显式生成历史 AgentRoute 结构。`strict` 和 `standard` 的含义仍见 [INTEGRATIONS_zh.md](INTEGRATIONS_zh.md)。

输出中的 `proxy_group_validated: false`、`client_applied: false`、`cage_applied: false` 保持真实。仅凭策略名称不能确认其节点链、实际公网 IP、DNS、IPv6 或 UDP 的路径。

## 4. 精确规则范围

### 主域名：32 条

以下每条都使用 `DOMAIN-SUFFIX`。它匹配域名本身及其子域，不把字符串尾部相似的其他域名当成匹配。

```text
claude.ai
anthropic.com
claude.com
claudeusercontent.com
claude.app
claudemcpcontent.com
clau.de
claudemcpclient.com
intercom.io
intercomcdn.com
intercomassets.com
intercom-messenger.com
siftscience.com
claude.dev
claude.site
claudeacademy.com
claude.new
ant.dev
anthropic.team
antspace.dev
chatbotclaude.com
claudepages.dev
claudestudio.com
us5.datadoghq.com
browser-intake-us5-datadoghq.com
r.stripe.com
us.sentry.io
fcmtoken.googleapis.com
servd-anthropic-website.b-cdn.net
anthropic.auth0.com
anthropic-com.ghost.io
anthropic.com.cdn.cloudflare.net
```

### IPv4 网段：4 条

以下每条都保留 `IP-CIDR,...,策略名,no-resolve`：

```text
34.8.0.0/16
160.79.104.0/21
153.61.208.0/20
153.61.224.0/22
```

`no-resolve` 表示这条规则不主动触发域名解析；若目的 IP 已知，仍可按网段匹配。它不关闭整个客户端的 DNS，也不能说明所有使用这些网段的服务都属于 Claude。

### 共享域名：6 条

```text
hcaptcha.com
challenges.cloudflare.com
withpersona.com
yoti.com
statsigapi.net
cdn.usefathom.com
```

这些条目也可能匹配其他站点使用的验证或统计服务。两张修正版图片的最后一项是 **`cdn.usefathom.com`**，没有把原帖正文中的 `usefathom.com` 当作替代项扩大范围。

## 5. 导入、生成与信任边界

- 仅接受 `DOMAIN-SUFFIX` 和带 `no-resolve` 的 IPv4 `IP-CIDR`，同一片段必须使用同一个出口策略。
- 拒绝缺少策略、混合策略、重复目标、无效网段、控制字符、未知段落、完整节点/订阅配置、过大文件及链接或特殊文件。
- 策略名按字面值处理，支持中文与常用 emoji；不接受 `DIRECT`、`REJECT`、`REJECT-*`、`PASS`、`COMPATIBLE` 或 `GLOBAL` 作为专用出口。
- 导入数据只做规则解析，不执行 YAML 对象、命令、脚本或远程下载。
- 规则、来源和摘要来自同一份已验证快照；不会把两次文件读取的不同内容拼成一个“已核验”结果。
- 桌面原生操作只开放给内置首页的主框架；远程工作区仍没有文件或规则管理桥接权限。
- 片段生成器校验策略名称；本机 Mihomo 应用另外核对实际固定节点链。公网出口与其他网络路径仍须实际目标验收。

## 6. 来源与版本

- [原帖](https://x.com/qwerty__cs/status/2124495008070091159)
- [作者更正帖](https://x.com/qwerty__cs/status/2124502685210804571)
- 最终录入依据：用户在本对话提供的 Shadowrocket 与 Clash/Mihomo 两张更正图片。预设 JSON 记录它们的实际 SHA256。
- [Mihomo 路由规则文档](https://wiki.metacubex.one/config/rules/)
- [Mihomo 策略组文档](https://wiki.metacubex.one/config/proxy-groups/select/)
- [Mihomo 控制器 API](https://wiki.metacubex.one/api/)：版本、配置重载、完整规则、代理链与活动连接回读。

两种客户端共享同一份 `desktop/claude-routing-preset.json`。规则、持久化、配置事务及受控控制器合约的测试不把帖子对账户风险的推论当成已验证效果，也不证明清单中的每个域名都属于 Anthropic。真实 HTTP 合约测试使用明确标注的合成本机控制器，不等于启动了 Mihomo 或验证公网出口。

本地规则随经过审查的 Red Magic 程序版本更新，不把社交帖子后续编辑自动转换成可执行配置。现有仓库启动更新功能继续按自己的校验与更新策略运行。

Linux 开发包包含本次面板。Mac 交付为须在本人 Mac 上构建和验收的套件；本次没有远程操作用户电脑的系统代理或加载真实节点。

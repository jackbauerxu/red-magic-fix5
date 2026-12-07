# Red Magic：管理员网关的四步简单配置

**本页是管理员创建网关的四项材料向导。** 只是自己登录使用 Claude，请用主菜单第一项或 [PERSONAL_zh.md](PERSONAL_zh.md)，无需填写本页的域名、Cloudflare、API Key 和 YAML。

适用于 4.10.0 的 **a → 1“创建多人 API 网关” → 本地虚拟机** 入口。以日常使用电脑的普通用户，在安装文件所在目录运行：

```bash
bash Red-Magic-Setup.run --local-server
```

Mac 首次运行会先检查旧 Claude 缓存，有目标时保留一次本人确认，或明确跳过；只处理宿主旧缓存，不增加下面四项配置，见 [CLEANUP_zh.md](CLEANUP_zh.md)。

向导会逐项询问；多数菜单直接按回车即可采用推荐选项。先填好四项，再按回车开始安装。菜单输入 `0` 保存退出，之后运行同一个命令继续；隐藏粘贴时按 Ctrl+C 取消。

## 第 1 步：设置访问地址

默认选“填写主域名”，只输入你已经托管到 Cloudflare 的域名，安装器自动加上 `api.`。例如主域名是 `你的域名.com`，结果为 `https://api.你的域名.com`。已经确定完整 API 子域名时，选择第二项，直接填完整地址。

可粘贴 `https://` 开头、结尾有 `/` 的地址；不接受端口、网页路径或查询参数。`example.com`、`api.example.com` 是说明用示例，不能直接拿来安装。首次推荐主域名下的一级子域名，避免多级子域名的证书条件。

没有域名时，选择“查看官方接入帮助”。先在自己的 Cloudflare 账户完成域名接入；安装器不会自动购买域名或接管别人的 DNS。

## 第 2 步：连接 Cloudflare

默认选 **Cloudflare API Token：自动配置 Tunnel 与 DNS**。选择“打开官方页面”后，会打开：

[Cloudflare API Token 页面](https://dash.cloudflare.com/profile/api-tokens)

创建自定义 Token，只授权目标账户和域名，按向导填写三条权限：

| 范围 | 项目 | 权限 |
| --- | --- | --- |
| 账户 Account | Cloudflare Tunnel | 编辑 Edit |
| 区域 Zone | DNS | 编辑 Edit |
| 区域 Zone | Zone | 读取 Read |

创建后复制完整 Token，回到向导选择“隐藏粘贴”。粘贴时屏幕不显示内容属于正常现象。也可以选择文件导入，不需要手写命令或提供 Account ID、Zone ID。

Cloudflare 的 [API 创建 Tunnel 官方说明](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/get-started/create-remote-tunnel-api/)列出 Tunnel、DNS 写权限；本安装器另用 [Zone 列表接口](https://developers.cloudflare.com/api/resources/zones/methods/list/)自动识别域名，因此需要 Zone Read。

已经有配置好的 Tunnel 才使用“已有 Tunnel Token”高级选项。它不负责创建域名记录；填入后先检查格式，真正连接与路由留到部署阶段核验。

## 第 3 步：接入首位用户的 API

选择“打开官方页面”，进入 [Anthropic API Keys](https://platform.claude.com/settings/keys)，创建或取得该用户获授权的 API Key，复制回向导隐藏粘贴。创建时选择**具体工作区（workspace）**，这样本流程无需再手填工作区 ID；[官方认证说明](https://platform.claude.com/docs/en/manage-claude/authentication)介绍了工作区范围与请求头要求。

这里使用 Anthropic Console API 凭据。此安装路径不接受 Pro/Max 的订阅登录令牌。能列出模型不代表账户余额充足，也不代表真实模型生成已测试。

## 第 4 步：导入网络配置

默认选 **“拖入配置文件”**。从你现有的代理客户端导出 Clash / Mihomo YAML，把文件拖到终端窗口，按回车。支持有空格的文件路径；普通文件会复制成私有副本，原文件的内容和权限保持不变。

也可以选“粘贴配置内容”：整个粘贴过程隐藏显示，最后另起一行输入 `END` 并回车。文件中可能有节点密码，向导不会把内容打印到安装日志。

只有订阅链接时，先在原代理客户端导出 YAML；此输入框不直接下载订阅。还没有可用节点时，向导显示导出说明并保留进度，安装器不会自动提供节点服务。

虚拟机读取配置后会列出实际节点名称。多个节点时只输入序号；输错序号可以重选，输入 `0` 保存退出。若安装中选择“重新导入代理节点配置”，程序会使用独立的新来源记录、保留旧来源，并等待新节点的实际检查通过，不删除原虚拟机。

## 填好之后会发生什么

最后一页显示四项“已填写，待验证”。回车开始，也可以输入 `1`、`2`、`3`、`4` 修改对应项。首次默认用户为 `alice`；原有每人限额、并发限制和用量统计继续生效，安装后可以在管理界面调整。

安装器先准备独立虚拟机与网络，再从虚拟机内检查 Cloudflare 授权、域名状态、DNS 占用，以及 Anthropic 模型目录接口。只读检查不证明 Token 具备写权限，也不测试余额；随后实际创建 Tunnel、DNS 与网关服务，再检查外部 HTTPS 入口。默认不自动执行收费模型生成。

凭据或权限有误时，可以重填对应项，再检查；网络问题可以处理节点后重试。已经提交的部署任务继续使用原域名和原接入模式；只需要换 Token 或 API Key 时，在恢复菜单里选择对应项即可，不会新建另一套网关。

升级安装器后继续原任务，会保留该任务原来的部署程序和安装身份；新版向导负责带你继续操作，不要求删除虚拟机或重新创建网关。

## 继续、查看和管理

```bash
# 中断后继续同一安装
bash Red-Magic-Setup.run --local-server

# 查看实际状态
bash Red-Magic-Setup.run --local-server --action status

# 安装完成后打开浏览器管理
bash Red-Magic-Setup.run --local-server --action web --open-browser
```

草稿与凭据保存在当前用户的私有安装目录，便于断点继续；密钥文件为 `0600`、目录为 `0700`。请只把最终生成的对应用户连接文件交给该用户，不要分享整个安装目录。

这是一套在线安装器：运行时下载工作台、虚拟机和相关依赖。安装包包含完整 Red Magic 源码，但不包含虚拟机磁盘或所有第三方安装包。受支持平台、保持主机运行的要求及真实部署验收边界见 [LOCAL_GATEWAY_zh.md](LOCAL_GATEWAY_zh.md)。

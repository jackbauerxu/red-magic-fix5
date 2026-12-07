# Red Magic Mac 生产签名与公证

本流程用于已经在真实 Mac 构建的 Red Magic.app。4.25.0 提供可执行的签名、公证及验收流程；交付本流程本身不代表应用已经生产签名、公证或真机验收。无需把 Apple 密码、私钥或证书导出到配置中。

## 真实目标条件

使用普通 Mac 用户、已安装的 Apple 命令行工具、本人钥匙串中的 Developer ID Application 证书，以及预先保存的 notarytool 钥匙串配置。Linux 会输出 native_macos_normal_user_required。本程序不更改 Gatekeeper、系统安全设置或证书信任。

管理员 GUI 的“实际验收”提供准备、签名、提交、查询、装订和状态入口。每个动作先预览并保留固定操作记录；查询、页面刷新和重启不会自动重复提交 Apple。

准备所用私有 JSON 示例如下。替换路径、证书 SHA1、Team ID、正式 Bundle ID 和已有钥匙串配置名称；这些占位值无法完成真实身份校验。

    {
      "schema": 1,
      "kind": "red-magic-macos-release-config-v1",
      "app": "/Users/your-user/Builds/Red Magic.app",
      "output_dir": "/Users/your-user/PrivateReleases/red-magic-4.25.0",
      "identity_sha1": "0000000000000000000000000000000000000000",
      "team_id": "XXXXXXXXXX",
      "bundle_id": "com.yourcompany.redmagic",
      "notary_profile": "red-magic-notary"
    }

输出目录必须不存在，其父目录应仅当前用户可读写（0700）。配置文件使用0600。签名副本、状态和归档保存在新的私有目录，原应用保持不变。Apple 钥匙串配置名称不是密码，实际凭据只由 Apple 工具从钥匙串读取。

## 六个步骤

1. **准备**：核对证书 SHA1 与 Team ID，校验应用、所有内部链接和输入摘要，复制新应用并设置正式 Bundle ID。
2. **签名**：从嵌套代码向外签名，启用 Hardened Runtime、时间戳和 Chromium 所需 JIT 权限；核对 Developer ID、Team ID、Bundle ID 和深度签名。
3. **提交**：制作固定 ZIP，一次提交 Apple。提交前先保存摘要及“正在提交”状态，再保存返回的 Apple 编号。
4. **查询**：只查询原提交；检查 Apple 返回的编号、归档名和最终日志内 SHA256。接受其他应用或其他归档的回执会被拒绝。
5. **装订与验收**：Apple 接受后执行 stapler staple、stapler validate、codesign 深度核验和 Gatekeeper 检查，再生成最终 ZIP。
6. **状态**：只读取本地已记录结果；状态查询本身不等于重新完成真机运行、后台生命周期或生产业务验收。

若提交超时或丢失返回，不会重新上传。先在原 Apple 公证历史中取得原编号，再用“查询原 Apple 公证”恢复；最终必须与原归档名及 SHA256 一致。签名中断或输入改变时保留失败副本，重新准备一个新目录；不会覆盖原发布成果。

原生工具也可直接运行，例如：

    python3 packaging/macos_release.py --action prepare --config-file /absolute/private/config.json
    python3 packaging/macos_release.py --action sign --operation-dir /absolute/private/release
    python3 packaging/macos_release.py --action submit --operation-dir /absolute/private/release
    python3 packaging/macos_release.py --action query --operation-dir /absolute/private/release
    python3 packaging/macos_release.py --action staple --operation-dir /absolute/private/release

## 验收范围

release_ready 要求实际签名、Apple 对同一归档接受、票据装订和 Gatekeeper 检查全部成功。它仍不替代实际打开应用、后端 launchd 启停、设备重连或重启恢复验收。应用运行和后台生命周期分别使用桌面运行验收及 validate_macos_backend.py。

参考：

- Apple：[Customizing the notarization workflow](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow)
- Electron：[Code Signing](https://www.electronjs.org/docs/latest/tutorial/code-signing)

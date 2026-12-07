# Red Magic：严格验收与候选包构建

普通回归可以在缺少浏览器或特定运行环境时明确跳过相关用例。正式发布前需要更严格的结果：真实 Nginx、真实 Chromium 页面流程和真实发布签名演练都必须完成，关键项目不能因为环境缺失而被算作成功。

## 一条完整验收命令

在已经准备好 Python 3.12、GnuPG、Nginx、Python Playwright、Chromium 和固定 Node.js 24.22.3 的正常 Linux 测试机器上，以普通用户从完整源码目录执行。先安装审计模块的哈希锁定依赖，并实际构建当前固定 Desk 源码：

```bash
python3 -m pip --isolated install --index-url https://pypi.org/simple \
  --only-binary=:all: --require-hashes -r provisioning/audit-requirements.txt
python3 packaging/validate_desk_build.py \
  --output /absolute/private/new-desk-build \
  --node /absolute/path/to/fixed-node/bin/node \
  --npm /absolute/path/to/fixed-node/lib/node_modules/npm/bin/npm-cli.js
```

`--output` 必须是源码之外尚不存在的新目录；构建器建立私有目录，核对固定来源与适配输入，执行真实 npm、TypeScript 和 Vite 构建，完成后写入 `result.json`。Node 与 npm 必须来自同一套固定运行时；将该 Node 的 `bin` 目录加入当前 `PATH`，供其他 JavaScript 回归使用。生成的 CI 会自动通过 `provisioning.desk_runtime.ensure_runtime(..., managed_only=True)` 准备这一运行时，不使用系统随意选取的 Node 版本。

构建成功后运行完整验收：

```bash
GATEWAY_TEST_NGINX=/absolute/path/to/nginx \
CGK_TEST_CHROMIUM=/absolute/path/to/chromium \
CGK_TEST_DESK_BUILD_REPORT=/absolute/private/new-desk-build/result.json \
python3 packaging/verify.py --strict
```

把可执行文件和构建报告路径替换为本次测试机器上的实际位置。如果 Nginx 和名为 `chromium` 的可执行程序都在 `PATH` 中，可以省略前两个环境变量；`CGK_TEST_DESK_BUILD_REPORT` 仍须指向本次成功构建、与当前源码绑定的报告。实际 Desk WebGate 浏览器测试会核验报告中的来源、适配文件摘要和页面产物，缺少报告、构建失败或报告与当前源码不符都会阻断严格验收。修改构建输入后必须先重新构建，不能复用旧报告。

严格模式自动开启浏览器测试，没有找到可执行环境仍然失败。该入口先运行回归、运行中心页面及真实构建的 Desk WebGate 浏览器流程，再调用下方的真实签名专项。缺依赖、进程超时、任意必需测试失败或跳过，都使严格门槛失败。

完整报告留在命令输出的私有目录，或使用 `--report-dir /absolute/path/to/new-empty-directory` 指定。目录必须位于源码之外、属于当前用户、权限为 `0700`，且为空；已有记录不会被覆盖。报告文件权限为 `0600`。`report.json` 包含总结果、运行／通过／失败／错误／跳过数量、精确用例列表、逐文件源码摘要及签名专项结果；`unittest.log` 保存测试诊断，`signing.json` 保存签名专项的脱敏结果。

退出码 `0` 且 `status: passed`、`strict: true`、`strict_required_passed: true` 才表示严格必需项目通过。退出码 `1` 表示验收失败或环境不满足，参数错误为 `2`。程序将 `ResourceWarning` 作为错误处理，析构器等不能正常抛出的资源警告也记录为失败。 仅测试执行范围使用固定 `umask 0022`，以便权限拒绝用例能确定地创建公开目录夹具；退出后恢复原值。生产私有状态检查、源码快照及报告权限保持严格。

普通开发回归使用 `python3 packaging/verify.py`。它可以明确记录环境导致的跳过，但 `strict_required_passed` 始终为 `false`，这份结果不能用于下面的候选包构建。

### 唯一的权限专项例外

普通用户无法真实执行“root 禁止启动 native-client”的拒绝分支。因此只有 `test_oneclick_launcher.LauncherTests.test_root_native_client_refused_before_payload` 这一条，在实际 UID 不是 `0` 时允许作为例外；它仍计入 `skipped`，并在 `test_policy.non_root_exceptions` 独立列出，不会计入通过数。其他任何跳过都使严格门槛失败。以 root 运行整套测试会跳过普通用户专属用例，同样不能通过门槛。

生成的 CI 工作流在普通用户严格验收之后，另用 `sudo` 执行这一条 root 专项；两步成功后才构建候选。手动验收若要覆盖这一额外分支，也应在可使用 `sudo` 的正常 Linux 测试机执行：

```bash
sudo -- /absolute/path/to/same/python3 - <<'PY'
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path.cwd() / "tests"))
suite = unittest.defaultTestLoader.loadTestsFromName(
    "test_oneclick_launcher.LauncherTests.test_root_native_client_refused_before_payload")
result = unittest.TextTestRunner(verbosity=2).run(suite)
raise SystemExit(0 if result.testsRun == 1 and result.wasSuccessful() and not result.skipped else 1)
PY
```

## 生成并启用 GitHub Actions

在准备由维护者审阅并提交的 Git 仓库中运行：

```bash
python3 packaging/setup_ci.py
```

也可用 `--source /absolute/path/to/repository` 指定仓库。命令只生成 `.github/workflows/verify.yml`，不提交、不推送；相同模板再次运行返回 `unchanged`，遇到不同的现有文件则报告冲突并保留原文件。将模板放在 Python 生成器中，是为了让旧版已签名更新器的源码白名单也能接收这项新增能力。

维护者审阅并提交生成文件后，工作流在 `ubuntu-24.04` 上使用 Python `3.12`、Playwright `1.65.1` 和真实 Chromium、Nginx、GnuPG，按以下顺序执行：

1. 从官方 PyPI 安装 `audit-requirements.txt` 中固定版本、逐项校验哈希的二进制依赖，再安装固定 Playwright 与其 Chromium。
2. 在 `$RUNNER_TEMP/red-magic-ci-node` 中调用现有受管运行时准备入口，校验固定 Node.js `24.22.3`。将其 `bin` 写入 `GITHUB_PATH`，将准确的 node 与 npm 路径写入 `GITHUB_ENV`。Node 下载来源、版本与内置摘要仍由原有运行时模块审核。
3. 使用这两个明确路径执行 `validate_desk_build.py`，输出到新目录 `$RUNNER_TEMP/red-magic-desk-build`。只有实际构建成功并生成通过的 `result.json` 后，才将报告路径写入 `CGK_TEST_DESK_BUILD_REPORT`，供后续严格测试使用。
4. 完成普通用户严格验收、独立 root 拒绝专项，再构建候选。任何前置步骤失败，都不能继续生成候选。

固定 Node 也用于交付页面 JavaScript 的断线、原任务恢复及重复提交防护回归；这些回归不替代 Chromium 页面验收。GitHub Actions 依赖固定到完整提交 SHA；仓库权限为 `contents: read`，检出不保留凭证。

只上传候选目录、`cgk-verification/report.json` 和 `red-magic-desk-build/result.json` 三项，保留 5 天。两个摘要在前序步骤失败时也尽可能保留，供检查原因；整个 Desk 构建目录、临时 `home`、源码下载缓存、`node_modules`、原始测试日志、浏览器诊断和一次性签名私钥均不上传。

工作流不需要生产发布私钥，不配置真实上游账户、不建立 Cloudflare 资源，也不调用收费模型。生成模板和本地单元测试不等于 GitHub 已实际执行通过；维护者启用后仍应查看该次 Actions 运行结果。CI 候选文件还需要审阅及正式发布签名，不会自动成为已上线版本。

### 固定依赖的官方核对

2026-11-22（UTC）核对了现有固定项，均在官方来源实际存在，因此保留原版本与提交摘要：

| 固定项 | 官方来源 | 工作流使用值 |
| --- | --- | --- |
| Playwright | [PyPI 1.65.1 元数据](https://pypi.org/pypi/playwright/1.65.1/json) | `1.65.1`，支持 Python 3.12 |
| checkout | [官方 v7.0.1 tag](https://api.github.com/repos/actions/checkout/git/ref/tags/v7.0.1) | `3d3c42e5aac5ba805825da76410c181273ba90b1` |
| setup-python | [官方 v7.1.0 tag](https://api.github.com/repos/actions/setup-python/git/ref/tags/v7.1.0) | `6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` |
| upload-artifact | [官方 v7.0.2 tag](https://api.github.com/repos/actions/upload-artifact/git/ref/tags/v7.0.2) | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` |

审计依赖在 Python 3.12 下实际执行了官方 PyPI 的 `pip --dry-run --ignore-installed --only-binary=:all: --require-hashes`，成功校验 [cryptography 50.0.2](https://pypi.org/pypi/cryptography/50.0.2/json)、[cffi 2.1.1](https://pypi.org/pypi/cffi/2.1.1/json) 和 [pycparser 3.0](https://pypi.org/pypi/pycparser/3.0/json) 的可用轮子与锁文件哈希。这个依赖解析结果不表示外部 GitHub Actions 已执行。

## 正式签名前也必须核对严格报告（4.16）

候选构建与正式签名现在共用源码绑定门槛。`packaging/release_sign.py build` 必须提供 `--report-dir`；开发报告、必需项目跳过、不同版本或验收后改变源码均在隐藏密码输入前拒绝。可先运行只读预检：

```bash
python3 packaging/release_sign.py preflight \
  --source . --report-dir /absolute/private/strict-verification
```

预检不生成密钥、不签名或发布。通过后仍须使用自己的独立发布者私钥，按 [RELEASES_zh.md](RELEASES_zh.md) 完成正式签名与验签。报告只是本地验收记录，不是新的密码学信任根；合成报告或签名替身只用于开发测试，不作为发布验收。

## 从同一份已验收源码构建候选

```bash
red_magic_report="$(mktemp -d /tmp/red-magic-verification.XXXXXXXX)"
export CGK_TEST_DESK_BUILD_REPORT=/absolute/private/new-desk-build/result.json
python3 packaging/verify.py --strict --report-dir "$red_magic_report"
python3 packaging/build_candidate.py --source . \
  --report-dir "$red_magic_report" --output "${red_magic_report}-candidate"
```

构建命令只有严格报告通过且源码仍然匹配时才构建；验收失败时，即使继续执行构建命令，也会拒绝。CI 在构建前还单独完成上述 root 专项。

验收在私有源码快照中执行，并记录所有交付源码的路径、长度、SHA-256 及整个清单的摘要。版本也包含在交付源码字节中。派生的 `SHA256SUMS` 不参与源清单摘要，而是根据已验收源码重新生成。运行测试、签名演练及候选构建前后都检查源字节；之后修改、新增或删除任何被交付的文件都会使旧报告失效。复制到另一目录且内容完全一致的私有构建快照可以通过同样的校验。

候选目录包含 `.run` 单文件安装器、ZIP 源码、验收记录、候选元数据与摘要。构建程序核对 RUN 与 ZIP 内的源码逐字节相等，并验证 RUN 可复现；结果明确标为 `unsigned-review-candidate`，没有发布签名、没有上传发布网站。报告是本地验收记录，不是独立签名或新的信任根；它不能替代维护者对源码和正式发布者身份的审阅。

## 单独运行真实签名专项

```bash
python3 packaging/validate_release.py --source .
```

这条命令无需交互，也不接受生产密钥或签名密码参数。它实际执行以下步骤：

1. 静态读取待验收源码中的版本，不执行源码来猜测版本。
2. 核验当前 `gpg` 和 `gpgconf` 工具的路径、类型、所有者及写权限。
3. 在源码之外的私有临时目录创建 **TEST ONLY** 签名身份；口令随机生成，只在内存与 GPG 标准输入中使用。
4. 调用正式发布构建器，对当前完整源码构建归档并生成真实 OpenPGP 分离签名。
5. 使用刚刚生成并固定的完整公钥指纹验签，同时核验发布清单和源码归档。
6. 分别改变清单、改变源码归档、使用错误指纹、使用无效签名，确认各自被对应验证层拒绝。与验证无关的文件或进程错误不算作“成功拒绝”。
7. 停止该临时 keyring 的 GnuPG agent，删除测试密钥、口令相关材料和测试发布产物。

测试身份使用明确的 `Red Magic TEST ONLY Release Validation` 名称，测试渠道为 `candidate`。公钥与指纹不会写入报告，不会自动加入任何安装的信任。程序不访问发布网站，不产生保留给用户安装的签名包，也不使用现有用户默认 GnuPG keyring。

### 如何判断结果

命令在标准输出返回一份 JSON。只有全部真实步骤与清理都完成，才有：

```json
{
  "status": "passed",
  "stage": "complete",
  "test_only": true,
  "production_signing_key_used": false,
  "published_online": false,
  "temporary_directory_removed": true,
  "agent_stopped": true
}
```

完整结果另含源码版本、逐项检查、核验文件数量和耗时。以上是字段示意，不是本开发环境已经通过的结果。

| 退出码 | 含义 |
| --- | --- |
| `0` | 真实签名专项全部通过，测试材料已清理 |
| `1` | 缺依赖、工具不可信、agent 不可用、签名或篡改检查失败、清理失败等运行问题；必须阻断发布 |
| `2` | 命令参数错误 |

失败结果为 `status: failed`，指出固定阶段和原因代码，不回显密码、私钥或原始子进程输出。无法清理临时目录时会给出该次目录位置，便于管理员处理；失败结果仍不能发布。它没有“环境不支持便跳过并成功”的选项。

## 本开发环境的实际边界

早期开发环境的 `validate_release.py` 实测曾返回退出码 `1`，阶段为 `prerequisites`：当时容器中的 `gpg` 和 `gpgconf` 文件所有者映射为 UID 65534，既不是 root，也不是执行者 UID 1000，因此生产工具所有权检查拒绝继续。另一次尝试生成新签名身份还遇到 `gpg-agent` 的 Unix socket 创建限制。这是历史环境记录，不能作为新版本已经通过签名专项的证据，也不能据此放宽工具检查。

本轮 CI 生成器的 9 项本地测试通过，覆盖新步骤顺序、受管版本与路径检查、构建成功后才发布报告路径、失败保留阻断、上传路径限制和已有工作流不覆盖。当前版本的真实 Desk 构建、浏览器与签名证据以 [VALIDATION.md](VALIDATION.md) 为准；独立 Chromium 的环境限制与 Electron 冒烟结果分开记录，不能互相替代。本轮未提交、推送或触发远程 CI。

已有公开签名的密码学验签测试、签名更新事务测试及此验收入口的错误处理单元测试，可以独立通过；它们不替代本专项的真实新钥生成与发布签名演练。正常 Linux 发布机器或 CI 运行器必须实际取得严格通过结果，才具备本项目所要求的发布证据。

## 正式发布仍使用独立身份

验收的一次性测试钥不会保留。维护者正式发布仍按 [RELEASES_zh.md](RELEASES_zh.md) 使用自己独立保管的生产发布身份，递增发布序号，并决定分批比例和实际 HTTPS 发布地址。测试通过不会自动信任新的发布者、扩大更新批次或修改用户设备的更新策略。

日常更新范围见 [UPDATES_zh.md](UPDATES_zh.md)，浏览器操作见 [WEB_zh.md](WEB_zh.md)，完整验证边界见 [VALIDATION.md](VALIDATION.md)。

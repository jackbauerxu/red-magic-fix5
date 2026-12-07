#!/usr/bin/env python3
"""Build a reproducible Bash self-extractor containing only shipped sources.

The embedded digest detects payload corruption. It is not a signing system:
verify the entire .run file against a digest obtained from a trusted publisher
before running it. Runtime state, credentials and user configuration never
belong in the source whitelist below.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import tarfile
import tempfile


VERSION = "4.26.4"
ARCHIVE_ROOT = "red-magic"
ROOT_FILES = {
    "bootstrap.sh", "install.sh", "oneclick.py", "gateway.py", "multiuser.py",
    "plugins.py", "updates.py", "easy.py", "Start.command", "tenant_ingress.py", "usage_report.py", "config.example.json",
    "SHA256SUMS", "LICENSE", "LICENSE.md", "LICENSE.txt", ".gitignore",
}
SOURCE_DIRS = {"clients", "integrations", "provisioning", "packaging", "tests"}
CLEANUP_RESOURCES = {
    "integrations/claude_cleanup/SKILL.md",
    "integrations/claude_cleanup/scripts/claude_cleanup.py",
    "integrations/claude_cleanup/references/context-slim.md",
    "integrations/claude_cleanup/LICENSE",
    "integrations/claude_cleanup/source.json",
    "integrations/claude_cleanup/upstream_tests/test_claude_cleanup.py",
}
DESK_RESOURCES = {
    "integrations/cc_desk/red_magic_audit.mjs", "integrations/cc_desk/red_magic_transcript.mjs", "integrations/cc_desk/red_magic_attachment.mjs", "integrations/cc_desk/red_magic_connection.mjs", "integrations/cc_desk/LICENSE",
    "integrations/cc_desk/NOTICE", "integrations/cc_desk/source.json",
}
DESKTOP_RESOURCES = {
    "desktop/package.json", "desktop/electron.lock.json", "desktop/main.cjs", "desktop/policy.cjs",
    "desktop/preload.cjs", "desktop/welcome.html", "desktop/welcome.js", "desktop/welcome.css",
    "desktop/Build-Mac.command", "desktop/tests.cjs", "desktop/runtime_acceptance.cjs",
    "desktop/mihomo_tests.cjs", "desktop/mihomo_native_acceptance.cjs",
    "desktop/routing.cjs", "desktop/routing_storage.cjs", "desktop/mihomo.cjs", "desktop/claude-routing-preset.json",
    "desktop/windows_fs.cjs", "desktop/windows_fs_helper.exe", "desktop/windows_fs_helper.sha256.json",
    "desktop/windows_fs_helper.c",
    "desktop/personal_runtime.cjs",
    "desktop/personal_runtime_tests.cjs", "desktop/personal_runtime_fixture.cjs",
    "desktop/personal_runtime_test_support.cjs", "desktop/personal_runtime_acceptance.cjs",
    "desktop/personal_runtime_acceptance_bootstrap.cjs", "desktop/windows_image_tests.cjs",
    "desktop/PERSONAL_RUNTIME.md",
}
AUDIT_RESOURCES = {"provisioning/audit-requirements.txt"}
EXACT_NESTED = {"integrations/upstreams.lock.json", "integrations/cc_gateway_LICENSE.txt"} | CLEANUP_RESOURCES | DESK_RESOURCES | DESKTOP_RESOURCES | AUDIT_RESOURCES
EXCLUDED_PARTS = {
    "__pycache__", ".git", ".venv", "venv", "node_modules", "secrets", "state",
    "runtime", "backups", "dist", "build", "releases", ".pytest_cache",
}
SAFE_PATH = re.compile(r"[A-Za-z0-9._/-]+\Z")
REQUIRED = {"bootstrap.sh", "oneclick.py", "easy.py", "gateway.py", "install.sh"}


class BuildError(Exception):
    pass


def allowed(relative: Path) -> bool:
    """Positive source whitelist, with explicit exclusions at every depth."""
    parts = relative.parts
    if not parts or any(p in EXCLUDED_PARTS or p in {".", ".."} for p in parts):
        return False
    name = relative.as_posix()
    if not SAFE_PATH.fullmatch(name):
        return False
    if len(parts) == 1:
        return name in ROOT_FILES or relative.suffix == ".md"
    if name in EXACT_NESTED:
        return True
    if parts[0] == "docs":
        return relative.suffix == ".md"
    return parts[0] in SOURCE_DIRS and relative.suffix == ".py"


def source_files(source: Path) -> list[Path]:
    files = []
    for base, directories, names in os.walk(source, followlinks=False):
        parent = Path(base)
        directories[:] = sorted(d for d in directories if d not in EXCLUDED_PARTS)
        for directory in directories:
            item = parent / directory
            if item.is_symlink() and (parent != source or directory in SOURCE_DIRS | {"docs"}):
                raise BuildError("源码目录不能是符号链接。")
        for name in sorted(names):
            item = parent / name
            relative = item.relative_to(source)
            if not allowed(relative):
                continue
            if not stat.S_ISREG(item.lstat().st_mode):
                raise BuildError("白名单源码必须是普通文件：" + relative.as_posix())
            files.append(relative)
    seen = {p.as_posix() for p in files}
    if not REQUIRED <= seen:
        raise BuildError("缺少安装入口文件：" + ", ".join(sorted(REQUIRED - seen)))
    if CLEANUP_RESOURCES & seen and not CLEANUP_RESOURCES <= seen:
        raise BuildError("使用前清理资源不完整：" + ", ".join(sorted(CLEANUP_RESOURCES - seen)))
    if DESK_RESOURCES & seen and not DESK_RESOURCES <= seen:
        raise BuildError("受管桌面接入资源不完整：" + ", ".join(sorted(DESK_RESOURCES - seen)))
    if DESKTOP_RESOURCES & seen and not DESKTOP_RESOURCES <= seen:
        raise BuildError("桌面连接客户端资源不完整：" + ", ".join(sorted(DESKTOP_RESOURCES - seen)))
    return sorted(files, key=lambda p: p.as_posix())


def read_source(source: Path, relative: Path) -> bytes:
    fd = os.open(source / relative, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 16 * 1024 * 1024:
            raise BuildError("源码文件类型或大小不正确：" + relative.as_posix())
        data = stream.read(16 * 1024 * 1024 + 1)
    if len(data) > 16 * 1024 * 1024:
        raise BuildError("源码文件过大。")
    return data


def make_payload(source: Path, *, archive_root: str = ARCHIVE_ROOT) -> tuple[bytes, list[str]]:
    # Signed updates retain the historical root for already installed updaters.
    if archive_root not in {ARCHIVE_ROOT, "claude-gateway-kit"}:
        raise BuildError("归档根目录不受支持。")
    paths = source_files(source)
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        directories = {archive_root}
        for relative in paths:
            directories.update(archive_root + "/" + p.as_posix()
                               for p in relative.parents if p != Path("."))
        for name in sorted(directories):
            entry = tarfile.TarInfo(name + "/")
            entry.type = tarfile.DIRTYPE
            entry.mode = 0o755
            entry.mtime = 0
            archive.addfile(entry)
        for relative in paths:
            content = read_source(source, relative)
            entry = tarfile.TarInfo(archive_root + "/" + relative.as_posix())
            entry.mode = 0o755 if relative.suffix in {".sh", ".command"} else 0o644
            entry.size = len(content)
            entry.mtime = 0
            archive.addfile(entry, io.BytesIO(content))
    output = io.BytesIO()
    with gzip.GzipFile(fileobj=output, mode="wb", filename="", mtime=0, compresslevel=9) as compressed:
        compressed.write(raw.getvalue())
    return output.getvalue(), [p.as_posix() for p in paths]


HEADER = r'''#!/usr/bin/env bash
# Red Magic @VERSION@; payload SHA256 detects corruption, not authorship.
# Verify the complete installer against a trusted publisher's digest before use.
set +x
set -euo pipefail
umask 077
unset BASH_ENV ENV CDPATH TAR_OPTIONS GZIP
cgk_help() {
  cat <<'HELP'
Red Magic @VERSION@ — 单文件一键安装

简单菜单：bash Red-Magic-Setup.run
自己登录使用（Linux / macOS）：bash Red-Magic-Setup.run --personal [向导参数]
打开个人远程工作区：bash Red-Magic-Setup.run --workspace [连接参数]
在自己的开发机准备远程工作区：bash Red-Magic-Setup.run --workspace-host [工作区参数]
项目加密备份与恢复：bash Red-Magic-Setup.run --project-recovery [恢复参数]
首次单人验收：bash Red-Magic-Setup.run --acceptance [验收参数]
受管工作区五步验收：bash Red-Magic-Setup.run --desk-acceptance [验收参数]
运行与验收中心（本机浏览器）：bash Red-Magic-Setup.run --operations [目录参数]
接入已有网关，本机开发（Linux / macOS）：bash Red-Magic-Setup.run --native-client [向导参数]
接入已有网关，独立工作台（Linux / macOS）：bash Red-Magic-Setup.run --client [向导参数]
管理员创建本机虚拟机网关（Linux / macOS）：bash Red-Magic-Setup.run --local-server [向导参数]
管理员创建服务端（Linux）：sudo bash Red-Magic-Setup.run --server [向导参数]
使用前清理（macOS）：bash Red-Magic-Setup.run --cleanup [清理参数]
手机消息接入（可选）：bash Red-Magic-Setup.run --channels [通道参数]
客户消息记录与告警（可选）：bash Red-Magic-Setup.run --audit [配置参数]
受管桌面工作区（Linux / macOS，可选）：bash Red-Magic-Setup.run --desk [配置参数]
跨机器迁移：bash Red-Magic-Setup.run --migration [迁移参数]
记录中心迁移切换：bash Red-Magic-Setup.run --migration-cutover [切换参数]
自动异地备份：bash Red-Magic-Setup.run --offsite [备份参数]
消息服务器配置包：bash Red-Magic-Setup.run --message-server-config [导出参数]
上游兼容检查：bash Red-Magic-Setup.run --compatibility [检查参数]
真实生产条件验收：bash Red-Magic-Setup.run --production-acceptance [验收参数]

无参数进入中文操作菜单；也可显式使用 --menu。个人使用、手机消息接入、客户端、本机虚拟机网关及清理使用普通用户，请勿 sudo。
--help / -h 仅显示说明，无解压或依赖安装副作用。
首次运行自动校验并解包，接着启动统一安装向导。
密钥在向导中隐藏输入，不要放到命令行。
个人使用会继续安装、本人登录、选择项目；以后直接进入记住的项目。--action install 仅准备入口。
远程工作区连接本人控制的 VPS 或虚拟机，不购买服务器或代办账号；项目在远端运行。
文件恢复写入新文件夹；真实模型任务和重连须在本人的环境验收，未执行项目不会显示为通过。
首次 Mac 使用前会先检查并备份、清理可再生缓存；--pre-use-cleanup auto/skip 可启用或跳过。
--cleanup 可单独检查或执行清理；Linux 仅提示不适用，不清理数据。
--channels 配置可选消息通道；只有明确开始才启动 AI 消息会话；配置时可只读检查并绑定本人。
网关模式默认启用每日 03:30（目标机本地时间）的更新任务；--updates check 仅检查，off 停用定期任务。
HELP
}
cgk_fail() { printf '%s\n' "安装包：$*" >&2; exit 1; }
cgk_role=server
if [ "$#" -eq 0 ]; then cgk_role=menu; fi
cgk_first="${1:-}"
case "$cgk_first" in
  --help|-h) cgk_help; exit 0 ;;
  --menu) cgk_role=menu ;;
  --personal) cgk_role=personal ;;
  --workspace) cgk_role=workspace ;;
  --workspace-host) cgk_role=workspace-host ;;
  --project-recovery) cgk_role=project-recovery ;;
  --acceptance) cgk_role=acceptance ;;
  --client) cgk_role=client ;;
  --native-client) cgk_role=native-client ;;
  --local-server) cgk_role=local-server ;;
  --cleanup) cgk_role=cleanup ;;
  --channels) cgk_role=channels ;;
  --audit) cgk_role=audit ;;
  --desk) cgk_role=desk ;;
  --operations) cgk_role=operations ;;
  --desk-acceptance) cgk_role=desk-acceptance ;;
  --migration) cgk_role=migration ;;
  --migration-cutover) cgk_role=migration-cutover ;;
  --offsite) cgk_role=offsite ;;
  --message-server-config) cgk_role=message-server-config ;;
  --compatibility) cgk_role=compatibility ;;
  --production-acceptance) cgk_role=production-acceptance ;;
  --server) ;;
esac
if [ "$cgk_first" = --menu ] || [ "$cgk_first" = --personal ] || [ "$cgk_first" = --workspace ] || [ "$cgk_first" = --workspace-host ] || [ "$cgk_first" = --project-recovery ] || [ "$cgk_first" = --acceptance ] || [ "$cgk_first" = --client ] || [ "$cgk_first" = --native-client ] || [ "$cgk_first" = --local-server ] || [ "$cgk_first" = --server ] || [ "$cgk_first" = --cleanup ] || [ "$cgk_first" = --channels ] || [ "$cgk_first" = --audit ] || [ "$cgk_first" = --desk ] || [ "$cgk_first" = --operations ] || [ "$cgk_first" = --desk-acceptance ] || [ "$cgk_first" = --migration ] || [ "$cgk_first" = --migration-cutover ] || [ "$cgk_first" = --offsite ] || [ "$cgk_first" = --message-server-config ] || [ "$cgk_first" = --compatibility ] || [ "$cgk_first" = --production-acceptance ]; then
  case "${2:-}" in
    --help|-h) cgk_help; exit 0 ;;
    --audit) [ "$cgk_role" = cleanup ] || cgk_fail '只能在开头选择一次使用角色。' ;;
    --menu|--personal|--workspace|--workspace-host|--project-recovery|--acceptance|--client|--native-client|--local-server|--server|--cleanup|--channels|--desk|--operations|--desk-acceptance|--migration|--migration-cutover|--offsite|--message-server-config|--compatibility|--production-acceptance) cgk_fail '只能在开头选择一次使用角色。' ;;
  esac
fi
if [ "$cgk_role" = menu ] && [ ! -t 0 ]; then
  cgk_fail '中文菜单需要交互终端。请打开终端运行；自动化请明确选择 --personal、--native-client、--client、--local-server 或 --server。'
fi
cgk_system="$(uname -s)"
case "$cgk_system:$cgk_role" in
  Linux:menu) ;;
  Linux:audit|Darwin:audit) ;;
  Linux:desk|Darwin:desk|Linux:desk-acceptance|Darwin:desk-acceptance) [ "$EUID" -ne 0 ] || cgk_fail '受管桌面开发环境请用专属普通用户运行，不要 sudo。' ;;
  Linux:migration|Darwin:migration|Linux:migration-cutover|Darwin:migration-cutover|Linux:offsite|Darwin:offsite|Linux:message-server-config|Darwin:message-server-config|Linux:compatibility|Darwin:compatibility|Linux:production-acceptance|Darwin:production-acceptance) [ "$EUID" -ne 0 ] || cgk_fail '备份、迁移与验收请使用原安装的普通系统用户，不要 sudo。' ;;
  Darwin:menu) [ "$EUID" -ne 0 ] || cgk_fail 'Mac 菜单请由实际使用者运行，去掉 sudo。' ;;
  Darwin:workspace-host) cgk_fail '工作区主机需要 Linux；请在自己的 VPS 或虚拟机内准备，再从 Mac 使用 --workspace 连接。' ;;
  Linux:server) [ "$EUID" -eq 0 ] || cgk_fail '服务端需要 root；请使用 sudo bash Red-Magic-Setup.run。' ;;
  Linux:operations|Darwin:operations|Linux:personal|Darwin:personal|Linux:workspace|Darwin:workspace|Linux:workspace-host|Linux:project-recovery|Darwin:project-recovery|Linux:acceptance|Darwin:acceptance|Linux:client|Darwin:client|Linux:native-client|Darwin:native-client|Linux:local-server|Darwin:local-server|Linux:cleanup|Darwin:cleanup|Linux:channels|Darwin:channels) [ "$EUID" -ne 0 ] || cgk_fail '个人使用、远程工作区、项目恢复、验收、客户端、本机虚拟机网关及清理请使用普通用户，去掉 sudo。' ;;
  *) cgk_fail '服务端支持 Linux；个人使用、客户端及本机虚拟机网关支持 Linux / macOS。' ;;
esac
if [ "$cgk_role" = cleanup ] && [ "$cgk_system" = Linux ]; then
  printf '%s\n' 'Red Magic 使用前清理仅支持 macOS；当前 Linux 不适用，未更改任何数据或安装依赖。'
  exit 0
fi
for cgk_tool in awk tail tar mktemp chmod rm; do
  command -v "$cgk_tool" >/dev/null 2>&1 || cgk_fail "缺少系统工具 $cgk_tool。"
done
if command -v sha256sum >/dev/null 2>&1; then
  cgk_hash=(sha256sum)
elif command -v shasum >/dev/null 2>&1; then
  cgk_hash=(shasum -a 256)
else
  cgk_fail '缺少 SHA256 校验工具。'
fi
cgk_temp=''
cgk_cleanup() { if [ -n "$cgk_temp" ]; then rm -rf -- "$cgk_temp"; fi; }
trap cgk_cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cgk_temp="$(mktemp -d /tmp/red-magic-setup.XXXXXXXX)"
chmod 700 "$cgk_temp"
cgk_line="$(awk '/^__CGK_PAYLOAD__$/ {print NR + 1; exit}' "$0")"
[[ "$cgk_line" =~ ^[0-9]+$ ]] || cgk_fail '安装包缺少有效载荷。'
tail -n "+$cgk_line" "$0" > "$cgk_temp/payload.tar.gz"
cgk_actual="$("${cgk_hash[@]}" "$cgk_temp/payload.tar.gz")"
[ "${cgk_actual%% *}" = '@PAYLOAD_SHA@' ] || cgk_fail 'SHA256 校验失败；没有执行安装内容。'

# Validate names and member kinds before extraction. Packaged names are a small
# ASCII subset, so GNU/BSD tar escaping cannot turn an unsafe name into a match.
tar -tzf "$cgk_temp/payload.tar.gz" > "$cgk_temp/members"
awk '
  BEGIN {n=0; bad=0}
  {
    if ($0 !~ /^red-magic\/[A-Za-z0-9._\/-]*$/) bad=1
    c=split($0,a,"/")
    for(i=1;i<=c;i++) if(a[i]==".." || a[i]=="." || (a[i]=="" && i<c)) bad=1
    if(seen[$0]++) bad=1
    n++
  }
  END {exit (bad || n==0)}
' "$cgk_temp/members" || cgk_fail '归档包含不安全路径。'
tar -tvzf "$cgk_temp/payload.tar.gz" > "$cgk_temp/member-types"
awk 'BEGIN {n=0;bad=0} {if(substr($0,1,1)!="-" && substr($0,1,1)!="d") bad=1; n++} END {exit (bad || n==0)}' \
  "$cgk_temp/member-types" || cgk_fail '归档包含链接或特殊文件。'
tar -xzf "$cgk_temp/payload.tar.gz" -C "$cgk_temp" --no-same-owner --no-same-permissions
[ -f "$cgk_temp/red-magic/bootstrap.sh" ] && [ ! -L "$cgk_temp/red-magic/bootstrap.sh" ] \
  || cgk_fail '归档缺少安装入口。'
bash "$cgk_temp/red-magic/bootstrap.sh" "$@"
exit $?
__CGK_PAYLOAD__
'''


def launcher(payload: bytes) -> bytes:
    digest = hashlib.sha256(payload).hexdigest()
    return HEADER.replace("@VERSION@", VERSION).replace("@PAYLOAD_SHA@", digest).encode() + payload


def build(source: Path, output: Path) -> dict:
    source = source.resolve(strict=True)
    output = output.absolute()
    if not source.is_dir():
        raise BuildError("源码路径不是目录。")
    if output.resolve().is_relative_to(source):
        raise BuildError("安装包必须输出到项目目录外，防止归档包含自身。")
    if not output.parent.is_dir():
        raise BuildError("输出目录不存在。")
    payload, paths = make_payload(source)
    content = launcher(payload)
    fd, temporary = tempfile.mkstemp(prefix=".oneclick-build-", dir=output.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o755)
        os.replace(temporary, output)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return {"version": VERSION, "output": str(output), "sha256": hashlib.sha256(content).hexdigest(),
            "payload_sha256": hashlib.sha256(payload).hexdigest(), "files": len(paths), "bytes": len(content)}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--output", type=Path, help="必须在源码目录外；默认源码目录的同级 Red-Magic-Setup.run")
    args = parser.parse_args(argv)
    output = args.output or args.source.resolve().parent / "Red-Magic-Setup.run"
    try:
        result = build(args.source, output)
    except (BuildError, OSError, ValueError) as exc:
        parser.exit(1, "无法构建安装包：" + str(exc) + "\n")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

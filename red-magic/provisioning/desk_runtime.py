"""A private, fixed Node 24 runtime for Linux and macOS managed workspaces."""
from __future__ import annotations

import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import platform
import shutil
import stat
import subprocess
import tarfile
import tempfile
import urllib.request

from provisioning.common import ActionRequired, SetupError, json_object, lock, path, private_dir, read_private, write_json


VERSION = "24.22.3"
# Official https://nodejs.org/dist/v24.22.3/SHASUMS256.txt, reviewed 2026-11-22.
DIGESTS = {
    "x64": "4f2b175a6d53a5c617a80dba2676238a0688cef28c6da4eba35c7d844e66fcfb",
    "arm64": "6e51a2ada00f0011cc266f65d98922b403d7ad88f809ca2aa615a5fe1ce6e86c",
}
DARWIN_DIGESTS = {
    "x64": "4daeec962855c1a6e66cda398a25037319dc1bbd4a0939188b3547afbbfb6490",
    "arm64": "1d64136c8a43d648d1b3bad10797a4c995b1ca032d2bde8799de43b37f058fe5",
}
# Both Darwin pins are published in the signed SHASUMS block of:
# https://nodejs.org/en/blog/release/v24.22.3
MAX_ARCHIVE = 128 * 1024 * 1024
MAX_EXPANDED = 768 * 1024 * 1024


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _platform():
    if platform.system() not in {"Linux", "Darwin"}:
        raise ActionRequired("受管工作区独立运行环境支持 Linux 和 macOS。")
    arch = {"x86_64": "x64", "aarch64": "arm64", "arm64": "arm64"}.get(platform.machine().lower())
    if arch not in DIGESTS:
        raise ActionRequired("受管桌面的自动运行环境支持 Linux/macOS x64 / arm64。")
    return arch


def archive_metadata(arch=None):
    """Return the reviewed host artifact; do not infer macOS compatibility from Linux."""
    selected = _platform() if arch is None else arch
    system = {"Linux": "linux", "Darwin": "darwin"}.get(platform.system())
    if system is None or selected not in {"x64", "arm64"}:
        raise ActionRequired("当前系统没有受支持的固定 Node 运行环境。")
    digests = DIGESTS if system == "linux" else DARWIN_DIGESTS
    target = system + "-" + selected
    return {"version": VERSION, "platform": target, "sha256": digests[selected],
            "filename": "node-v" + VERSION + "-" + target + ".tar.xz"}


def _probe(binary):
    try:
        result = subprocess.run([str(binary), "--version"], capture_output=True, timeout=15, check=False,
                                env={"PATH": os.defpath, "LANG": "C"})
        return result.returncode == 0 and result.stdout.strip() == ("v" + VERSION).encode()
    except (OSError, subprocess.TimeoutExpired):
        return False


def _existing():
    node = shutil.which("node")
    if not node:
        return None
    try:
        executable = Path(node).resolve(strict=True)
        for part in (executable, *executable.parents):
            info = part.stat()
            if info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022:
                return None
        npm = executable.parent.parent / "lib/node_modules/npm/bin/npm-cli.js"
        if not _probe(executable) or not npm.is_file():
            return None
        return {"node": str(executable), "npm": str(npm), "version": VERSION, "managed": False}
    except OSError:
        return None


def _unpack(raw, target, arch):
    prefix = "node-v" + VERSION + "-" + archive_metadata(arch)["platform"]
    expanded, count, seen = 0, 0, set()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:xz") as archive:
        for entry in archive:
            count += 1
            member = PurePosixPath(entry.name)
            if (count > 50000 or member.is_absolute() or ".." in member.parts or "\\" in entry.name
                    or not member.parts or member.parts[0] != prefix or entry.name in seen):
                raise SetupError("Node 固定归档结构不正确，未安装。")
            seen.add(entry.name)
            relative = Path(*member.parts[1:])
            destination = target / relative
            if entry.isdir():
                destination.mkdir(parents=True, mode=0o700, exist_ok=True)
                continue
            # Invoke npm-cli.js directly. The npm/npx/corepack convenience
            # links and manpage links are not needed or extracted.
            if entry.issym() or entry.islnk():
                continue
            if not entry.isfile() or entry.size < 0 or entry.size > 256 * 1024 * 1024:
                raise SetupError("Node 固定归档包含不支持的成员。")
            expanded += entry.size
            if expanded > MAX_EXPANDED:
                raise SetupError("Node 固定归档解压体积超过上限。")
            destination.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            stream = archive.extractfile(entry)
            if stream is None:
                os.close(fd)
                raise SetupError("Node 归档成员不可读。")
            with os.fdopen(fd, "wb") as output, stream:
                shutil.copyfileobj(stream, output, 1024 * 1024)
            if destination.stat().st_size != entry.size:
                raise SetupError("Node 固定归档成员不完整。")
            if relative.as_posix() in {"bin/node", "lib/node_modules/npm/bin/npm-cli.js"}:
                destination.chmod(0o700)


def managed_runtime(state_dir):
    """Read-only lookup of the pinned private Node; never creates directories."""
    state = path(state_dir)
    arch = _platform()
    target = state / ("node-" + VERSION + "-" + arch)
    if not target.exists():
        return None
    for directory in (state, target):
        info = path(directory).stat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise SetupError("受管 Node 运行环境目录必须属于当前用户且为私有目录。")
    metadata = archive_metadata(arch)
    expected = {"schema": 1, **{key: metadata[key] for key in ("version", "platform", "sha256")}}
    if json_object(read_private(target / "runtime.json")) != expected:
        raise ActionRequired("受管 Node 版本记录不匹配；请先停止工作区，再使用 runtime-repair。")
    node, npm = path(target / "bin/node"), path(target / "lib/node_modules/npm/bin/npm-cli.js")
    for executable in (node, npm):
        try:
            info = executable.stat()
        except OSError:
            raise ActionRequired("受管 Node 运行环境不完整；请先停止工作区，再使用 runtime-repair。") from None
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022 or info.st_nlink != 1:
            raise SetupError("受管 Node 文件所有者或权限不正确。")
    if not _probe(node):
        raise ActionRequired("受管 Node 自检失败；请先停止工作区，再使用 runtime-repair。")
    return {"node": str(node), "npm": str(npm), "version": VERSION, "managed": True}


def ensure_runtime(state_dir, *, managed_only=False, installation_dir=None):
    state = path(state_dir)
    installation = path(installation_dir) if installation_dir is not None else None
    if installation is not None and state != installation / "runtime":
        raise SetupError("受管 Node 运行目录与指定安装归属不匹配。")
    state = private_dir(state)
    current = managed_runtime(state)
    if current:
        return current
    if not managed_only:
        existing = _existing()
        if existing:
            return existing
    arch = _platform()
    target = state / ("node-" + VERSION + "-" + arch)
    metadata = archive_metadata(arch)
    expected = {"schema": 1, **{key: metadata[key] for key in ("version", "platform", "sha256")}}
    with lock(state / "node-install"):
        if installation is not None:
            # Recheck after taking the same lock used by explicit repairs.
            # The repair builder deliberately uses a separate staging root.
            from provisioning.runtime_repair import assert_start_allowed
            assert_start_allowed(installation, "desk")
        if target.exists():
            return managed_runtime(state)
        else:
            filename = metadata["filename"]
            url = "https://nodejs.org/dist/v" + VERSION + "/" + filename
            print("正在下载并校验 Red Magic 桌面服务的固定 Node 运行环境。", flush=True)
            try:
                opener = urllib.request.build_opener(_NoRedirect())
                with opener.open(urllib.request.Request(url, headers={"User-Agent": "Red-Magic/4.26.4"}), timeout=30) as response:
                    raw = response.read(MAX_ARCHIVE + 1)
            except (OSError, ValueError):
                raise ActionRequired("Node 官方运行环境下载未完成，请检查网络后重试。") from None
            if len(raw) > MAX_ARCHIVE or hashlib.sha256(raw).hexdigest() != metadata["sha256"]:
                raise SetupError("Node 官方归档 SHA256 不匹配，已停止。")
            with tempfile.TemporaryDirectory(prefix=".node-stage-", dir=state) as temp:
                stage = private_dir(temp)
                _unpack(raw, stage, arch)
                if not _probe(stage / "bin/node"):
                    raise ActionRequired("固定 Node 运行环境不能在这台机器运行，请检查系统版本及架构。")
                write_json(stage / "runtime.json", expected)
                os.rename(stage, target)
    return managed_runtime(state)


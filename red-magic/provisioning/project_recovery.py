"""Encrypted project snapshots and non-destructive recovery drills.

Only a selected project is copied. Common credential names, VCS internals and
rebuildable caches are excluded and recorded; this is neither a whole-machine
backup nor a guarantee that every secret in arbitrary source has been found.
The plaintext format is a bounded manifest followed by exact file bytes. No
archive member is ever passed to extractall or interpreted as a link.
"""
from __future__ import annotations

import datetime as dt
import getpass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import warnings

from provisioning.common import (ActionRequired, InputCancelled, SetupError,
                                 json_object, lock, path, private_dir,
                                 read_private, write_json)


DEFAULT_STATE = "~/.config/red-magic/project-recovery"
FORMAT = "red-magic-project-v1"
MAGIC = b"RED_MAGIC_PROJECT_BACKUP_V1\n"
MAX_FILES = 10000
MAX_FILE = 64 * 1024 * 1024
MAX_BYTES = 256 * 1024 * 1024
MAX_MANIFEST = 4 * 1024 * 1024
MAX_PLAIN = MAX_BYTES + MAX_MANIFEST + 1024
MAX_ENCRYPTED = MAX_PLAIN + 4 * 1024 * 1024
CHUNK = 1024 * 1024
POLICY = "project-source-with-common-secrets-and-caches-excluded-v1"
EXCLUDED_NAMES = frozenset({
    ".git", ".hg", ".svn", ".ssh", ".gnupg", ".aws", ".azure", ".claude",
    ".config", ".venv", "venv", "node_modules", "__pycache__", ".cache",
    ".next", "dist", "build", "backups", "secrets", ".npmrc", ".pypirc",
    ".netrc", ".git-credentials", "credentials", "credentials.json",
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
})
EXCLUSION_DESCRIPTION = (
    "排除版本库内部目录、常见缓存和构建产物，以及 .env*、常见凭据目录/文件和私钥扩展名。",
    "不备份 Claude 登录状态、SSH 私钥、整台虚拟机或网关安装记录。",
    "按文件名排除不能发现源码内的所有秘密；项目备份始终加密，请独立保管口令。",
)
_ID = re.compile(r"p-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}")


def _now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _normal_user():
    if not hasattr(os, "geteuid") or os.geteuid() == 0:
        raise ActionRequired("项目备份和验收请由项目所属的普通用户运行，不要使用 sudo。")


def _signature(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _owned_directory(info):
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
        raise SetupError("项目目录必须属于当前用户，不能使用链接或其他账户的目录。")


def project_path(value):
    if any(ord(c) < 32 or ord(c) == 127 for c in str(value)):
        raise SetupError("项目路径不能含终端控制字符。")
    candidate = path(value)
    if candidate in {Path(candidate.anchor), Path.home()}:
        raise SetupError("请选择具体项目文件夹，不要选择整个用户主目录或文件系统根目录。")
    try:
        _owned_directory(candidate.lstat())
    except FileNotFoundError:
        raise ActionRequired("项目文件夹不存在，请选择已有项目。") from None
    return candidate


def _relative(value):
    if (not isinstance(value, str) or not value or len(value.encode("utf-8")) > 4096
            or any(ord(c) < 32 or ord(c) == 127 for c in value) or "\\" in value):
        raise SetupError("备份包含不受支持的文件路径。")
    item = PurePosixPath(value)
    if item.is_absolute() or str(item) != value or any(p in {"", ".", ".."} for p in item.parts):
        raise SetupError("备份路径无效，未恢复任何现有项目。")
    if len(item.parts) > 64 or any(len(p.encode("utf-8")) > 255 for p in item.parts):
        raise SetupError("项目路径过深或文件名过长。")
    return item.parts


def _excluded(name):
    lower = name.lower()
    return (lower in EXCLUDED_NAMES or lower.startswith(".env")
            or lower.startswith(".red-magic-acceptance-")
            or lower.endswith((".pem", ".key", ".p12", ".pfx")))


def _open_project(project):
    before = project.lstat()
    _owned_directory(before)
    fd = os.open(project, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    if _signature(os.fstat(fd)) != _signature(before):
        os.close(fd)
        raise SetupError("项目在打开期间发生变化，请暂停写入后重试。")
    return fd, before


def _capture(project, staging=None):
    """Walk with directory descriptors; never follow a project symlink."""
    entries, excluded, identities = [], [], {}
    total = 0
    rootfd, original = _open_project(project)

    def walk(directory_fd, prefix=""):
        nonlocal total
        before_directory = os.fstat(directory_fd)
        with os.scandir(directory_fd) as iterator:
            names = []
            for entry in iterator:
                if len(entries) + len(excluded) + len(names) >= MAX_FILES:
                    raise SetupError("项目超过 10000 个条目的备份上限，请拆分项目或整理缓存。")
                names.append(entry.name)
            names.sort()
        if len(entries) + len(excluded) + len(names) > MAX_FILES:
            raise SetupError("项目超过 10000 个条目的备份上限，请拆分项目或整理缓存。")
        for name in names:
            relative = prefix + name
            _relative(relative)
            if _excluded(name):
                excluded.append(relative)
                continue
            info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            if info.st_uid != os.geteuid():
                raise SetupError("项目包含其他用户拥有的文件，已停止备份。")
            if stat.S_ISDIR(info.st_mode):
                childfd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                  dir_fd=directory_fd)
                try:
                    if _signature(os.fstat(childfd)) != _signature(info):
                        raise SetupError("项目目录在读取期间改变，已停止备份。")
                    entries.append({"path": relative, "type": "directory"})
                    identities[relative] = _signature(info)
                    if staging is not None:
                        (staging / relative).mkdir(mode=0o700)
                    walk(childfd, relative + "/")
                    if _signature(os.stat(name, dir_fd=directory_fd, follow_symlinks=False)) != _signature(info):
                        raise SetupError("项目目录在读取期间改变，已停止备份。")
                finally:
                    os.close(childfd)
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise SetupError("项目包含链接、特殊文件或硬链接；请先单独处理这些条目。")
            if info.st_size > MAX_FILE or info.st_size < 0 or total + info.st_size > MAX_BYTES:
                raise SetupError("项目备份上限为单文件 64 MiB、总内容 256 MiB，请先拆分大型资源。")
            total += info.st_size
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
            digest, copied = hashlib.sha256(), 0
            target = None
            try:
                if _signature(os.fstat(fd)) != _signature(info):
                    raise SetupError("项目文件在打开期间改变，已停止备份。")
                if staging is not None:
                    targetfd = os.open(staging / relative, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                    target = os.fdopen(targetfd, "wb")
                while True:
                    chunk = os.read(fd, min(CHUNK, info.st_size - copied + 1))
                    if not chunk:
                        break
                    copied += len(chunk)
                    if copied > info.st_size:
                        raise SetupError("项目文件在备份时增长，请暂停写入后重试。")
                    digest.update(chunk)
                    if target is not None:
                        target.write(chunk)
                if (copied != info.st_size or _signature(os.fstat(fd)) != _signature(info)
                        or _signature(os.stat(name, dir_fd=directory_fd, follow_symlinks=False)) != _signature(info)):
                    raise SetupError("项目文件在读取期间改变，已停止备份。")
            finally:
                os.close(fd)
                if target is not None:
                    target.close()
            entries.append({"path": relative, "type": "file", "size": info.st_size,
                            "sha256": digest.hexdigest(), "executable": bool(info.st_mode & 0o100)})
            identities[relative] = _signature(info)
        if _signature(os.fstat(directory_fd)) != _signature(before_directory):
            raise SetupError("项目目录在扫描期间改变，请停止写入后重试。")

    try:
        walk(rootfd)
        if _signature(project.lstat()) != _signature(original):
            raise SetupError("项目根目录在扫描期间改变，请重试。")
    finally:
        os.close(rootfd)
    return entries, excluded, identities, _signature(original)


def _manifest(project, staging):
    entries, excluded, identities, root_identity = _capture(project, staging)
    result = {"schema": 1, "format": FORMAT, "created_at": _now(),
              "project_name": project.name, "policy": POLICY,
              "entries": entries, "excluded": excluded}
    return result, (entries, excluded, identities, root_identity)


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _write_plain(filename, staging, manifest):
    metadata = _canonical(manifest)
    if len(metadata) > MAX_MANIFEST:
        raise SetupError("项目清单过大，请拆分后备份。")
    fd = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(MAGIC)
        stream.write(struct.pack(">Q", len(metadata)))
        stream.write(metadata)
        for entry in manifest["entries"]:
            if entry["type"] == "file":
                with (staging / entry["path"]).open("rb") as source:
                    shutil.copyfileobj(source, stream, CHUNK)
        stream.flush()
        os.fsync(stream.fileno())


def _password(value):
    if not isinstance(value, str) or not 16 <= len(value) <= 1024 or any(c in value for c in "\r\n\0"):
        raise SetupError("备份口令需为 16–1024 个字符，不能含换行或空字符。")
    return value


def ask_password(args, *, confirm=False):
    filename = getattr(args, "passphrase_file", None)
    if filename:
        try:
            return _password(read_private(filename, maximum=8192).decode("utf-8").rstrip("\r\n"))
        except UnicodeError:
            raise SetupError("私有口令文件不是有效文本。") from None
    if getattr(args, "no_prompt", False) or not sys.stdin.isatty():
        raise ActionRequired("请在真实终端隐藏输入备份口令，或提供仅本人可读的 --passphrase-file。")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            password = _password(getpass.getpass("备份口令（至少 16 个字符，隐藏输入）："))
            if confirm and getpass.getpass("再次输入备份口令：") != password:
                raise SetupError("两次口令不一致，未创建备份。")
    except (EOFError, KeyboardInterrupt):
        raise InputCancelled("已取消项目备份，原文件未改动。") from None
    except getpass.GetPassWarning:
        raise ActionRequired("当前终端无法隐藏口令，未降级为明文输入。") from None
    return password


def _crypt(source, destination, password, *, decrypt=False):
    executable = shutil.which("gpg")
    if executable is None:
        raise ActionRequired("项目加密备份需要 GnuPG；请先通过系统软件管理器安装 gnupg。")
    if destination.exists():
        raise SetupError("临时加密输出已存在，未覆盖。")
    try:
        with tempfile.TemporaryDirectory(prefix="gpg-", dir=destination.parent) as home:
            os.chmod(home, 0o700)
            command = [executable, "--no-options", "--homedir", home, "--batch", "--yes", "--no-tty",
                       "--no-symkey-cache", "--pinentry-mode", "loopback", "--passphrase-fd", "0",
                       "--output", str(destination)]
            if decrypt:
                command += ["--max-output", str(MAX_PLAIN), "--decrypt", str(source)]
            else:
                command += ["--symmetric", "--cipher-algo", "AES256", "--compress-algo", "none",
                            "--s2k-mode", "3", "--s2k-count", "65011712", str(source)]
            try:
                result = subprocess.run(command, input=(_password(password) + "\n").encode("utf-8"),
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300,
                                        check=False, env={k: v for k, v in os.environ.items()
                                                          if k in {"PATH", "LANG", "LC_ALL", "TMPDIR"}})
                if result.returncode != 0 or not destination.is_file():
                    raise SetupError("项目备份加密或解密未通过；请核对口令与文件完整性。")
                destination.chmod(0o600)
                if destination.stat().st_size > (MAX_PLAIN if decrypt else MAX_ENCRYPTED):
                    raise SetupError("解密后的备份超出大小限制。")
            finally:
                cleanup = shutil.which("gpgconf")
                if cleanup:
                    try:
                        subprocess.run([cleanup, "--homedir", home, "--kill", "all"],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=False)
                    except (OSError, subprocess.TimeoutExpired):
                        pass
    except BaseException:
        destination.unlink(missing_ok=True)
        raise


def _hash_file(filename, *, maximum=MAX_ENCRYPTED):
    before = filename.lstat()
    if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
            or before.st_nlink != 1 or before.st_mode & 0o077 or before.st_size > maximum):
        raise SetupError("备份文件必须是当前用户持有的 0600 普通文件，且不超过大小限制。")
    fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    digest, size = hashlib.sha256(), 0
    try:
        if _signature(os.fstat(fd)) != _signature(before):
            raise SetupError("备份文件在打开期间发生变化。")
        while chunk := os.read(fd, CHUNK):
            size += len(chunk)
            if size > maximum:
                raise SetupError("备份文件超出大小限制。")
            digest.update(chunk)
        if (size != before.st_size or _signature(os.fstat(fd)) != _signature(before)
                or _signature(filename.lstat()) != _signature(before)):
            raise SetupError("备份文件在读取期间发生变化。")
    finally:
        os.close(fd)
    return digest.hexdigest(), size


def _check_state(project, state):
    if state.is_relative_to(project) or project.is_relative_to(state):
        raise SetupError("项目目录与备份状态目录不能互相包含。")
    if shutil.disk_usage(state).free < MAX_PLAIN * 2:
        raise ActionRequired("备份目录需要至少约 520 MiB 可用空间，先整理磁盘后重试。")


def create_backup(project, state_dir, passphrase):
    _normal_user()
    project = project_path(project)
    state = path(state_dir)
    if state.is_relative_to(project) or project.is_relative_to(state):
        raise SetupError("项目目录与备份状态目录不能互相包含。")
    state = private_dir(state)
    _check_state(project, state)
    password = _password(passphrase)
    with lock(state):
        backups = private_dir(state / "backups")
        if sum(1 for _ in backups.iterdir()) >= 2000:
            raise ActionRequired("已达到项目备份登记上限，请先保存并核对旧备份的异机副本。")
        identifier = "p-" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(6)
        destination = backups / (identifier + ".project.gpg")
        with tempfile.TemporaryDirectory(prefix="snapshot-", dir=state) as temporary:
            temporary = Path(temporary)
            temporary.chmod(0o700)
            staging = private_dir(temporary / "files")
            manifest, source_signature = _manifest(project, staging)
            plain, encrypted = temporary / "project.data", temporary / "project.gpg"
            _write_plain(plain, staging, manifest)
            _crypt(plain, encrypted, password)
            # Validate the real source again before publishing a snapshot. A
            # concurrent writer makes the operation fail rather than bless a
            # collection whose consistency has not been established.
            if _capture(project) != source_signature:
                raise SetupError("项目在加密期间改变，未发布备份；请暂停编辑或编译后重试。")
            digest, length = _hash_file(encrypted)
            record = {"schema": 1, "kind": FORMAT, "backup_id": identifier,
                      "created_at": manifest["created_at"], "file": str(destination),
                      "sha256": digest, "bytes": length,
                      "manifest_sha256": hashlib.sha256(_canonical(manifest)).hexdigest(),
                      "files": sum(e["type"] == "file" for e in manifest["entries"]),
                      "content_bytes": sum(e.get("size", 0) for e in manifest["entries"]),
                      "excluded_count": len(manifest["excluded"]), "policy": POLICY,
                      "encrypted": True, "whole_machine_backup": False}
            os.link(encrypted, destination)
            try:
                write_json(backups / (identifier + ".json"), record)
            except BaseException:
                # The encrypted artifact may already be useful. Preserve it
                # rather than unlinking a name after an uncertain state write.
                raise SetupError("密文已经保存，但备份登记未完成；请保留备份文件并检查状态目录。") from None
        return record


def _read_exact(stream, size):
    data = bytearray()
    while len(data) < size:
        chunk = stream.read(min(CHUNK, size - len(data)))
        if not chunk:
            raise SetupError("项目备份不完整，未恢复现有文件。")
        data.extend(chunk)
    return bytes(data)


def _validate_manifest(value):
    if (set(value) != {"schema", "format", "created_at", "project_name", "policy", "entries", "excluded"}
            or type(value.get("schema")) is not int or value["schema"] != 1
            or value.get("format") != FORMAT or value.get("policy") != POLICY
            or not isinstance(value.get("created_at"), str) or len(value["created_at"]) > 50
            or not isinstance(value.get("project_name"), str)
            or not isinstance(value.get("entries"), list) or not isinstance(value.get("excluded"), list)
            or len(value["entries"]) + len(value["excluded"]) > MAX_FILES):
        raise SetupError("项目备份清单格式不受支持。")
    _relative(value["project_name"])
    seen, total = {}, 0
    for row in value["entries"]:
        if not isinstance(row, dict):
            raise SetupError("项目备份条目无效。")
        name = row.get("path")
        parts = _relative(name)
        if any(_excluded(part) for part in parts):
            raise SetupError("项目备份条目违反已声明的凭据/缓存排除策略。")
        if name in seen or any("/".join(parts[:i]) not in seen or seen["/".join(parts[:i])] != "directory"
                               for i in range(1, len(parts))):
            raise SetupError("项目备份存在重复路径或无效父目录。")
        kind = row.get("type")
        if kind == "directory":
            if set(row) != {"path", "type"}:
                raise SetupError("项目备份目录条目无效。")
        elif kind == "file":
            if (set(row) != {"path", "type", "size", "sha256", "executable"}
                    or type(row.get("size")) is not int or not 0 <= row["size"] <= MAX_FILE
                    or type(row.get("executable")) is not bool
                    or not isinstance(row.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"])):
                raise SetupError("项目备份文件条目无效。")
            total += row["size"]
            if total > MAX_BYTES:
                raise SetupError("项目备份声明的内容超出限制。")
        else:
            raise SetupError("项目备份包含链接或不受支持的条目。")
        seen[name] = kind
    exclusions = set()
    for excluded in value["excluded"]:
        _relative(excluded)
        if excluded in exclusions or excluded in seen:
            raise SetupError("项目备份排除清单无效。")
        exclusions.add(excluded)
    return value


def _read_manifest(stream):
    if _read_exact(stream, len(MAGIC)) != MAGIC:
        raise SetupError("这不是 Red Magic 项目备份。")
    length = struct.unpack(">Q", _read_exact(stream, 8))[0]
    if not 1 <= length <= MAX_MANIFEST:
        raise SetupError("项目备份清单超过大小限制。")
    return _validate_manifest(json_object(_read_exact(stream, length)))


def _verify_plain(filename):
    with filename.open("rb") as stream:
        manifest = _read_manifest(stream)
        for row in manifest["entries"]:
            if row["type"] == "file":
                remaining, digest = row["size"], hashlib.sha256()
                while remaining:
                    data = _read_exact(stream, min(CHUNK, remaining))
                    remaining -= len(data)
                    digest.update(data)
                if digest.hexdigest() != row["sha256"]:
                    raise SetupError("项目备份文件摘要不一致，未恢复。")
        if stream.read(1):
            raise SetupError("项目备份包含未登记的额外内容。")
    return manifest


def _copy_encrypted(source, destination):
    original_digest, original_size = _hash_file(source)
    source_fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    output_fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(source_fd, "rb") as source_stream, os.fdopen(output_fd, "wb") as output:
        copied = 0
        while chunk := source_stream.read(CHUNK):
            copied += len(chunk)
            if copied > MAX_ENCRYPTED:
                raise SetupError("备份文件在复制期间超过限制。")
            output.write(chunk)
    if _hash_file(destination) != (original_digest, original_size) or _hash_file(source) != (original_digest, original_size):
        raise SetupError("备份文件在复制期间发生变化。")
    return original_digest


def _destination(value):
    candidate = path(value)
    parent = candidate.parent
    if not parent.is_dir():
        raise ActionRequired("恢复位置的父目录不存在，请选择已有的个人目录。")
    info = parent.lstat()
    _owned_directory(info)
    if info.st_mode & 0o022:
        raise SetupError("恢复位置的父目录不能允许其他用户写入。")
    if candidate.exists():
        raise SetupError("恢复位置必须是尚不存在的新目录；不会覆盖或清空原项目。")
    return candidate


def _write_restored(plain, destination, expected):
    os.mkdir(destination, 0o700)  # exclusive even if another process races us
    original = destination.lstat()
    rootfd = os.open(destination, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    if (os.fstat(rootfd).st_dev, os.fstat(rootfd).st_ino) != (original.st_dev, original.st_ino):
        os.close(rootfd)
        raise SetupError("新恢复目录在打开期间改变。")
    try:
        with plain.open("rb") as stream:
            if _read_manifest(stream) != expected:
                raise SetupError("恢复期间项目备份清单改变。")
            for row in expected["entries"]:
                parts = _relative(row["path"])
                parentfd = os.dup(rootfd)
                try:
                    for part in parts[:-1]:
                        childfd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parentfd)
                        os.close(parentfd)
                        parentfd = childfd
                        _owned_directory(os.fstat(parentfd))
                    if row["type"] == "directory":
                        os.mkdir(parts[-1], mode=0o700, dir_fd=parentfd)
                        continue
                    fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                 0o700 if row["executable"] else 0o600, dir_fd=parentfd)
                finally:
                    os.close(parentfd)
                remaining, digest = row["size"], hashlib.sha256()
                with os.fdopen(fd, "wb") as output:
                    while remaining:
                        chunk = _read_exact(stream, min(CHUNK, remaining))
                        remaining -= len(chunk)
                        output.write(chunk)
                        digest.update(chunk)
                    output.flush()
                    os.fsync(output.fileno())
                if digest.hexdigest() != row["sha256"]:
                    raise SetupError("恢复文件摘要不一致。")
            if stream.read(1):
                raise SetupError("恢复期间出现未登记的数据。")
        entries, exclusions, _, _ = _capture(destination)
        if entries != expected["entries"] or exclusions:
            raise SetupError("恢复后文件核对未通过。")
    except BaseException:
        try:
            current = destination.lstat()
        except FileNotFoundError:
            current = None
        if (current is not None and stat.S_ISDIR(current.st_mode)
                and (current.st_dev, current.st_ino) == (original.st_dev, original.st_ino)
                and getattr(shutil.rmtree, "avoids_symlink_attacks", False)):
            shutil.rmtree(destination)
        raise
    finally:
        os.close(rootfd)


def restore_backup(backup, destination, passphrase):
    _normal_user()
    source, output = path(backup), _destination(destination)
    password = _password(passphrase)
    if shutil.disk_usage(output.parent).free < MAX_PLAIN * 2:
        raise ActionRequired("恢复位置需要至少约 520 MiB 可用空间。")
    with tempfile.TemporaryDirectory(prefix=".red-magic-restore-", dir=output.parent) as temporary:
        temporary = Path(temporary)
        temporary.chmod(0o700)
        encrypted, plain = temporary / "backup.gpg", temporary / "project.data"
        digest = _copy_encrypted(source, encrypted)
        _crypt(encrypted, plain, password, decrypt=True)
        manifest = _verify_plain(plain)
        _write_restored(plain, output, manifest)
    return {"schema": 1, "status": "verified", "evidence_type": "automated",
            "operation": "project_restore_to_new_directory", "destination": str(output),
            "backup_sha256": digest, "manifest_sha256": hashlib.sha256(_canonical(manifest)).hexdigest(),
            "files": sum(e["type"] == "file" for e in manifest["entries"]),
            "content_bytes": sum(e.get("size", 0) for e in manifest["entries"]),
            "excluded": manifest["excluded"], "policy": POLICY, "verified_at": _now(),
            "original_project_overwritten": False, "whole_machine_restore": False}


def recovery_drill(project, state_dir, passphrase):
    project = project_path(project)
    state = path(state_dir)
    backup = create_backup(project, state, passphrase)
    restores = private_dir(state / "restores")
    destination = restores / backup["backup_id"]
    restored = restore_backup(backup["file"], destination, passphrase)
    if restored["manifest_sha256"] != backup["manifest_sha256"]:
        raise SetupError("演练恢复的清单与本次备份不一致。")
    report = {"schema": 1, "status": "verified", "evidence_type": "automated",
              "operation": "encrypted_project_backup_and_restore_drill", "project": str(project),
              "backup": backup, "restore": restored, "verified_at": _now(),
              "inference_tested": False, "remote_reconnection_tested": False}
    with lock(state):
        write_json(state / "last-drill.json", report)
    return report


def list_backups(state_dir):
    state = path(state_dir)
    directory = state / "backups"
    if not directory.exists():
        return []
    private_dir(directory)
    result = []
    for filename in sorted(directory.glob("p-*.json"), reverse=True):
        if not _ID.fullmatch(filename.stem) or len(result) >= 1000:
            raise SetupError("项目备份登记不受支持。")
        record = json_object(read_private(filename, maximum=65536))
        expected = directory / (filename.stem + ".project.gpg")
        if (record.get("schema") != 1 or record.get("kind") != FORMAT
                or record.get("backup_id") != filename.stem or record.get("file") != str(expected)
                or record.get("policy") != POLICY):
            raise SetupError("项目备份登记与当前目录不一致。")
        result.append(record)
    return result


def select_project(args, installer):
    value = getattr(args, "project", None)
    if value is None:
        from provisioning import personal_client
        personal_state = path(getattr(args, "personal_state_dir", None) or personal_client.DEFAULT_STATE)
        if personal_client.read_installation(personal_state) is not None:
            saved = json_object(read_private(personal_state / "installer.json"))
            value = saved.get("last_project")
    if value is None:
        if getattr(args, "no_prompt", False) or not sys.stdin.isatty():
            raise ActionRequired("请通过 --project 指定要验收或备份的项目。")
        value = installer.ask("项目文件夹（可拖入；输入 0 返回）", no_prompt=False)
    if str(value).strip().lower() in {"0", "q", "quit", "返回"}:
        raise InputCancelled("已返回，原项目未改动。")
    try:
        return project_path(value)
    except (SetupError, OSError):
        import shlex
        try:
            tokens = shlex.split(str(value))
        except ValueError:
            tokens = []
        if len(tokens) == 1 and tokens[0] != value:
            return project_path(tokens[0])
        raise


def add_parser(sub):
    parser = sub.add_parser("project-recovery", help="Red Magic 项目加密备份与恢复演练")
    parser.add_argument("--action", choices=("backup", "restore", "drill", "list"), default="drill")
    parser.add_argument("--project", help="明确选择项目文件夹")
    parser.add_argument("--state-dir", help="备份记录目录")
    parser.add_argument("--personal-state-dir", help="从自己的个人入口读取上次项目")
    parser.add_argument("--backup", help="要恢复的 .project.gpg 文件")
    parser.add_argument("--destination", help="恢复到尚不存在的新目录")
    parser.add_argument("--passphrase-file", help="仅本人可读的备份口令文件；不接受明文口令参数")
    parser.add_argument("--no-prompt", action="store_true")
    parser.add_argument("--simple", action="store_true")
    return parser


def run(args, installer):
    _normal_user()
    state = path(getattr(args, "state_dir", None) or DEFAULT_STATE)
    action = getattr(args, "action", "drill")
    if action == "list":
        result = {"backups": list_backups(state)}
    else:
        for line in EXCLUSION_DESCRIPTION:
            print(line)
        if action == "restore":
            backup, destination = getattr(args, "backup", None), getattr(args, "destination", None)
            interactive = not getattr(args, "no_prompt", False) and sys.stdin.isatty()
            if not backup and interactive:
                choices = list_backups(state)
                if choices:
                    print("最近登记的备份：")
                    for index, row in enumerate(choices[:10], 1):
                        print(str(index) + ". " + row["backup_id"])
                    value = installer.ask("选择序号，或拖入 .project.gpg 文件（0 返回）", no_prompt=False)
                    if value.isdigit() and 1 <= int(value) <= min(10, len(choices)):
                        backup = choices[int(value) - 1]["file"]
                    else:
                        backup = value
                else:
                    backup = installer.ask("拖入 .project.gpg 备份文件（0 返回）", no_prompt=False)
                if str(backup).strip().lower() in {"0", "q", "quit", "返回"}:
                    raise InputCancelled("已返回，原项目未改动。")
            if not destination and interactive:
                restores = private_dir(private_dir(state) / "restores")
                default = str(restores / ("restore-" + secrets.token_hex(6)))
                destination = installer.ask("恢复到新目录（回车采用所示位置，0 返回）", default, no_prompt=False)
                if str(destination).strip().lower() in {"0", "q", "quit", "返回"}:
                    raise InputCancelled("已返回，原项目未改动。")
            if not backup or not destination:
                raise ActionRequired("恢复需要 --backup 和一个尚不存在的 --destination；原项目不会被覆盖。")
            # Accept terminal-drag quoting, while preferring an existing literal
            # name. No shell evaluates either path.
            import shlex
            if not Path(str(backup)).expanduser().exists():
                try:
                    tokens = shlex.split(str(backup))
                except ValueError:
                    tokens = []
                if len(tokens) == 1:
                    backup = tokens[0]
            result = restore_backup(backup, destination, ask_password(args))
        else:
            project = select_project(args, installer)
            password = ask_password(args, confirm=True)
            result = (create_backup(project, state, password) if action == "backup"
                      else recovery_drill(project, state, password))
    if getattr(args, "simple", False):
        if action == "drill":
            print("项目加密备份及新目录恢复核对通过。原项目未覆盖。")
            print("备份：" + result["backup"]["file"])
            print("恢复目录：" + result["restore"]["destination"])
            print("已排除 " + str(result["backup"]["excluded_count"]) + " 个常见凭据/缓存条目。")
        elif action == "backup":
            print("项目加密备份已保存：" + result["file"])
        elif action == "restore":
            print("项目恢复核对通过：" + result["destination"])
        else:
            for row in result["backups"]:
                print(row["backup_id"] + "  " + row["file"])
    else:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0

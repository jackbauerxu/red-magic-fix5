"""Prepare a pinned private Bun runtime; never run a downloaded installer.

Contracts checked against https://bun.sh/docs/installation, the archive member
layout in https://bun.sh/install, and the official GitHub release metadata at
https://api.github.com/repos/oven-sh/bun/releases/latest (bun-v1.4.4).
GitHub release asset ``digest`` is the ZIP's SHA-256, not a publisher signature.
Only a trusted existing runtime or an exact digest-verified archive's ``bun``
member is executed, solely with --version and an empty temporary home.
"""
from __future__ import annotations

import hashlib
import http.client
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib

from provisioning.common import (ActionRequired, SetupError, json_object, lock,
                                 path, private_dir, read_private, write_json)


LATEST_URL = "https://api.github.com/repos/oven-sh/bun/releases/latest"
DOWNLOAD_ROOT = "https://github.com/oven-sh/bun/releases/download"
VERSION_RE = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z")
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
PLATFORMS = frozenset({"darwin-x64", "darwin-aarch64", "linux-x64", "linux-aarch64",
                      "linux-x64-musl", "linux-aarch64-musl"})
MAX_METADATA = 2 * 1024 * 1024
MAX_ARCHIVE = 256 * 1024 * 1024
MAX_BINARY = 512 * 1024 * 1024
MAX_OUTPUT = 65536


class BunSetupError(SetupError):
    """Fixed credential-free error; HTTP and subprocess bodies are never shown."""


def _normal_user():
    if os.name != "posix" or os.geteuid() == 0:
        raise BunSetupError("bun_requires_ordinary_user")


def _version(value):
    if not isinstance(value, str) or len(value) > 40 or not VERSION_RE.fullmatch(value):
        raise BunSetupError("bun_version_must_be_exact_stable_semver")
    return value


def _host_key(system=None, machine=None):
    system = platform.system() if system is None else system
    machine = platform.machine() if machine is None else machine
    architecture = {"x86_64": "x64", "amd64": "x64", "aarch64": "aarch64", "arm64": "aarch64"}.get(machine.lower())
    if system not in {"Darwin", "Linux"} or architecture is None:
        raise ActionRequired("此平台暂不能自动准备 Bun；请在受支持的 macOS 或 Linux 环境使用。")
    return ("darwin-" if system == "Darwin" else "linux-") + architecture


def _elf_interpreter(binary):
    """Read PT_INTERP only; a filename or distro marker alone is not ABI proof."""
    try:
        with open(binary, "rb") as stream:
            header = stream.read(64)
            if len(header) != 64 or header[:6] not in {b"\x7fELF\x02\x01", b"\x7fELF\x02\x02"}:
                return None
            endian = "<" if header[5] == 1 else ">"
            offset = struct.unpack_from(endian + "Q", header, 32)[0]
            size, count = struct.unpack_from(endian + "HH", header, 54)
            if size != 56 or not 0 < count <= 128 or offset + size * count > 1024 * 1024:
                return None
            stream.seek(offset)
            entries = stream.read(size * count)
            if len(entries) != size * count:
                return None
            for number in range(count):
                entry = entries[number * size:(number + 1) * size]
                if struct.unpack_from(endian + "I", entry)[0] != 3:
                    continue
                start, length = struct.unpack_from(endian + "Q", entry, 8)[0], struct.unpack_from(endian + "Q", entry, 32)[0]
                if not 1 < length <= 512 or start + length > 1024 * 1024:
                    return None
                stream.seek(start)
                raw = stream.read(length)
                if len(raw) != length or not raw.endswith(b"\0") or b"\0" in raw[:-1]:
                    return None
                return raw[:-1].decode("ascii")
    except (OSError, UnicodeError, struct.error):
        return None
    return None


def _linux_libc():
    try:
        value = os.confstr("CS_GNU_LIBC_VERSION")
    except (OSError, ValueError, AttributeError):
        value = None
    if isinstance(value, str) and re.fullmatch(r"glibc [0-9]+\.[0-9]+(?:\.[0-9]+)?", value):
        return "glibc", value.split()[1]
    interpreter = _elf_interpreter("/proc/self/exe")
    if interpreter in {"/lib/ld-musl-x86_64.so.1", "/lib/ld-musl-aarch64.so.1"}:
        return "musl", None
    return None, None


def _x64_cpu_supported(system):
    if system == "Linux":
        try:
            with open("/proc/cpuinfo", "rb") as stream:
                raw = stream.read(4 * 1024 * 1024 + 1)
            if len(raw) > 4 * 1024 * 1024:
                return False
            flags = [line.split(":", 1)[1].split() for line in raw.decode("ascii").splitlines()
                     if line.split(":", 1)[0].strip() == "flags" and ":" in line]
            return bool(flags) and all("sse4_2" in item for item in flags)
        except (OSError, UnicodeError):
            return False
    try:
        code, output = _execute(["/usr/sbin/sysctl", "-n", "machdep.cpu.features"], env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        return code == 0 and "SSE4.2" in output.decode("ascii").upper().split()
    except (BunSetupError, UnicodeError):
        return False


def platform_key(system=None, machine=None, *, libc=None, mac_version=None, cpu_supported=None):
    system = platform.system() if system is None else system
    host = _host_key(system, machine)
    if system == "Darwin":
        mac_version = platform.mac_ver()[0] if mac_version is None else mac_version
        if not isinstance(mac_version, str) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){0,2}", mac_version) or int(mac_version.split('.')[0]) < 13:
            raise ActionRequired("自动准备 Bun 需要可确认的 macOS 13 或更新系统；请先检查系统版本。")
    else:
        name, version = _linux_libc() if libc is None else libc
        if name == "glibc":
            if not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+(?:\.[0-9]+)?", version) or tuple(map(int, version.split('.')[:2])) < (2, 17):
                raise ActionRequired("自动准备 Bun 需要确认 glibc 2.17 或更新版本；请手动准备适用的 Bun。")
        elif name == "musl":
            host += "-musl"
        else:
            raise ActionRequired("无法确认 Linux 的运行库 ABI；请先手动安装适合该系统的 Bun，再继续。")
    if "-x64" in host:
        supported = _x64_cpu_supported(system) if cpu_supported is None else cpu_supported
        if supported is not True:
            raise ActionRequired("无法确认 CPU 支持 Bun 所需的 SSE4.2；请手动核对运行环境。")
    return host


def _safe_path_text(value):
    value = str(value)
    if not value or any(ord(char) < 32 or ord(char) == 127 for char in value) or not Path(value).is_absolute() or ".." in Path(value).parts:
        raise BunSetupError("bun_executable_path_invalid")
    return Path(value)


def _trusted_chain(candidate, *, final_symlink=False):
    for item in reversed((candidate, *candidate.parents)):
        info = item.lstat()
        if info.st_uid not in {0, os.geteuid()}:
            raise BunSetupError("bun_executable_owner_invalid")
        if stat.S_ISLNK(info.st_mode):
            if item == candidate and final_symlink:
                continue
            raise BunSetupError("bun_executable_parent_is_symlink")
        if item != candidate and not stat.S_ISDIR(info.st_mode):
            raise BunSetupError("bun_executable_parent_not_directory")
        sticky_system_directory = (item != candidate and info.st_uid == 0 and stat.S_ISDIR(info.st_mode) and bool(info.st_mode & stat.S_ISVTX))
        if info.st_mode & 0o022 and not sticky_system_directory:
            raise BunSetupError("bun_executable_path_writable_by_others")


def _executable(value):
    candidate = _safe_path_text(value)
    try:
        _trusted_chain(candidate, final_symlink=True)
        resolved = candidate.resolve(strict=True)
        _trusted_chain(resolved)
        info = resolved.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not os.access(resolved, os.X_OK) or info.st_size > MAX_BINARY:
            raise BunSetupError("bun_executable_not_usable")
        return resolved
    except (OSError, RuntimeError):
        raise BunSetupError("bun_executable_not_usable") from None


def _fingerprint(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_mode, info.st_uid, info.st_nlink


def _binary_digest(value):
    binary = _executable(value)
    before = binary.lstat()
    fd = os.open(binary, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if _fingerprint(os.fstat(stream.fileno())) != _fingerprint(before):
            raise BunSetupError("bun_binary_changed_during_check")
        digest, size = hashlib.sha256(), 0
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            if size > MAX_BINARY:
                raise BunSetupError("bun_binary_too_large")
            digest.update(chunk)
        if _fingerprint(os.fstat(stream.fileno())) != _fingerprint(before) or _fingerprint(binary.lstat()) != _fingerprint(before):
            raise BunSetupError("bun_binary_changed_during_check")
    return digest.hexdigest()


def _discover():
    candidates = [Path.home() / ".bun/bin/bun", Path("/opt/homebrew/bin/bun"), Path("/usr/local/bin/bun"), Path("/usr/bin/bun")]
    available = shutil.which("bun")
    if available and Path(available).is_absolute():
        candidates.append(Path(available))
    for candidate in candidates:
        if os.path.lexists(candidate):
            try:
                return _executable(candidate)
            except BunSetupError:
                continue
    return None


def _execute(argv, *, env, cwd=None):
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        try:
            result = subprocess.run([str(item) for item in argv], stdin=subprocess.DEVNULL,
                                    stdout=out, stderr=err, env=env, cwd=cwd, timeout=20, check=False)
        except (OSError, subprocess.TimeoutExpired):
            raise BunSetupError("bun_version_command_failed_or_timed_out") from None
        if out.tell() > MAX_OUTPUT or err.tell() > MAX_OUTPUT:
            raise BunSetupError("bun_version_output_too_large")
        out.seek(0)
        return result.returncode, out.read()


def _probe(binary, directory, *, expected_version=None, expected_sha256=None):
    binary = _executable(binary)
    digest = _binary_digest(binary)
    if expected_sha256 is not None and digest != expected_sha256:
        raise BunSetupError("bun_binary_checksum_mismatch")
    with tempfile.TemporaryDirectory(prefix=".bun-version-", dir=directory) as temporary:
        env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": temporary,
               "XDG_CONFIG_HOME": temporary, "XDG_CACHE_HOME": temporary, "TMPDIR": temporary,
               "LANG": "C", "LC_ALL": "C", "NO_COLOR": "1"}
        code, output = _execute([binary, "--version"], env=env, cwd=temporary)
    try:
        version = _version(output.decode("ascii").strip())
    except (UnicodeError, BunSetupError):
        raise BunSetupError("bun_version_response_invalid") from None
    if code != 0 or expected_version is not None and version != expected_version:
        raise BunSetupError("bun_executable_version_mismatch")
    if _binary_digest(binary) != digest:
        raise BunSetupError("bun_binary_changed_during_probe")
    return {"binary": str(binary), "version": version, "sha256": digest}


def _valid_download_url(url):
    if not isinstance(url, str) or len(url) > 8192 or any(ord(c) < 32 or ord(c) == 127 for c in url):
        raise BunSetupError("bun_download_origin_invalid")
    try:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https" or parsed.username is not None or parsed.password is not None or parsed.port not in {None, 443} or parsed.fragment:
            raise ValueError()
        if parsed.hostname == "github.com":
            names = "(?:" + "|".join(re.escape(p) for p in sorted(PLATFORMS)) + ")"
            if parsed.query or not re.fullmatch(r"/oven-sh/bun/releases/download/bun-v[0-9]+\.[0-9]+\.[0-9]+/bun-" + names + r"\.zip", parsed.path):
                raise ValueError()
        elif parsed.hostname in {"release-assets.githubusercontent.com", "objects.githubusercontent.com"}:
            if not re.fullmatch(r"/github-production-release-asset(?:-2e65be)?/[A-Za-z0-9_./-]+", parsed.path) or ".." in parsed.path.split('/'):
                raise ValueError()
        else:
            raise ValueError()
    except (ValueError, TypeError):
        raise BunSetupError("bun_download_origin_invalid") from None
    return url


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _open_public(url):
    metadata = url == LATEST_URL
    if not metadata:
        _valid_download_url(url)
    opener = urllib.request.build_opener(_NoRedirect())
    headers = {"User-Agent": "Red-Magic-Bun/1", "Accept-Encoding": "identity"}
    if metadata:
        headers.update({"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
    for redirects in range(4):
        try:
            response = opener.open(urllib.request.Request(url, headers=headers), timeout=60)
        except urllib.error.HTTPError as error:
            location = error.headers.get("Location") if error.headers is not None else None
            error.close()
            if not metadata and error.code in {301, 302, 303, 307, 308} and location and redirects < 3:
                url = _valid_download_url(urllib.parse.urljoin(url, location))
                continue
            raise BunSetupError("official_bun_download_failed") from None
        except (OSError, urllib.error.URLError):
            raise BunSetupError("official_bun_download_failed") from None
        if response.status != 200 or response.geturl() != url or response.headers.get("Content-Encoding", "identity").lower() not in {"", "identity"}:
            response.close()
            raise BunSetupError("bun_download_response_invalid")
        return response
    raise BunSetupError("bun_download_redirect_limit")


def _latest_release(platform_name):
    with _open_public(LATEST_URL) as response:
        raw = response.read(MAX_METADATA + 1)
    if not raw or len(raw) > MAX_METADATA:
        raise BunSetupError("bun_release_metadata_size_invalid")
    release = json_object(raw)
    tag = release.get("tag_name")
    if not isinstance(tag, str) or not tag.startswith("bun-v") or release.get("draft") is not False or release.get("prerelease") is not False:
        raise BunSetupError("bun_release_is_not_stable")
    version = _version(tag[5:])
    assets = release.get("assets")
    if not isinstance(assets, list) or len(assets) > 256 or any(not isinstance(item, dict) for item in assets):
        raise BunSetupError("bun_release_assets_invalid")
    name = "bun-" + platform_name + ".zip"
    selected = [item for item in assets if item.get("name") == name]
    if len(selected) != 1:
        raise BunSetupError("bun_exact_release_asset_missing_or_duplicated")
    asset = selected[0]
    digest, size = asset.get("digest"), asset.get("size")
    if not isinstance(digest, str) or not digest.startswith("sha256:") or not SHA256_RE.fullmatch(digest[7:]):
        raise BunSetupError("bun_official_asset_digest_missing_or_invalid")
    url = f"{DOWNLOAD_ROOT}/{tag}/{name}"
    if asset.get("browser_download_url") != url or asset.get("state") != "uploaded" or type(size) is not int or not 0 < size <= MAX_ARCHIVE:
        raise BunSetupError("bun_release_asset_contract_invalid")
    return {"schema": 1, "source": "managed", "platform": platform_name, "version": version,
            "asset": name, "url": url, "size": size, "archive_sha256": digest[7:], "binary_sha256": None}


def _selection(value, host):
    if type(value.get("schema")) is not int or value["schema"] != 1 or value.get("source") not in {"managed", "existing"}:
        raise BunSetupError("bun_selection_invalid")
    _version(value.get("version"))
    if value["source"] == "existing":
        if set(value) != {"schema", "source", "platform", "version", "binary", "sha256"} or value.get("platform") != host or not isinstance(value.get("sha256"), str) or not SHA256_RE.fullmatch(value["sha256"]):
            raise BunSetupError("bun_existing_selection_invalid")
        _safe_path_text(value.get("binary"))
        return value
    required = {"schema", "source", "platform", "version", "asset", "url", "size", "archive_sha256", "binary_sha256"}
    name = value.get("platform")
    if set(value) != required or name not in PLATFORMS or name != platform_key():
        raise BunSetupError("bun_selection_invalid_or_platform_changed")
    expected_asset = "bun-" + name + ".zip"
    if value.get("asset") != expected_asset or value.get("url") != f"{DOWNLOAD_ROOT}/bun-v{value['version']}/{expected_asset}":
        raise BunSetupError("bun_selection_download_contract_changed")
    if type(value.get("size")) is not int or not 0 < value["size"] <= MAX_ARCHIVE or not isinstance(value.get("archive_sha256"), str) or not SHA256_RE.fullmatch(value["archive_sha256"]):
        raise BunSetupError("bun_selection_digest_or_size_invalid")
    digest = value.get("binary_sha256")
    if digest is not None and (not isinstance(digest, str) or not SHA256_RE.fullmatch(digest)):
        raise BunSetupError("bun_selection_binary_digest_invalid")
    return value


def _download(archive, selection, progress):
    fd = os.open(archive, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as output, _open_public(selection["url"]) as response:
        length = response.headers.get("Content-Length")
        if length is not None and (not re.fullmatch(r"[0-9]+", length) or int(length) != selection["size"]):
            raise BunSetupError("bun_archive_content_length_mismatch")
        digest, size, start, last_report = hashlib.sha256(), 0, time.monotonic(), 0
        while chunk := response.read(1024 * 1024):
            size += len(chunk)
            if size > selection["size"] or time.monotonic() - start > 600:
                raise BunSetupError("bun_archive_download_limit_exceeded")
            output.write(chunk)
            digest.update(chunk)
            if progress and size - last_report >= 16 * 1024 * 1024:
                progress(f"Red Magic 消息连接组件已下载 {size // (1024 * 1024)} MiB。")
                last_report = size
        if size != selection["size"] or digest.hexdigest() != selection["archive_sha256"]:
            raise BunSetupError("bun_archive_checksum_mismatch")
        output.flush()
        os.fsync(output.fileno())


def _extract(archive, binary, selection):
    folder = selection["asset"][:-4]
    expected = folder + "/bun"
    with zipfile.ZipFile(archive) as package:
        entries = package.infolist()
        if not 1 <= len(entries) <= 2 or len({item.filename for item in entries}) != len(entries):
            raise BunSetupError("bun_archive_entry_count_invalid")
        selected = None
        for item in entries:
            mode = item.external_attr >> 16
            if item.orig_filename != item.filename or item.flag_bits & 1 or item.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}:
                raise BunSetupError("bun_archive_entry_invalid")
            if item.filename == folder + "/" and item.is_dir() and stat.S_ISDIR(mode) and item.file_size == 0:
                continue
            if item.filename != expected or item.is_dir() or not stat.S_ISREG(mode) or not 0 < item.file_size <= MAX_BINARY:
                raise BunSetupError("bun_archive_contains_unexpected_or_nonregular_entry")
            selected = item
        if selected is None:
            raise BunSetupError("bun_archive_binary_missing")
        fd = os.open(binary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as output, package.open(selected) as source:
            digest, size, start = hashlib.sha256(), 0, time.monotonic()
            while chunk := source.read(1024 * 1024):
                size += len(chunk)
                if size > selected.file_size or time.monotonic() - start > 120:
                    raise BunSetupError("bun_archive_expansion_limit_exceeded")
                output.write(chunk)
                digest.update(chunk)
            if size != selected.file_size:
                raise BunSetupError("bun_archive_binary_size_mismatch")
            output.flush()
            os.fsync(output.fileno())
        binary.chmod(0o500)
        return digest.hexdigest()


def _sync(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def ensure_runtime(directory, *, install_missing=False, progress=None):
    """Return runtime_ready, binary, version, source and binary sha256.

    Missing/unsupported prerequisites raise ActionRequired. A selected runtime
    is never silently changed. Managed recovery downloads only the pinned ZIP,
    and only when install_missing=True. No global PATH or shell file is edited.
    """
    try:
        return _ensure_runtime(directory, install_missing=install_missing, progress=progress)
    except (BunSetupError, ActionRequired):
        raise
    except SetupError:
        raise BunSetupError("bun_private_state_invalid") from None
    except (OSError, ValueError, TypeError, KeyError, zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, http.client.HTTPException, urllib.error.URLError):
        raise BunSetupError("bun_runtime_local_or_download_operation_failed") from None


def _ensure_runtime(directory, *, install_missing, progress):
    _normal_user()
    host = _host_key()
    directory = private_dir(directory)
    _trusted_chain(directory)
    with lock(directory):
        selection_file = directory / "selection.json"
        raw = read_private(selection_file, missing=True)
        selected = _selection(json_object(raw), host) if raw is not None else None
        if selected is None:
            candidate = _discover()
            if candidate is not None:
                checked = _probe(candidate, directory)
                selected = {"schema": 1, "source": "existing", "platform": host, **checked}
                write_json(selection_file, selected)
                return {"status": "runtime_ready", "source": "existing", **checked, "archive_sha256": None}
            if not install_missing:
                raise ActionRequired("未找到可用的 Bun；请在安装向导中准备消息连接组件，或先自行安装官方 Bun。")
            selected = _latest_release(platform_key())
            write_json(selection_file, selected)
        if selected["source"] == "existing":
            checked = _probe(selected["binary"], directory, expected_version=selected["version"], expected_sha256=selected["sha256"])
            return {"status": "runtime_ready", "source": "existing", **checked, "archive_sha256": None}
        versions = private_dir(directory / "versions")
        target = path(versions / (selected["version"] + "-" + selected["platform"] + "-" + selected["archive_sha256"][:16]))
        if target.exists():
            private_dir(target)
            if json_object(read_private(target / "release.json")) != selected or selected["binary_sha256"] is None:
                raise BunSetupError("bun_managed_release_receipt_invalid")
            checked = _probe(target / "bun", directory, expected_version=selected["version"], expected_sha256=selected["binary_sha256"])
        else:
            if not install_missing:
                raise ActionRequired("已固定的 Bun 运行时尚未安装完整；请从安装向导继续，不会改选新版本。")
            if progress:
                progress(f"正在准备 Red Magic 消息连接组件 {selected['version']}，校验后保存到当前用户私有目录。")
            staging = Path(tempfile.mkdtemp(prefix=".bun-stage-", dir=versions))
            try:
                archive = staging / "runtime.zip"
                _download(archive, selected, progress)
                digest = _extract(archive, staging / "bun", selected)
                if selected["binary_sha256"] is not None and selected["binary_sha256"] != digest:
                    raise BunSetupError("bun_pinned_binary_digest_changed")
                if selected["binary_sha256"] is None:
                    selected = {**selected, "binary_sha256": digest}
                    write_json(selection_file, selected)
                _probe(staging / "bun", directory, expected_version=selected["version"], expected_sha256=digest)
                archive.unlink()
                write_json(staging / "release.json", selected)
                _sync(staging)
                if os.path.lexists(target):
                    raise BunSetupError("bun_managed_target_appeared_during_install")
                os.rename(staging, target)
                _sync(versions)
                checked = {"binary": str(target / "bun"), "version": selected["version"], "sha256": digest}
            finally:
                if staging.exists():
                    shutil.rmtree(staging)
        return {"status": "runtime_ready", "source": "managed", **checked,
                "archive_sha256": selected["archive_sha256"]}

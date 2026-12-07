"""Pinned OpenPGP releases and staged updates of the toolkit itself.

Only an administrator-supplied public key and independently checked fingerprint
establish trust. Checks never run downloaded code. Application validates the
whole archive before a bounded help/health probe, and journals program-pointer
changes without restoring user credentials, profiles or gateway data.
"""
from __future__ import annotations

import ast
import contextlib
import copy
import functools
import gzip
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import shutil
import signal
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from provisioning.common import SetupError, json_object, lock, path, private_dir, read_private, write_json, write_private
from provisioning import easy_entry, easy_state


FORMAT = "claude-gateway-toolkit-release-v1"
POLICY_FORMAT = "claude-gateway-toolkit-trust-v1"
REGISTRATION = "toolkit-registration.json"
SIGNED_SCHEDULER_VERSION = "4.5.0"
MAX_ARCHIVE = 16 * 1024**2
MAX_UNPACKED = 64 * 1024**2
MAX_FILE = 8 * 1024**2
MAX_FILES = 4096
MAX_MANIFEST = 32768
MAX_KEY = 128 * 1024
VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\Z")
FINGERPRINT_RE = re.compile(r"(?:[A-F0-9]{40}|[A-F0-9]{64})\Z")
_PREVIEW_KEY = secrets.token_bytes(32)
ROOT_FILES = {"bootstrap.sh", "install.sh", "oneclick.py", "gateway.py", "multiuser.py", "plugins.py",
              "updates.py", "easy.py", "Start.command", "tenant_ingress.py", "usage_report.py",
              "config.example.json", "SHA256SUMS", "LICENSE", "LICENSE.md", "LICENSE.txt", ".gitignore"}
# Keep this explicit trust boundary independent of candidate/build scripts. The
# distribution regression compares it with the builder's complete desktop set,
# so a new runtime dependency cannot silently ship only through fresh installs.
DESKTOP_RESOURCES = {
    "desktop/package.json", "desktop/electron.lock.json", "desktop/main.cjs", "desktop/policy.cjs",
    "desktop/preload.cjs", "desktop/welcome.html", "desktop/welcome.js", "desktop/welcome.css",
    "desktop/Build-Mac.command", "desktop/tests.cjs", "desktop/runtime_acceptance.cjs",
    "desktop/routing.cjs", "desktop/routing_storage.cjs", "desktop/mihomo.cjs",
    "desktop/mihomo_tests.cjs", "desktop/mihomo_native_acceptance.cjs", "desktop/claude-routing-preset.json",
    "desktop/windows_fs.cjs", "desktop/windows_fs_helper.exe", "desktop/windows_fs_helper.sha256.json",
    "desktop/windows_fs_helper.c", "desktop/personal_runtime.cjs",
    "desktop/personal_runtime_tests.cjs", "desktop/personal_runtime_fixture.cjs",
    "desktop/personal_runtime_test_support.cjs", "desktop/personal_runtime_acceptance.cjs",
    "desktop/personal_runtime_acceptance_bootstrap.cjs", "desktop/windows_image_tests.cjs",
    "desktop/PERSONAL_RUNTIME.md",
}
EXACT_RESOURCES = {
    "integrations/upstreams.lock.json", "integrations/cc_gateway_LICENSE.txt",
    "integrations/claude_cleanup/SKILL.md", "integrations/claude_cleanup/LICENSE",
    "integrations/claude_cleanup/source.json", "integrations/claude_cleanup/references/context-slim.md",
    "integrations/cc_desk/red_magic_audit.mjs", "integrations/cc_desk/red_magic_transcript.mjs", "integrations/cc_desk/red_magic_attachment.mjs", "integrations/cc_desk/red_magic_connection.mjs", "integrations/cc_desk/LICENSE",
    "integrations/cc_desk/NOTICE", "integrations/cc_desk/source.json",
    "provisioning/audit-requirements.txt",
} | DESKTOP_RESOURCES
REQUIRED = {"easy.py", "oneclick.py", "gateway.py", "updates.py", "install.sh", "bootstrap.sh",
            "provisioning/common.py", "provisioning/easy_entry.py", "provisioning/easy_state.py"}
EXCLUDED = {"__pycache__", ".git", ".venv", "venv", "node_modules", "secrets", "state", "runtime",
            "backups", "dist", "build", "releases", ".pytest_cache"}
MANIFEST_FIELDS = {"schema", "kind", "version", "sequence", "issued_at", "expires_at", "channel",
                   "rollout_percent", "artifact", "source_manifest_sha256"}
MESSAGES = {
    "not_configured": "尚未配置工具包发布者；原有仓库和组件维护可继续。",
    "configured": "已固定发布者指纹及更新策略；还需检查签名发布。",
    "scheduler_upgrade_required": "尚未登记支持签名更新的维护程序，原定期任务不会调用此机制；请先让定期任务使用本版程序。",
    "off": "工具包自身更新已暂停。",
    "available": "签名、文件摘要和发布规则已通过检查，可以应用这次更新。",
    "unchanged": "当前已是这个版本，程序保持不变。",
    "rollout_deferred": "本安装尚未进入发布者设定的更新批次，保留当前版本。",
    "offline_source": "已固定发布者，但尚无在线地址；可选择本机签名发布包进行检查。",
    "release_blocked": "这个工件曾更新失败或被回退，已暂停再次应用；等待新的工件。",
    "updated": "新版管理程序已切换，请重新打开操作台；用户及运行数据保留。",
    "rolled_back": "已恢复上一次的管理程序指针，请重新打开操作台；用户数据未回滚。",
    "recovered": "已恢复中断前的程序指针；失败工件保持暂停。",
    "interrupted_update": "发现未完成的程序切换；请先恢复这次中断。",
    "invalid_configuration": "发布者配置或私有更新记录无效，未执行更新。",
    "installation_changed": "安装身份、更新目标或程序指针已变化，请重新选择并检查。",
    "restart_required": "工具包程序已由其他操作切换，请关闭旧管理台并重新打开后再修改。",
    "trust_change_rejected": "已固定的发布者不能被此操作替换；请先人工核对原信任记录。",
    "key_invalid": "公钥不是唯一、有效且与所填指纹一致的公开密钥。",
    "gpg_unavailable": "缺少安全可用的 GnuPG，请先按系统方式安装或修复 gpg。",
    "signature_invalid": "发布签名无效、过期或不属于固定的发布者，未读取执行任何候选程序。",
    "manifest_invalid": "发布清单的字段、时间、版本或工件信息不符合受支持格式。",
    "release_expired": "发布清单已过期或尚未生效，请发布者提供有效的新清单。",
    "downgrade_rejected": "发布序号或版本低于已见的可信版本，拒绝降级或重放。",
    "sequence_conflict": "同一发布序号出现不同内容，已停止更新，请核对发布源。",
    "version_conflict": "发布版本与当前版本相同，但源码摘要不同；未覆盖当前程序，请发布者使用明确的新版本。",
    "network_unavailable": "无法安全取得同源 HTTPS 发布文件，保留当前版本。",
    "archive_invalid": "发布包摘要、路径、文件类型或完整清单不符合要求，未执行候选代码。",
    "candidate_stale": "检查结果已过期、改变或不再符合批次规则，请重新检查。",
    "health_failed": "候选程序或当前接入未通过检查，保留原程序并暂停这个工件。",
    "activation_failed": "程序切换未完成；已尝试恢复原指针，请查看恢复状态。",
    "rollback_failed": "部分程序指针尚未恢复，已保留恢复事务；请先执行恢复中断。",
    "rollback_unavailable": "没有可核验的上一版程序，或当前指针已被其他操作改变。",
    "operation_busy": "其他安装或维护操作正在执行，或私有状态不能锁定；请稍后重试。",
}


class ReleaseError(SetupError):
    def __init__(self, reason):
        self.reason = reason if reason in MESSAGES else "invalid_configuration"
        super().__init__(MESSAGES[self.reason])


def _result(status, reason, **values):
    return {"status": status, "reason": reason, "message": MESSAGES[reason], "inference_tested": False, **values}


def _safe(reason):
    def decorator(function):
        @functools.wraps(function)
        def call(*args, **kwargs):
            try:
                return function(*args, **kwargs)
            except ReleaseError:
                raise
            except easy_state.EasyStateError as error:
                raise ReleaseError(error.reason if error.reason in {"restart_required", "operation_busy"} else reason) from None
            except Exception:
                raise ReleaseError(reason) from None
        return call
    return decorator


def _canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n").encode()


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _version(value):
    match = VERSION_RE.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise ReleaseError("manifest_invalid")
    return tuple(int(part) for part in match.groups())


def _url(value):
    try:
        parts = urllib.parse.urlsplit(value)
        if (not isinstance(value, str) or len(value) > 2048 or parts.scheme != "https" or not parts.hostname
                or parts.username or parts.password or parts.query or parts.fragment or parts.port not in (None, 443)
                or any(ord(c) < 33 or ord(c) > 126 for c in value) or "\\" in value
                or any(p in {".", ".."} for p in parts.path.split("/"))):
            raise ValueError()
        return value
    except (TypeError, ValueError):
        raise ReleaseError("invalid_configuration") from None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _download(url, maximum):
    _url(url)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()), _NoRedirect())
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "claude-gateway-toolkit-updater/1",
                                                       "Accept-Encoding": "identity"})
        with opener.open(request, timeout=30) as response:
            if response.status != 200 or response.headers.get("Content-Encoding", "identity") != "identity":
                raise ValueError()
            size = response.headers.get("Content-Length")
            if size is not None and (not size.isdecimal() or int(size) > maximum):
                raise ValueError()
            raw = response.read(maximum + 1)
        if len(raw) > maximum:
            raise ValueError()
        return raw
    except Exception:
        raise ReleaseError("network_unavailable") from None


def _gpg():
    found = shutil.which("gpg")
    if found is None:
        raise ReleaseError("gpg_unavailable")
    binary = Path(found).resolve(strict=True)
    info = binary.stat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, os.geteuid()}
            or info.st_mode & 0o022 or not os.access(binary, os.X_OK)):
        raise ReleaseError("gpg_unavailable")
    return str(binary)


def _execute(args, *, timeout=30):
    argv = [str(item) for item in args]
    process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, start_new_session=True, bufsize=0)
    output = {"stdout": bytearray(), "stderr": bytearray()}
    deadline = time.monotonic() + timeout
    completed = False
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ, "stdout")
            selector.register(process.stderr, selectors.EVENT_READ, "stderr")
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ReleaseError("signature_invalid")
                for key, _ in selector.select(min(remaining, 1)):
                    chunk = os.read(key.fileobj.fileno(), 8192)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    output[key.data].extend(chunk)
                    if len(output[key.data]) > 2 * 1024**2:
                        raise ReleaseError("signature_invalid")
            code = process.wait(timeout=max(0.01, deadline - time.monotonic()))
        completed = True
        return subprocess.CompletedProcess(argv, code, bytes(output["stdout"]), bytes(output["stderr"]))
    finally:
        if not completed or process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        process.wait()
        process.stdout.close()
        process.stderr.close()


def _keyring(directory, key, fingerprint):
    if not isinstance(fingerprint, str) or not FINGERPRINT_RE.fullmatch(fingerprint):
        raise ReleaseError("key_invalid")
    if not isinstance(key, bytes) or not 16 <= len(key) <= MAX_KEY or b"PRIVATE KEY" in key:
        raise ReleaseError("key_invalid")
    public = Path(directory) / "publisher.asc"
    public.write_bytes(key)
    public.chmod(0o600)
    prefix = [_gpg(), "--homedir", str(directory), "--no-options", "--batch", "--no-auto-key-retrieve", "--no-autostart"]
    result = _execute([*prefix, "--with-colons", "--fingerprint", "--show-keys", public])
    fingerprints, primary, secret = [], False, False
    for line in result.stdout.decode("ascii", "replace").splitlines():
        fields = line.split(":")
        if fields[0] in {"sec", "ssb"}:
            secret = True
        if fields[0] == "pub":
            primary = True
        elif fields[0] == "sub":
            primary = False
        elif fields[0] == "fpr" and primary:
            fingerprints.append(fields[9] if len(fields) > 9 else "")
            primary = False
    if result.returncode or secret or fingerprints != [fingerprint]:
        raise ReleaseError("key_invalid")
    keyring = Path(directory) / "publisher.gpg"
    result = _execute([*prefix, "--output", keyring, "--dearmor", public])
    if result.returncode:
        raise ReleaseError("key_invalid")
    return prefix, keyring


def verify_signature(key, fingerprint, manifest, signature):
    """Verify a detached signature in an empty, offline GPG home."""
    if len(manifest) > MAX_MANIFEST or len(signature) > MAX_KEY:
        raise ReleaseError("signature_invalid")
    with tempfile.TemporaryDirectory(prefix="cgk-release-gpg-") as temporary:
        prefix, keyring = _keyring(temporary, key, fingerprint)
        file = Path(temporary) / "manifest.json"
        sig = Path(temporary) / "manifest.json.asc"
        file.write_bytes(manifest)
        sig.write_bytes(signature)
        result = _execute([*prefix, "--no-default-keyring", "--keyring", keyring,
                           "--status-fd", "1", "--verify", sig, file])
        valid, rejected = [], False
        for line in result.stdout.decode("ascii", "replace").splitlines():
            if not line.startswith("[GNUPG:] "):
                continue
            fields = line[9:].split()
            if fields and fields[0] in {"BADSIG", "ERRSIG", "REVKEYSIG", "EXPSIG", "EXPKEYSIG", "NO_PUBKEY"}:
                rejected = True
            if fields and fields[0] == "VALIDSIG":
                valid.append(fields[1:])
        if (result.returncode or rejected or len(valid) != 1 or len(valid[0]) < 9
                or valid[0][7] not in {"8", "9", "10"}
                or not (valid[0][0] == fingerprint or len(valid[0]) >= 10 and valid[0][9] == fingerprint)):
            raise ReleaseError("signature_invalid")


def validate_manifest(raw, *, now=None):
    try:
        value = json_object(raw)
        if (len(raw) > MAX_MANIFEST or set(value) != MANIFEST_FIELDS or type(value.get("schema")) is not int
                or value["schema"] != 1 or value.get("kind") != FORMAT
                or value["channel"] not in {"stable", "candidate"}
                or type(value["sequence"]) is not int or not 1 <= value["sequence"] <= 2**53
                or type(value["rollout_percent"]) is not int or not 0 <= value["rollout_percent"] <= 100):
            raise ValueError()
        _version(value["version"])
        issued, expires = value["issued_at"], value["expires_at"]
        if (type(issued) is not int or type(expires) is not int or issued < 0
                or not issued < expires <= issued + 90 * 86400):
            raise ValueError()
        now = int(time.time()) if now is None else now
        if issued > now + 300 or expires <= now:
            raise ReleaseError("release_expired")
        artifact = value["artifact"]
        if (not isinstance(artifact, dict) or set(artifact) != {"filename", "sha256", "size"}
                or artifact["filename"] != "claude-gateway-kit-" + value["version"] + ".tar.gz"
                or not re.fullmatch(r"[a-f0-9]{64}", str(artifact["sha256"]))
                or type(artifact["size"]) is not int or not 0 < artifact["size"] <= MAX_ARCHIVE
                or not re.fullmatch(r"[a-f0-9]{64}", str(value["source_manifest_sha256"]))):
            raise ValueError()
        return value
    except ReleaseError:
        raise
    except Exception:
        raise ReleaseError("manifest_invalid") from None


def _allowed(name):
    relative = Path(name)
    if (not name or not re.fullmatch(r"[A-Za-z0-9._/-]+", name) or relative.is_absolute()
            or any(p in EXCLUDED | {".", "..", ""} for p in relative.parts)
            or relative.as_posix() != name):
        return False
    if len(relative.parts) == 1:
        return name in ROOT_FILES or relative.suffix == ".md"
    if name in EXACT_RESOURCES:
        return True
    if relative.parts[0] == "docs":
        return relative.suffix == ".md"
    return relative.parts[0] in {"clients", "integrations", "provisioning", "packaging", "tests"} and relative.suffix == ".py"


def _inventory(files, expected_manifest=None, version=None, *, require_complete_desktop=True):
    if not REQUIRED <= set(files) or "SHA256SUMS" not in files:
        raise ReleaseError("archive_invalid")
    # Headless releases remain supported. A release carrying desktop sources
    # must carry the complete reviewed set, even if an incomplete SHA256SUMS
    # correctly hashes every remaining member.
    if require_complete_desktop and DESKTOP_RESOURCES & set(files) and not DESKTOP_RESOURCES <= set(files):
        raise ReleaseError("archive_invalid")
    raw = files["SHA256SUMS"]
    if expected_manifest is not None and _sha(raw) != expected_manifest:
        raise ReleaseError("archive_invalid")
    expected = {}
    try:
        for line in raw.decode("utf-8").splitlines():
            digest, separator, name = line.partition("  ")
            if (separator != "  " or not re.fullmatch(r"[a-f0-9]{64}", digest) or not _allowed(name)
                    or name in expected or name == "SHA256SUMS"):
                raise ValueError()
            expected[name] = digest
        if set(expected) != set(files) - {"SHA256SUMS"}:
            raise ValueError()
        for name, data in files.items():
            if not _allowed(name) or len(data) > MAX_FILE or name != "SHA256SUMS" and _sha(data) != expected[name]:
                raise ValueError()
            if name.endswith(".py"):
                tree = ast.parse(data, filename=name)
                if name in {"oneclick.py", "easy.py", "updates.py", "gateway.py"} and version is not None:
                    versions = [n.value.value for n in tree.body if isinstance(n, ast.Assign)
                        and any(isinstance(t, ast.Name) and t.id == "VERSION" for t in n.targets)
                        and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str)]
                    if versions != [version]:
                        raise ValueError()
    except (ValueError, UnicodeError, SyntaxError, MemoryError):
        raise ReleaseError("archive_invalid") from None
    return _sha(raw)[:16]


def unpack_verified(raw, manifest):
    """Return bounded source bytes; never call tar.extract or execute a member."""
    artifact = manifest["artifact"]
    if len(raw) != artifact["size"] or _sha(raw) != artifact["sha256"]:
        raise ReleaseError("archive_invalid")
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as compressed:
            unpacked = compressed.read(MAX_UNPACKED + 1)
        if len(unpacked) > MAX_UNPACKED:
            raise ValueError()
        files, names = {}, set()
        with tarfile.open(fileobj=io.BytesIO(unpacked), mode="r:") as archive:
            for member in archive:
                if len(names) >= MAX_FILES or member.name in names or member.pax_headers:
                    raise ValueError()
                names.add(member.name)
                if member.name == "claude-gateway-kit" and member.isdir():
                    continue
                if not member.name.startswith("claude-gateway-kit/"):
                    raise ValueError()
                name = member.name[len("claude-gateway-kit/"):]
                if member.isdir():
                    if (not name or Path(name).as_posix() != name or any(x in EXCLUDED | {".", ".."} for x in Path(name).parts)
                            or not re.fullmatch(r"[A-Za-z0-9._/-]+", name)):
                        raise ValueError()
                    continue
                if (not member.isfile() or not _allowed(name) or member.size < 0 or member.size > MAX_FILE
                        or member.mode & 0o7000):
                    raise ValueError()
                with archive.extractfile(member) as stream:
                    data = stream.read(MAX_FILE + 1)
                if len(data) != member.size:
                    raise ValueError()
                files[name] = data
        if len(files) > MAX_FILES or sum(map(len, files.values())) > MAX_UNPACKED:
            raise ValueError()
        _inventory(files, manifest["source_manifest_sha256"], manifest["version"])
        return files
    except ReleaseError:
        raise
    except Exception:
        raise ReleaseError("archive_invalid") from None


def _context(record):
    try:
        current = easy_state._fresh(record)
        if not current["runtime_prepared"]:
            raise ValueError()
        return current, path(Path(current["state_dir"]) / "toolkit-updates")
    except easy_state.EasyStateError as error:
        raise ReleaseError(error.reason if error.reason in {"restart_required", "operation_busy"} else "installation_changed") from None
    except Exception:
        raise ReleaseError("installation_changed") from None


def _identity(current):
    return {key: copy.deepcopy(current[key]) for key in ("state_dir", "role", "identity", "target")}


def _load(directory, current, *, missing=False):
    raw = read_private(directory / "policy.json", missing=missing)
    if raw is None:
        return None
    value = json_object(raw)
    fields = {"schema", "kind", "installation", "fingerprint", "key_sha256", "manifest_url", "channel",
              "mode", "installation_id", "highest_sequence", "highest_version", "highest_manifest", "blocked"}
    if (set(value) != fields or value["schema"] != 1 or value["kind"] != POLICY_FORMAT
            or value["installation"] != _identity(current) or not FINGERPRINT_RE.fullmatch(str(value["fingerprint"]))
            or value["channel"] not in {"stable", "candidate"} or value["mode"] not in {"auto", "check", "off"}
            or not re.fullmatch(r"[a-f0-9]{32}", str(value["installation_id"]))
            or type(value["highest_sequence"]) is not int or value["highest_sequence"] < 0
            or not isinstance(value["blocked"], list) or len(value["blocked"]) > 30
            or any(not isinstance(x, str) or not re.fullmatch(r"[a-f0-9]{64}", x) for x in value["blocked"])):
        raise ReleaseError("invalid_configuration")
    _version(value["highest_version"])
    if value["highest_sequence"] and not re.fullmatch(r"[a-f0-9]{64}", str(value["highest_manifest"])):
        raise ReleaseError("invalid_configuration")
    if value["manifest_url"] is not None:
        _url(value["manifest_url"])
    if _sha(read_private(directory / "publisher.asc", maximum=MAX_KEY)) != value["key_sha256"]:
        raise ReleaseError("key_invalid")
    return value


def _cohort(policy):
    material = policy["installation_id"] + ":" + policy["fingerprint"] + ":" + policy["channel"]
    return int(_sha(material.encode())[:16], 16) % 10000


def _active_version(current):
    import oneclick
    versions = [_version(oneclick.VERSION)]
    if current.get("toolkit_directory"):
        version = Path(current["toolkit_directory"]).name.split("-", 1)[0]
        versions.append(_version(version))
    return ".".join(map(str, max(versions)))


def _installed_version(current):
    if current.get("toolkit_directory"):
        value = Path(current["toolkit_directory"]).name.split("-", 1)[0]
        _version(value)
        return value
    return _active_version(current)


def _scheduler_status(current):
    """Inspect the registered updater, not the currently opened console."""
    import updates
    raw = read_private(Path(current["updates_state_dir"]) / "policy.json", missing=True)
    version = None
    if raw is not None:
        updater = updates._validate(json_object(raw))
        if any(updater[key] != current[key] for key in ("role", "identity", "target")):
            raise ReleaseError("installation_changed")
        version = updater["kit_version"]
    required = version is None or _version(version) < _version(SIGNED_SCHEDULER_VERSION)
    message = (MESSAGES["scheduler_upgrade_required"] if required else
               "维护策略已登记支持签名更新的程序版本；实际任务是否启用仍以定期维护状态为准。")
    return {"scheduler_version": version, "scheduler_upgrade_required": required, "scheduler_message": message}


@_safe("invalid_configuration")
def configure(record, *, public_key_path, expected_fingerprint, manifest_url=None, channel="stable", mode="check"):
    """Pin an explicitly supplied public key; never trust a key from the feed."""
    import updates
    current, directory = _context(record)
    fingerprint = expected_fingerprint.replace(" ", "").upper() if isinstance(expected_fingerprint, str) else ""
    key = read_private(public_key_path, maximum=MAX_KEY)
    if channel not in {"stable", "candidate"} or mode not in {"auto", "check", "off"}:
        raise ReleaseError("invalid_configuration")
    if manifest_url is not None:
        _url(manifest_url)
    with tempfile.TemporaryDirectory(prefix="cgk-publisher-") as temporary:
        _keyring(temporary, key, fingerprint)
    with lock(directory), easy_state.installer_guard(record):
        current, _ = _context(record)
        previous = _load(directory, current, missing=True)
        if previous is None:
            if any(p.name != ".installer.lock" for p in directory.iterdir()):
                raise ReleaseError("invalid_configuration")
            policy = {"schema": 1, "kind": POLICY_FORMAT, "installation": _identity(current),
                "fingerprint": fingerprint, "key_sha256": _sha(key), "manifest_url": manifest_url,
                "channel": channel, "mode": mode, "installation_id": secrets.token_hex(16),
                "highest_sequence": 0, "highest_version": _active_version(current),
                "highest_manifest": None, "blocked": []}
        else:
            if previous["fingerprint"] != fingerprint or previous["key_sha256"] != _sha(key) or previous["channel"] != channel:
                raise ReleaseError("trust_change_rejected")
            policy = {**previous, "manifest_url": manifest_url, "mode": mode}
        updates_dir = path(current["updates_state_dir"])
        with lock(updates_dir):
            updater = updates.load_policy(updates_dir)
            if any(updater[k] != current[k] for k in ("role", "identity", "target")):
                raise ReleaseError("installation_changed")
            registration = {"schema": 1, "kind": "cgk-toolkit-registration-v1", "installation": _identity(current)}
            existing = read_private(updates_dir / REGISTRATION, missing=True)
            if existing is not None and json_object(existing) != registration:
                raise ReleaseError("installation_changed")
            write_private(directory / "publisher.asc", key)
            write_json(directory / "policy.json", policy)
            write_json(updates_dir / REGISTRATION, registration)
    return _result("configured", "configured", fingerprint=fingerprint, channel=channel, mode=mode,
                   manifest_url=manifest_url, cohort=_cohort(policy))


@_safe("invalid_configuration")
def status(record):
    current, directory = _context(record)
    scheduler = _scheduler_status(current)
    policy = _load(directory, current, missing=True)
    if policy is None:
        return _result("not_configured", "not_configured", configured=False, source=None,
                       current_version=_installed_version(current), current_toolkit=current.get("toolkit_directory"),
                       previous=None, rollback_available=False, **scheduler)
    transaction = read_private(directory / "transaction.json", missing=True, maximum=8 * 1024**2)
    incomplete = transaction is not None and json_object(transaction).get("phase") not in {"complete", "rolled_back"}
    reason = ("interrupted_update" if incomplete else
              "scheduler_upgrade_required" if scheduler["scheduler_upgrade_required"] else
              "off" if policy["mode"] == "off" else "configured")
    previous, rollback_available = None, False
    if transaction is not None:
        value = _transaction(directory, current)
        previous = value["before"]["console"]["active"]["toolkit_directory"]
        if value["phase"] != "rolled_back":
            try:
                _check_pointer_ownership(current, value)
                rollback_available = True
            except Exception:
                pass
    return _result("action_required" if incomplete or scheduler["scheduler_upgrade_required"] else "configured", reason, configured=True,
        source=policy["manifest_url"] or "offline", current_version=_installed_version(current),
        current_toolkit=current.get("toolkit_directory"), previous=previous, rollback_available=rollback_available,
        fingerprint=policy["fingerprint"],
        channel=policy["channel"], mode=policy["mode"], manifest_url=policy["manifest_url"], cohort=_cohort(policy),
        highest_sequence=policy["highest_sequence"], highest_version=policy["highest_version"],
        blocked_releases=len(policy["blocked"]), **scheduler)


def _release_rules(policy, manifest, raw, current):
    if manifest["channel"] != policy["channel"]:
        raise ReleaseError("manifest_invalid")
    if (manifest["sequence"] < policy["highest_sequence"]
            or _version(manifest["version"]) < _version(policy["highest_version"])
            or _version(manifest["version"]) < _version(_active_version(current))):
        raise ReleaseError("downgrade_rejected")
    if manifest["sequence"] == policy["highest_sequence"] and _sha(raw) != policy["highest_manifest"]:
        raise ReleaseError("sequence_conflict")


@_safe("invalid_configuration")
def check(record, *, manifest_path=None, signature_path=None, archive_path=None):
    current, directory = _context(record)
    if _load(directory, current, missing=True) is None:
        return _result("not_configured", "not_configured")
    with lock(directory), easy_state.installer_guard(record):
        current, _ = _context(record)
        policy = _load(directory, current)
        transaction = read_private(directory / "transaction.json", missing=True, maximum=8 * 1024**2)
        if transaction is not None and json_object(transaction).get("phase") not in {"complete", "rolled_back"}:
            return _result("action_required", "interrupted_update")
        if policy["mode"] == "off":
            return _result("disabled", "off")
        offline = any(value is not None for value in (manifest_path, signature_path, archive_path))
        if offline and not all(value is not None for value in (manifest_path, signature_path, archive_path)):
            raise ReleaseError("invalid_configuration")
        if offline:
            raw = read_private(manifest_path, maximum=MAX_MANIFEST)
            signature = read_private(signature_path, maximum=MAX_KEY)
        else:
            if policy["manifest_url"] is None:
                return _result("not_configured", "offline_source")
            raw = _download(policy["manifest_url"], MAX_MANIFEST)
            signature = _download(policy["manifest_url"] + ".asc", MAX_KEY)
        key = read_private(directory / "publisher.asc", maximum=MAX_KEY)
        verify_signature(key, policy["fingerprint"], raw, signature)
        manifest = validate_manifest(raw)
        _release_rules(policy, manifest, raw, current)
        policy.update(highest_sequence=manifest["sequence"], highest_version=manifest["version"], highest_manifest=_sha(raw))
        write_json(directory / "policy.json", policy)
        info = {"version": manifest["version"], "sequence": manifest["sequence"],
                "rollout_percent": manifest["rollout_percent"], "cohort": _cohort(policy),
                "publisher_fingerprint": policy["fingerprint"], "checked_at": int(time.time())}
        if manifest["artifact"]["sha256"] in policy["blocked"]:
            return _result("deferred", "release_blocked", **info)
        if _version(manifest["version"]) == _version(_installed_version(current)):
            source = _source_directory(current["toolkit_directory"])
            if _sha(read_private(source / "SHA256SUMS", maximum=MAX_FILE)) != manifest["source_manifest_sha256"]:
                raise ReleaseError("version_conflict")
            return _result("unchanged", "unchanged", **info)
        if _cohort(policy) >= manifest["rollout_percent"] * 100:
            return _result("deferred", "rollout_deferred", **info)
        archive = (read_private(archive_path, maximum=MAX_ARCHIVE) if offline else
                   _download(urllib.parse.urljoin(policy["manifest_url"], manifest["artifact"]["filename"]), MAX_ARCHIVE))
        unpack_verified(archive, manifest)
        candidate = private_dir(directory / "candidate")
        write_private(candidate / "manifest.json", raw)
        write_private(candidate / "manifest.json.asc", signature)
        write_private(candidate / "source.tar.gz", archive)
        check_id = secrets.token_hex(16)
        receipt = {"schema": 1, "check_id": check_id, "created_at": int(time.time()),
                   "installation": _identity(current), "manifest_sha256": _sha(raw),
                   "fingerprint": policy["fingerprint"]}
        write_json(candidate / "checked.json", receipt)
        return _result("available", "available", check_id=check_id, **info)


def _candidate(directory, current, policy, check_id):
    candidate = directory / "candidate"
    receipt = json_object(read_private(candidate / "checked.json"))
    if (set(receipt) != {"schema", "check_id", "created_at", "installation", "manifest_sha256", "fingerprint"}
            or receipt["schema"] != 1 or not isinstance(check_id, str) or not re.fullmatch(r"[a-f0-9]{32}", check_id)
            or receipt["check_id"] != check_id or receipt["installation"] != _identity(current)
            or receipt["fingerprint"] != policy["fingerprint"] or type(receipt["created_at"]) is not int
            or not 0 <= int(time.time()) - receipt["created_at"] <= 86400):
        raise ReleaseError("candidate_stale")
    raw = read_private(candidate / "manifest.json", maximum=MAX_MANIFEST)
    signature = read_private(candidate / "manifest.json.asc", maximum=MAX_KEY)
    if _sha(raw) != receipt["manifest_sha256"]:
        raise ReleaseError("candidate_stale")
    verify_signature(read_private(directory / "publisher.asc", maximum=MAX_KEY), policy["fingerprint"], raw, signature)
    manifest = validate_manifest(raw)
    _release_rules(policy, manifest, raw, current)
    if (policy["mode"] == "off" or manifest["artifact"]["sha256"] in policy["blocked"]
            or _cohort(policy) >= manifest["rollout_percent"] * 100
            or _version(manifest["version"]) <= _version(_installed_version(current))):
        raise ReleaseError("candidate_stale")
    files = unpack_verified(read_private(candidate / "source.tar.gz", maximum=MAX_ARCHIVE), manifest)
    return manifest, files


def _source_directory(value):
    folder, digest = easy_entry._toolkit(value)
    from oneclick import source_manifest
    _, names = source_manifest(folder)
    files = {name: read_private(folder / name, maximum=MAX_FILE) for name in [*names, "SHA256SUMS"]}
    # A previously installed desktop release may predate personal mode. Keep
    # its original digest/byte/path checks so it can be upgraded or rolled back;
    # unpack_verified and _publish enforce complete resources for new candidates.
    if _inventory(files, require_complete_desktop=False) != digest:
        raise ReleaseError("archive_invalid")
    return folder


def _publish(current, manifest, files):
    original = _source_directory(current["toolkit_directory"])
    base = private_dir(original.parent)
    digest = _inventory(files, manifest["source_manifest_sha256"], manifest["version"])
    target = path(base / (manifest["version"] + "-" + digest))
    if target.exists():
        _source_directory(target)
        if any(read_private(target / name, maximum=MAX_FILE) != raw for name, raw in files.items()):
            raise ReleaseError("archive_invalid")
        return target
    if shutil.disk_usage(base).free < 2 * sum(map(len, files.values())) + 64 * 1024**2:
        raise ReleaseError("activation_failed")
    temporary = Path(tempfile.mkdtemp(prefix=".signed-", dir=base))
    try:
        for name, raw in files.items():
            destination = temporary / name
            write_private(destination, raw)
            if destination.suffix in {".sh", ".command"}:
                destination.chmod(0o700)
        if target.exists():
            raise ReleaseError("installation_changed")
        os.rename(temporary, target)
        descriptor = os.open(base, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)
    _source_directory(target)
    return target


def _probe(toolkit, current, version=None):
    _source_directory(toolkit)
    if version is not None:
        for script in ("easy.py", "updates.py", "oneclick.py"):
            result = _execute([sys.executable, "-B", "-E", "-s", Path(toolkit) / script, "--version"], timeout=30)
            if result.returncode or result.stdout.decode("ascii", "replace").strip() != version:
                raise ReleaseError("health_failed")
    code = ("import json,sys;sys.path.insert(0,sys.argv[1]);"
            "from provisioning import easy_state;"
            "r=easy_state.read_installation(sys.argv[2]);"
            "v=easy_state.check_connection(r);"
            "print(json.dumps({'status':v.get('status'),'inference_tested':v.get('inference_tested')}))")
    result = _execute([sys.executable, "-B", "-E", "-s", "-c", code, toolkit, current["state_dir"]], timeout=180)
    try:
        value = json_object(result.stdout)
        expected = "configured" if current["role"] == "client" else "ready"
        if result.returncode or value.get("status") != expected or value.get("inference_tested") is not False:
            raise ValueError()
    except Exception:
        raise ReleaseError("health_failed") from None


def _console_paths(current):
    if current["role"] == "server":
        return Path("/opt/claude-gateway-kit/console"), Path("/usr/local/bin/cgk")
    return Path.home() / ".local/share/claude-gateway-kit/console", Path.home() / ".local/bin/cgk"


def _console(current):
    directory, target = _console_paths(current)
    receipt = easy_entry._receipt(directory, target, easy_entry._scope(current["role"]))
    if receipt is None or receipt["active"] is None or receipt["pending"] is not None:
        raise ReleaseError("installation_changed")
    if easy_entry._read_wrapper(target) != easy_entry._wrapper(receipt["identity"], receipt["active"]):
        raise ReleaseError("installation_changed")
    _source_directory(receipt["active"]["toolkit_directory"])
    return receipt


def _snapshot(current):
    import updates
    installation = json_object(read_private(Path(current["state_dir"]) / "installer.json", maximum=8 * 1024**2))
    updater = updates.load_policy(current["updates_state_dir"])
    if any(updater[key] != current[key] for key in ("role", "identity", "target")):
        raise ReleaseError("installation_changed")
    _source_directory(installation["toolkit_directory"])
    _source_directory(updater["toolkit_directory"])
    return {"installer": installation, "policy": updater, "console": _console(current)}


def _check_pointer_ownership(current, transaction):
    import updates
    before = transaction["before"]
    destination = transaction["destination"]
    installer = json_object(read_private(Path(current["state_dir"]) / "installer.json", maximum=8 * 1024**2))
    allowed_installer = copy.deepcopy(before["installer"])
    allowed_installer["toolkit_directory"] = destination
    if isinstance(allowed_installer.get("summary"), dict):
        allowed_installer["summary"]["toolkit_directory"] = destination
    if installer not in (before["installer"], allowed_installer):
        raise ReleaseError("installation_changed")
    policy = updates.load_policy(current["updates_state_dir"])
    for key, value in before["policy"].items():
        if key not in {"toolkit_directory", "kit_version", "updated_utc"} and policy.get(key) != value:
            raise ReleaseError("installation_changed")
    if policy["toolkit_directory"] not in {before["policy"]["toolkit_directory"], destination}:
        raise ReleaseError("installation_changed")
    directory, target = _console_paths(current)
    console = easy_entry._receipt(directory, target, easy_entry._scope(current["role"]))
    if console is None or console["identity"] != before["console"]["identity"]:
        raise ReleaseError("installation_changed")
    for item in (console["active"], console["pending"]):
        if item is not None and item["toolkit_directory"] not in {before["console"]["active"]["toolkit_directory"], destination}:
            raise ReleaseError("installation_changed")


def _set_policy(current, previous, toolkit):
    import updates
    result = updates.configure(current["updates_state_dir"], role=current["role"], identity=current["identity"],
        target=current["target"], toolkit_directory=toolkit, network=previous["network"],
        proxy_group=previous["proxy_group"], mode=previous["mode"], hour=previous["hour"], minute=previous["minute"])
    if result.get("status") != ("disabled" if previous["mode"] == "off" else "enabled"):
        raise ReleaseError("activation_failed")
    with lock(current["updates_state_dir"]):
        policy = updates.load_policy(current["updates_state_dir"])
        if policy["toolkit_directory"] != str(toolkit) or any(policy[key] != previous[key]
                for key in previous if key not in {"toolkit_directory", "kit_version", "updated_utc"}):
            raise ReleaseError("installation_changed")
        version = Path(toolkit).name.split("-", 1)[0]
        _version(version)
        policy["kit_version"] = version
        write_json(Path(current["updates_state_dir"]) / "policy.json", policy)


def _set_console(current, toolkit):
    directory, target = _console_paths(current)
    result = easy_entry.ensure_shortcut(toolkit, role=current["role"], destination=target, state_dir=directory)
    if result.get("status") != "ready":
        raise ReleaseError("activation_failed")


def _restore_pointers(current, transaction):
    _check_pointer_ownership(current, transaction)
    before = transaction["before"]
    for toolkit in {before["installer"]["toolkit_directory"], before["policy"]["toolkit_directory"],
                    before["console"]["active"]["toolkit_directory"]}:
        _source_directory(toolkit)
    _set_policy(current, before["policy"], before["policy"]["toolkit_directory"])
    _set_console(current, before["console"]["active"]["toolkit_directory"])
    write_json(Path(current["state_dir"]) / "installer.json", before["installer"])
    _probe(before["console"]["active"]["toolkit_directory"], current)


def _block(directory, policy, artifact):
    policy["blocked"] = [*dict.fromkeys([*policy["blocked"], artifact])][-30:]
    write_json(directory / "policy.json", policy)


def _transaction(directory, current):
    value = json_object(read_private(directory / "transaction.json", maximum=8 * 1024**2))
    fields = {"schema", "installation", "phase", "before", "destination", "artifact_sha256", "version", "created_at"}
    if (set(value) != fields or value["schema"] != 1 or value["installation"] != _identity(current)
            or value["phase"] not in {"prepared", "policy", "console", "complete", "rolled_back", "rollback_failed"}
            or set(value["before"]) != {"installer", "policy", "console"}
            or not re.fullmatch(r"[a-f0-9]{64}", str(value["artifact_sha256"]))):
        raise ReleaseError("invalid_configuration")
    _version(value["version"])
    path(value["destination"])
    return value


@_safe("activation_failed")
def apply(record, check_id):
    current, directory = _context(record)
    with lock(directory), lock(current["state_dir"]):
        current, _ = _context(record)
        policy = _load(directory, current)
        if policy is None:
            return _result("not_configured", "not_configured")
        previous = read_private(directory / "transaction.json", missing=True, maximum=8 * 1024**2)
        if previous is not None and _transaction(directory, current)["phase"] not in {"complete", "rolled_back"}:
            return _result("action_required", "interrupted_update")
        manifest, files = _candidate(directory, current, policy, check_id)
        target = _publish(current, manifest, files)
        try:
            _probe(target, current, manifest["version"])
        except Exception:
            _block(directory, policy, manifest["artifact"]["sha256"])
            return _result("failed", "health_failed", running_version_preserved=True)
        transaction = {"schema": 1, "installation": _identity(current), "phase": "prepared",
            "before": _snapshot(current), "destination": str(target), "artifact_sha256": manifest["artifact"]["sha256"],
            "version": manifest["version"], "created_at": int(time.time())}
        write_json(directory / "transaction.json", transaction)
        try:
            _check_pointer_ownership(current, transaction)
            _set_policy(current, transaction["before"]["policy"], target)
            transaction["phase"] = "policy"
            write_json(directory / "transaction.json", transaction)
            _set_console(current, target)
            transaction["phase"] = "console"
            write_json(directory / "transaction.json", transaction)
            installed = copy.deepcopy(transaction["before"]["installer"])
            installed["toolkit_directory"] = str(target)
            if isinstance(installed.get("summary"), dict):
                installed["summary"]["toolkit_directory"] = str(target)
            write_json(Path(current["state_dir"]) / "installer.json", installed)
            _probe(target, current, manifest["version"])
            transaction["phase"] = "complete"
            write_json(directory / "transaction.json", transaction)
        except BaseException:
            _block(directory, policy, manifest["artifact"]["sha256"])
            try:
                _restore_pointers(current, transaction)
                transaction["phase"] = "rolled_back"
                write_json(directory / "transaction.json", transaction)
                return _result("rolled_back", "activation_failed", running_version_preserved=True, restart_required=True)
            except BaseException:
                transaction["phase"] = "rollback_failed"
                write_json(directory / "transaction.json", transaction)
                return _result("action_required", "rollback_failed", running_version_preserved=False, restart_required=True)
        return _result("updated", "updated", version=manifest["version"], toolkit_directory=str(target),
                       restart_required=True, user_data_restored=False)


def _pointer_digest(current, transaction):
    _check_pointer_ownership(current, transaction)
    directory, _ = _console_paths(current)
    return _sha(_canonical({"transaction": transaction,
        "installer": json_object(read_private(Path(current["state_dir"]) / "installer.json", maximum=8 * 1024**2)),
        "policy": json_object(read_private(Path(current["updates_state_dir"]) / "policy.json")),
        "console": json_object(read_private(directory / easy_entry.RECEIPT))}))


@_safe("rollback_unavailable")
def preview_rollback(record):
    current, directory = _context(record)
    transaction = _transaction(directory, current)
    if transaction["phase"] == "rolled_back":
        raise ReleaseError("rollback_unavailable")
    preview = {"schema": 1, "installation": _identity(current), "expires_at": int(time.time()) + 600,
        "digest": _pointer_digest(current, transaction), "current_version": _installed_version(current),
        "previous_toolkit": transaction["before"]["console"]["active"]["toolkit_directory"]}
    preview["signature"] = hmac.new(_PREVIEW_KEY, _canonical(preview), hashlib.sha256).hexdigest()
    return preview


def _verify_rollback_preview(current, transaction, preview):
    try:
        value = copy.deepcopy(preview)
        signature = value.pop("signature")
        if (set(value) != {"schema", "installation", "expires_at", "digest", "current_version", "previous_toolkit"}
                or value["schema"] != 1 or value["installation"] != _identity(current)
                or type(value["expires_at"]) is not int or not 0 < value["expires_at"] - int(time.time()) <= 600
                or not isinstance(signature, str)
                or not hmac.compare_digest(signature, hmac.new(_PREVIEW_KEY, _canonical(value), hashlib.sha256).hexdigest())
                or value["digest"] != _pointer_digest(current, transaction)):
            raise ValueError()
    except Exception:
        raise ReleaseError("candidate_stale") from None


@_safe("rollback_failed")
def rollback(record, preview):
    """Restore the recorded prior program pointers; never roll back user data."""
    current, directory = _context(record)
    with lock(directory), lock(current["state_dir"]):
        current, _ = _context(record)
        policy = _load(directory, current)
        transaction = _transaction(directory, current)
        _verify_rollback_preview(current, transaction, preview)
        if transaction["phase"] == "rolled_back":
            return _result("unchanged", "rolled_back", user_data_restored=False)
        _block(directory, policy, transaction["artifact_sha256"])
        try:
            _restore_pointers(current, transaction)
        except BaseException:
            transaction["phase"] = "rollback_failed"
            write_json(directory / "transaction.json", transaction)
            return _result("action_required", "rollback_failed", running_version_preserved=False, restart_required=True)
        old_phase = transaction["phase"]
        transaction["phase"] = "rolled_back"
        write_json(directory / "transaction.json", transaction)
        return _result("rolled_back", "rolled_back" if old_phase == "complete" else "recovered",
                       restart_required=True, user_data_restored=False)


@_safe("invalid_configuration")
def maintain(updates_state_dir, *, apply=False):
    """Scheduled hook; caller must release its update policy lock first."""
    import updates
    state = path(updates_state_dir)
    raw = read_private(state / REGISTRATION, missing=True)
    if raw is None:
        return _result("not_configured", "not_configured")
    registration = json_object(raw)
    if (set(registration) != {"schema", "kind", "installation"} or registration["schema"] != 1
            or registration["kind"] != "cgk-toolkit-registration-v1"):
        raise ReleaseError("invalid_configuration")
    selected = registration["installation"]
    current = easy_state.read_installation(selected["state_dir"])
    if _identity(current) != selected or Path(current["updates_state_dir"]) != state:
        raise ReleaseError("installation_changed")
    updater = updates.load_policy(state)
    if any(updater[k] != current[k] for k in ("role", "identity", "target")):
        raise ReleaseError("installation_changed")
    result = check(current)
    policy = _load(path(Path(current["state_dir"]) / "toolkit-updates"), current)
    if apply and updater["mode"] == "auto" and policy["mode"] == "auto" and result["status"] == "available":
        return globals()["apply"](current, result["check_id"])
    return result

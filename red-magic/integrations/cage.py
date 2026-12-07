#!/usr/bin/env python3
"""Optional adapter for an already installed, ready Linux Cage guest.

The registry contains local bindings only. Magpie remains the authority for
user Key -> upstream account, limits, and accounting. No Cage setup, login,
account scheduling, proxy changes, or network reopening is performed here.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import urllib.parse
import warnings

try:
    from integrations.cc_privacy import MODES, describe, env_for_mode, sanitize_tls_environment
except ModuleNotFoundError:
    # Keep direct execution of integrations/cage.py supported as well.
    from cc_privacy import MODES, describe, env_for_mode, sanitize_tls_environment


DEFAULT_STATE = "~/.config/claude-gateway-integrations"
REGISTRY = "cage-bindings.json"
MAX_BYTES = 1024 * 1024
INSTALL_MARKER = "CLAUDE_GATEWAY_CAGE_INSTALLED_V1"
ROLLBACK_MARKER = "CLAUDE_GATEWAY_CAGE_ROLLED_BACK_V1"
STATUS_MARKER = "CLAUDE_GATEWAY_CAGE_CONFIGURATION_V1 "
# Exact wrapper shipped with kit 4.0. Only a matching existing owner + active
# generation may authorize its replacement; no prefix or mutable marker trust.
LEGACY_WRAPPER_SHA256 = "04449650baf97978100a8510c42ad53847522168a24297e74718e0b422e9c96f"
NAME_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}\Z")
MODEL_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._:/@+\-]{0,255}\Z")


class CageError(Exception):
    """User-safe message. Never include child output or credential values."""


def _json(raw: bytes | str) -> dict:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result
    try:
        value = json.loads(raw, object_pairs_hook=unique,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (ValueError, UnicodeError, RecursionError):
        raise CageError("配置或 Cage 响应不是有效的 JSON 对象。") from None
    if not isinstance(value, dict):
        raise CageError("配置或 Cage 响应必须是 JSON 对象。")
    return value


def _absolute(value: str | Path, *, explicit: bool = False) -> Path:
    path = Path(os.path.expanduser(str(value)))
    if explicit and not path.is_absolute():
        raise CageError("Cage 配置和可执行文件必须使用绝对路径。")
    return Path(os.path.abspath(path))


def _chain(path: Path) -> None:
    for item in reversed((path, *path.parents)):
        try:
            info = item.lstat()
        except FileNotFoundError:
            continue
        except OSError:
            raise CageError("无法检查本地路径。") from None
        reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & reparse:
            raise CageError("配置和状态路径不能经过符号链接或重解析点。")
        if item != path and not stat.S_ISDIR(info.st_mode):
            raise CageError("配置路径的父级不是目录。")


def _owned(info: os.stat_result) -> bool:
    return not hasattr(os, "getuid") or info.st_uid == os.getuid()


def _private_dir(path: Path) -> None:
    _chain(path)
    try:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = path.stat()
        if not stat.S_ISDIR(info.st_mode) or not _owned(info):
            raise CageError("状态目录必须属于当前操作系统用户。")
        os.chmod(path, 0o700)
    except OSError:
        raise CageError("无法建立私有状态目录。") from None


def _read(path: Path, *, missing: bool = False, limit: int = MAX_BYTES) -> bytes | None:
    _chain(path)
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            raise CageError("只允许读取普通文件，不接受 FIFO、设备或目录。")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        if missing:
            return None
        raise CageError("指定文件不存在。") from None
    except OSError:
        raise CageError("无法读取指定文件。") from None
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or not _owned(info):
            raise CageError("私有配置必须是当前用户拥有的普通文件。")
        if os.name == "posix" and stat.S_IMODE(info.st_mode) & 0o077:
            raise CageError("私有文件权限过宽，请先设为 0600。")
        raw = handle.read(limit + 1)
    if len(raw) > limit:
        raise CageError("文件或响应超过允许大小。")
    return raw


def _atomic(path: Path, raw: bytes, *, expected: bytes | None) -> None:
    _chain(path)
    temporary = None
    try:
        fd, temporary = tempfile.mkstemp(prefix=".cage-write-", dir=path.parent)
        with os.fdopen(fd, "wb") as handle:
            os.chmod(temporary, 0o600)
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        if _read(path, missing=True) != expected:
            raise CageError("配置在操作期间改变，已停止覆盖。")
        os.replace(temporary, path)
        temporary = None
    except OSError:
        raise CageError("无法原子写入状态，原文件未被有意删除。") from None
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass


@contextmanager
def _registry_lock(state: Path):
    _private_dir(state)
    lock = state / ".cage-registry.lock"
    try:
        lock.mkdir(mode=0o700)
    except FileExistsError:
        raise CageError("Cage 注册表正在被操作；若上次进程异常退出，请核查后移除锁目录。") from None
    try:
        yield
    finally:
        lock.rmdir()


def _load_registry(state: Path) -> tuple[dict, bytes | None]:
    raw = _read(state / REGISTRY, missing=True)
    document = _json(raw) if raw is not None else {"schema": 1, "bindings": {}}
    if type(document.get("schema")) is not int or document["schema"] != 1 or not isinstance(document.get("bindings"), dict):
        raise CageError("Cage 注册表格式不受支持。")
    for name, binding in document["bindings"].items():
        if (not NAME_RE.fullmatch(name) or not isinstance(binding, dict)
                or set(binding) != {"config", "cage_bin", "binding_id"}
                or not all(isinstance(v, str) for v in binding.values())
                or not re.fullmatch(r"[a-f0-9]{32}", binding["binding_id"])
                or not Path(binding["config"]).is_absolute()
                or not Path(binding["cage_bin"]).is_absolute()):
            raise CageError("Cage 注册表包含无效绑定，已停止操作。")
    return document, raw


def _profile(config: Path) -> None:
    _read(config, limit=64 * 1024)
    info = config.parent.stat()
    if not _owned(info) or (os.name == "posix" and stat.S_IMODE(info.st_mode) & 0o077):
        raise CageError("Cage profile 目录必须属于当前用户并具有 0700 权限。")


def _binary(path: Path) -> Path:
    try:
        resolved = path.resolve(strict=True)
        if not resolved.is_file() or not os.access(resolved, os.X_OK):
            raise CageError("指定的 Cage 后台 CLI 不是可执行文件。")
        if os.name == "posix" and resolved.stat().st_mode & 0o022:
            raise CageError("Cage 可执行文件不能允许组或其他用户写入。")
        return resolved
    except (OSError, RuntimeError):
        raise CageError("找不到指定的 Cage 后台 CLI。") from None


def _env(binding: dict) -> dict:
    result = sanitize_tls_environment(os.environ.copy())
    for key in list(result):
        upper = key.upper()
        if (upper.startswith("ANTHROPIC_") or upper.startswith("CLAUDE_CODE_USE_")
                or upper.startswith("CLAUDE_CODE_OAUTH_")
                or upper.startswith("CAGE_CLAUDE_") or upper == "CLAUDE_CONFIG_DIR"):
            result.pop(key, None)
    result["CLAUDE_CAGE_CONFIG"] = binding["config"]
    return result


def _capture(binding: dict, args: list[str], *, payload: bytes | None = None) -> bytes:
    try:
        result = subprocess.run([binding["cage_bin"], *args], input=payload,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=_env(binding), timeout=45, check=False)
    except (OSError, subprocess.SubprocessError):
        raise CageError("Cage 调用失败或超时；请在 Cage 中检查原状态，未自动重试。") from None
    if result.returncode != 0:
        raise CageError("Cage 未完成操作；请检查安装版本、账户解锁与环境状态。原始输出已隐藏。")
    if len(result.stdout) > MAX_BYTES:
        raise CageError("Cage 响应超过允许大小。")
    return result.stdout


def _agent(binding: dict, *command: str) -> dict:
    result = _json(_capture(binding, ["agent", *command, "--config", binding["config"]]))
    if type(result.get("protocol")) is not int or result["protocol"] != 1:
        raise CageError("本适配器只支持 Cage Agent 协议 1；请核对实际安装能力。")
    if result.get("status") != "completed" or not isinstance(result.get("data"), dict):
        raise CageError("Cage 未返回已完成的状态；请在工作台检查并解锁环境。")
    if result.get("config_path") != binding["config"]:
        raise CageError("Cage 响应的配置路径与绑定不一致，已拒绝继续。")
    return result


def capabilities(binding: dict) -> dict:
    result = _agent(binding, "capabilities")
    operations = result["data"].get("operations")
    names = {item.get("name") for item in operations if isinstance(item, dict)} if isinstance(operations, list) else set()
    if not {"status", "proxy.status"}.issubset(names):
        raise CageError("此 Cage 构建缺少所需的 status / proxy.status 能力。")
    return result


def probe(binding: dict, *, ready: bool = False) -> dict:
    _profile(Path(binding["config"]))
    _binary(Path(binding["cage_bin"]))
    cap = capabilities(binding)
    state = _agent(binding, "call", "status")["data"]
    proxy = _agent(binding, "call", "proxy.status")["data"]
    system = state.get("guest_system", "debian-13")
    linux = system in ("debian-13", "ubuntu-22.04")
    busy = isinstance(state.get("job"), dict) and state["job"].get("running") is True
    blocked = bool(state.get("guest_system_error") or state.get("environment_update_required")
                   or state.get("environment_update_error") or state.get("network_error"))
    summary = {"protocol": 1, "ready": state.get("ready") is True,
               "vm_running": state.get("vm_running") is True,
               "linux_guest": linux, "network_open": proxy.get("network_open") is True,
               "busy": busy, "blocked": blocked}
    version = cap.get("version")
    if isinstance(version, str) and re.fullmatch(r"[A-Za-z0-9._+\-]{1,100}", version):
        summary["version"] = version
    summary["usable"] = all(summary[k] for k in ("ready", "vm_running", "linux_guest", "network_open")) and not busy and not blocked
    if ready and not summary["usable"]:
        raise CageError("绑定的 Cage Linux 客机尚未就绪、网络未放行或存在运行中维护；未启动环境或修改网络。")
    return summary


def _overlap(left: Path, right: Path) -> bool:
    # samefile also catches case aliases on case-insensitive filesystems.
    if left == right or left in right.parents or right in left.parents:
        return True
    for item in (right, *right.parents):
        try:
            if os.path.samefile(left, item):
                return True
        except OSError:
            pass
    for item in left.parents:
        try:
            if os.path.samefile(right, item):
                return True
        except OSError:
            pass
    return False


def bind(state: Path, name: str, config: str, binary: str) -> dict:
    if not NAME_RE.fullmatch(name):
        raise CageError("NAME 只允许字母、数字、下划线和短横线，最长 64 字符。")
    path = _absolute(config, explicit=True)
    _profile(path)
    executable = _binary(_absolute(binary, explicit=True))
    candidate = {"config": str(path), "cage_bin": str(executable), "binding_id": secrets.token_hex(16)}
    capabilities(candidate)
    with _registry_lock(state):
        document, raw = _load_registry(state)
        previous = document["bindings"].get(name)
        if previous is not None:
            if previous["config"] == candidate["config"] and previous["cage_bin"] == candidate["cage_bin"]:
                return previous
            raise CageError("该 NAME 已绑定其他配置或程序；不会自动重新绑定。")
        for previous in document["bindings"].values():
            if _overlap(path.parent, Path(previous["config"]).parent):
                raise CageError("不同 NAME 不能共用同一 Cage profile，也不能使用相互嵌套的 profile。")
        document["bindings"][name] = candidate
        _atomic(state / REGISTRY, (json.dumps(document, ensure_ascii=False, indent=2) + "\n").encode(), expected=raw)
    return candidate


def get_binding(state: Path, name: str) -> dict:
    document, _ = _load_registry(state)
    result = document["bindings"].get(name)
    if result is None:
        raise CageError("该 NAME 尚未绑定 Cage profile。")
    return result


def normalize_url(value: str) -> str:
    if not value or any(ord(c) <= 32 or ord(c) == 127 for c in value):
        raise CageError("网关地址必须是有效的 HTTPS 根地址。")
    try:
        parts = urllib.parse.urlsplit(value)
        host, port = parts.hostname, parts.port
        if (parts.scheme != "https" or not host or parts.username is not None
                or parts.password is not None or parts.path not in ("", "/")
                or parts.query or parts.fragment or port is not None and not 1 <= port <= 65535):
            raise ValueError()
        try:
            address = ipaddress.ip_address(host)
            host = f"[{address}]" if address.version == 6 else str(address)
        except ValueError:
            host = host.encode("idna").decode("ascii").lower()
            if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host):
                raise ValueError()
        return "https://" + host + (f":{port}" if port else "")
    except (ValueError, UnicodeError):
        raise CageError("只接受 HTTPS 根地址，不接受凭据、路径、查询参数或片段。") from None


def _key(args) -> str:
    try:
        if args.key_stdin or args.key_file == "-":
            if sys.stdin.isatty():
                raise CageError("--key-stdin 需要私有管道；交互输入请省略此选项。")
            raw = sys.stdin.buffer.read(8195)
            value = raw.decode("ascii")
        elif args.key_file:
            value = _read(_absolute(args.key_file), limit=8194).decode("ascii")
        else:
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                value = getpass.getpass("网关 Key（不回显）: ")
    except (UnicodeError, EOFError, getpass.GetPassWarning):
        raise CageError("无法安全读取 Key；请使用私有文件或标准输入管道。") from None
    if value.endswith("\r\n"):
        value = value[:-2]
    elif value.endswith("\n"):
        value = value[:-1]
    if not value or len(value) > 8192 or any(ord(c) <= 32 or ord(c) >= 127 for c in value):
        raise CageError("Key 必须是不含空白或控制字符的 ASCII 字符串，长度不超过 8192。")
    return value


# The code sent to Cage contains no interpolated credentials. Credentials are
# read exclusively from stdin by the guest installer. The same fixed helpers
# are used by the independently installed Linux launcher.
GUEST_COMMON = r'''
import hashlib, json, os, re, shutil, stat, sys, tempfile, uuid
from pathlib import Path
FORMAT = "claude-gateway-cage-v1"
ROOT = Path.home() / ".config" / "claude-gateway-cage"
LAUNCHER = Path.home() / ".local" / "bin" / "claude-gateway"
PRIVACY_PROFILES = {
    "off": {},
    "minimal": {"DISABLE_TELEMETRY": "1", "DISABLE_ERROR_REPORTING": "1", "CLAUDE_CODE_ATTRIBUTION_HEADER": "0"},
    "strict": {"DISABLE_TELEMETRY": "1", "DISABLE_ERROR_REPORTING": "1", "CLAUDE_CODE_ATTRIBUTION_HEADER": "0", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"},
}
AUTH_FIELDS = {"ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_MODEL"}
class GuestError(Exception):
    pass
def chain(path):
    for item in reversed((path, *path.parents)):
        try: info = item.lstat()
        except FileNotFoundError: continue
        if stat.S_ISLNK(info.st_mode): raise GuestError("linked path")
        if item != path and not stat.S_ISDIR(info.st_mode): raise GuestError("parent")
def directory(path, private=True, create=True):
    chain(path)
    if create: path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid(): raise GuestError("owner")
    if stat.S_IMODE(info.st_mode) & (0o077 if private else 0o022): raise GuestError("directory mode")
def read(path, missing=False, executable=False):
    chain(path)
    try:
        if not stat.S_ISREG(path.lstat().st_mode): raise GuestError("regular file required")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        if missing: return None
        raise GuestError("missing")
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != (0o700 if executable else 0o600):
            raise GuestError("private file")
        raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024: raise GuestError("size")
    return raw
def object_bytes(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True) + "\n").encode()
def write(path, data, mode=0o600, expected=None):
    chain(path)
    temporary = None
    try:
        fd, temporary = tempfile.mkstemp(prefix=".gateway-", dir=path.parent)
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(data); stream.flush(); os.fsync(stream.fileno())
        if read(path, missing=True, executable=mode == 0o700) != expected: raise GuestError("changed")
        os.replace(temporary, path); temporary = None
    finally:
        if temporary is not None: os.unlink(temporary)
def official_binary():
    binary = Path.home() / ".local" / "bin" / "claude"
    target = binary.resolve(strict=True)
    if (not target.is_file() or not os.access(binary, os.X_OK)
            or Path("/usr/local/lib/cage-claude-bin") in target.parents
            or target == Path("/usr/local/bin/cage-claude-account")):
        raise GuestError("official cli unavailable")
    return binary
def validate_settings(value):
    if not isinstance(value, dict) or set(value) != {"env"}: raise GuestError("settings")
    values = value["env"]
    if not isinstance(values, dict) or not AUTH_FIELDS.issubset(values):
        raise GuestError("settings fields")
    # The original three-key schema is the empty privacy profile. Only the
    # exact documented profile maps may add keys; arbitrary CLI env is denied.
    extra = {key: value for key, value in values.items() if key not in AUTH_FIELDS}
    if extra not in PRIVACY_PROFILES.values(): raise GuestError("privacy fields")
    for key, item in values.items():
        if not isinstance(item, str) or not item or any(ord(c) <= 32 or ord(c) >= 127 for c in item): raise GuestError("value")
    if not values["ANTHROPIC_BASE_URL"].startswith("https://") or len(values["ANTHROPIC_AUTH_TOKEN"]) > 8192:
        raise GuestError("endpoint")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:/@+\-]{0,255}", values["ANTHROPIC_MODEL"]): raise GuestError("model")
    return values
def privacy_environment(mode):
    if not isinstance(mode, str) or mode not in PRIVACY_PROFILES: raise GuestError("privacy mode")
    return PRIVACY_PROFILES[mode].copy()
def privacy_mode(settings):
    extra = {key: value for key, value in validate_settings(settings).items() if key not in AUTH_FIELDS}
    return next(mode for mode, value in PRIVACY_PROFILES.items() if value == extra)
def owner(binding=None):
    directory(ROOT, create=False)
    document = json.loads(read(ROOT / "owner.json"))
    if (document.get("format") != FORMAT or not re.fullmatch(r"[a-f0-9]{32}", document.get("binding_id", ""))
            or binding is not None and document["binding_id"] != binding): raise GuestError("binding")
def generation(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{32}", value): raise GuestError("generation")
    directory(ROOT / "generations", create=False)
    directory(ROOT / "generations" / value, create=False)
    path = ROOT / "generations" / value / "settings.json"
    settings = json.loads(read(path)); validate_settings(settings)
    return path, settings
def active(binding=None):
    owner(binding)
    document = json.loads(read(ROOT / "active.json"))
    if document.get("format") != FORMAT: raise GuestError("active")
    path, settings = generation(document.get("generation"))
    return document, path, settings
def clean_environment(values):
    env = os.environ.copy()
    for key in list(env):
        upper = key.upper()
        if (upper.startswith("ANTHROPIC_") or upper.startswith("CLAUDE_CODE_USE_")
                or upper.startswith("CLAUDE_CODE_OAUTH_") or upper.startswith("CAGE_CLAUDE_")
                or upper.startswith("CAGE_CLI_") or upper in ("CLAUDE_CONFIG_DIR", "CLAUDE_CODE_API_KEY_HELPER", "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST")):
            env.pop(key, None)
        elif (upper in ("NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONHTTPSVERIFY") and env[key].strip() == "0"
              or upper == "GIT_SSL_NO_VERIFY" and env[key].strip().lower() not in ("", "0", "false", "no", "off")):
            env.pop(key, None)
    env["PATH"] = os.pathsep.join(p for p in env.get("PATH", os.defpath).split(os.pathsep)
                                    if p and Path(p).resolve() != Path("/usr/local/lib/cage-claude-bin"))
    env.update(values)
    env["CLAUDE_CONFIG_DIR"] = str(ROOT / "claude")
    return env
def validate_arguments(arguments):
    protected = {"--settings", "--setting-sources", "--model", "--fallback-model", "--config",
                 "--config-dir", "--profile", "--provider", "--api-key", "--auth-token", "--base-url"}
    if any(item.split("=", 1)[0] in protected for item in arguments):
        raise GuestError("connection overrides are not supported")
    return arguments
'''

WRAPPER_SOURCE = "#!/usr/bin/python3\n" + GUEST_COMMON + r'''
def launch(arguments):
    validate_arguments(arguments)
    _manifest, path, settings = active()
    directory(ROOT / "claude")
    binary = official_binary()
    env = clean_environment(validate_settings(settings))
    os.execve(str(binary), [str(binary), "--setting-sources", "user", "--settings", str(path), *arguments], env)
if __name__ == "__main__":
    try: launch(sys.argv[1:])
    except Exception:
        print("claude-gateway: private installation unavailable; inspect or reinstall the binding.", file=sys.stderr)
        sys.exit(1)
'''

GUEST_SOURCE = (GUEST_COMMON + "\nWRAPPER_SOURCE = " + repr(WRAPPER_SOURCE)
                + "\nLEGACY_WRAPPER_SHA256 = " + repr(LEGACY_WRAPPER_SHA256)) + r'''
def prepare(binding):
    if sys.platform != "linux": raise GuestError("Linux guest required")
    official_binary()
    directory(ROOT)
    marker = ROOT / "owner.json"
    old = read(marker, missing=True)
    if old is None:
        if any(ROOT.iterdir()): raise GuestError("unknown existing directory")
        write(marker, object_bytes({"format": FORMAT, "binding_id": binding}))
    owner(binding)
    directory(ROOT / "generations")
    directory(ROOT / "claude")
    directory(LAUNCHER.parent, private=False)
def launcher_kind(raw, has_active):
    if raw is None: return "missing"
    if raw == WRAPPER_SOURCE.encode(): return "current"
    if has_active and hashlib.sha256(raw).hexdigest() == LEGACY_WRAPPER_SHA256: return "legacy"
    raise GuestError("launcher conflict")
def restore_launcher(old):
    if read(LAUNCHER, executable=True) != WRAPPER_SOURCE.encode(): raise GuestError("launcher changed")
    if old is None: LAUNCHER.unlink()
    else: write(LAUNCHER, old, mode=0o700, expected=WRAPPER_SOURCE.encode())
def install(payload):
    binding = payload.get("binding_id")
    if not isinstance(binding, str) or not re.fullmatch(r"[a-f0-9]{32}", binding): raise GuestError("binding")
    settings = {"env": {"ANTHROPIC_BASE_URL": payload.get("url"),
                        "ANTHROPIC_AUTH_TOKEN": payload.get("key"), "ANTHROPIC_MODEL": payload.get("model")}}
    validate_settings(settings)
    selected = payload.get("privacy")
    if selected is not None: privacy_environment(selected)
    prepare(binding)
    lock = ROOT / ".install.lock"
    lock.mkdir(mode=0o700)
    new_dir = None
    changed_launcher = False
    committed = False
    try:
        old_active = read(ROOT / "active.json", missing=True)
        old_launcher = read(LAUNCHER, missing=True, executable=True)
        old = None
        previous_settings = None
        if old_active is not None:
            old, _path, previous_settings = active(binding)
        kind = launcher_kind(old_launcher, old is not None)
        if selected is None and previous_settings is not None:
            selected = privacy_mode(previous_settings)
        settings["env"].update(privacy_environment(selected or "off"))
        validate_settings(settings)
        if previous_settings == settings and kind != "missing":
            if kind == "legacy":
                write(LAUNCHER, WRAPPER_SOURCE.encode(), mode=0o700, expected=old_launcher)
            committed = True
            return
        identifier = uuid.uuid4().hex
        new_dir = ROOT / "generations" / identifier
        new_dir.mkdir(mode=0o700)
        write(new_dir / "settings.json", object_bytes(settings))
        if kind != "current":
            write(LAUNCHER, WRAPPER_SOURCE.encode(), mode=0o700, expected=old_launcher)
            changed_launcher = True
        manifest = {"format": FORMAT, "generation": identifier}
        if old is not None: manifest["previous"] = old["generation"]
        # Single activation point: both the private generation and complete
        # launcher already exist. A crash before this leaves the old active
        # generation usable, or a launcher that refuses to run on first install.
        write(ROOT / "active.json", object_bytes(manifest), expected=old_active)
        committed = True
    finally:
        if not committed:
            if new_dir is not None: shutil.rmtree(new_dir)
            if changed_launcher: restore_launcher(old_launcher)
        lock.rmdir()
def rollback(payload):
    binding = payload.get("binding_id")
    prepare(binding)
    lock = ROOT / ".install.lock"
    lock.mkdir(mode=0o700)
    changed_launcher = False
    committed = False
    try:
        raw = read(ROOT / "active.json")
        current, _path, _settings = active(binding)
        old_launcher = read(LAUNCHER, executable=True)
        kind = launcher_kind(old_launcher, True)
        previous = current.get("previous")
        generation(previous)
        if kind == "legacy":
            write(LAUNCHER, WRAPPER_SOURCE.encode(), mode=0o700, expected=old_launcher)
            changed_launcher = True
        write(ROOT / "active.json", object_bytes({"format": FORMAT, "generation": previous,
              "previous": current["generation"]}), expected=raw)
        committed = True
    finally:
        if not committed and changed_launcher: restore_launcher(old_launcher)
        lock.rmdir()
def configuration_status(payload):
    binding = payload.get("binding_id")
    if not isinstance(binding, str) or not re.fullmatch(r"[a-f0-9]{32}", binding): raise GuestError("binding")
    chain(ROOT)
    if not ROOT.exists(): return {"installed": False}
    owner(binding)
    if read(ROOT / "active.json", missing=True) is None: return {"installed": False}
    _manifest, _path, settings = active(binding)
    kind = launcher_kind(read(LAUNCHER, executable=True), True)
    return {"installed": True, "privacy_mode": privacy_mode(settings),
            "launcher_upgrade_required": kind == "legacy"}
def main():
    try:
        raw = sys.stdin.buffer.read(16385)
        if len(raw) > 16384: raise GuestError("input too large")
        payload = json.loads(raw)
        if payload.get("operation") == "install":
            install(payload); print("CLAUDE_GATEWAY_CAGE_INSTALLED_V1", flush=True)
        elif payload.get("operation") == "rollback":
            rollback(payload); print("CLAUDE_GATEWAY_CAGE_ROLLED_BACK_V1", flush=True)
        elif payload.get("operation") == "status":
            print("CLAUDE_GATEWAY_CAGE_CONFIGURATION_V1 " + json.dumps(configuration_status(payload)), flush=True)
        else: raise GuestError("operation")
        return 0
    except Exception:
        print("Cage gateway configuration failed; private data was not printed.", file=sys.stderr)
        return 1
if __name__ == "__main__":
    sys.exit(main())
'''

GUEST_RUN_SOURCE = GUEST_COMMON + "\nEXPECTED_LAUNCHER = " + repr(hashlib.sha256(WRAPPER_SOURCE.encode()).hexdigest()) + r'''
try:
    active(sys.argv[1])
    if hashlib.sha256(read(LAUNCHER, executable=True)).hexdigest() != EXPECTED_LAUNCHER:
        raise GuestError("launcher conflict")
    os.execv(str(LAUNCHER), [str(LAUNCHER), *sys.argv[2:]])
except Exception:
    print("claude-gateway: binding not installed or private files changed; inspect the profile.", file=sys.stderr)
    sys.exit(1)
'''


def install(binding: dict, url: str, model: str, key: str, privacy: str | None = None) -> None:
    url = normalize_url(url)
    if not MODEL_RE.fullmatch(model):
        raise CageError("模型 ID 为空、过长或含不支持的字符。")
    if not key or len(key) > 8192 or any(ord(c) <= 32 or ord(c) >= 127 for c in key):
        raise CageError("网关 Key 无效。")
    if privacy is not None:
        try:
            env_for_mode(privacy)
        except ValueError:
            raise CageError("隐私模式必须是 minimal、strict 或 off。") from None
    probe(binding, ready=True)
    document = {"operation": "install", "binding_id": binding["binding_id"],
                "url": url, "model": model, "key": key}
    if privacy is not None:
        document["privacy"] = privacy
    payload = json.dumps(document).encode()
    output = _capture(binding, ["run", "python3", "-I", "-c", GUEST_SOURCE], payload=payload)
    if output.splitlines().count(INSTALL_MARKER.encode()) != 1:
        raise CageError("未收到唯一安装完成标记；结果不明确，请检查原 profile，未自动重试。")


def status(binding: dict) -> dict:
    summary = probe(binding)
    summary["privacy"] = {"configured_only": True, "network_isolation": False,
                          "configuration_read": False}
    if not summary["usable"]:
        return summary
    payload = json.dumps({"operation": "status", "binding_id": binding["binding_id"]}).encode()
    output = _capture(binding, ["run", "python3", "-I", "-c", GUEST_SOURCE], payload=payload)
    matches = [line[len(STATUS_MARKER):] for line in output.splitlines()
               if line.startswith(STATUS_MARKER.encode())]
    if len(matches) != 1:
        raise CageError("未收到唯一客机配置状态；未显示原始输出。")
    result = _json(matches[0])
    if type(result.get("installed")) is not bool:
        raise CageError("客机配置状态不受支持。")
    summary["installed"] = result["installed"]
    summary["privacy"]["configuration_read"] = True
    if result["installed"]:
        mode = result.get("privacy_mode")
        if mode not in MODES or type(result.get("launcher_upgrade_required")) is not bool:
            raise CageError("客机隐私配置状态不受支持。")
        summary["privacy"] = {**describe(mode), "configuration_read": True}
        summary["launcher_upgrade_required"] = result["launcher_upgrade_required"]
    return summary


def rollback(binding: dict) -> None:
    probe(binding, ready=True)
    payload = json.dumps({"operation": "rollback", "binding_id": binding["binding_id"]}).encode()
    output = _capture(binding, ["run", "python3", "-I", "-c", GUEST_SOURCE], payload=payload)
    if output.splitlines().count(ROLLBACK_MARKER.encode()) != 1:
        raise CageError("未收到唯一回滚完成标记；请检查原 profile。")


def run(binding: dict, arguments: list[str]) -> int:
    if arguments and arguments[0] == "--":
        arguments = arguments[1:]
    if not arguments:
        raise CageError("run 使用非交互通道，请传 -- -p '提示词' 或 -- --version；交互会话请在 Cage 终端运行 claude-gateway。")
    protected = {"--settings", "--setting-sources", "--model", "--fallback-model", "--config", "--config-dir",
                 "--profile", "--provider", "--api-key", "--auth-token", "--base-url"}
    if any(item.split("=", 1)[0] in protected for item in arguments):
        raise CageError("run 不接受接入或模型覆盖参数；请通过 install 修改本绑定的配置。")
    probe(binding, ready=True)
    try:
        result = subprocess.run([binding["cage_bin"], "run", "python3", "-I", "-c", GUEST_RUN_SOURCE,
                                 binding["binding_id"], *arguments], env=_env(binding), check=False)
        return result.returncode if result.returncode >= 0 else 128 - result.returncode
    except OSError:
        raise CageError("无法运行 Cage 客机命令。") from None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Red Magic 独立工作台接入：为已就绪的 Linux 客机配置独立网关启动器。")
    parser.add_argument("--state-dir", default=DEFAULT_STATE, help="本机私有绑定目录；注册表不保存 Key")
    sub = parser.add_subparsers(dest="command", required=True)
    command = sub.add_parser("bind", help="绑定已有私有 profile，不下载或安装工作台组件")
    command.add_argument("name")
    command.add_argument("--config", required=True)
    command.add_argument("--cage-bin", required=True)
    command = sub.add_parser("status", help="读取独立工作台就绪状态，不启动环境")
    command.add_argument("name")
    command = sub.add_parser("install", help="在已就绪 Linux 客机中安装独立网关配置")
    command.add_argument("name")
    command.add_argument("--url", required=True)
    command.add_argument("--model", required=True)
    command.add_argument("--privacy", choices=MODES, default=None,
                         help="仅配置此启动器；省略保留既有配置。strict 也关闭自动更新等后台活动")
    group = command.add_mutually_exclusive_group()
    group.add_argument("--key-file", help="0600 私有 Key 文件；- 表示私有标准输入")
    group.add_argument("--key-stdin", action="store_true", help="从私有标准输入管道读取 Key")
    command = sub.add_parser("rollback", help="恢复此客机安装器保留的上一代配置")
    command.add_argument("name")
    command = sub.add_parser("run", help="非交互调用，如 NAME -- -p '提示词'；交互请使用独立工作台终端")
    command.add_argument("name")
    command.add_argument("arguments", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    try:
        state = _absolute(args.state_dir)
        if args.command == "bind":
            binding = bind(state, args.name, args.config, args.cage_bin)
            print(json.dumps({"bound": args.name, "config": binding["config"]}, ensure_ascii=False))
            return 0
        binding = get_binding(state, args.name)
        if args.command == "status":
            print(json.dumps({"name": args.name, **status(binding)}, ensure_ascii=False))
        elif args.command == "install":
            # Reject unusable targets before requesting a credential.
            probe(binding, ready=True)
            install(binding, args.url, args.model, _key(args), privacy=args.privacy)
            print("已在 Red Magic 独立工作台内安装网关启动器；Key 仅保存在客机私有配置中。")
        elif args.command == "rollback":
            rollback(binding)
            print("已恢复上一代工作台网关配置；没有改变网关的账户绑定或限额。")
        elif args.command == "run":
            return run(binding, args.arguments)
        return 0
    except CageError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError):
        print("错误：本地状态或权限检查失败；未显示敏感数据。", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("操作已中断；请检查原状态后继续。", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())

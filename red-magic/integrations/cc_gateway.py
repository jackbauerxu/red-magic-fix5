#!/usr/bin/env python3
"""Private, per-user native Claude launcher inspired by motiful/cc-gateway.

The public launcher contains paths only. Each private profile keeps an immutable
configuration generation; the registry is the single activation point. Existing
Nginx/Magpie authentication, fixed account scopes, and usage accounting remain
authoritative. This module neither copies OAuth credentials nor runs an upstream
identity-rewriting proxy.
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import stat
import sys
import tempfile
import warnings

# The installed shell launcher executes this file by its absolute stable path.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from clients import configure_client
from integrations import cc_privacy
from provisioning.common import SetupError, json_object, lock, path, read_private, write_json


DEFAULT_STATE = "~/.config/claude-gateway-ccg"
DEFAULT_BIN = "~/.local/bin"
FORMAT = "claude-gateway-ccg-v1"
REGISTRY = "registry.json"
NAME = re.compile(r"[a-z][a-z0-9_-]{0,31}\Z")
IDENTIFIER = re.compile(r"[a-f0-9]{32}\Z")
MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+\-]{0,255}\Z")
PROTECTED_ARGUMENTS = frozenset({"--settings", "--setting-sources", "--model", "-m",
    "--fallback-model", "--config", "--config-dir", "--profile", "--provider",
    "--api-key", "--auth-token", "--base-url", "--ccg-profile"})


class CCGatewayError(SetupError):
    """Safe message: never include credentials, remote bodies, or child output."""


def _require_user():
    if os.name != "posix" or sys.platform not in ("linux", "darwin") or os.geteuid() == 0:
        raise CCGatewayError("ccg 原生客户端需由 Linux/macOS 普通用户运行，请勿 sudo。")


def _name(value):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise CCGatewayError("profile 名称须为小写字母开头的 1–32 位字母、数字、下划线或连字符。")
    return value


def _directory(value, *, create=False, private=True):
    item = path(value)
    if create:
        item.mkdir(parents=True, mode=0o700, exist_ok=True)
    try:
        info = item.stat()
    except OSError:
        raise CCGatewayError("所需目录不存在或无法读取。") from None
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & (0o077 if private else 0o022)):
        raise CCGatewayError("客户端目录的所有者或权限不正确；私有状态须为 0700，命令目录不能允许他人写入。")
    return item


def _binary(value):
    # Preserve an explicitly selected official launcher symlink so its normal
    # managed update can change versions. Never search PATH again at runtime.
    original = Path(os.path.abspath(os.path.expanduser(str(value))))
    if ".." in Path(str(value)).parts:
        raise CCGatewayError("Claude 可执行文件路径不能包含 ..。")
    try:
        target = original.resolve(strict=True)
        info = target.stat()
        if (not stat.S_ISREG(info.st_mode) or not os.access(target, os.X_OK)
                or info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022
                or Path("/usr/local/lib/cage-claude-bin") in target.parents
                or target == Path("/usr/local/bin/cage-claude-account")):
            raise ValueError()
    except (OSError, RuntimeError, ValueError):
        raise CCGatewayError("指定的 Claude CLI 不可用、权限不安全或属于 Cage 订阅切换器。") from None
    return str(original)


def _source(toolkit_directory=None):
    root = path(toolkit_directory or Path(__file__).resolve().parents[1])
    expected = ("integrations/cc_gateway.py", "integrations/cc_privacy.py",
                "clients/configure_client.py", "provisioning/common.py")
    for relative in expected:
        item = path(root / relative)
        try:
            info = item.stat()
        except OSError:
            raise CCGatewayError("持久安装目录缺少完整 ccg 源码，请保留完整源码包。") from None
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022:
            raise CCGatewayError("ccg 源码文件的所有者或写权限不正确。")
    return str(root / "integrations/cc_gateway.py")


def _wrapper(root, installation_id, source, python):
    return ("#!/bin/sh\n# Claude Gateway Kit private ccg launcher " + installation_id + "\n"
            "exec " + shlex.quote(python) + " -E -s " + shlex.quote(source)
            + " --state-dir " + shlex.quote(str(root)) + ' launch "$@"\n').encode("utf-8")


def _wrapper_data(root, registry, value=None):
    value = registry.get("launcher") if value is None else value
    if not isinstance(value, dict) or set(value) != {"path", "source", "python", "sha256"}:
        raise CCGatewayError("ccg 启动器登记不完整。")
    for key in ("path", "source", "python"):
        if not isinstance(value[key], str) or not Path(value[key]).is_absolute():
            raise CCGatewayError("ccg 启动器登记路径无效。")
    result = _wrapper(root, registry["installation_id"], value["source"], value["python"])
    if hashlib.sha256(result).hexdigest() != value["sha256"]:
        raise CCGatewayError("ccg 启动器登记已损坏。")
    return result


def _check_wrapper(root, registry, *, missing=False):
    records = [value for value in (registry.get("launcher"), registry.get("pending_launcher")) if value is not None]
    if not records or len({value["path"] for value in records}) != 1:
        raise CCGatewayError("ccg 启动器登记不完整或目录冲突。")
    expected = [_wrapper_data(root, registry, value) for value in records]
    target = path(records[0]["path"])
    raw = read_private(target, missing=missing)
    if raw is None:
        return None
    if raw not in expected or stat.S_IMODE(target.stat().st_mode) != 0o700:
        raise CCGatewayError("ccg 命令已被修改或不属于本安装，未覆盖。")
    return raw


def _write_wrapper(target, raw, *, expected):
    target = path(target)
    _directory(target.parent, create=True, private=False)
    fd, temporary = tempfile.mkstemp(prefix=".ccg-", dir=target.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), 0o700)
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        if read_private(target, missing=True) != expected:
            raise CCGatewayError("ccg 命令在安装期间改变，已停止覆盖。")
        os.replace(temporary, target)
        descriptor = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _registry(root, *, initialize=False):
    _directory(root, create=initialize)
    marker = root / "owner.json"
    raw_owner = read_private(marker, missing=initialize)
    if raw_owner is None:
        if any(item.name != ".installer.lock" for item in root.iterdir()):
            raise CCGatewayError("ccg 状态目录已有其他数据，未接管。")
        owner = {"format": FORMAT, "installation_id": secrets.token_hex(16)}
        write_json(marker, owner)
    else:
        owner = json_object(raw_owner)
    if (set(owner) != {"format", "installation_id"} or owner["format"] != FORMAT
            or not isinstance(owner["installation_id"], str) or not IDENTIFIER.fullmatch(owner["installation_id"])):
        raise CCGatewayError("ccg 目录归属标识损坏。")
    raw = read_private(root / REGISTRY, missing=initialize)
    if raw is None:
        value = {"format": FORMAT, "installation_id": owner["installation_id"],
                 "default": None, "launcher": None, "pending_launcher": None, "profiles": {}}
        write_json(root / REGISTRY, value)
        return value
    value = json_object(raw)
    if (set(value) != {"format", "installation_id", "default", "launcher", "pending_launcher", "profiles"}
            or value["format"] != FORMAT or value["installation_id"] != owner["installation_id"]
            or not isinstance(value["profiles"], dict) or len(value["profiles"]) > 100):
        raise CCGatewayError("ccg 注册表损坏或不属于此目录。")
    for name, entry in value["profiles"].items():
        _name(name)
        if (not isinstance(entry, dict) or set(entry) != {"binding_id", "url", "active", "previous", "enabled"}
                or not isinstance(entry["binding_id"], str) or not IDENTIFIER.fullmatch(entry["binding_id"])
                or type(entry["enabled"]) is not bool):
            raise CCGatewayError("ccg profile 登记无效。")
        if configure_client.normalize_url(entry["url"]) != entry["url"]:
            raise CCGatewayError("ccg profile 入口格式不正确。")
        for field in ("active", "previous"):
            if entry[field] is not None and (not isinstance(entry[field], str) or not IDENTIFIER.fullmatch(entry[field])):
                raise CCGatewayError("ccg 配置代标识无效。")
    default = value["default"]
    if default is not None and (default not in value["profiles"] or not value["profiles"][default]["enabled"]
                                or value["profiles"][default]["active"] is None):
        raise CCGatewayError("ccg 默认 profile 登记无效。")
    if value["launcher"] is not None:
        _wrapper_data(root, value)
    if value["pending_launcher"] is not None:
        _wrapper_data(root, value, value["pending_launcher"])
        if value["launcher"] is not None and value["launcher"]["path"] != value["pending_launcher"]["path"]:
            raise CCGatewayError("待完成的 ccg 启动器属于另一目录。")
    return value


def _profile_root(root, registry, name, entry, *, create=False):
    directory = _directory(root / "profiles" / name, create=create)
    expected = {"format": FORMAT, "installation_id": registry["installation_id"],
                "name": name, "binding_id": entry["binding_id"], "url": entry["url"]}
    owner = read_private(directory / "owner.json", missing=create)
    if owner is None:
        if any(directory.iterdir()):
            raise CCGatewayError("profile 目录已有未登记内容，未接管。")
        write_json(directory / "owner.json", expected)
    elif json_object(owner) != expected:
        raise CCGatewayError("profile 目录属于另一身份或入口，未改绑。")
    return directory


def _settings(profile):
    values = {"ANTHROPIC_BASE_URL": profile["url"], "ANTHROPIC_AUTH_TOKEN": profile["key"],
              "ANTHROPIC_MODEL": profile["model"], **cc_privacy.env_for_mode(profile["privacy"])}
    if profile["managed_cli"]:
        values["DISABLE_AUTOUPDATER"] = "1"
    return {"env": values}


def _generation(root, registry, name, generation=None, *, enabled=True):
    _name(name)
    entry = registry["profiles"].get(name)
    if entry is None or enabled and not entry["enabled"]:
        raise CCGatewayError("该 ccg profile 不存在或已停用。")
    directory = _profile_root(root, registry, name, entry)
    generation = generation or entry["active"]
    if not isinstance(generation, str) or not IDENTIFIER.fullmatch(generation):
        raise CCGatewayError("该 profile 尚无完整可运行配置。")
    folder = _directory(directory / "generations" / generation)
    value = json_object(read_private(folder / "profile.json"))
    fields = {"schema", "binding_id", "name", "url", "key", "model", "binary", "privacy", "managed_cli"}
    if (set(value) != fields or type(value["schema"]) is not int or value["schema"] != 1
            or value["binding_id"] != entry["binding_id"] or value["name"] != name
            or value["url"] != entry["url"] or type(value["managed_cli"]) is not bool):
        raise CCGatewayError("profile 配置与已登记身份不一致。")
    configure_client.validate_key(value["key"])
    if not isinstance(value["model"], str) or not MODEL.fullmatch(value["model"]):
        raise CCGatewayError("profile 模型标识无效。")
    cc_privacy.env_for_mode(value["privacy"])
    if not isinstance(value["binary"], str) or not Path(value["binary"]).is_absolute():
        raise CCGatewayError("profile 的 Claude CLI 路径无效。")
    settings = json_object(read_private(folder / "settings.json"))
    if settings != _settings(value):
        raise CCGatewayError("profile 接入设置已被修改，未运行。")
    return value, folder / "settings.json", directory / "claude"


def _selected(registry, name=None):
    name = name or registry["default"]
    if name is None:
        raise CCGatewayError("尚未选择默认 profile；使用 ccg use NAME 或 --ccg-profile NAME。")
    return _name(name)


def _probe(url, key, model):
    models = configure_client.probe_models(url, key)
    if model not in models:
        raise CCGatewayError("此 Key 的真实授权模型列表不包含所选模型，配置未启用。")
    return len(models)


def _public(root, registry, name, profile, *, status_value):
    launcher = registry["launcher"]["path"]
    return {"status": status_value, "name": name, "endpoint": profile["url"], "model": profile["model"],
            "privacy": profile["privacy"], "privacy_configuration": cc_privacy.describe(profile["privacy"]),
            "managed_cli": profile["managed_cli"], "claude_binary": profile["binary"],
            "config_dir": str(root / "profiles" / name / "claude"),
            "state_dir": str(root), "launcher": launcher,
            "launch_command": [launcher, "--ccg-profile", name],
            "default_profile": registry["default"], "is_default": registry["default"] == name,
            "inference_tested": False, "identity_rewriting": False,
            "network_isolation_enforced": False}


def install(state_dir, name, url, key, model, claude_binary, *, bin_dir=None, privacy="minimal",
            toolkit_directory=None, make_default=False, managed_cli=False, replace_binary=False,
            expected_generation=None):
    """Verify a credential/model pair, then publish one private configuration.

    A repeated installation can rotate this profile's credential, model, or
    privacy mode after live authentication. It cannot change the bound URL or
    another profile's identity. A different explicitly selected CLI path needs
    replace_binary=True; changes behind the same official symlink are normal.
    """
    _require_user()
    name = _name(name)
    root = path(state_dir)
    url, key = configure_client.normalize_url(url), configure_client.validate_key(key)
    if not isinstance(model, str) or not MODEL.fullmatch(model):
        raise CCGatewayError("模型标识无效，请从实际授权模型列表选择。")
    cc_privacy.env_for_mode(privacy)
    if type(managed_cli) is not bool:
        raise CCGatewayError("managed_cli 必须为布尔值。")
    if expected_generation is not None and (not isinstance(expected_generation, str)
            or not IDENTIFIER.fullmatch(expected_generation)):
        raise CCGatewayError("预期的配置代标识无效。")
    binary = _binary(claude_binary)
    source, python = _source(toolkit_directory), str(Path(sys.executable).resolve(strict=True))
    target = path(Path(bin_dir or Path(DEFAULT_BIN).expanduser()) / "ccg")
    if Path(binary).resolve() == target.resolve() or Path(binary).resolve() == Path(source):
        raise CCGatewayError("Claude CLI 不能指向 ccg 启动器自身。")
    with lock(root):
        registry = _registry(root, initialize=True)
        old_launcher = None
        registered_launcher = registry["launcher"] or registry["pending_launcher"]
        if registered_launcher is not None:
            if registered_launcher["path"] != str(target):
                raise CCGatewayError("此安装已经绑定另一个命令目录，未移动或覆盖。")
            old_launcher = _check_wrapper(root, registry, missing=True)
        elif target.exists() or target.is_symlink():
            raise CCGatewayError("目标 ccg 命令已存在且不属于此安装，未覆盖。")
        old = registry["profiles"].get(name)
        if expected_generation is not None and (old is None or old.get("active") != expected_generation
                or old.get("enabled") is not True):
            raise CCGatewayError("配置在更新准备期间发生变化；保留当前配置，请重新检查后再更新。")
        if old and old["url"] != url:
            raise CCGatewayError("同名 profile 已绑定另一入口；请使用不同名称，未改绑。")
        previous_profile = None
        if old and old["active"] is not None:
            previous_profile, _, _ = _generation(root, registry, name, enabled=False)
            if previous_profile["binary"] != binary and not replace_binary:
                raise CCGatewayError("Claude CLI 路径与原 profile 不同；确认切换时显式使用 --replace-binary。")
        _check_policy(root / "profiles" / name / "claude", _settings({"url": url, "key": key,
            "model": model, "privacy": privacy, "managed_cli": managed_cli})["env"])
        # Check existing ownership/endpoint before transmitting a credential.
        # A mistaken attempt to rebind Alice must never send Alice's Key to a
        # different host and only discover the conflict afterwards.
        _probe(url, key, model)
        if old is None:
            if len(registry["profiles"]) >= 100:
                raise CCGatewayError("ccg profile 已达到保留记录上限。")
            old = {"binding_id": secrets.token_hex(16), "url": url,
                   "active": None, "previous": None, "enabled": False}
            registry["profiles"][name] = old
            # Record ownership before creating profile material. An interrupted
            # first install remains pending and can only resume this binding.
            write_json(root / REGISTRY, registry)
        _directory(root / "profiles", create=True)
        directory = _profile_root(root, registry, name, old, create=True)
        _directory(directory / "claude", create=True)
        desired = {"schema": 1, "binding_id": old["binding_id"], "name": name, "url": url,
                   "key": key, "model": model, "binary": binary, "privacy": privacy,
                   "managed_cli": managed_cli}
        raw_wrapper = _wrapper(root, registry["installation_id"], source, python)
        launcher_record = {"path": str(target), "source": source, "python": python,
                           "sha256": hashlib.sha256(raw_wrapper).hexdigest()}
        unchanged = (previous_profile == desired and old["enabled"] and old_launcher == raw_wrapper
                     and registry["launcher"] == launcher_record and registry["pending_launcher"] is None)
        if unchanged:
            if make_default and registry["default"] != name:
                registry["default"] = name
                write_json(root / REGISTRY, registry)
            return _public(root, registry, name, desired, status_value="verified")
        generation = secrets.token_hex(16)
        _directory(directory / "generations", create=True)
        folder = _directory(directory / "generations" / generation, create=True)
        write_json(folder / "profile.json", desired)
        write_json(folder / "settings.json", _settings(desired))
        registry["pending_launcher"] = launcher_record
        write_json(root / REGISTRY, registry)
        if old_launcher != raw_wrapper:
            _write_wrapper(target, raw_wrapper, expected=old_launcher)
        # Keep the old generation on disk. A failure before this atomic registry
        # write leaves it active. The launcher itself never embeds credentials.
        registry["launcher"] = launcher_record
        registry["pending_launcher"] = None
        old["previous"], old["active"], old["enabled"] = old["active"], generation, True
        if make_default or registry["default"] is None and expected_generation is None:
            registry["default"] = name
        write_json(root / REGISTRY, registry)
        return _public(root, registry, name, desired, status_value="installed")


def status(state_dir, name=None, *, probe=True):
    _require_user()
    root = path(state_dir)
    registry = _registry(root)
    name = _selected(registry, name)
    _check_wrapper(root, registry)
    profile, _, config_dir = _generation(root, registry, name)
    _directory(config_dir)
    _binary(profile["binary"])
    _check_policy(config_dir, _settings(profile)["env"])
    count = _probe(profile["url"], profile["key"], profile["model"]) if probe else None
    result = _public(root, registry, name, profile, status_value="ready" if probe else "configured")
    result.update(gateway_authenticated=bool(probe), model_available=True if probe else None,
                  available_model_count=count)
    return result


def profiles(state_dir):
    _require_user()
    root = path(state_dir)
    registry = _registry(root)
    return {"default_profile": registry["default"], "profiles": [
        {"name": name, "endpoint": value["url"], "enabled": value["enabled"],
         "configured": value["active"] is not None}
        for name, value in sorted(registry["profiles"].items())]}


def use(state_dir, name):
    _require_user()
    root = path(state_dir)
    with lock(root):
        registry = _registry(root)
        _check_wrapper(root, registry)
        profile, _, config_dir = _generation(root, registry, _name(name))
        _directory(config_dir)
        _binary(profile["binary"])
        _check_policy(config_dir, _settings(profile)["env"])
        _probe(profile["url"], profile["key"], profile["model"])
        registry["default"] = name
        write_json(root / REGISTRY, registry)
        return {"status": "selected", "default_profile": name}


def update_key(state_dir, name, key):
    _require_user()
    root = path(state_dir)
    registry = _registry(root)
    profile, _, _ = _generation(root, registry, _name(name))
    return install(root, name, profile["url"], key, profile["model"], profile["binary"],
                   bin_dir=Path(registry["launcher"]["path"]).parent, privacy=profile["privacy"],
                   toolkit_directory=Path(registry["launcher"]["source"]).parents[1],
                   managed_cli=profile["managed_cli"])


def rollback(state_dir, name=None):
    _require_user()
    root = path(state_dir)
    with lock(root):
        registry = _registry(root)
        _check_wrapper(root, registry)
        name = _selected(registry, name)
        entry = registry["profiles"].get(name)
        if entry is None or not entry["previous"]:
            raise CCGatewayError("此 profile 没有可恢复的上一代配置。")
        profile, _, config_dir = _generation(root, registry, name, entry["previous"])
        _directory(config_dir)
        _binary(profile["binary"])
        _check_policy(config_dir, _settings(profile)["env"])
        _probe(profile["url"], profile["key"], profile["model"])
        entry["active"], entry["previous"] = entry["previous"], entry["active"]
        write_json(root / REGISTRY, registry)
        return _public(root, registry, name, profile, status_value="rolled_back")


def uninstall(state_dir, name=None):
    """Disable one local profile; preserve its private configuration and sessions.

    Server credentials are not revoked here. Retained files contain secrets and
    should stay private. The wrapper is removed only when no active profile is
    left and only if its complete bytes still match this installation.
    """
    _require_user()
    root = path(state_dir)
    with lock(root):
        registry = _registry(root)
        name = _selected(registry, name)
        entry = registry["profiles"].get(name)
        if entry is None:
            raise CCGatewayError("未找到要卸载的 ccg profile。")
        raw_wrapper = _check_wrapper(root, registry, missing=True)
        if entry["active"] is not None:
            _generation(root, registry, name, enabled=False)
        entry["enabled"] = False
        if registry["default"] == name:
            registry["default"] = None
        write_json(root / REGISTRY, registry)
        removed = not any(value["enabled"] for value in registry["profiles"].values())
        if removed and raw_wrapper is not None:
            target = path((registry["launcher"] or registry["pending_launcher"])["path"])
            if read_private(target) != raw_wrapper:
                raise CCGatewayError("ccg 命令在卸载期间改变，已保留文件。")
            target.unlink()
        return {"status": "uninstalled", "name": name, "launcher_removed": removed,
                "data_retained": str(root / "profiles" / name), "server_key_revoked": False,
                "notice": "本机 profile 已停用；私有历史配置与会话保留，服务端 Key 需由管理员单独撤销。"}


def validate_arguments(arguments):
    if not isinstance(arguments, (tuple, list)) or len(arguments) > 1024:
        raise CCGatewayError("Claude 参数数量不受支持。")
    if any(not isinstance(item, str) or "\0" in item for item in arguments):
        raise CCGatewayError("Claude 参数含不支持的值。")
    if any(item.split("=", 1)[0] in PROTECTED_ARGUMENTS
           or item.startswith("-m") and not item.startswith("--") for item in arguments):
        raise CCGatewayError("ccg 不接受连接、凭证、配置源或默认模型覆盖参数；请通过安装命令更新此 profile。")
    return list(arguments)


def clean_environment(profile, config_dir, *, base=None):
    env = cc_privacy.sanitize_tls_environment(dict(os.environ if base is None else base))
    for key in list(env):
        upper = key.upper()
        if (upper.startswith("ANTHROPIC_") or upper.startswith("CLAUDE_CODE_USE_")
                or upper.startswith("CLAUDE_CODE_OAUTH_") or upper.startswith("CAGE_CLAUDE_")
                or upper.startswith("CAGE_CLI_") or upper in {"CLAUDE_CONFIG_DIR", "CLAUDE_CODE_API_KEY_HELPER",
                    "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST", "NODE_TLS_REJECT_UNAUTHORIZED", "NODE_OPTIONS",
                    "BUN_OPTIONS", "PYTHONHTTPSVERIFY"}):
            env.pop(key, None)
    env["PATH"] = os.pathsep.join(piece for piece in env.get("PATH", os.defpath).split(os.pathsep)
                                   if piece and Path(piece).resolve() != Path("/usr/local/lib/cage-claude-bin"))
    env.update(_settings(profile)["env"])
    env["CLAUDE_CONFIG_DIR"] = str(config_dir)
    env["NODE_TLS_REJECT_UNAUTHORIZED"] = "1"
    return env


def _check_policy(config_dir, desired):
    """Respect organization settings; stop on known connection conflicts.

    These are local policy files only. Server-delivered organization policy
    still applies in Claude; it is never edited or bypassed by this launcher.
    """
    candidates = [config_dir / "settings.json"]
    if sys.platform == "darwin":
        candidates.append(Path("/Library/Application Support/ClaudeCode/managed-settings.json"))
    else:
        candidates.append(Path("/etc/claude-code/managed-settings.json"))
    for candidate in candidates:
        candidate = path(candidate)
        if not candidate.exists():
            continue
        info = candidate.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022 or info.st_size > 1024 * 1024:
            raise CCGatewayError("本地或组织设置文件权限、类型或大小异常，未改写该设置。")
        value = configure_client.decode_object(configure_client.read_bytes(candidate), "本地或组织设置")
        if any(field in value for field in ("apiKeyHelper", "forceLoginMethod", "forceLoginOrgUUID")):
            raise CCGatewayError("本地或组织设置规定了不同认证方式；请由相应管理员核对，安装器未绕过策略。")
        existing_env = value.get("env", {})
        if not isinstance(existing_env, dict):
            raise CCGatewayError("本地或组织设置的环境字段无效。")
        for key, item in existing_env.items():
            upper = key.upper()
            connection = (upper.startswith("ANTHROPIC_") or upper.startswith("CLAUDE_CODE_USE_")
                          or upper.startswith("CLAUDE_CODE_OAUTH_") or upper in {"CLAUDE_CONFIG_DIR", "CLAUDE_CODE_API_KEY_HELPER",
                              "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST"})
            if connection and (key not in desired or desired[key] != item):
                raise CCGatewayError("本地或组织设置与此网关连接冲突；请核对原策略，未自动覆盖。")
            if upper == "NODE_TLS_REJECT_UNAUTHORIZED" and str(item) != "1":
                raise CCGatewayError("本地或组织设置关闭了 TLS 校验；ccg 不会沿用该连接方式。")
            if (upper == "PYTHONHTTPSVERIFY" and str(item) == "0"
                    or upper == "GIT_SSL_NO_VERIFY" and str(item).strip().lower() not in ("", "0", "false", "no", "off")):
                raise CCGatewayError("本地或组织设置关闭了 TLS 校验；ccg 不会沿用该连接方式。")
            if upper in {"NODE_OPTIONS", "BUN_OPTIONS"} and item:
                raise CCGatewayError("本地或组织设置注入了额外运行时参数；请核对策略，未自动覆盖。")


def run(state_dir, name=None, arguments=()):
    _require_user()
    arguments = validate_arguments(arguments)
    root = path(state_dir)
    registry = _registry(root)
    _check_wrapper(root, registry)
    name = _selected(registry, name)
    profile, settings_path, config_dir = _generation(root, registry, name)
    _directory(config_dir)
    binary = _binary(profile["binary"])
    values = _settings(profile)["env"]
    _check_policy(config_dir, values)
    if arguments != ["--version"]:
        _probe(profile["url"], profile["key"], profile["model"])
    env = clean_environment(profile, config_dir)
    os.execve(binary, [binary, "--setting-sources", "user", "--settings", str(settings_path), *arguments], env)
    return 0


def _read_key(file=None):
    if file:
        try:
            value = read_private(file, maximum=8194).decode("ascii")
        except UnicodeError:
            raise CCGatewayError("Key 文件须为 ASCII 文本。") from None
        if value.endswith("\r\n"):
            value = value[:-2]
        elif value.endswith("\n"):
            value = value[:-1]
    else:
        if not sys.stdin.isatty():
            raise CCGatewayError("请通过私有 --key-file 或交互终端隐藏输入网关 Key。")
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            try:
                value = getpass.getpass("网关 Key（隐藏输入）：")
            except (EOFError, getpass.GetPassWarning):
                raise CCGatewayError("无法安全读取 Key，未降级为明文回显。") from None
    return configure_client.validate_key(value)


def _launch(state_dir, arguments):
    name = None
    if arguments[:1] == ["--ccg-profile"]:
        if len(arguments) < 2:
            raise CCGatewayError("--ccg-profile 后需要已安装的名称。")
        name, arguments = _name(arguments[1]), arguments[2:]
    if arguments[:1] in (["help"], ["--help"], ["-h"]):
        print("Red Magic 本机启动器\nccg [--ccg-profile NAME] [开发引擎参数]\nccg status | profiles | use NAME | rollback | uninstall\n"
              "启动器使用独立私有配置；常规 --print / --resume 参数交给开发引擎。\n"
              "卸载保留私有历史和会话，服务端 Key 不在本机撤销。")
        return 0
    if arguments == ["status"]:
        result = status(state_dir, name)
    elif arguments == ["profiles"]:
        result = profiles(state_dir)
    elif len(arguments) == 2 and arguments[0] == "use":
        result = use(state_dir, arguments[1])
    elif arguments == ["rollback"]:
        result = rollback(state_dir, name)
    elif arguments == ["uninstall"]:
        result = uninstall(state_dir, name)
    else:
        if arguments[:1] == ["run"]:
            arguments = arguments[1:]
        if arguments[:1] == ["--"]:
            arguments = arguments[1:]
        return run(state_dir, name, arguments)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def parser():
    p = argparse.ArgumentParser(description="Red Magic 本机独立启动器与隐私设置；账户和额度仍由原网关管理。")
    p.add_argument("--state-dir", default=DEFAULT_STATE)
    sub = p.add_subparsers(dest="command", required=True)
    install_cmd = sub.add_parser("install", help="安装或验证已授权的本机 profile")
    install_cmd.add_argument("name")
    install_cmd.add_argument("--connection", type=Path)
    install_cmd.add_argument("--url")
    install_cmd.add_argument("--model")
    install_cmd.add_argument("--key-file", type=Path)
    install_cmd.add_argument("--claude-bin", required=True)
    install_cmd.add_argument("--bin-dir", default=DEFAULT_BIN)
    install_cmd.add_argument("--privacy", choices=("minimal", "strict", "off"), default="minimal")
    install_cmd.add_argument("--toolkit-directory", type=Path)
    install_cmd.add_argument("--make-default", action="store_true")
    install_cmd.add_argument("--replace-binary", action="store_true")
    install_cmd.add_argument("--managed-cli", action="store_true", help="固定私有 CLI，启动时关闭其自动更新")
    for command in ("status", "rollback", "uninstall"):
        c = sub.add_parser(command)
        c.add_argument("name", nargs="?")
        if command == "status":
            c.add_argument("--offline", action="store_true", help="只查本机配置，不宣称网关可用")
    sub.add_parser("profiles")
    c = sub.add_parser("use")
    c.add_argument("name")
    c = sub.add_parser("update-key")
    c.add_argument("name")
    c.add_argument("--key-file", type=Path)
    c = sub.add_parser("run")
    c.add_argument("name")
    c.add_argument("arguments", nargs=argparse.REMAINDER)
    c = sub.add_parser("launch", help=argparse.SUPPRESS)
    c.add_argument("arguments", nargs=argparse.REMAINDER)
    return p


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        # The generated wrapper's known prefix lets all subsequent Claude flags
        # bypass argparse without treating secrets or prompts as our options.
        if len(argv) >= 3 and argv[0] == "--state-dir" and argv[2] == "launch":
            return _launch(argv[1], argv[3:])
        args = parser().parse_args(argv)
        if args.command == "install":
            if args.connection:
                value = json_object(read_private(args.connection, maximum=32768))
                if (set(value) != {"schema", "kind", "name", "url", "model", "key"}
                        or type(value["schema"]) is not int or value["schema"] != 1
                        or value["kind"] != "claude-gateway-connection" or value["name"] != args.name):
                    raise CCGatewayError("连接文件与此 profile 名称或格式不匹配。")
                if args.url is not None and args.url != value["url"] or args.model is not None and args.model != value["model"]:
                    raise CCGatewayError("命令参数与连接文件不一致。")
                if args.key_file:
                    raise CCGatewayError("连接文件已包含 Key，请勿同时指定 --key-file。")
                url, model, key = value["url"], value["model"], value["key"]
            else:
                if not args.url or not args.model:
                    raise CCGatewayError("请指定连接文件，或同时提供 --url 和 --model。")
                url, model, key = args.url, args.model, _read_key(args.key_file)
            result = install(args.state_dir, args.name, url, key, model, args.claude_bin,
                bin_dir=args.bin_dir, privacy=args.privacy, toolkit_directory=args.toolkit_directory,
                make_default=args.make_default, managed_cli=args.managed_cli, replace_binary=args.replace_binary)
        elif args.command == "status":
            result = status(args.state_dir, args.name, probe=not args.offline)
        elif args.command == "profiles":
            result = profiles(args.state_dir)
        elif args.command == "use":
            result = use(args.state_dir, args.name)
        elif args.command == "rollback":
            result = rollback(args.state_dir, args.name)
        elif args.command == "uninstall":
            result = uninstall(args.state_dir, args.name)
        elif args.command == "update-key":
            result = update_key(args.state_dir, args.name, _read_key(args.key_file))
        elif args.command == "run":
            arguments = args.arguments[1:] if args.arguments[:1] == ["--"] else args.arguments
            return run(args.state_dir, args.name, arguments)
        else:
            return _launch(args.state_dir, args.arguments)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except (CCGatewayError, SetupError, configure_client.ClientError, ValueError) as error:
        # ValueErrors from the privacy mode helper contain fixed messages only.
        message = str(error) if isinstance(error, (SetupError, configure_client.ClientError)) else "隐私模式或输入格式不受支持。"
        print("Red Magic：" + message, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Red Magic：操作已中断，原状态与私有会话保留。", file=sys.stderr)
        return 130
    except Exception as error:
        print("Red Magic：本地检查失败（" + type(error).__name__ + "）；未显示可能含凭证的底层输出。", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

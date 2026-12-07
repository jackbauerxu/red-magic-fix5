"""Owned, credential-free shortcut to the persistent Chinese console.

The receipt permits replacement only of this installation's exact wrapper.
The pending record makes an interruption between file and receipt writes
recoverable without adopting an unrelated command. No shell profile is edited.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import platform
import re
import secrets
import shlex
import shutil
import stat
import sys
import tempfile

from provisioning.common import SetupError, json_object, lock, path, read_private, write_json


FORMAT = "claude-gateway-console-entry-v1"
BRAND_FORMAT = "red-magic-console-alias-v1"
RECEIPT = "shortcut.json"
RELEASE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+-([a-f0-9]{16})\Z")
IDENTIFIER = re.compile(r"[a-f0-9]{32}\Z")
REQUIRED = {"easy.py", "oneclick.py", "updates.py", "gateway.py", "install.sh", "bootstrap.sh",
            "provisioning/common.py", "provisioning/easy_entry.py"}


class EntryError(SetupError):
    """Only fixed public error codes, never remote bodies or user credentials."""


def _text(value):
    if (not isinstance(value, str) or not value or len(value) > 4096
            or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise EntryError("invalid_shortcut_path")
    return value


def _scope(role):
    if role not in {"server", "client", "native-client"}:
        raise EntryError("unsupported_installation_role")
    if role == "server":
        if platform.system() != "Linux" or os.geteuid() != 0:
            raise EntryError("server_requires_linux_root")
        return "server"
    if platform.system() not in {"Linux", "Darwin"} or os.geteuid() == 0:
        raise EntryError("client_requires_ordinary_user")
    return "user"


def _directory(value, *, create=False):
    folder = path(_text(str(value)))
    if create:
        folder.mkdir(parents=True, mode=0o700, exist_ok=True)
    info = folder.stat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o022):
        raise EntryError("unsafe_shortcut_directory")
    return folder


def _toolkit(value):
    # A content-addressed releases directory is the installer's durable copy,
    # not the self-extractor's disposable source directory.
    from oneclick import source_manifest
    folder = _directory(value)
    match = RELEASE.fullmatch(folder.name)
    if folder.parent.name != "releases" or match is None:
        raise EntryError("persistent_release_required")
    digest, files = source_manifest(folder)
    if digest != match.group(1) or not REQUIRED.issubset(files):
        raise EntryError("incomplete_or_changed_release")
    for name in [*files, "SHA256SUMS"]:
        item = path(folder / name)
        info = item.stat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o022 or info.st_nlink != 1):
            raise EntryError("unsafe_release_file")
        for parent in item.parents:
            if parent == folder:
                break
            _directory(parent)
    return folder, digest


def _python():
    executable = Path(sys.executable).resolve(strict=True)
    info = executable.stat()
    if (not stat.S_ISREG(info.st_mode) or not os.access(executable, os.X_OK)
            or info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022):
        raise EntryError("unsafe_python_executable")
    return _text(str(executable))


def _wrapper(identity, value):
    return ("#!/bin/sh\n# Claude Gateway Kit Chinese console " + identity + "\n"
            "exec " + shlex.quote(value["python"]) + " -E -s "
            + shlex.quote(str(Path(value["toolkit_directory"]) / "easy.py")) + ' "$@"\n').encode("utf-8")


def _validate_record(value, *, identity):
    if not isinstance(value, dict) or set(value) != {"toolkit_directory", "python", "manifest_id", "sha256"}:
        raise EntryError("invalid_shortcut_receipt")
    for key in ("toolkit_directory", "python"):
        item = Path(_text(value[key]))
        if not item.is_absolute() or ".." in item.parts:
            raise EntryError("invalid_shortcut_receipt")
    if not isinstance(value["manifest_id"], str) or not re.fullmatch(r"[a-f0-9]{16}", value["manifest_id"]):
        raise EntryError("invalid_shortcut_receipt")
    if hashlib.sha256(_wrapper(identity, value)).hexdigest() != value["sha256"]:
        raise EntryError("invalid_shortcut_receipt")
    return value


def _receipt(directory, target, scope):
    raw = read_private(directory / RECEIPT, missing=True)
    if raw is None:
        if any(p.name != ".installer.lock" for p in directory.iterdir()):
            raise EntryError("unowned_shortcut_state")
        return None
    value = json_object(raw)
    if (set(value) != {"format", "uid", "scope", "identity", "path", "active", "pending"}
            or value["format"] != FORMAT or type(value["uid"]) is not int
            or value["uid"] != os.geteuid() or value["scope"] != scope
            or value["path"] != str(target) or not isinstance(value["identity"], str)
            or not IDENTIFIER.fullmatch(value["identity"])):
        raise EntryError("invalid_shortcut_receipt")
    for key in ("active", "pending"):
        if value[key] is not None:
            _validate_record(value[key], identity=value["identity"])
    if value["active"] is None and value["pending"] is None:
        raise EntryError("invalid_shortcut_receipt")
    return value


def _read_wrapper(target):
    raw = read_private(target, missing=True, maximum=32768)
    if raw is not None and stat.S_IMODE(target.stat().st_mode) != 0o700:
        raise EntryError("unsafe_shortcut_permissions")
    return raw


def _write_wrapper(target, raw, *, expected):
    descriptor, temporary = tempfile.mkstemp(prefix=".cgk-", dir=target.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            os.fchmod(stream.fileno(), 0o700)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        if _read_wrapper(target) != expected:
            raise EntryError("shortcut_changed_during_write")
        os.replace(temporary, target)
        directory = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _command(target):
    discovered = shutil.which("cgk")
    if discovered and Path(discovered).is_absolute() and Path(discovered) == target:
        return "cgk"
    return shlex.quote(str(target))


def _install(toolkit_directory, *, role, destination, state_dir):
    scope = _scope(role)
    toolkit, digest = _toolkit(toolkit_directory)
    python = _python()
    target = path(destination or (Path("/usr/local/bin/cgk") if scope == "server" else Path.home() / ".local/bin/cgk"))
    _text(str(target))
    directory = path(state_dir or (Path("/opt/claude-gateway-kit/console") if scope == "server"
                                  else Path.home() / ".local/share/claude-gateway-kit/console"))
    if (target == directory or target.is_relative_to(directory) or directory.is_relative_to(target)
            or target.is_relative_to(toolkit) or directory.is_relative_to(toolkit)):
        raise EntryError("shortcut_paths_overlap")
    _directory(target.parent, create=True)
    with lock(directory):
        receipt = _receipt(directory, target, scope)
        original = _read_wrapper(target)
        if receipt is None:
            if original is not None:
                raise EntryError("existing_command_not_owned")
            receipt = {"format": FORMAT, "uid": os.geteuid(), "scope": scope,
                       "identity": secrets.token_hex(16), "path": str(target), "active": None, "pending": None}
        else:
            expected = [_wrapper(receipt["identity"], item)
                        for item in (receipt["active"], receipt["pending"]) if item is not None]
            if original is not None and original not in expected:
                raise EntryError("existing_command_changed")
            if receipt["pending"] is not None and original == _wrapper(receipt["identity"], receipt["pending"]):
                receipt = {**receipt, "active": receipt["pending"], "pending": None}
                write_json(directory / RECEIPT, receipt)
        candidate = {"toolkit_directory": str(toolkit), "python": python, "manifest_id": digest}
        raw = _wrapper(receipt["identity"], candidate)
        candidate["sha256"] = hashlib.sha256(raw).hexdigest()
        if receipt["active"] != candidate or receipt["pending"] is not None or original != raw:
            before = receipt
            pending = {**receipt, "pending": candidate}
            write_json(directory / RECEIPT, pending)
            try:
                if original != raw:
                    _write_wrapper(target, raw, expected=original)
                write_json(directory / RECEIPT, {**pending, "active": candidate, "pending": None})
            except BaseException:
                # Restore only the exact bytes this transaction just wrote.
                # Keep a pending receipt when restoration itself is interrupted.
                try:
                    if _read_wrapper(target) == raw:
                        if original is None:
                            target.unlink()
                        elif original != raw:
                            _write_wrapper(target, original, expected=raw)
                    if before["active"] is not None or before["pending"] is not None:
                        write_json(directory / RECEIPT, before)
                except Exception:
                    pass
                raise
        if _read_wrapper(target) != raw:
            raise EntryError("shortcut_verification_failed")
    return {"status": "ready", "path": str(target), "command": _command(target),
            "toolkit_directory": str(toolkit), "message": "以后运行此命令即可打开中文操作台。"}


def _brand_paths(scope):
    """Keep new ownership state outside the legacy console receipt directory."""
    if scope == "server":
        return (Path("/usr/local/bin/red-magic"), Path("/opt/claude-gateway-kit/console-brand"),
                Path("/opt/claude-gateway-kit/console"))
    return (Path.home() / ".local/bin/red-magic",
            Path.home() / ".local/share/claude-gateway-kit/console-brand",
            Path.home() / ".local/share/claude-gateway-kit/console")


def _brand_wrapper(identity, target, target_identity):
    # Always delegate through the legacy managed pointer. A signed switch or
    # rollback updates that pointer, including when performed by an older kit.
    return ("#!/bin/sh\n# Red Magic console " + identity + " " + target_identity + "\n"
            "exec " + shlex.quote(str(target)) + ' "$@"\n').encode("utf-8")


def _brand_receipt(directory, target, scope, primary_target, primary_identity):
    raw = read_private(directory / RECEIPT, missing=True)
    if raw is None:
        if any(p.name != ".installer.lock" for p in directory.iterdir()):
            raise EntryError("unowned_brand_shortcut_state")
        return None
    value = json_object(raw)
    if (set(value) != {"format", "uid", "scope", "identity", "path", "target", "target_identity", "active", "pending"}
            or value["format"] != BRAND_FORMAT or type(value["uid"]) is not int
            or value["uid"] != os.geteuid() or value["scope"] != scope
            or value["path"] != str(target) or value["target"] != str(primary_target)
            or value["target_identity"] != primary_identity
            or not isinstance(value["identity"], str) or not IDENTIFIER.fullmatch(value["identity"])):
        raise EntryError("invalid_brand_shortcut_receipt")
    expected = hashlib.sha256(_brand_wrapper(value["identity"], primary_target, primary_identity)).hexdigest()
    for key in ("active", "pending"):
        item = value[key]
        if item is not None and (not isinstance(item, dict) or set(item) != {"sha256"} or item["sha256"] != expected):
            raise EntryError("invalid_brand_shortcut_receipt")
    if value["active"] is None and value["pending"] is None:
        raise EntryError("invalid_brand_shortcut_receipt")
    return value


def _install_brand(primary, *, role):
    scope = _scope(role)
    selected, selected_state, primary_state = _brand_paths(scope)
    target, directory, primary_directory = (path(value) for value in (selected, selected_state, primary_state))
    primary_target = path(primary["path"])
    for item in (target, directory, primary_directory, primary_target):
        _text(str(item))
    if (target == primary_target or directory == primary_directory
            or directory.is_relative_to(primary_directory) or primary_directory.is_relative_to(directory)
            or any(command == state or command.is_relative_to(state) or state.is_relative_to(command)
                   for command in (target, primary_target) for state in (directory, primary_directory))):
        raise EntryError("shortcut_paths_overlap")
    _directory(target.parent, create=True)
    # Prevent a concurrent switch from changing the primary while we establish
    # the alias's ownership. Never write the legacy receipt from this flow.
    with lock(primary_directory):
        underlying = _receipt(primary_directory, primary_target, scope)
        if (underlying is None or underlying["active"] is None or underlying["pending"] is not None
                or underlying["active"]["toolkit_directory"] != primary["toolkit_directory"]
                or _read_wrapper(primary_target) != _wrapper(underlying["identity"], underlying["active"])):
            raise EntryError("primary_shortcut_changed")
        with lock(directory):
            receipt = _brand_receipt(directory, target, scope, primary_target, underlying["identity"])
            original = _read_wrapper(target)
            if receipt is None:
                if original is not None:
                    raise EntryError("existing_brand_command_not_owned")
                receipt = {"format": BRAND_FORMAT, "uid": os.geteuid(), "scope": scope,
                           "identity": secrets.token_hex(16), "path": str(target),
                           "target": str(primary_target), "target_identity": underlying["identity"],
                           "active": None, "pending": None}
            raw = _brand_wrapper(receipt["identity"], primary_target, underlying["identity"])
            candidate = {"sha256": hashlib.sha256(raw).hexdigest()}
            if original is not None and original != raw:
                raise EntryError("existing_brand_command_changed")
            if receipt["pending"] is not None and original == raw:
                receipt = {**receipt, "active": candidate, "pending": None}
                write_json(directory / RECEIPT, receipt)
            if receipt["active"] != candidate or receipt["pending"] is not None or original != raw:
                before = receipt
                pending = {**receipt, "pending": candidate}
                write_json(directory / RECEIPT, pending)
                try:
                    if original != raw:
                        _write_wrapper(target, raw, expected=original)
                    write_json(directory / RECEIPT, {**pending, "active": candidate, "pending": None})
                except BaseException:
                    try:
                        if _read_wrapper(target) == raw and original is None:
                            target.unlink()
                        previous = before if before["active"] is not None or before["pending"] is not None else pending
                        write_json(directory / RECEIPT, previous)
                    except Exception:
                        pass
                    raise
            if _read_wrapper(target) != raw:
                raise EntryError("brand_shortcut_verification_failed")
    found = shutil.which("red-magic")
    command = "red-magic" if found and Path(found).is_absolute() and Path(found) == target else shlex.quote(str(target))
    return {**primary, "path": str(target), "command": command, "legacy_path": str(primary_target),
            "message": "以后运行此命令即可打开 Red Magic 中文操作台。"}


def ensure_shortcut(toolkit_directory, *, role, destination=None, state_dir=None):
    """Install the Red Magic entry, retaining the legacy managed cgk pointer.

    The override paths support explicitly chosen locations and isolated tests;
    callers that set either override retain the exact legacy entry behavior.
    Signed releases use that contract for switching and rollback. The branded
    default forwards through the legacy pointer instead of pinning a release.
    """
    try:
        result = _install(toolkit_directory, role=role, destination=destination, state_dir=state_dir)
        if destination is None and state_dir is None:
            return _install_brand(result, role=role)
        return result
    except Exception as error:
        reason = str(error) if isinstance(error, EntryError) else "shortcut_not_created"
        if not re.fullmatch(r"[a-z0-9_]{1,100}", reason):
            reason = "shortcut_not_created"
        return {"status": "action_required", "reason": reason,
                "message": "Red Magic 快捷命令尚未就绪；重新打开完整安装包的中文菜单即可继续使用。"}

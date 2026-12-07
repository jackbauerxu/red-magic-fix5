"""Owned systemd/LaunchAgent services for Red Magic audit and desk roles.

This controls process lifetime, not application readiness or tenant isolation.
Services never replay model requests or clear unfinished audit executions. User
services start at login unless the administrator already enabled user lingering.
We inspect that setting but never change it.

References:
https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html
https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html
https://www.freedesktop.org/software/systemd/man/latest/loginctl.html
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import platform
import pwd
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import time

from provisioning.common import SetupError, json_object, lock, path, private_dir, read_private, write_json


FORMAT = "red-magic-managed-service-v1"
ROLES = frozenset({"audit", "desk"})
BACKENDS = frozenset({"systemd-system", "systemd-user", "launchd-user"})
MAX_FILE = 128 * 1024
START_TIMEOUT = 8.0
STABLE_SECONDS = 0.5
POLL_SECONDS = 0.25


class ServiceError(SetupError):
    """Only fixed, credential-free diagnostics leave this module."""


def _role(role):
    if role not in ROLES:
        raise ServiceError("后台服务角色无效。")


def _host(role):
    _role(role)
    uid = os.geteuid()
    system = platform.system()
    if system == "Darwin":
        if uid == 0 or os.getuid() != uid:
            raise ServiceError("Mac 托管后端需由实际普通用户管理 LaunchAgent，不能使用 root 或混合身份。")
        return "launchd-user", uid
    if system != "Linux":
        raise ServiceError("后台服务支持 Linux systemd 与 macOS 用户 LaunchAgent。")
    if role == "desk" and uid == 0:
        raise ServiceError("受管工作区需使用客户专属普通系统用户，不能作为 root 后台服务。")
    return ("systemd-system" if uid == 0 else "systemd-user"), uid


def _safe_text(value):
    if (not isinstance(value, str) or not value or len(value) > 4096
            or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise ServiceError("后台服务路径包含控制字符或异常长度。")
    return value


def _home():
    try:
        return str(path(pwd.getpwuid(os.geteuid()).pw_dir))
    except (KeyError, OSError):
        raise ServiceError("无法确定当前系统用户的主目录。") from None


def _unit_directory(backend):
    if backend == "launchd-user":
        return Path(_home()) / "Library/LaunchAgents"
    return Path("/etc/systemd/system") if backend == "systemd-system" else Path(_home()) / ".config/systemd/user"


def _identity(state, role, uid):
    return hashlib.sha256((str(state) + "\0" + role + "\0" + str(uid)).encode()).hexdigest()[:16]


def _directory(state, role, *, create=False):
    root = state / "services"
    if create:
        private_dir(root)
        private_dir(root / role)
    return path(root / role)


def _state(state, *, required=False):
    try:
        info = state.stat()
    except FileNotFoundError:
        if required:
            raise ServiceError("请先准备此记录中心或受管工作区，再启用后台服务。") from None
        return False
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ServiceError("后台服务状态目录需属于当前用户，且权限为 0700。")
    return True


def _program(value):
    try:
        target = Path(value).resolve(strict=True)
        info = target.stat()
        if (not stat.S_ISREG(info.st_mode) or not os.access(target, os.X_OK)
                or info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022):
            raise OSError()
    except (OSError, RuntimeError):
        raise ServiceError("后台服务依赖程序缺失或所有者、权限不安全。") from None
    return _safe_text(str(target))


def _python():
    # A venv executable may be a symlink. The canonical interpreter is trusted
    # here; audit's existing foreground entry verifies and enters its own venv.
    return _program(sys.executable)


def _tool(name):
    if name not in {"systemctl", "loginctl", "env", "launchctl"}:
        raise ServiceError("后台服务依赖名称无效。")
    for prefix in (("/bin",) if name == "launchctl" else ("/usr/bin", "/bin")):
        try:
            return _program(str(Path(prefix) / name))
        except ServiceError:
            continue
    return None


def _toolkit(value):
    folder = path(value)
    _safe_text(str(folder))
    try:
        info = folder.stat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022:
            raise OSError()
        # This is the same full source inventory check used by persist_source.
        from oneclick import source_manifest
        _, files = source_manifest(folder)
        for name in [*files, "SHA256SUMS"]:
            member = path(folder / name)
            info = member.stat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, os.geteuid()}
                    or info.st_mode & 0o022 or info.st_nlink != 1):
                raise OSError()
    except (OSError, UnicodeError, ValueError, SetupError):
        raise ServiceError("后台服务需使用通过完整性检查的持久程序目录。") from None
    return str(folder)


def _run(arguments, *, timeout=15):
    env = {"PATH": os.defpath, "HOME": _home(), "LANG": "C.UTF-8", "LC_ALL": "C",
           "SYSTEMD_COLORS": "0", "SYSTEMD_PAGER": "cat"}
    # These locate the current user's manager. No provider credentials, proxy
    # passwords, Python/Node injection options or shell startup files survive.
    for name in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"):
        value = os.environ.get(name)
        if value is not None and len(value) <= 4096 and not any(ord(c) < 32 for c in value):
            env[name] = value
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        try:
            result = subprocess.run(arguments, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                    env=env, timeout=timeout, check=False)
            if out.tell() > MAX_FILE:
                return 125, ""
            out.seek(0)
            return result.returncode, out.read(MAX_FILE).decode("utf-8", errors="replace")
        except (OSError, subprocess.TimeoutExpired):
            return 125, ""


def _plan(state, toolkit, role):
    backend, uid = _host(role)
    env = _tool("env")
    if env is None:
        raise ServiceError("缺少用于隔离后台服务环境的系统 env 程序。")
    return {"state_dir": _safe_text(str(state)), "role": role, "uid": uid, "backend": backend,
            "identity": _identity(state, role, uid), "toolkit_directory": _toolkit(toolkit),
            "python": _python(), "env": env, "home": _safe_text(_home()),
            "unit_directory": _safe_text(str(path(_unit_directory(backend))))}


def _validate_plan(value, state, role):
    fields = {"state_dir", "role", "uid", "backend", "identity", "toolkit_directory", "python", "env", "home", "unit_directory"}
    backend, uid = _host(role)
    if (not isinstance(value, dict) or set(value) != fields or value["role"] != role
            or type(value["uid"]) is not int or value["uid"] != uid or value["backend"] != backend
            or value["state_dir"] != str(state) or value["identity"] != _identity(state, role, uid)
            or value["unit_directory"] != str(path(_unit_directory(backend)))
            or value["home"] != _home()):
        raise ServiceError("后台服务归属记录无效，或不属于当前用户、目录及角色。")
    for name in ("state_dir", "toolkit_directory", "python", "env", "home", "unit_directory"):
        item = Path(_safe_text(value[name]))
        if not item.is_absolute() or ".." in item.parts:
            raise ServiceError("后台服务登记路径无效。")
    return value


def _read(state, role):
    raw = read_private(_directory(state, role) / "service.json", missing=True, maximum=MAX_FILE)
    if raw is None:
        return None
    value = json_object(raw)
    if (set(value) != {"format", "active", "pending", "desired_enabled", "desired_running"}
            or value["format"] != FORMAT or type(value["desired_enabled"]) is not bool
            or type(value["desired_running"]) is not bool or (value["active"] is None and value["pending"] is None)):
        raise ServiceError("后台服务登记格式无效。")
    for name in ("active", "pending"):
        if value[name] is not None:
            _validate_plan(value[name], state, role)
    return value


def _save(state, role, record):
    write_json(_directory(state, role) / "service.json", record)


def _name(plan):
    if plan["backend"] == "launchd-user":
        from provisioning import managed_launchd
        return managed_launchd.label(plan) + ".plist"
    return "red-magic-" + plan["role"] + "-" + plan["identity"] + ".service"


def _argv(plan):
    return [plan["python"], "-E", "-s", str(Path(plan["toolkit_directory"]) / "oneclick.py"),
            plan["role"], "--state-dir", plan["state_dir"], "--action",
            "serve" if plan["role"] == "audit" else "start", "--no-prompt"]


def _quote(value):
    return '"' + _safe_text(value).replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$") + '"'


def _file_content(plan):
    if plan["backend"] == "launchd-user":
        from provisioning import managed_launchd
        return managed_launchd.file_content(plan)
    # env -i prevents systemd's manager environment from leaking an unrelated
    # account's credentials into the client. Credentials remain private files.
    argv = [plan["env"], "-i", "HOME=" + plan["home"], "PATH=/usr/local/bin:/usr/bin:/bin",
            "LANG=C.UTF-8", *_argv(plan)]
    description = "Red Magic message audit center" if plan["role"] == "audit" else "Red Magic managed workspace"
    return ("# Owned by Red Magic: " + plan["identity"] + "\n"
            "[Unit]\nDescription=" + description + "\n"
            "After=network-online.target\nWants=network-online.target\n"
            "StartLimitIntervalSec=60\nStartLimitBurst=3\n\n"
            "[Service]\nType=exec\nUMask=0077\nWorkingDirectory=/\n"
            "Restart=on-failure\nRestartSec=5\nTimeoutStartSec=35\nTimeoutStopSec=20\n"
            "KillMode=control-group\nNoNewPrivileges=true\n"
            "StandardInput=null\nStandardOutput=null\nStandardError=null\n"
            "UnsetEnvironment=LD_PRELOAD LD_LIBRARY_PATH PYTHONPATH PYTHONHOME NODE_OPTIONS BASH_ENV ENV\n"
            "ExecStart=" + " ".join(_quote(item) for item in argv) + "\n\n"
            "[Install]\nWantedBy=" + ("multi-user.target" if plan["backend"] == "systemd-system" else "default.target") + "\n").encode()


def _file_path(plan):
    return path(Path(plan["unit_directory"]) / _name(plan))


def _file(target):
    target = path(target)
    try:
        before = target.lstat()
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
            or before.st_mode & (0o077 if target.suffix == ".plist" else 0o022)
            or before.st_nlink != 1 or before.st_size > MAX_FILE):
        raise ServiceError("同名后台服务文件的类型、所有者或权限不正确，未接管。")
    fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        after = os.fstat(stream.fileno())
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            raise ServiceError("后台服务文件在读取期间改变。")
        raw = stream.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        raise ServiceError("后台服务文件超过大小限制。")
    return raw


def _allowed(record):
    return {_file_content(plan) for plan in (record.get("active"), record.get("pending")) if plan} if record else set()


def _owned(record, plan):
    raw = _file(_file_path(plan))
    if raw is not None and raw not in _allowed(record):
        raise ServiceError("已有同名后台服务不属于本安装或已被修改，未覆盖。")


def _publish(plan, record):
    target = _file_path(plan)
    directory = path(target.parent)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ServiceError("后台服务目录需属于当前用户，且不能允许其他用户写入。")
    current, content = _file(target), _file_content(plan)
    if current == content:
        return
    if current is not None and current not in _allowed(record):
        raise ServiceError("后台服务文件在写入前改变，未覆盖。")
    fd, temporary = tempfile.mkstemp(prefix=".red-magic-service-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        if current is None:
            os.link(temporary, target, follow_symlinks=False)
            os.unlink(temporary)
        else:
            if _file(target) != current:
                raise ServiceError("后台服务文件在提交前改变，未覆盖。")
            os.replace(temporary, target)
        dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _manager(plan):
    if plan["backend"] == "launchd-user":
        from provisioning import managed_launchd
        return managed_launchd.manager(plan)
    binary = _tool("systemctl")
    if binary is None:
        return None, "systemctl_unavailable"
    command = [binary] + (["--user"] if plan["backend"] == "systemd-user" else [])
    code, result = _run([*command, "show", "--property=Version", "--value"])
    if code or not result.strip():
        return None, "systemd_user_manager_unavailable" if plan["backend"] == "systemd-user" else "systemd_system_manager_unavailable"
    return command, None


def _properties(plan, command, *, initial=False):
    fields = {"LoadState", "FragmentPath", "DropInPaths", "ActiveState", "SubState", "MainPID", "NRestarts"}
    code, raw = _run([*command, "show", _name(plan), *["--property=" + key for key in sorted(fields)], "--all"])
    result = {}
    for line in raw.splitlines():
        key, separator, value = line.partition("=")
        if separator and key in fields:
            if key in result:
                raise ServiceError("systemd 返回了重复的后台服务状态。")
            result[key] = value
    if set(result) != fields:
        raise ServiceError("systemd 未返回可核验的后台服务状态。")
    if result["LoadState"] == "not-found" and not result["FragmentPath"] and not result["DropInPaths"]:
        if result["ActiveState"] not in {"inactive", "failed"} or result["MainPID"] != "0":
            raise ServiceError("同名后台服务仍在运行，不能接管。")
        return result
    if (code or initial or result["LoadState"] != "loaded" or result["DropInPaths"]
            or result["FragmentPath"] != str(_file_path(plan))):
        raise ServiceError("同名 systemd 服务或覆盖配置不属于本安装，未接管。")
    if (result["ActiveState"] not in {"active", "inactive", "failed", "activating", "deactivating", "reloading"}
            or not re.fullmatch(r"[0-9]{1,12}", result["MainPID"])
            or not re.fullmatch(r"[0-9]{1,12}", result["NRestarts"])):
        raise ServiceError("systemd 后台服务状态格式异常。")
    return result


def _runtime(plan, command, *, initial=False):
    if plan["backend"] == "launchd-user":
        from provisioning import managed_launchd
        return managed_launchd.runtime(plan, command, initial=initial)
    values = _properties(plan, command, initial=initial)
    if values["LoadState"] == "not-found":
        return {"enabled": False, "active": False, "process_id": 0, "restart_count": 0,
                "active_state": values["ActiveState"], "sub_state": values["SubState"]}
    code, text = _run([*command, "is-enabled", _name(plan)])
    text = text.strip()
    if text not in {"enabled", "disabled"} or (text == "enabled") != (code == 0):
        raise ServiceError("systemd 未返回明确的后台服务启用状态。")
    return {"enabled": text == "enabled", "active": values["ActiveState"] == "active"
            and values["SubState"] == "running" and int(values["MainPID"]) > 0,
            "process_id": int(values["MainPID"]), "restart_count": int(values["NRestarts"]),
            "active_state": values["ActiveState"], "sub_state": values["SubState"]}


def _wait_running(plan, command):
    deadline, stable = time.monotonic() + START_TIMEOUT, None
    last_pid = None
    while True:
        value = _runtime(plan, command)
        now = time.monotonic()
        if value["active"]:
            if last_pid != value["process_id"]:
                stable = now
            if stable is not None and now - stable >= STABLE_SECONDS:
                return value
            last_pid = value["process_id"]
        else:
            stable, last_pid = None, None
            if value["active_state"] in {"failed", "inactive"}:
                return value
        if now >= deadline:
            return {**value, "active": False}
        time.sleep(POLL_SECONDS)


def _startup(plan):
    if plan["backend"] == "launchd-user":
        return "user_login"
    if plan["backend"] == "systemd-system":
        return "system_boot"
    program = _tool("loginctl")
    if program is None:
        return "unknown"
    code, text = _run([program, "show-user", str(plan["uid"]), "--property=Linger", "--value"], timeout=5)
    if code or text.strip() not in {"yes", "no"}:
        return "unknown"
    return "user_manager_boot" if text.strip() == "yes" else "user_login"


def _public(plan, status, *, runtime=None, reason=None, previous_restored=None):
    result = {"product": "Red Magic", "status": status, "role": plan["role"], "backend": plan["backend"],
              "service_name": _name(plan), "state_dir": plan["state_dir"], "unit_file": str(_file_path(plan)),
              "enabled": False, "active": False, "process_id": 0, "restart_count": 0,
              "startup": _startup(plan), "runtime_verified": runtime is not None, "application_ready_verified": False,
              "automatic_request_replay": False, "foreground_command": shlex.join(_argv(plan)),
              "stdout_policy": "discarded", "stderr_policy": "discarded"}
    if runtime:
        result.update(runtime)
    if reason:
        result["reason"] = reason
    if previous_restored is not None:
        result["previous_service_restored"] = previous_restored
    if plan["backend"] == "launchd-user":
        result.update(requires_logged_in_gui_session=True, persistent_across_logout=False,
                      system_daemon_installed=False)
    return result


def _missing(role):
    return {"product": "Red Magic", "status": "not_installed", "role": role,
            "enabled": False, "active": False, "runtime_verified": False, "application_ready_verified": False}


def _state_matches(runtime, *, enabled, running):
    return runtime["enabled"] == enabled and runtime["active"] == running and (running or runtime["process_id"] == 0)


def _set_runtime(plan, command, *, enabled, running, restart=False):
    if plan["backend"] == "launchd-user":
        from provisioning import managed_launchd
        return managed_launchd.set_runtime(plan, command, enabled=enabled, running=running, restart=restart)
    # No broad reset-failed, daemon restart, pkill, or automatic linger action.
    if _run([*command, "daemon-reload"])[0]:
        return False
    _properties(plan, command)
    if _run([*command, "enable" if enabled else "disable", _name(plan)])[0]:
        return False
    if running:
        # Allow an explicit retry after this unit's rate limit, never all units.
        if _run([*command, "reset-failed", _name(plan)])[0]:
            return False
        if _run([*command, "restart" if restart else "start", _name(plan)], timeout=40)[0]:
            return False
        current = _wait_running(plan, command)
    else:
        if _run([*command, "stop", _name(plan)], timeout=30)[0]:
            return False
        current = _runtime(plan, command)
    return _state_matches(current, enabled=enabled, running=running)


def install(state_dir, toolkit_directory, role):
    """Enable and start one owned service, preserving a recoverable receipt.

    Call after the existing role setup/build succeeds. Missing systemd leaves
    a pending receipt and a usable foreground command, never a false success.
    A changed persistent toolkit restarts only this installation's service.
    """
    _host(role)
    state = path(state_dir)
    _state(state, required=True)
    directory = _directory(state, role, create=True)
    with lock(directory):
        from provisioning import runtime_repair
        runtime_repair.assert_start_allowed(state, role)
        if role == "audit":
            from provisioning import migration_cutover
            migration_cutover.assert_start_allowed(state)
        _desk_binding_guard(state, role)
        record = _read(state, role)
        plan = _plan(state, toolkit_directory, role)
        untouched = record is None or (record["active"] is None and record["pending"] is not None
                                       and _file(_file_path(record["pending"])) is None)
        if record and record["pending"] is not None and record["pending"] != plan and not untouched:
            raise ServiceError("上次后台服务配置尚未完成；请先按原程序恢复，再切换版本。")
        _owned(record, plan)
        command, reason = _manager(plan)
        if command is None:
            if untouched:
                _save(state, role, {"format": FORMAT, "active": None, "pending": plan,
                                    "desired_enabled": True, "desired_running": True})
            return _public(plan, "action_required", reason=reason)
        current = _runtime(plan, command, initial=untouched)
        if (current["active_state"] in {"activating", "deactivating", "reloading"}
                or current["process_id"] and not current["active"]):
            return _public(plan, "action_required", runtime=current, reason="service_transition_in_progress")
        if (record and record["active"] == plan and record["pending"] is None
                and record["desired_enabled"] and record["desired_running"]
                and _file(_file_path(plan)) == _file_content(plan)
                and _state_matches(current, enabled=True, running=True)):
            return _public(plan, "running", runtime=current)
        old = record["active"] if record else None
        pending = {"format": FORMAT, "active": old, "pending": plan,
                   "desired_enabled": True, "desired_running": True}
        _save(state, role, pending)
        _publish(plan, pending)
        activated = False
        try:
            # A changed generation must not join an older activation job after
            # daemon-reload. Restart any registered generation explicitly even
            # if it was inactive when first observed.
            activated = _set_runtime(plan, command, enabled=True, running=True,
                                     restart=old is not None or current["active"])
        except SetupError:
            pass
        if not activated:
            restored = False
            try:
                if old:
                    _publish(old, pending)
                    restored = _set_runtime(old, command, enabled=current["enabled"], running=current["active"], restart=True)
                    if restored:
                        _save(state, role, {"format": FORMAT, "active": old, "pending": None,
                                            "desired_enabled": current["enabled"], "desired_running": current["active"]})
                else:
                    # A first attempt that failed its process check must not
                    # leave an enabled crash loop pretending to be installed.
                    _set_runtime(plan, command, enabled=False, running=False)
                checked = _runtime(old if restored else plan, command)
            except (SetupError, OSError):
                checked = None
            return _public(old if restored else plan, "action_required", runtime=checked,
                           reason="service_activation_failed", previous_restored=restored)
        _save(state, role, {"format": FORMAT, "active": plan, "pending": None,
                            "desired_enabled": True, "desired_running": True})
        return _public(plan, "running", runtime=_runtime(plan, command))


def status(state_dir, role):
    """Read live manager state without creating files or claiming app health."""
    _role(role)
    state = path(state_dir)
    if not _state(state):
        return _missing(role)
    record = _read(state, role)
    if record is None:
        return _missing(role)
    plan = record["pending"] or record["active"]
    _owned(record, plan)
    command, reason = _manager(plan)
    if command is None:
        return _public(plan, "action_required", reason=reason)
    runtime = _runtime(plan, command)
    if record["pending"] is not None or _file(_file_path(plan)) != _file_content(plan):
        return _public(plan, "action_required", runtime=runtime, reason="service_configuration_incomplete")
    if not _state_matches(runtime, enabled=record["desired_enabled"], running=record["desired_running"]):
        return _public(plan, "action_required", runtime=runtime, reason="service_runtime_differs")
    value = "running" if runtime["active"] else ("stopped" if runtime["enabled"] else "disabled")
    return _public(plan, value, runtime=runtime)


def _control(state_dir, role, action, *, _guard=None):
    _role(role)
    state = path(state_dir)
    if not _state(state) or _read(state, role) is None:
        return _missing(role)
    with lock(_directory(state, role)):
        if _guard is not None:
            _guard()
        if action == "start":
            from provisioning import runtime_repair
            runtime_repair.assert_start_allowed(state, role)
            if role == "audit":
                from provisioning import migration_cutover
                migration_cutover.assert_start_allowed(state)
            _desk_binding_guard(state, role)
        record = _read(state, role)
        plan = record["pending"] or record["active"]
        _owned(record, plan)
        command, reason = _manager(plan)
        if command is None:
            return _public(plan, "action_required", reason=reason)
        current = _runtime(plan, command)
        if action == "start" and (record["pending"] is not None or _file(_file_path(plan)) != _file_content(plan)):
            return _public(plan, "action_required", runtime=current, reason="service_configuration_incomplete")
        if action == "start":
            # Revalidate the executable source before an explicit start. Stop
            # and disable stay usable even if an old release was removed.
            _toolkit(plan["toolkit_directory"])
            _program(plan["python"])
            _program(plan["env"])
        enabled = False if action == "disable" else current["enabled"]
        running = action == "start"
        if _guard is not None:
            _guard()
        if not _state_matches(current, enabled=enabled, running=running):
            try:
                if action == "start":
                    success = _set_runtime(plan, command, enabled=enabled, running=True)
                elif plan["backend"] == "launchd-user":
                    success = _set_runtime(plan, command, enabled=enabled, running=False)
                else:
                    # Stop the already verified loaded unit before any reload.
                    # This stays usable after an owned source/unit file was
                    # removed, and does not disturb unrelated manager state.
                    success = _run([*command, "stop", _name(plan)], timeout=30)[0] == 0
                    if action == "disable":
                        success = _run([*command, "disable", _name(plan)])[0] == 0 and success
                checked = _runtime(plan, command)
                success = success and _state_matches(checked, enabled=enabled, running=running)
            except SetupError:
                success, checked = False, None
            if not success:
                return _public(plan, "action_required", runtime=checked, reason="service_" + action + "_unverified")
        else:
            checked = current
        record["desired_enabled"], record["desired_running"] = enabled, running
        _save(state, role, record)
        result = "running" if running else ("stopped" if enabled else "disabled")
        return _public(plan, result, runtime=checked)


def _desk_binding_guard(state, role):
    """Refuse unsafe customer sharing before any service activation.

    Status, stop and disable deliberately remain available for recovery.
    """
    if role == "desk":
        from provisioning import desk_source_upgrade
        desk_source_upgrade.assert_start_allowed(state)
        from integrations import cc_desk
        # A running desk owns the instance lock until it exits. Read an already
        # bound instance without blocking idempotent start/install; only first
        # adoption needs the exclusive lock. Actual process startup checks the
        # binding again while holding that lock.
        if cc_desk.inspect_isolation(state / "instance").get("status") != "bound":
            cc_desk.assert_isolation(state / "instance")


def start(state_dir, role, *, _guard=None):
    """Start a registered service without changing its startup enablement."""
    return _control(state_dir, role, "start", _guard=_guard)


def stop(state_dir, role, *, _guard=None):
    """Stop now; preserve startup enablement for the next login or boot."""
    return _control(state_dir, role, "stop", _guard=_guard)


def disable(state_dir, role, *, _guard=None):
    """Stop and disable only this service; retain all app data and files."""
    return _control(state_dir, role, "disable", _guard=_guard)

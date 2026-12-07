"""Owned, verifiable systemd/launchd schedules for the update coordinator.

Linux uses Persistent calendar timers with a randomized delay. macOS uses a
per-user LaunchAgent with a stable 0--30 minute offset and RunAtLoad so login
and wake-up can cause another update check. A user session must be available;
we never install cron fallbacks, enable lingering, or create root GUI agents.

References:
https://www.freedesktop.org/software/systemd/man/latest/systemd.timer.html
https://www.freedesktop.org/software/systemd/man/latest/systemctl.html
https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import platform
import plistlib
import pwd
import re
import shlex
import stat
import subprocess
import sys
import tempfile

from provisioning.common import SetupError, json_object, lock, path, read_private, write_json


FORMAT = "claude-gateway-update-schedule-v1"
RECEIPT = "schedule.json"
MAX_FILE = 128 * 1024
MANAGED_ROLES = frozenset({"audit", "desk"})
ROLES = frozenset({"server", "client", "native-client", *MANAGED_ROLES})
BACKENDS = frozenset({"systemd-system", "systemd-user", "launchd-user"})


class ScheduleError(SetupError):
    """A fixed safe message; subprocess output is never copied into errors."""


def _host(role):
    if not isinstance(role, str) or role not in ROLES:
        raise ScheduleError("更新计划的安装角色无效。")
    system, uid = platform.system(), os.geteuid()
    if role == "server" or role == "audit" and uid == 0:
        if system != "Linux" or uid != 0:
            raise ScheduleError("服务端更新任务需在 Linux 由 root 管理。")
        return "systemd-system", uid
    if role == "desk" and (system not in {"Linux", "Darwin"} or uid == 0):
        raise ScheduleError("受管工作区更新检查需在 Linux/macOS 由该客户专属的普通用户管理。")
    if system not in {"Linux", "Darwin"} or uid == 0:
        raise ScheduleError("客户端更新任务需在 Linux/macOS 由实际普通用户管理。")
    return ("systemd-user" if system == "Linux" else "launchd-user"), uid


def _schedule_dir(state_dir):
    return path(path(state_dir) / "scheduler")


def _identity(state, uid):
    return hashlib.sha256((str(state) + "\0" + str(uid)).encode()).hexdigest()[:16]


def _managed_home():
    try:
        return str(path(pwd.getpwuid(os.geteuid()).pw_dir))
    except (KeyError, OSError):
        raise ScheduleError("无法确定后台检查所属用户的主目录。") from None


def _unit_directory(backend, role=None):
    if backend == "systemd-system":
        return Path("/etc/systemd/system")
    home = Path(_managed_home()) if role in MANAGED_ROLES else Path.home()
    if backend == "systemd-user":
        return home / ".config/systemd/user"
    return home / "Library/LaunchAgents"


def _safe_text(value):
    if not isinstance(value, str) or not value or len(value) > 4096 or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ScheduleError("更新计划路径不能包含控制字符或异常长度。")
    return value


def _toolkit(value, role=None):
    folder = path(value)
    if role in MANAGED_ROLES:
        try:
            info = folder.stat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022:
                raise OSError()
            # The public CLI persists verified source first. Validate the same
            # inventory here as well, including imported files, for direct API
            # callers and retries after interrupted persistence.
            from oneclick import source_manifest
            _, files = source_manifest(folder)
            for name in [*files, "SHA256SUMS"]:
                member = path(folder / name)
                info = member.stat()
                if (not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, os.geteuid()}
                        or info.st_mode & 0o022 or info.st_nlink != 1):
                    raise OSError()
                for parent in member.parents:
                    if parent == folder:
                        break
                    parent_info = parent.stat()
                    if (not stat.S_ISDIR(parent_info.st_mode) or parent_info.st_uid not in {0, os.geteuid()}
                            or parent_info.st_mode & 0o022):
                        raise OSError()
        except (OSError, UnicodeError, ValueError, SetupError):
            raise ScheduleError("后台源码检查需使用通过完整性检查的持久程序目录。") from None
    target = folder / ("oneclick.py" if role in MANAGED_ROLES else "updates.py")
    try:
        info = target.stat()
    except OSError:
        raise ScheduleError("持久程序目录缺少更新检查入口。") from None
    path(target)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, os.geteuid()}
            or info.st_mode & 0o022 or info.st_nlink != 1):
        raise ScheduleError("更新程序的所有者、文件类型或写权限不正确。")
    _safe_text(str(folder))
    return folder


def _python():
    try:
        target = Path(sys.executable).resolve(strict=True)
        info = target.stat()
        if (not stat.S_ISREG(info.st_mode) or not os.access(target, os.X_OK)
                or info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022):
            raise OSError()
    except OSError:
        raise ScheduleError("当前 Python 程序不可用于持久更新任务。") from None
    return _safe_text(str(target))


def _tool(name):
    candidates = {"systemctl": ("/usr/bin/systemctl", "/bin/systemctl"),
                  "launchctl": ("/bin/launchctl",), "env": ("/usr/bin/env", "/bin/env")}.get(name, ())
    for value in candidates:
        try:
            item = Path(value).resolve(strict=True)
            info = item.stat()
            if (stat.S_ISREG(info.st_mode) and os.access(item, os.X_OK)
                    and info.st_uid in {0, os.geteuid()} and not info.st_mode & 0o022):
                return str(item)
        except OSError:
            continue
    return None


def _run(arguments, *, timeout=30):
    # Capture a bounded amount of public status; never disclose raw stderr.
    env = dict(os.environ, LC_ALL="C", SYSTEMD_COLORS="0", SYSTEMD_PAGER="cat")
    for key in ("BASH_ENV", "ENV", "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES"):
        env.pop(key, None)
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


def _manager(plan):
    backend = plan["backend"]
    binary = _tool("launchctl" if backend == "launchd-user" else "systemctl")
    if binary is None:
        return None, "scheduler_program_unavailable"
    if backend == "launchd-user":
        code, _ = _run([binary, "print", "gui/" + str(plan["uid"])])
        return ([binary], None) if code == 0 else (None, "macos_gui_session_unavailable")
    command = [binary] + (["--user"] if backend == "systemd-user" else [])
    code, output = _run([*command, "show", "--property=Version", "--value"])
    if code or not output.strip():
        return None, "systemd_user_manager_unavailable" if backend == "systemd-user" else "systemd_system_manager_unavailable"
    return command, None


def _time(hour, minute):
    if type(hour) is not int or type(minute) is not int or not 0 <= hour <= 23 or not 0 <= minute <= 59:
        raise ScheduleError("更新检查时间须为有效的小时和分钟。")
    return hour, minute


def _plan(state, toolkit, role, hour, minute, previous=None):
    backend, uid = _host(role)
    hour = (previous["hour"] if previous else 3) if hour is None else hour
    minute = (previous["minute"] if previous else 30) if minute is None else minute
    hour, minute = _time(hour, minute)
    identity = _identity(state, uid)
    _safe_text(str(state))
    unit_directory = path(_unit_directory(backend, role))
    _safe_text(str(unit_directory))
    result = {"state_dir": str(state), "uid": uid, "identity": identity, "backend": backend,
            "role": role, "hour": hour, "minute": minute, "toolkit_directory": str(_toolkit(toolkit, role)),
            "python": _python(), "unit_directory": str(unit_directory)}
    if role in MANAGED_ROLES:
        program = _tool("env")
        if program is None:
            raise ScheduleError("缺少用于隔离后台检查环境的系统 env 程序。")
        result.update(env=_safe_text(program), home=_safe_text(_managed_home()))
    return result


def _validate_plan(value, state):
    required = {"state_dir", "uid", "identity", "backend", "role", "hour", "minute", "toolkit_directory", "python", "unit_directory"}
    if isinstance(value, dict) and isinstance(value.get("role"), str) and value["role"] in MANAGED_ROLES:
        required.update({"env", "home"})
    if (not isinstance(value, dict) or set(value) != required
            or not isinstance(value["backend"], str) or value["backend"] not in BACKENDS
            or not isinstance(value["role"], str) or value["role"] not in ROLES or type(value["uid"]) is not int
            or value["uid"] != os.geteuid() or value["state_dir"] != str(state)
            or value["identity"] != _identity(state, value["uid"])):
        raise ScheduleError("更新任务归属记录无效或不属于当前用户。")
    _time(value["hour"], value["minute"])
    for key in ("toolkit_directory", "python", "unit_directory", "state_dir", *(("env", "home") if value["role"] in MANAGED_ROLES else ())):
        if not Path(_safe_text(value[key])).is_absolute() or ".." in Path(value[key]).parts:
            raise ScheduleError("更新任务登记路径无效。")
    backend, uid = _host(value["role"])
    if (value["backend"] != backend or value["uid"] != uid
            or value["unit_directory"] != str(path(_unit_directory(backend, value["role"])))
            or value["role"] in MANAGED_ROLES and value["home"] != _managed_home()):
        raise ScheduleError("更新任务属于不同的平台或运行范围。")
    return value


def _read(state):
    raw = read_private(_schedule_dir(state) / RECEIPT, missing=True)
    if raw is None:
        return None
    value = json_object(raw)
    if (set(value) != {"format", "active", "pending", "desired_enabled"} or value["format"] != FORMAT
            or type(value["desired_enabled"]) is not bool):
        raise ScheduleError("更新任务登记格式无效。")
    for key in ("active", "pending"):
        if value[key] is not None:
            _validate_plan(value[key], state)
    if value["active"] is None and value["pending"] is None:
        raise ScheduleError("更新任务登记缺少配置。")
    return value


def _argv(plan):
    if plan["role"] in MANAGED_ROLES:
        return [plan["env"], "-i", "HOME=" + plan["home"], "PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C.UTF-8",
                plan["python"], "-E", "-s", str(Path(plan["toolkit_directory"]) / "oneclick.py"),
                plan["role"], "--state-dir", plan["state_dir"], "--action", "update-check", "--no-prompt"]
    return [plan["python"], "-E", "-s", str(Path(plan["toolkit_directory"]) / "updates.py"),
            "--state-dir", plan["state_dir"], "run"]


def _name(plan):
    if plan["role"] in MANAGED_ROLES:
        prefix = "com.redmagic.updates." if plan["backend"] == "launchd-user" else "red-magic-updates-"
        return prefix + plan["role"] + ("." if plan["backend"] == "launchd-user" else "-") + plan["identity"]
    prefix = "com.claudegateway.updates." if plan["backend"] == "launchd-user" else "claude-gateway-updates-"
    return prefix + plan["identity"]


def _systemd_quote(value):
    value = _safe_text(value).replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
    value = value.replace("$", "$$")
    return '"' + value + '"'


def _mac_time(plan):
    offset = int(plan["identity"][:8], 16) % 31
    total = (plan["hour"] * 60 + plan["minute"] + offset) % (24 * 60)
    return total // 60, total % 60, offset


def _files(plan):
    directory, name = Path(plan["unit_directory"]), _name(plan)
    managed = plan["role"] in MANAGED_ROLES
    if plan["backend"] == "launchd-user":
        hour, minute, _ = _mac_time(plan)
        data = {"Label": name, "ProgramArguments": _argv(plan), "WorkingDirectory": plan["toolkit_directory"],
                "StartCalendarInterval": {"Hour": hour, "Minute": minute}, "RunAtLoad": True,
                "ProcessType": "Background", "ThrottleInterval": 60, "Umask": 0o077,
                "StandardOutPath": str(Path(plan["state_dir"]) / "scheduler/stdout.log"),
                "StandardErrorPath": str(Path(plan["state_dir"]) / "scheduler/stderr.log"),
                "EnvironmentVariables": {"PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "PYTHONUNBUFFERED": "1"}}
        if managed:
            data["StandardOutPath"] = data["StandardErrorPath"] = "/dev/null"
            # launchd does not offer systemd's UnsetEnvironment. Empty loader
            # overrides protect the trusted env executable before env -i
            # supplies the complete fresh environment to Python itself.
            data["EnvironmentVariables"] = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
                **{key: "" for key in ("LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
                                       "PYTHONPATH", "PYTHONHOME", "NODE_OPTIONS", "BASH_ENV", "ENV")}}
        return {directory / (name + ".plist"): plistlib.dumps(data, fmt=plistlib.FMT_XML, sort_keys=True)}
    marker = "# Owned by Claude Gateway Kit: " + plan["identity"] + "\n"
    service = (marker + "[Unit]\nDescription=Claude Gateway repository updates\nAfter=network-online.target\n"
               "Wants=network-online.target\n\n[Service]\nType=oneshot\nUMask=0077\nNice=10\n"
               "TimeoutStartSec=2h\nEnvironment=PYTHONUNBUFFERED=1\n"
               "WorkingDirectory=/\nExecStart=" +
               " ".join(_systemd_quote(item) for item in _argv(plan)) + "\n")
    timer = (marker + "[Unit]\nDescription=Daily Claude Gateway repository update schedule\n\n[Timer]\n"
             f"OnCalendar=*-*-* {plan['hour']:02d}:{plan['minute']:02d}:00\n"
             "Persistent=true\nRandomizedDelaySec=30min\nAccuracySec=1s\nUnit=" + name + ".service\n"
             "\n[Install]\nWantedBy=timers.target\n")
    if managed:
        service = service.replace("Claude Gateway Kit", "Red Magic").replace("Claude Gateway repository updates", "Red Magic repository source checks")
        service += ("StandardOutput=null\nStandardError=null\n"
                    "UnsetEnvironment=LD_PRELOAD LD_LIBRARY_PATH DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH PYTHONPATH PYTHONHOME NODE_OPTIONS BASH_ENV ENV\n")
        timer = timer.replace("Claude Gateway Kit", "Red Magic").replace("Daily Claude Gateway repository update schedule", "Daily Red Magic repository source checks")
    return {directory / (name + ".service"): service.encode(), directory / (name + ".timer"): timer.encode()}


def _file(target):
    target = path(target)
    try:
        before = target.lstat()
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or before.st_mode & 0o022
            or before.st_nlink != 1 or before.st_size > MAX_FILE):
        raise ScheduleError("计划任务文件类型、所有者或权限不正确。")
    fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        after = os.fstat(handle.fileno())
        if (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino):
            raise ScheduleError("计划任务文件在读取期间发生变化。")
        raw = handle.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        raise ScheduleError("计划任务文件过大。")
    return raw


def _owned(record, desired=None):
    expected = {}
    plans = [record.get("active"), record.get("pending")] if record else []
    for plan in plans:
        if plan:
            for target, content in _files(plan).items():
                expected.setdefault(target, set()).add(content)
    if desired:
        for target in _files(desired):
            expected.setdefault(target, set())
    for target, accepted in expected.items():
        raw = _file(target)
        if raw is not None and raw not in accepted:
            raise ScheduleError("已有同名任务文件不属于本安装或已被修改，未覆盖。")


def _write(target, content, accepted):
    directory = path(target.parent)
    directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    info = directory.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ScheduleError("计划任务目录必须属于当前用户且不能允许其他用户写入。")
    current = _file(target)
    if current == content:
        return
    if current is not None and current not in accepted:
        raise ScheduleError("计划任务文件在写入前改变，未覆盖。")
    fd, temporary = tempfile.mkstemp(prefix=".cgk-schedule-", dir=directory)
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
                raise ScheduleError("计划任务文件在提交前改变，未覆盖。")
            os.replace(temporary, target)
        dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _publish(plan, record):
    allowed = {}
    for prior in (record.get("active"), record.get("pending")):
        if prior:
            for target, raw in _files(prior).items():
                allowed.setdefault(target, set()).add(raw)
    for target, raw in _files(plan).items():
        _write(target, raw, allowed.get(target, set()))


def _logs(plan, *, create=False):
    if plan["backend"] != "launchd-user" or plan["role"] in MANAGED_ROLES:
        return
    for name in ("stdout.log", "stderr.log"):
        target = path(Path(plan["state_dir"]) / "scheduler" / name)
        try:
            info = target.lstat()
        except FileNotFoundError:
            if not create:
                continue
            info = None
        if info is not None and (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise ScheduleError("更新任务日志需为当前用户的私有普通文件。")
        if create:
            fd = os.open(target, os.O_CREAT | os.O_APPEND | os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
            try:
                after = os.fstat(fd)
                if (not stat.S_ISREG(after.st_mode) or after.st_uid != os.geteuid()
                        or after.st_mode & 0o077 or after.st_nlink != 1):
                    raise ScheduleError("更新任务日志在准备期间改变。")
            finally:
                os.close(fd)


def _properties(command, unit):
    code, raw = _run([*command, "show", unit, "--property=LoadState", "--property=FragmentPath", "--property=DropInPaths", "--all"])
    values = {}
    for line in raw.splitlines():
        key, separator, value = line.partition("=")
        if separator and key in {"LoadState", "FragmentPath", "DropInPaths"}:
            if key in values:
                raise ScheduleError("systemd 任务状态格式异常。")
            values[key] = value
    if not {"LoadState", "FragmentPath", "DropInPaths"} <= values.keys():
        raise ScheduleError("systemd 未返回可核验的任务状态。")
    if code and values != {"LoadState": "not-found", "FragmentPath": "", "DropInPaths": ""}:
        raise ScheduleError("无法核对 systemd 任务归属。")
    return values


def _runtime_owner(plan, command, *, initial=False):
    name = _name(plan)
    if plan["backend"] == "launchd-user":
        target = "gui/" + str(plan["uid"]) + "/" + name
        code, raw = _run([*command, "print", target])
        if code:
            return False
        match = re.findall(r"^\s*path\s*=\s*(.*?)\s*$", raw, flags=re.M)
        expected = str(next(iter(_files(plan))))
        if initial or len(match) != 1 or match[0].strip('"') != expected:
            raise ScheduleError("已有同名 launchd 任务不属于本安装，未接管。")
        return True
    loaded = False
    for suffix in (".service", ".timer"):
        value = _properties(command, name + suffix)
        if value["LoadState"] == "not-found" and not value["FragmentPath"] and not value["DropInPaths"]:
            continue
        if (initial or value["LoadState"] != "loaded" or value["DropInPaths"]
                or value["FragmentPath"] != str(Path(plan["unit_directory"]) / (name + suffix))):
            raise ScheduleError("已有同名 systemd 任务或覆盖配置不属于本安装，未接管。")
        if suffix == ".timer":
            loaded = True
    return loaded


def _runtime(plan, command):
    loaded = _runtime_owner(plan, command)
    if plan["backend"] == "launchd-user":
        code, raw = _run([*command, "print-disabled", "gui/" + str(plan["uid"])])
        if code:
            raise ScheduleError("无法核验 launchd 启用状态。")
        matches = re.findall(r'"' + re.escape(_name(plan)) + r'"\s*=>\s*(true|false)', raw)
        if len(matches) > 1:
            raise ScheduleError("launchd 启用状态不唯一。")
        enabled = not matches or matches[0] == "false"
        return {"enabled": enabled, "active": loaded}
    name = _name(plan) + ".timer"
    if not loaded:
        return {"enabled": False, "active": False}
    enabled_code, enabled_text = _run([*command, "is-enabled", name])
    active_code, active_text = _run([*command, "is-active", name])
    enabled_text, active_text = enabled_text.strip(), active_text.strip()
    if enabled_text not in {"enabled", "disabled", "not-found"} or active_text not in {"active", "inactive", "failed", "unknown"}:
        raise ScheduleError("systemd 未返回明确的任务启用状态。")
    return {"enabled": enabled_code == 0 and enabled_text == "enabled",
            "active": active_code == 0 and active_text == "active" and loaded}


def _activate(plan, command):
    if plan["backend"] == "launchd-user":
        target = "gui/" + str(plan["uid"]) + "/" + _name(plan)
        if _runtime_owner(plan, command):
            if _run([*command, "bootout", target])[0]:
                return False
        if _run([*command, "enable", target])[0]:
            return False
        return _run([*command, "bootstrap", "gui/" + str(plan["uid"]), str(next(iter(_files(plan))))])[0] == 0
    name = _name(plan) + ".timer"
    for arguments in (["daemon-reload"], ["enable", "--now", name], ["restart", name]):
        if _run([*command, *arguments])[0]:
            return False
    return True


def _deactivate(plan, command):
    if plan["backend"] == "launchd-user":
        loaded = _runtime_owner(plan, command)
        target = "gui/" + str(plan["uid"]) + "/" + _name(plan)
        if _run([*command, "disable", target])[0]:
            return False
        return not loaded or _run([*command, "bootout", target])[0] == 0
    return _run([*command, "disable", "--now", _name(plan) + ".timer"])[0] == 0


def _public(plan, state, *, enabled=False, active=False, reason=None, previous_restored=None):
    result = {"status": state, "backend": plan["backend"], "role": plan["role"], "job_name": _name(plan),
              "state_dir": plan["state_dir"], "enabled": enabled, "scheduler_active": active,
              "timezone": "system_local", "hour": plan["hour"], "minute": plan["minute"],
              "command": _argv(plan), "manual_command": shlex.join(_argv(plan)),
              "files": [str(target) for target in _files(plan)],
              "running_update_interrupted": False, "update_success_verified": False}
    if plan["backend"] == "launchd-user":
        hour, minute, offset = _mac_time(plan)
        result.update(actual_hour=hour, actual_minute=minute, offset_minutes=offset,
                      jitter_policy="stable_offset_per_installation", requires_logged_in_gui_session=True,
                      catch_up="wake_and_login_check", persistent_across_logout=False)
    else:
        result.update(jitter_policy="random_delay_per_run", random_delay_seconds=1800,
                      catch_up="systemd_persistent", requires_user_manager=plan["backend"] == "systemd-user")
    if reason:
        result["reason"] = reason
    if previous_restored is not None:
        result["previous_schedule_restored"] = previous_restored
    return result


def install(state_dir, toolkit_directory, role, *, hour=None, minute=None, _guard=None):
    """Create/update an owned task and verify actual scheduler activation.

    Omitted time preserves an existing schedule; a first install uses 03:30.
    No credentials are accepted here. Updates themselves share the coordinator
    lock in updates.py, while this module locks only state/scheduler/.
    """
    state = path(state_dir)
    _host(role)
    with lock(_schedule_dir(state)):
        if _guard is not None:
            _guard()
        record = _read(state)
        previous = (record["pending"] or record["active"]) if record else None
        plan = _plan(state, toolkit_directory, role, hour, minute, previous)
        if previous and (previous["backend"], previous["role"]) != (plan["backend"], plan["role"]):
            raise ScheduleError("已有更新任务属于另一安装角色，未自动改绑。")
        untouched = record is None or (record["active"] is None and record["pending"] is not None
                    and all(_file(target) is None for target in _files(record["pending"])))
        if record and record["pending"] is not None and record["pending"] != plan and not untouched:
            raise ScheduleError("已有中断的调度配置；请先按原程序和时间恢复，再明确更新任务。")
        _owned(record, plan)
        _logs(plan)
        command, reason = _manager(plan)
        if _guard is not None:
            _guard()
        if command is None:
            if untouched:
                write_json(_schedule_dir(state) / RECEIPT,
                           {"format": FORMAT, "active": None, "pending": plan, "desired_enabled": True})
            return _public(plan, "action_required", reason=reason)
        _runtime_owner(plan, command, initial=untouched)
        current = _runtime(plan, command)
        if record and record["active"] == plan and record["pending"] is None and record["desired_enabled"]:
            if all(_file(target) == data for target, data in _files(plan).items()) and current == {"enabled": True, "active": True}:
                return _public(plan, "enabled", enabled=True, active=True)
        old = record["active"] if record else None
        pending = {"format": FORMAT, "active": old, "pending": plan, "desired_enabled": True}
        write_json(_schedule_dir(state) / RECEIPT, pending)
        _publish(plan, pending)
        _logs(plan, create=True)
        try:
            activated = _activate(plan, command)
            if activated:
                checked = _runtime(plan, command)
                activated = checked == {"enabled": True, "active": True}
        except SetupError:
            activated = False
        if not activated:
            restored = False
            if old:
                try:
                    _publish(old, pending)
                    operation = _activate if current == {"enabled": True, "active": True} else _deactivate
                    restored = operation(old, command) and _runtime(old, command) == current
                    if restored:
                        write_json(_schedule_dir(state) / RECEIPT,
                                   {"format": FORMAT, "active": old, "pending": None, "desired_enabled": current["enabled"]})
                except (OSError, SetupError):
                    restored = False
            return _public(plan, "action_required", reason="scheduler_activation_failed", previous_restored=restored)
        write_json(_schedule_dir(state) / RECEIPT,
                   {"format": FORMAT, "active": plan, "pending": None, "desired_enabled": True})
        return _public(plan, "enabled", enabled=True, active=True)


def status(state_dir):
    """Read both owned files and the real scheduler; never infer activation."""
    state = path(state_dir)
    record = _read(state)
    if record is None:
        return {"status": "not_installed", "enabled": False, "scheduler_active": False}
    plan = record["pending"] or record["active"]
    _owned(record)
    _logs(plan)
    command, reason = _manager(plan)
    if command is None:
        return _public(plan, "action_required", reason=reason)
    runtime = _runtime(plan, command)
    present = all(_file(target) == raw for target, raw in _files(plan).items())
    if not record["desired_enabled"] and not runtime["enabled"] and not runtime["active"]:
        return _public(plan, "disabled")
    if record["pending"] is None and present and runtime == {"enabled": True, "active": True}:
        return _public(plan, "enabled", enabled=True, active=True)
    return _public(plan, "action_required", enabled=runtime["enabled"], active=runtime["active"],
                   reason="schedule_incomplete_or_inactive")


def disable(state_dir, *, _guard=None):
    """Disable only this installation's schedule; preserve config and data."""
    state = path(state_dir)
    if _read(state) is None:
        return {"status": "not_installed", "enabled": False, "scheduler_active": False}
    with lock(_schedule_dir(state)):
        if _guard is not None:
            _guard()
        record = _read(state)
        plan = record["pending"] or record["active"]
        _owned(record)
        command, reason = _manager(plan)
        if command is None:
            return _public(plan, "action_required", reason=reason)
        loaded = _runtime_owner(plan, command)
        if _guard is not None:
            _guard()
        success = _deactivate(plan, command)
        runtime = _runtime(plan, command)
        if not success or runtime["enabled"] or runtime["active"]:
            return _public(plan, "action_required", enabled=runtime["enabled"], active=runtime["active"],
                           reason="scheduler_disable_unverified")
        record["desired_enabled"] = False
        write_json(_schedule_dir(state) / RECEIPT, record)
        result = _public(plan, "disabled")
        if plan["backend"] == "launchd-user":
            result["running_update_interrupted"] = loaded
        return result

"""Owned per-user LaunchAgents for the managed audit and workspace services.

Only a logged-in GUI domain is used. A registration file, loaded job and running
process are separate observations. This module never bootstraps the system
domain, accepts an arbitrary command, changes another user's disabled map or
claims application readiness from a PID.

Reference: Apple's Creating Launch Daemons and Agents and launchd.plist(5).
https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html
"""
from __future__ import annotations

import json
from pathlib import Path
import plistlib
import re

from provisioning import managed_services as service


def label(plan):
    return "com.red-magic." + plan["role"] + "." + plan["identity"]


def domain(plan):
    return "gui/" + str(plan["uid"])


def target(plan):
    return domain(plan) + "/" + label(plan)


def arguments(plan):
    # EnvironmentVariables alone cannot clear variables inherited from launchd.
    return [plan["env"], "-i", "HOME=" + plan["home"],
            "PATH=/usr/local/bin:/usr/bin:/bin", "LANG=en_US.UTF-8",
            *service._argv(plan)]


def file_content(plan):
    value = {"Label": label(plan), "ProgramArguments": arguments(plan),
             "RunAtLoad": True, "KeepAlive": {"SuccessfulExit": False},
             "ThrottleInterval": 10, "ExitTimeOut": 20, "Umask": 0o077,
             "WorkingDirectory": "/", "ProcessType": "Background",
             "AbandonProcessGroup": False, "StandardInPath": "/dev/null",
             "StandardOutPath": "/dev/null", "StandardErrorPath": "/dev/null"}
    return plistlib.dumps(value, fmt=plistlib.FMT_XML, sort_keys=True)


def manager(plan):
    binary = service._tool("launchctl")
    if binary is None:
        return None, "launchctl_unavailable"
    code, _ = service._run([binary, "print", domain(plan)])
    return ([binary], None) if code == 0 else (None, "macos_gui_session_unavailable")


def _text(value):
    value = value.strip()
    if value.startswith('"'):
        try:
            value = json.loads(value)
        except (ValueError, TypeError):
            raise service.ServiceError("launchd 返回了不受支持的路径或参数格式。") from None
    if not isinstance(value, str) or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise service.ServiceError("launchd 返回了异常的路径或参数。")
    return value


def _parse(raw, plan):
    """Read only first-level fields; nested environment keys cannot spoof them.

    launchctl print is a diagnostic format. An unknown, truncated or changed
    layout fails closed and requires native acceptance on that macOS version.
    """
    lines = raw.splitlines()
    if not lines or lines[0].strip() != target(plan) + " = {":
        raise service.ServiceError("launchd 未返回当前服务的可核验状态。")
    values, argv, depth, in_arguments, ended = {}, None, 1, False, False
    wanted = {"path", "program", "state", "pid", "runs"}
    for line in lines[1:]:
        item = line.strip()
        if ended:
            if item:
                raise service.ServiceError("launchd 服务状态含额外内容。")
            continue
        if in_arguments:
            if item == "}":
                in_arguments = False
                depth -= 1
            else:
                if not item or item in {"{", "}"} or len(argv) >= 64:
                    raise service.ServiceError("launchd 服务参数格式不正确。")
                argv.append(_text(item))
            continue
        if item == "}":
            depth -= 1
            if depth == 0:
                ended = True
            elif depth < 0:
                raise service.ServiceError("launchd 服务状态结构不正确。")
            continue
        if depth == 1:
            key, separator, value = item.partition(" = ")
            if separator and key == "arguments" and value == "{":
                if argv is not None:
                    raise service.ServiceError("launchd 返回了重复的服务参数。")
                argv, in_arguments = [], True
                depth += 1
                continue
            if separator and key in wanted:
                if key in values:
                    raise service.ServiceError("launchd 返回了重复的服务状态。")
                values[key] = _text(value)
        if item.endswith("{"):
            depth += 1
    if not ended or depth or in_arguments or argv is None:
        raise service.ServiceError("launchd 服务状态不完整。")
    if not {"path", "program", "state", "runs"} <= values.keys():
        raise service.ServiceError("launchd 服务状态缺少必要字段。")
    if (values["state"] not in {"running", "not running", "waiting", "spawn scheduled", "exited"}
            or not re.fullmatch(r"[0-9]{1,12}", values["runs"])
            or "pid" in values and not re.fullmatch(r"[0-9]{1,12}", values["pid"])):
        raise service.ServiceError("launchd 服务状态格式不正确。")
    return values, argv


def _enabled(plan, command):
    code, raw = service._run([*command, "print-disabled", domain(plan)])
    lines = raw.splitlines()
    if code or not lines or lines[0].strip() != "disabled services = {" or lines[-1].strip() != "}":
        raise service.ServiceError("无法核验 launchd 自动启动状态。")
    values = {}
    for row in lines[1:-1]:
        if not row.strip():
            continue
        match = re.fullmatch(r'\s*"([^"\x00-\x1f]+)"\s*=>\s*(true|false)\s*', row)
        if not match or match[1] in values:
            raise service.ServiceError("launchd 自动启动状态不完整或不唯一。")
        values[match[1]] = match[2]
    # A missing override means enabled by launchd; only an owned file makes it
    # a persistent registration for this installation.
    return values.get(label(plan)) != "true"


def _matching_plans(plan):
    record = service._read(Path(plan["state_dir"]), plan["role"])
    result = [plan]
    if record:
        for key in ("active", "pending"):
            if record[key] is not None and record[key] not in result:
                result.append(record[key])
    return result


def runtime(plan, command, *, initial=False):
    code, raw = service._run([*command, "print", target(plan)])
    enabled = _enabled(plan, command)
    if code:
        # 113 is launchctl's service-not-found result. A manager failure or
        # malformed command must never look like an empty/stopped instance.
        if code != 113 or service._run([*command, "print", domain(plan)])[0] != 0:
            raise service.ServiceError("launchd 未确认后台服务是否存在，未接管。")
        return {"enabled": enabled and service._file(service._file_path(plan)) is not None,
                "active": False, "process_id": 0, "restart_count": 0,
                "active_state": "inactive", "sub_state": "not_loaded", "loaded": False}
    values, argv = _parse(raw, plan)
    if (initial or values["path"] != str(service._file_path(plan))
            or not any(values["program"] == item["env"] and argv == arguments(item)
                       for item in _matching_plans(plan))):
        raise service.ServiceError("同名 launchd 服务的路径或启动参数不属于本安装，未接管。")
    pid = int(values.get("pid", "0"))
    active = values["state"] == "running" and pid > 0
    if values["state"] == "running" and not pid or values["state"] != "running" and pid:
        raise service.ServiceError("launchd 进程与运行状态不一致。")
    return {"enabled": enabled, "active": active, "process_id": pid,
            "restart_count": max(0, int(values["runs"]) - 1),
            "active_state": "active" if active else "activating" if values["state"] in {"waiting", "spawn scheduled"} else "inactive",
            "sub_state": "running" if active else values["state"], "loaded": True}


def set_runtime(plan, command, *, enabled, running, restart=False):
    current = runtime(plan, command)
    job = target(plan)
    if current["loaded"] and (restart or not running):
        if service._run([*command, "bootout", job], timeout=30)[0]:
            return False
        current = runtime(plan, command)
        if current["loaded"] or current["process_id"]:
            return False
    if running:
        # Explicit one-time start of a disabled registration temporarily enables
        # loading; the disabled map is restored before reporting success.
        if service._run([*command, "enable", job])[0]:
            return False
        if not current["loaded"]:
            if service._run([*command, "bootstrap", domain(plan), str(service._file_path(plan))], timeout=40)[0]:
                if not enabled:
                    service._run([*command, "disable", job])
                return False
        elif not current["active"]:
            if service._run([*command, "kickstart", job], timeout=40)[0]:
                if not enabled:
                    service._run([*command, "disable", job])
                return False
        checked = service._wait_running(plan, command)
        if not enabled and service._run([*command, "disable", job])[0]:
            return False
        if not checked["active"]:
            return False
    else:
        if service._run([*command, "enable" if enabled else "disable", job])[0]:
            return False
    checked = runtime(plan, command)
    return service._state_matches(checked, enabled=enabled, running=running)

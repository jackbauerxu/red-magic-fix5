"""Scoped, honest single-user acceptance records.

An official CLI's local auth status is not an inference test. A nonce-bearing
file can corroborate the operator's account of a task, but cannot establish
which process/model created it. Such task and reconnection steps are always
labelled user_attested, never silently promoted to automated verification.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shlex
import socket
import stat
import sys

from provisioning import personal_client, project_recovery
from provisioning.common import (ActionRequired, InputCancelled, SetupError, json_object,
                                 lock, path, private_dir, read_private, write_json)


DEFAULT_STATE = "~/.config/red-magic/acceptance"
FORMAT = "red-magic-single-user-acceptance-v1"
STEPS = ("installation", "model_task", "reconnection", "file_recovery")
LABELS = {"installation": "安装与本地登录检查", "model_task": "实际模型任务",
          "reconnection": "断线或退出后重新连接", "file_recovery": "项目文件加密备份恢复"}


def _machine(state, *, create=False):
    filename = state / "machine-id"
    previous = read_private(filename, missing=True)
    if previous is None:
        if not create:
            raise ActionRequired("验收机器标识缺失；已保留原记录，未自动重新登记。")
        from provisioning.common import write_private
        previous = (secrets.token_hex(16) + "\n").encode()
        write_private(filename, previous)
    try:
        token = previous.decode("ascii").strip()
    except UnicodeError:
        raise SetupError("验收机器标识无效，未沿用其他机器的结果。") from None
    if not re.fullmatch(r"[0-9a-f]{32}", token):
        raise SetupError("验收机器标识无效，未沿用其他机器的结果。")
    # This is a local scope marker, not remotely attested machine identity.
    host = socket.gethostname()
    return {"installation_id": token, "hostname": host, "platform": platform.system(),
            "user_id": os.geteuid(), "machine_identity_attested": False}


def _project_binding(project):
    project = project_recovery.project_path(project)
    info = project.lstat()
    return {"path": str(project), "device": info.st_dev, "inode": info.st_ino}


def _empty_step():
    return {"status": "not_run", "evidence_type": "not_run"}


def _result(value, *, update=True):
    passed = all(value["steps"][name].get("status") == "passed" for name in STEPS)
    value["result"] = "user_acceptance_recorded" if passed else "pending"
    value["automated_production_acceptance"] = False
    value["actual_model_provider_verified"] = False
    value["remote_ssh_reconnection_automatically_verified"] = False
    if update:
        value["updated_at"] = project_recovery._now()
    return value


def _read(state):
    raw = read_private(state / "acceptance.json", missing=True)
    if raw is None:
        return None
    value = json_object(raw)
    if (value.get("schema") != 1 or value.get("format") != FORMAT
            or not isinstance(value.get("steps"), dict) or set(value["steps"]) != set(STEPS)
            or not isinstance(value.get("scope"), dict) or not isinstance(value.get("challenge"), dict)
            or not isinstance(value.get("acceptance_id"), str)
            or not re.fullmatch(r"[0-9a-f]{32}", value["acceptance_id"])):
        raise SetupError("单人验收记录格式无效。")
    for name, row in value["steps"].items():
        if (not isinstance(row, dict) or row.get("status") not in {"not_run", "passed", "failed"}
                or row.get("evidence_type") not in {"not_run", "automated", "user_attested"}):
            raise SetupError("单人验收证据类型无效。")
        if row["status"] == "passed" and row["evidence_type"] != (
                "user_attested" if name in {"model_task", "reconnection"} else "automated"):
            raise SetupError("单人验收不能把人工确认提升为自动模型或重连验证。")
    challenge = value["challenge"]
    if (set(challenge) != {"nonce", "filename"} or not isinstance(challenge.get("nonce"), str)
            or not re.fullmatch(r"[0-9a-f]{32}", challenge["nonce"])
            or challenge.get("filename") != ".red-magic-acceptance-" + challenge["nonce"] + ".txt"):
        raise SetupError("单人验收任务标记无效。")
    return _result(value, update=False)


def _validate_scope(value, state, project, workspace=None):
    if (value["scope"].get("machine") != _machine(state)
            or value["scope"].get("project") != _project_binding(project)):
        raise ActionRequired("验收记录与本机或项目身份不一致；请为当前实际环境新建独立 --state-dir 验收。")
    if workspace is not None and value["scope"].get("workspace") != workspace:
        raise ActionRequired("验收的工作区名称与原记录不同，请使用独立的验收目录。")


def _installation(personal_state):
    try:
        personal_state = path(personal_state)
        installation = personal_client.read_installation(personal_state)
        if installation is None:
            return {"status": "not_run", "evidence_type": "not_run",
                    "reason": "personal_installation_missing"}
        journal = json_object(read_private(personal_state / "installer.json"))
        plan = personal_client._validate_plan(journal["plan"], personal_state)
        application = personal_client._cached_application(plan)
        authentication = personal_client._status(application, plan)
        return {"status": "passed" if authentication["loggedIn"] else "failed",
                "evidence_type": "automated", "scope": "local_official_cli_and_auth_status",
                "checked_at": project_recovery._now(), "version": application["version"],
                "official_login_observed": bool(authentication["loggedIn"]),
                "model_request_sent": False, "subscription_entitlement_verified": False}
    except (SetupError, OSError, ValueError, KeyError, personal_client.claude_setup.ClaudeSetupError):
        return {"status": "failed", "evidence_type": "automated",
                "scope": "local_official_cli_and_auth_status", "checked_at": project_recovery._now(),
                "reason": "local_installation_or_auth_check_failed", "model_request_sent": False}


def _new_record(state, project, personal_state, workspace=None):
    if workspace is not None and (not isinstance(workspace, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", workspace)):
        raise SetupError("工作区标识只接受 1–64 位字母、数字、下划线和连字符。")
    nonce = secrets.token_hex(16)
    value = {"schema": 1, "format": FORMAT, "acceptance_id": secrets.token_hex(16),
             "created_at": project_recovery._now(),
             "scope": {"machine": _machine(state, create=True), "project": _project_binding(project),
                       "workspace": workspace, "personal_state": str(path(personal_state)),
                       "scope_note": "仅当前机器与项目；不代表其他服务器、虚拟机或用户已验收"},
             "challenge": {"nonce": nonce, "filename": ".red-magic-acceptance-" + nonce + ".txt"},
             "steps": {name: _empty_step() for name in STEPS}}
    value["steps"]["installation"] = _installation(personal_state)
    return _result(value)


def begin(project, state_dir, *, personal_state=None, workspace=None):
    project_recovery._normal_user()
    project = project_recovery.project_path(project)
    state = path(state_dir)
    if state.is_relative_to(project):
        raise SetupError("验收记录目录应放在项目外，避免混入源码与备份。")
    state = private_dir(state)
    personal_state = personal_state or personal_client.DEFAULT_STATE
    with lock(state):
        value = _read(state)
        if value is not None:
            _validate_scope(value, state, project, workspace)
            if value["scope"]["personal_state"] != str(path(personal_state)):
                raise SetupError("个人入口与原验收绑定不同，未改绑。")
            value["steps"]["installation"] = _installation(personal_state)
            value = _result(value)
        else:
            value = _new_record(state, project, personal_state, workspace)
        write_json(state / "acceptance.json", value)
        return value


def _evidence(value):
    project = project_recovery.project_path(value["scope"]["project"]["path"])
    filename = project / value["challenge"]["filename"]
    try:
        before = filename.lstat()
    except FileNotFoundError:
        raise ActionRequired("尚未找到本轮任务文件；请先在实际 Claude Code 会话中完成下面的任务。") from None
    if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
            or before.st_nlink != 1 or before.st_size > 1024):
        raise SetupError("验收任务文件不是本人持有的小型普通文件。")
    fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if project_recovery._signature(os.fstat(fd)) != project_recovery._signature(before):
            raise SetupError("验收任务文件在打开期间改变。")
        raw = os.read(fd, 1025)
        if (project_recovery._signature(os.fstat(fd)) != project_recovery._signature(before)
                or project_recovery._signature(filename.lstat()) != project_recovery._signature(before)):
            raise SetupError("验收任务文件在检查期间改变。")
    finally:
        os.close(fd)
    if raw not in {value["challenge"]["nonce"].encode(), (value["challenge"]["nonce"] + "\n").encode()}:
        raise ActionRequired("任务文件内容与本轮标记不一致，请完成本轮任务后重试。")
    return {"path": str(filename), "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}


def attest_task(project, state_dir, *, confirmed=False):
    if confirmed is not True:
        raise ActionRequired("必须由本人确认已在实际 Claude Code 会话中完成任务，不能根据安装状态自动通过。")
    state = private_dir(state_dir)
    with lock(state):
        value = _read(state)
        if value is None:
            raise ActionRequired("请先开始本机单人验收。")
        _validate_scope(value, state, project)
        if value["steps"]["installation"]["status"] != "passed":
            raise ActionRequired("安装与本地官方登录检查尚未通过；先完成个人入口，再继续本轮验收。")
        evidence = _evidence(value)
        value["steps"]["model_task"] = {"status": "passed", "evidence_type": "user_attested",
            "attested_at": project_recovery._now(), "operator_statement": "本人在实际 Claude Code 会话中完成了指定任务",
            "file_check": {"evidence_type": "automated", **evidence},
            "provider_response_automatically_verified": False}
        # A new task requires a new reconnect observation, even when a previous
        # manual acceptance exists. Never carry a stale reconnect proof forward.
        value["steps"]["reconnection"] = _empty_step()
        write_json(state / "acceptance.json", _result(value))
        return value


def attest_reconnection(project, state_dir, *, confirmed=False, kind="personal-reopen"):
    if confirmed is not True or kind not in {"personal-reopen", "ssh-tmux"}:
        raise ActionRequired("请由本人在退出并重新打开后确认重连类型；不能自动代替实际重连。")
    state = private_dir(state_dir)
    with lock(state):
        value = _read(state)
        if value is None:
            raise ActionRequired("请先开始本机单人验收。")
        _validate_scope(value, state, project)
        if value["steps"]["model_task"]["status"] != "passed":
            raise ActionRequired("先完成并记录本轮实际模型任务，再检查退出后的重连。")
        evidence = _evidence(value)
        if evidence != {key: value["steps"]["model_task"]["file_check"][key] for key in ("path", "sha256", "bytes")}:
            raise ActionRequired("重连后的任务文件与先前记录不同，请核对项目和文件。")
        installation = _installation(value["scope"]["personal_state"])
        value["steps"]["installation"] = installation
        if installation["status"] != "passed":
            write_json(state / "acceptance.json", _result(value))
            raise ActionRequired("重连后的本地官方登录检查未通过，结果保持待完成。")
        value["steps"]["reconnection"] = {"status": "passed", "evidence_type": "user_attested",
            "kind": kind, "attested_at": project_recovery._now(),
            "file_check": {"evidence_type": "automated", **evidence},
            "operator_statement": "本人已退出或断开，再重新连接同一项目并继续操作",
            "network_disconnect_automatically_verified": False}
        write_json(state / "acceptance.json", _result(value))
        return value


def record_drill(project, state_dir, recovery_state, passphrase):
    state = private_dir(state_dir)
    # A potentially long encryption operation does not hold the acceptance
    # lock. Bind the exact run before it, then check the run again on writeback.
    with lock(state):
        value = _read(state)
        if value is None:
            raise ActionRequired("请先开始本机单人验收。")
        _validate_scope(value, state, project)
        identity = value["acceptance_id"]
    drill = project_recovery.recovery_drill(project, recovery_state, passphrase)
    with lock(state):
        value = _read(state)
        if value is None or value["acceptance_id"] != identity:
            raise SetupError("验收记录在恢复演练期间改变，未把结果记到另一轮验收。")
        _validate_scope(value, state, project)
        value["steps"]["file_recovery"] = {"status": "passed", "evidence_type": "automated",
            "checked_at": project_recovery._now(), "scope": "selected_project_with_recorded_exclusions",
            "backup_file": drill["backup"]["file"], "backup_sha256": drill["backup"]["sha256"],
            "manifest_sha256": drill["backup"]["manifest_sha256"],
            "restored_directory": drill["restore"]["destination"],
            "files": drill["restore"]["files"], "excluded_count": drill["backup"]["excluded_count"],
            "original_project_overwritten": False, "whole_machine_restore": False}
        write_json(state / "acceptance.json", _result(value))
        return value


def status(state_dir):
    state = path(state_dir)
    if not state.exists():
        return {"schema": 1, "format": FORMAT, "result": "not_started", "steps": {name: _empty_step() for name in STEPS},
                "automated_production_acceptance": False, "actual_model_provider_verified": False}
    value = _read(state)
    if value is None:
        return {"schema": 1, "format": FORMAT, "result": "not_started", "steps": {name: _empty_step() for name in STEPS},
                "automated_production_acceptance": False, "actual_model_provider_verified": False}
    _validate_scope(value, state, value["scope"]["project"]["path"])
    return value


def _show(value, state, simple):
    if not simple:
        print(json.dumps(value, ensure_ascii=False, indent=2))
        return
    print("\nRed Magic · 单人实际使用验收")
    statuses = {"not_run": "尚未完成", "failed": "检查未通过", "passed": "已记录"}
    kinds = {"not_run": "未执行", "automated": "程序实际检查", "user_attested": "本人确认＋文件核对"}
    for name in STEPS:
        step = value["steps"][name]
        print(LABELS[name] + "：" + statuses[step["status"]] + "（" + kinds[step["evidence_type"]] + "）")
    if "scope" in value:
        print("本轮项目：" + value["scope"]["project"]["path"])
        print("结果只适用于这台机器和这个项目；其他 VPS/虚拟机需要在目标环境另行验收。")
    if value["result"] == "user_acceptance_recorded":
        print("单人验收记录已完整；模型任务和重连包含本人确认，不表示系统自动验证了供应商或生产环境。")
    else:
        print("单人验收尚未完成，不能据此宣布真实使用验收通过。")
    print("验收记录：" + str(state / "acceptance.json"))


def _instructions(value, state):
    challenge = value["challenge"]
    print("\n请在 Red Magic 打开本轮项目，向实际 Claude Code 会话发送：")
    print("在当前项目根目录创建 " + challenge["filename"] + "，文件内容只写 " + challenge["nonce"] + "，不要修改其他文件。")
    print("完成后选择“记录实际任务”；它会核对文件，并要求本人确认任务来源。")
    print("随后退出并重新打开；远程工作区应断开 SSH 后重新连接同一 tmux 会话，再记录重连。")
    print("最后执行“项目恢复演练”，备份并恢复到新的目录，不覆盖原项目。")


def _confirm(args, flag, message):
    if getattr(args, flag, False):
        return True
    if getattr(args, "no_prompt", False) or not sys.stdin.isatty():
        raise ActionRequired("这一项需要本人明确确认；未把未执行的步骤记为通过。")
    try:
        value = input(message + "\n输入 CONFIRM 确认，其他输入返回：").strip()
    except (EOFError, KeyboardInterrupt):
        raise InputCancelled("已返回，待完成验收记录保留。") from None
    if value != "CONFIRM":
        raise InputCancelled("已返回，待完成验收记录保留。")
    return True


def add_parser(sub):
    parser = sub.add_parser("acceptance", help="Red Magic 单人真实使用验收记录")
    parser.add_argument("--action", choices=("begin", "record-task", "record-reconnect", "drill", "status"), default="begin")
    parser.add_argument("--project", help="本轮验收的实际项目")
    parser.add_argument("--state-dir", help="本机、该项目专用验收目录")
    parser.add_argument("--personal-state-dir", help="本人的个人入口记录目录")
    parser.add_argument("--workspace", help="可选的远程工作区标识，仅用于绑定记录")
    parser.add_argument("--recovery-state-dir", help="项目加密备份目录")
    parser.add_argument("--passphrase-file", help="私有备份口令文件")
    parser.add_argument("--attest-task", action="store_true", help="明确声明本人已通过实际 Claude Code 完成本轮任务；仍按人工声明记录")
    parser.add_argument("--attest-reconnect", action="store_true", help="明确声明本人已退出后重新连接；仍按人工声明记录")
    parser.add_argument("--reconnect-kind", choices=("personal-reopen", "ssh-tmux"), default="personal-reopen")
    parser.add_argument("--no-prompt", action="store_true")
    parser.add_argument("--simple", action="store_true")
    return parser


def run(args, installer):
    project_recovery._normal_user()
    state = path(getattr(args, "state_dir", None) or DEFAULT_STATE)
    action = getattr(args, "action", "begin")
    if action == "status":
        value = status(state)
    else:
        previous = _read(state) if state.exists() else None
        if getattr(args, "project", None) is None and previous is not None:
            project = project_recovery.project_path(previous["scope"]["project"]["path"])
        else:
            project = project_recovery.select_project(args, installer)
        if action == "begin":
            value = begin(project, state, personal_state=getattr(args, "personal_state_dir", None),
                          workspace=getattr(args, "workspace", None))
        elif action == "record-task":
            value = attest_task(project, state, confirmed=_confirm(args, "attest_task",
                "我已在本轮项目的实际 Claude Code 会话中完成指定任务，并看到了正常回复。"))
        elif action == "record-reconnect":
            value = attest_reconnection(project, state, confirmed=_confirm(args, "attest_reconnect",
                "我已退出或断开后重新连接同一项目，确认任务文件仍存在并能继续操作。"),
                kind=getattr(args, "reconnect_kind", "personal-reopen"))
        else:
            for description in project_recovery.EXCLUSION_DESCRIPTION:
                print(description)
            value = record_drill(project, state, getattr(args, "recovery_state_dir", None) or project_recovery.DEFAULT_STATE,
                                 project_recovery.ask_password(args, confirm=True))
    _show(value, state, getattr(args, "simple", False))
    if action == "begin":
        _instructions(value, state)
    return 0

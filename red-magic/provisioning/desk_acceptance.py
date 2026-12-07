"""Scoped managed-workspace acceptance with explicit human evidence.

This module never starts a model task, a service or a reboot. A task marker
corroborates an operator statement; a changed kernel boot marker plus a healthy
service does not independently prove automatic startup. Current configuration
and historical acceptance are kept distinct, and status is strictly read-only.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import platform
import re
import secrets
import stat
import subprocess

from provisioning import acceptance, desk_doctor, desk_recovery, managed_services, project_recovery
from provisioning.common import ActionRequired, SetupError, json_object, lock, path, private_dir, read_private, write_json


FORMAT = "red-magic-desk-acceptance-v1"
STEPS = ("installation", "model_task", "reconnection", "file_recovery", "reboot")
LABELS = {"installation": "工作区运行条件检查", "model_task": "本人完成实际开发任务",
          "reconnection": "本人断线后重连原工作区", "file_recovery": "项目文件加密备份恢复",
          "reboot": "实际重启后的服务与项目核对"}
HUMAN_STEPS = {"model_task", "reconnection", "reboot"}
HEX = re.compile(r"[0-9a-f]{64}\Z")
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
FALSE_FLAGS = ("automated_production_acceptance", "actual_model_provider_verified", "public_workspace_verified",
               "network_disconnect_automatically_verified", "automatic_service_start_independently_verified",
               "unattended_boot_verified", "model_request_sent", "service_started", "reboot_executed")


def _empty_step():
    return {"status": "not_run", "evidence_type": "not_run"}


def _paths(desk_state, state_dir):
    if platform.system() not in {"Linux", "Darwin"} or os.geteuid() == 0:
        raise ActionRequired("受管工作区验收请使用该客户的普通 Linux 或 macOS 系统用户。")
    desk, state = path(desk_state), path(state_dir)
    if state == desk or desk.is_relative_to(state) or state.is_relative_to(desk / "instance"):
        raise SetupError("验收记录应使用独立目录，例如工作区状态目录下的 acceptance，不能覆盖实例或其父目录。")
    return desk, state


def _directory(value, *, missing=False):
    folder = path(value)
    try:
        info = folder.lstat()
    except FileNotFoundError:
        if missing:
            return None
        raise ActionRequired("验收记录目录不存在，请先开始此工作区的验收。") from None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise SetupError("验收记录目录必须属于当前用户且仅本人可访问。")
    return folder


def _scope(desk, state, project, *, create_machine=False):
    project = project_recovery.project_path(project)
    if state.is_relative_to(project) or project.is_relative_to(state):
        raise SetupError("项目与验收记录必须位于彼此独立的目录，不能互相包含。")
    checked = desk_recovery.preflight(desk, require_stopped=False)
    instance = path(desk / "instance")
    info = instance.lstat()
    raw = read_private(instance / "instance.json", maximum=2 * 1024 * 1024)
    record = json_object(raw)
    adapter = record.get("source_adapter")
    if (not isinstance(adapter, str) or not HEX.fullmatch(adapter)
            or record.get("customer_id") != checked["customer_id"]
            or record.get("binding_id") != checked["binding_id"]):
        raise SetupError("实例来源或客户记录不完整，未建立验收。")
    return {
        "machine": acceptance._machine(state, create=create_machine),
        "desk_state": str(desk),
        "instance": {"path": str(instance), "device": info.st_dev, "inode": info.st_ino,
                     "record_sha256": hashlib.sha256(raw).hexdigest(), "adapter": adapter,
                     "version": record.get("version"), "upstream_commit": record.get("commit")},
        "customer_id": checked["customer_id"], "binding_id": checked["binding_id"],
        "audit_origin_sha256": checked["audit_origin_sha256"],
        "project": acceptance._project_binding(project),
    }


def _result(value, *, update=False):
    value["result"] = "user_acceptance_recorded" if all(value["steps"][name]["status"] == "passed" for name in STEPS) else "pending"
    value.update({name: False for name in FALSE_FLAGS})
    if update:
        value["updated_at"] = project_recovery._now()
    return value


def _missing():
    return {"schema": 1, "format": FORMAT, "product": "Red Magic", "role": "desk",
            "result": "not_started", "steps": {name: _empty_step() for name in STEPS},
            **{name: False for name in FALSE_FLAGS}}


def _read(state):
    if _directory(state, missing=True) is None:
        return None
    raw = read_private(state / "acceptance.json", missing=True, maximum=2 * 1024 * 1024)
    if raw is None:
        return None
    value = json_object(raw)
    try:
        if (type(value.get("schema")) is not int or value["schema"] != 1 or value.get("format") != FORMAT
                or value.get("role") != "desk" or value.get("product") != "Red Magic"
                or not isinstance(value.get("acceptance_id"), str)
                or not re.fullmatch(r"[0-9a-f]{32}", value["acceptance_id"])
                or not isinstance(value.get("scope"), dict) or not isinstance(value.get("steps"), dict)
                or set(value["steps"]) != set(STEPS)
                or any(value.get(name) is not False for name in FALSE_FLAGS)):
            raise ValueError()
        challenge = value["challenge"]
        if (not isinstance(challenge, dict) or set(challenge) != {"nonce", "filename"}
                or not isinstance(challenge["nonce"], str) or not re.fullmatch(r"[0-9a-f]{32}", challenge["nonce"])
                or challenge["filename"] != ".red-magic-acceptance-" + challenge["nonce"] + ".txt"):
            raise ValueError()
        for name, step in value["steps"].items():
            if (not isinstance(step, dict) or step.get("status") not in {"not_run", "passed", "failed"}
                    or step.get("evidence_type") not in {"not_run", "automated", "user_attested"}):
                raise ValueError()
            if step["status"] == "not_run" and step["evidence_type"] != "not_run":
                raise ValueError()
            if step["status"] == "passed" and step["evidence_type"] != ("user_attested" if name in HUMAN_STEPS else "automated"):
                raise ValueError()
            if name in {"model_task", "reconnection", "reboot"} and step["status"] == "passed":
                proof = step["file_check"]
                if (not isinstance(proof, dict) or proof.get("evidence_type") != "automated"
                        or not isinstance(proof.get("sha256"), str) or not HEX.fullmatch(proof["sha256"])
                        or type(proof.get("bytes")) is not int or proof["bytes"] not in {32, 33}
                        or proof.get("path") != str(Path(value["scope"]["project"]["path"]) / challenge["filename"])):
                    raise ValueError()
        prepared = value.get("reboot_preparation")
        if prepared is not None and (not isinstance(prepared, dict)
                or not isinstance(prepared.get("boot_id_sha256"), str) or not HEX.fullmatch(prepared["boot_id_sha256"])
                or not isinstance(prepared.get("service"), dict)):
            raise ValueError()
    except (ValueError, TypeError, KeyError):
        raise SetupError("受管工作区验收记录不完整，或把人工声明提升为自动证明；已保留原记录。") from None
    return _result(value)


def _assert_scope(value, desk, state):
    try:
        actual = _scope(desk, state, value["scope"]["project"]["path"])
    except (KeyError, TypeError):
        raise SetupError("验收范围记录不完整。") from None
    if value["scope"] != actual:
        raise ActionRequired("工作区、客户、来源版本、项目或机器身份已变化；原记录仅作历史，请使用新的独立验收目录。")


def preflight(desk_state, state_dir, *, require_stopped=False):
    """Check an existing round without creating state, locks or network calls."""
    if type(require_stopped) is not bool:
        raise SetupError("停止状态检查选项必须为布尔值。")
    desk, state = _paths(desk_state, state_dir)
    value = _read(state)
    if value is None:
        raise ActionRequired("请先开始此客户工作区的验收，再记录后续步骤。")
    _assert_scope(value, desk, state)
    if require_stopped:
        desk_recovery.preflight(desk, require_stopped=True)
    return value


def status(desk_state, state_dir):
    desk, state = _paths(desk_state, state_dir)
    value = _read(state)
    if value is None:
        return _missing()
    _assert_scope(value, desk, state)
    return value


def _save(value, desk, state):
    _assert_scope(value, desk, state)
    write_json(state / "acceptance.json", _result(value, update=True))
    return value


def _diagnostic(desk):
    checked = desk_doctor.check(desk, offline=False)
    passed = (checked.get("status") == "ready" and checked.get("local_application_ready") is True
              and checked.get("audit_ingress_ready") is True and checked.get("model_called") is False
              and checked.get("provider_verified") is False and checked.get("public_workspace_verified") is False)
    # The checked API intentionally exposes only fixed diagnostics and a small
    # metadata allowlist. Persist the result of this actual check, never a
    # caller-supplied arbitrary success record.
    details = {key: checked.get(key) for key in ("status", "checked_at", "offline", "checks", "next_actions",
               "local_application_ready", "audit_ingress_ready", "scope", "elapsed_seconds")}
    return {"status": "passed" if passed else "failed", "evidence_type": "automated",
            "checked_at": project_recovery._now(), "scope": "managed_workspace_operational_snapshot",
            "diagnostic": details, "model_request_sent": False, "public_workspace_verified": False}


def _fresh_diagnostic(value, desk, state):
    _assert_scope(value, desk, state)
    value["steps"]["installation"] = _diagnostic(desk)
    _assert_scope(value, desk, state)
    if value["steps"]["installation"]["status"] != "passed":
        _save(value, desk, state)
        raise ActionRequired("当前工作区运行条件未通过；检查结果已记录，未把后续验收标为通过。")


def begin(desk_state, project, state_dir):
    desk, state = _paths(desk_state, state_dir)
    project = project_recovery.project_path(project)
    if state.is_relative_to(project) or project.is_relative_to(state):
        raise SetupError("验收记录与项目必须使用彼此独立的目录。")
    # Validate the actual desk before writing a new state or local marker.
    desk_recovery.preflight(desk, require_stopped=False)
    _directory(state, missing=True)
    state = private_dir(state)
    with lock(state):
        value = _read(state)
        if value is None:
            if (state / "machine-id").exists():
                raise ActionRequired("此验收目录已有未配对的机器标记，请保留现场并选择新的独立目录。")
            scope = _scope(desk, state, project, create_machine=True)
            nonce = secrets.token_hex(16)
            value = {"schema": 1, "format": FORMAT, "product": "Red Magic", "role": "desk",
                     "acceptance_id": secrets.token_hex(16), "created_at": project_recovery._now(),
                     "scope": scope, "challenge": {"nonce": nonce, "filename": ".red-magic-acceptance-" + nonce + ".txt"},
                     "steps": {name: _empty_step() for name in STEPS}, "reboot_preparation": None}
            _result(value)
            # Publish a pending round before the bounded network check. A
            # cancelled probe can then resume this exact challenge rather than
            # leaving a marker without its corresponding acceptance record.
            _save(value, desk, state)
        else:
            _assert_scope(value, desk, state)
            if value["scope"]["project"] != acceptance._project_binding(project):
                raise ActionRequired("本轮已绑定另一个项目，请为新项目使用独立的验收目录。")
        value["steps"]["installation"] = _diagnostic(desk)
        return _save(value, desk, state)


def _confirmed(confirmed, message):
    if confirmed is not True:
        raise ActionRequired(message)


def _require(value, names):
    if any(value["steps"][name]["status"] != "passed" for name in names):
        raise ActionRequired("请先完成本轮前面的验收步骤；没有沿用其他项目或其他机器的结果。")


def _file_evidence(value, *, same_as_task=False):
    proof = acceptance._evidence(value)
    if same_as_task:
        prior = value["steps"]["model_task"].get("file_check", {})
        if proof != {name: prior.get(name) for name in ("path", "sha256", "bytes")}:
            raise ActionRequired("当前项目任务文件与本轮实际任务记录不同，未通过后续验收。")
    return {"evidence_type": "automated", **proof}


def record_task(desk_state, state_dir, *, confirmed=False):
    _confirmed(confirmed, "请由本人确认已在此受管工作区实际完成指定任务，并看到了正常回复。")
    desk, state = _paths(desk_state, state_dir)
    preflight(desk, state)
    with lock(state):
        value = preflight(desk, state)
        _require(value, ("installation",))
        proof = _file_evidence(value)
        _fresh_diagnostic(value, desk, state)
        value["steps"]["model_task"] = {"status": "passed", "evidence_type": "user_attested",
            "attested_at": project_recovery._now(), "file_check": proof,
            "operator_statement": "本人在该客户受管工作区实际完成了指定开发任务，并看到了正常回复",
            "provider_response_automatically_verified": False}
        for name in ("reconnection", "file_recovery", "reboot"):
            value["steps"][name] = _empty_step()
        value["reboot_preparation"] = None
        return _save(value, desk, state)


def record_reconnect(desk_state, state_dir, *, confirmed=False):
    _confirmed(confirmed, "请由本人实际断开后重连同一工作区，确认原项目与会话可继续操作。")
    desk, state = _paths(desk_state, state_dir)
    preflight(desk, state)
    with lock(state):
        value = preflight(desk, state)
        _require(value, ("model_task",))
        proof = _file_evidence(value, same_as_task=True)
        _fresh_diagnostic(value, desk, state)
        value["steps"]["reconnection"] = {"status": "passed", "evidence_type": "user_attested",
            "kind": "managed_workspace", "attested_at": project_recovery._now(), "file_check": proof,
            "operator_statement": "本人已断开后重新连接同一受管工作区，确认原项目和会话可继续操作",
            "network_disconnect_automatically_verified": False, "active_session_independently_verified": False}
        value["steps"]["reboot"] = _empty_step()
        value["reboot_preparation"] = None
        return _save(value, desk, state)


def recovery_drill(desk_state, state_dir, recovery_state, passphrase):
    desk, state = _paths(desk_state, state_dir)
    preflight(desk, state, require_stopped=True)
    recovery = path(recovery_state)
    if (recovery == desk or desk.is_relative_to(recovery) or recovery.is_relative_to(desk / "instance")
            or recovery.is_relative_to(state) or state.is_relative_to(recovery)):
        raise SetupError("项目恢复演练目录必须独立于工作区实例与验收记录。")
    # Lock order agrees with the desk's existing mutation boundaries. The
    # application cannot run while a project snapshot is being accepted.
    with desk_recovery._stopped_instance(desk), lock(state):
        # _stopped_instance already owns the service/instance locks. Do not
        # probe those locks again using a second descriptor in this process.
        value = preflight(desk, state)
        _require(value, ("model_task", "reconnection"))
        _file_evidence(value, same_as_task=True)
        drill = project_recovery.recovery_drill(value["scope"]["project"]["path"], recovery, passphrase)
        value["steps"]["file_recovery"] = {"status": "passed", "evidence_type": "automated",
            "checked_at": project_recovery._now(), "scope": "selected_project_with_recorded_exclusions",
            "backup_file": drill["backup"]["file"], "backup_sha256": drill["backup"]["sha256"],
            "manifest_sha256": drill["backup"]["manifest_sha256"], "restored_directory": drill["restore"]["destination"],
            "files": drill["restore"]["files"], "excluded_count": drill["backup"]["excluded_count"],
            "original_project_overwritten": False, "whole_machine_restore": False,
            "workspace_history_only": False}
        value["steps"]["reboot"] = _empty_step()
        value["reboot_preparation"] = None
        return _save(value, desk, state)


def _boot_identity():
    try:
        if platform.system() == "Darwin":
            executable = Path("/usr/sbin/sysctl")
            info = executable.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError()
            completed = subprocess.run([str(executable), "-n", "kern.bootsessionuuid"],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=5, check=True,
                env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C", "LC_ALL": "C"})
            raw = completed.stdout
            if len(raw) > 128:
                raise ValueError()
            value = raw.decode("ascii").strip().lower()
            if not UUID.fullmatch(value):
                raise ValueError()
            return hashlib.sha256(("darwin-boot-session:" + value).encode("ascii")).hexdigest()
        with open("/proc/sys/kernel/random/boot_id", "rb") as source:
            raw = source.read(128)
        value = raw.decode("ascii").strip()
        if not UUID.fullmatch(value):
            raise ValueError()
        return hashlib.sha256(value.encode("ascii")).hexdigest()
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError):
        raise ActionRequired("无法读取当前系统启动标识，未记录重启验收。") from None


def _service(desk):
    value = managed_services.status(desk, "desk")
    if (value.get("status") != "running" or value.get("runtime_verified") is not True
            or value.get("active") is not True or value.get("enabled") is not True):
        raise ActionRequired("需要先确认此工作区已登记、启用且实际运行，再准备或记录重启验收。")
    allowed_backends = {"launchd-user"} if platform.system() == "Darwin" else {"systemd-user", "systemd-system"} if platform.system() == "Linux" else set()
    if value.get("backend") not in allowed_backends:
        raise ActionRequired("工作区的服务管理方式尚未通过核验，未记录重启验收。")
    return {key: value.get(key) for key in ("backend", "service_name", "startup", "enabled", "active", "runtime_verified")}


def prepare_reboot(desk_state, state_dir):
    desk, state = _paths(desk_state, state_dir)
    preflight(desk, state)
    with lock(state):
        value = preflight(desk, state)
        _require(value, ("model_task", "reconnection", "file_recovery"))
        _file_evidence(value, same_as_task=True)
        _fresh_diagnostic(value, desk, state)
        service = _service(desk)
        boot = _boot_identity()
        value["reboot_preparation"] = {"prepared_at": project_recovery._now(), "boot_id_sha256": boot,
                                       "service": service, "reboot_executed": False}
        value["steps"]["reboot"] = _empty_step()
        return _save(value, desk, state)


def record_reboot(desk_state, state_dir, *, confirmed=False):
    _confirmed(confirmed, "请由本人确认已实际重启目标机器，且没有手动启动或重装工作区服务。")
    desk, state = _paths(desk_state, state_dir)
    preflight(desk, state)
    with lock(state):
        value = preflight(desk, state)
        _require(value, ("model_task", "reconnection", "file_recovery"))
        prepared = value.get("reboot_preparation")
        if prepared is None:
            raise ActionRequired("请先在重启前记录准备状态，再实际重启目标机器。")
        boot = _boot_identity()
        if boot == prepared["boot_id_sha256"]:
            raise ActionRequired("没有观察到系统启动标识变化；重启验收保持未完成。")
        proof = _file_evidence(value, same_as_task=True)
        _fresh_diagnostic(value, desk, state)
        service = _service(desk)
        if any(service.get(key) != prepared["service"].get(key) for key in ("backend", "service_name", "startup")):
            raise ActionRequired("服务身份或启动条件与重启前不同，未沿用原重启准备记录。")
        value["steps"]["reboot"] = {"status": "passed", "evidence_type": "user_attested",
            "attested_at": project_recovery._now(), "file_check": proof,
            "operator_statement": "本人已实际重启目标机器，且没有手动启动或重装工作区服务",
            "boot_id_before_sha256": prepared["boot_id_sha256"], "boot_id_after_sha256": boot,
            "kernel_boot_change_observed": True, "service_healthy_after_boot": True,
            "local_application_healthy_after_boot": True, "service": service,
            "automatic_service_start_independently_verified": False, "unattended_boot_verified": False}
        return _save(value, desk, state)

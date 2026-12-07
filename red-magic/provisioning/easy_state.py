"""Installation discovery, health summaries, and a Web program-switch guard.

Discovery and summaries never import credentials, create missing state, restart
services, or run model inference. The optional write guard takes the existing
installer lock. Historical completion and current health remain separate facts.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import io
import os
from pathlib import Path
import platform
import re
import stat
import unicodedata
import urllib.parse

import gateway as core
from clients import configure_client
from integrations import agent_route, cage, cc_gateway, cc_privacy
from provisioning.common import SetupError, json_object, lock, path, read_private


NAME = re.compile(r"[a-z][a-z0-9_-]{0,31}\Z")
INSTALL_STATES = {"planned", "running", "complete", "failed", "action_required"}
STAGE_STATES = {"running", "verified", "failed", "action_required"}
STAGES = {
    "Cloudflare 域名与 Tunnel", "原子初始化严格多用户网关", "Docker 与网关服务",
    "授权上游账户", "固定用户与限额", "本机入口与用户权限检查", "公网 HTTPS 与用户连通检查",
    "生成私有客户端连接文件", "AgentRoute 校验与规则包", "Cage 官方应用与能力检查",
    "Cage 工作台准备与出口检查", "固定用户与 Cage profile 绑定", "独立网关启动器与用户 Key",
    "客机 Claude CLI 检查", "AgentRoute 校验与独立规则包", "官方 Claude Code 本机程序",
    "ccg 独立用户启动器", "ccg 实际鉴权与模型检查", "定期仓库与组件更新任务",
    "保存可维护的完整安装程序", "中文管理入口",
}
# Historical journal keys are part of the resumable installation contract.
# Only their presentation changes; never rewrite saved keys or match by label.
_STAGE_LABELS = {
    "Cloudflare 域名与 Tunnel": "Red Magic 域名与隧道",
    "Docker 与网关服务": "Red Magic 网关服务",
    "AgentRoute 校验与规则包": "Red Magic 路由规则校验",
    "Cage 官方应用与能力检查": "Red Magic 工作台组件与能力检查",
    "Cage 工作台准备与出口检查": "Red Magic 独立工作台准备与出口检查",
    "固定用户与 Cage profile 绑定": "固定用户与 Red Magic 独立工作台绑定",
    "客机 Claude CLI 检查": "Red Magic 工作台开发引擎检查",
    "AgentRoute 校验与独立规则包": "Red Magic 独立路由规则校验",
    "官方 Claude Code 本机程序": "Red Magic 本机开发引擎",
    "ccg 独立用户启动器": "Red Magic 本机独立用户启动器",
    "ccg 实际鉴权与模型检查": "Red Magic 本机鉴权与模型检查",
}


def stage_label(name):
    """Present fixed stage labels while preserving persisted identifiers."""
    return _STAGE_LABELS.get(name, name) if isinstance(name, str) else None


# These suggestions describe where to look after an interrupted installation.
# They are not diagnoses, never interpolate exception text, and do not grant
# permission to replace accounts, delete state, or change an existing policy.
_INSTALL_GUIDANCE = {
    "Cloudflare 域名与 Tunnel": "核对原域名、Cloudflare 权限和 Tunnel 状态，再继续同一安装；保留原 Tunnel 和 DNS 记录。",
    "原子初始化严格多用户网关": "核对原网关目录的归属和暂存状态，再继续同一安装；已有网关丢失时先使用备份恢复。",
    "Docker 与网关服务": "在原服务器检查 Docker 是否可用、磁盘余量和容器状态，处理后继续同一安装。",
    "授权上游账户": "核对该用户获授权的上游 API 账户和凭据，再继续同一安装；不要用其他用户的账户替代。",
    "固定用户与限额": "核对原用户的启用状态、固定账户和限额；创建结果不明确时先核验，避免重复开户。",
    "本机入口与用户权限检查": "检查原服务器本机入口与该用户的 Key、模型授权，再继续安装；此步骤不代表真实模型生成成功。",
    "公网 HTTPS 与用户连通检查": "核对原域名解析、HTTPS、Tunnel 和该用户访问策略，再继续同一安装。",
    "生成私有客户端连接文件": "核对原安装记录目录权限、磁盘余量和该用户的授权模型，再继续导出连接文件。",
    "AgentRoute 校验与规则包": "核对规则下载网络、发布有效期和校验结果，再继续同一安装；不要跳过校验或覆盖正在使用的规则。",
    "Cage 官方应用与能力检查": "检查 Red Magic 工作台组件的系统要求和版本，按原提示处理系统条件后继续安装。",
    "Cage 工作台准备与出口检查": "在 Red Magic 独立工作台检查原环境和待完成的系统操作；已有任务仍运行时先等待，再继续同一安装。",
    "固定用户与 Cage profile 绑定": "核对当前用户与原 Red Magic 独立工作台 profile 的绑定；不要新建另一套 profile 替代未完成的原环境。",
    "独立网关启动器与用户 Key": "核对原工作台、用户 Key 和配置权限，再继续同一安装；保留管理员已设置的绑定与限额。",
    "客机 Claude CLI 检查": "在原 Red Magic 独立工作台检查开发引擎和网关连接，处理后继续同一安装。",
    "AgentRoute 校验与独立规则包": "检查规则下载网络、发布有效期和校验结果，再继续同一安装；已有有效规则应保留。",
    "官方 Claude Code 本机程序": "检查这台电脑的系统条件、开发引擎路径和权限，按原安装方式处理后继续。",
    "ccg 独立用户启动器": "核对当前系统用户、原 Red Magic 本机 profile 和启动器路径，处理后继续同一安装；不要改绑其他用户。",
    "ccg 实际鉴权与模型检查": "核对原网关地址、该用户 Key 的启用状态和所选模型授权，再继续同一安装。",
    "定期仓库与组件更新任务": "先检查当前连接，再查看定期维护的具体状态；处理系统任务条件后选择继续安装，也可明确暂停定期更新。",
    "保存可维护的完整安装程序": "核对安装包完整性、持久程序目录权限和磁盘余量，再重新打开同一安装入口；保留原数据目录。",
    "中文管理入口": "检查管理入口的路径归属；使用显示的完整管理命令继续，已有接入无需重新安装。",
}
COMPONENTS = {"sources", "magpie", "claude_cage", "agent_route", "cc_gateway", "gateway_images",
              "native_claude", "cage_application", "agent_route_data", "images", "scheduler", "toolkit_release"}
UPDATE_STATES = {"running", "completed", "disabled", "synced", "partial", "failed", "checked",
    "updated", "unchanged", "error", "available", "deferred", "busy", "manual_runtime_upgrade",
    "needs_manual_upgrade", "external_managed", "rolled_back", "rollback_failed", "action_required",
    "disabled_by_policy", "observed", "cached", "not_cached", "not_synced", "not_configured"}
REASONS = {"insufficient_disk", "disk_space_unknown", "active_connections", "active_connections_unknown",
    "failed_cli_version_held", "candidate_validation_failed", "profile_changed_retry_next_run",
    "profile_disabled_during_update", "official_cli_not_ready", "existing_user_cli_not_owned",
    "interrupted_update_needs_recovery", "route_publication_stale", "source_local_state_invalid",
    "component_update_failed", "scheduler_program_unavailable", "macos_gui_session_unavailable",
    "systemd_user_manager_unavailable", "systemd_system_manager_unavailable", "schedule_incomplete_or_inactive",
    "scheduler_activation_failed", "gateway_not_running", "images_unchanged",
    "cage_workbench_restart_requires_supported_update_flow", "application_and_vm_upgrade_requires_platform_workflow",
    "update_policy_changed", "other_components_not_ready", "rollout_deferred", "release_blocked", "signature_invalid"}
MAX_DISCOVERED = 256


class EasyStateError(SetupError):
    def __init__(self, reason):
        self.reason = reason if re.fullmatch(r"[a-z0-9_]{1,100}", str(reason)) else "installation_state_invalid"
        messages = {
            "restart_required": "Red Magic 已切换版本，请停止旧管理界面并用新版 red-magic web 重启后再修改。",
            "operation_busy": "其他安装或维护操作正在执行，或私有状态不能锁定；请稍后重试。",
        }
        super().__init__(messages.get(self.reason, "安装记录无法安全读取；请核对所选安装目录及其所有者。"))


def _text(value, *, maximum=4096):
    if (not isinstance(value, str) or not value or len(value) > maximum
            or any(unicodedata.category(c).startswith("C") for c in value)):
        raise EasyStateError("installation_text_invalid")
    return value


def _absolute(value):
    value = _text(value)
    if not Path(value).is_absolute():
        raise EasyStateError("installation_path_not_absolute")
    item = path(value)
    if str(item) != value:
        raise EasyStateError("installation_path_not_canonical")
    return item


def _directory(value, *, private=True):
    item = _absolute(str(value))
    try:
        info = item.stat()
    except FileNotFoundError:
        raise EasyStateError("installation_not_found") from None
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & (0o077 if private else 0o022)):
        raise EasyStateError("installation_directory_not_private")
    return item


def _is_root():
    return os.geteuid() == 0


def _require_role(role):
    if role == "server":
        if not _is_root() or platform.system() != "Linux":
            raise EasyStateError("server_requires_linux_root")
    elif role not in {"client", "native-client"} or _is_root() or platform.system() not in {"Linux", "Darwin"}:
        raise EasyStateError("client_requires_regular_user")


def _optional_path(document, name):
    value = document.get(name)
    return str(_absolute(value)) if value is not None else None


def _plan(role, value):
    if not isinstance(value, dict) or type(value.get("schema")) is not int or value["schema"] != 1:
        raise EasyStateError("installation_plan_invalid")
    user = value.get("user")
    if not isinstance(user, str) or not NAME.fullmatch(user):
        raise EasyStateError("installation_user_invalid")
    if type(value.get("network")) is not bool:
        raise EasyStateError("installation_plan_invalid")
    group = agent_route._proxy_group(_text(value.get("proxy_group"), maximum=128))
    selected = {"schema": 1, "user": user, "network": value["network"], "proxy_group": group}
    release = value.get("route_release_sha")
    if release is not None and (not isinstance(release, str) or not re.fullmatch(r"[a-f0-9]{40}", release)):
        raise EasyStateError("installation_plan_invalid")
    selected["route_release_sha"] = release
    model = value.get("model")
    if model is not None and (not isinstance(model, str) or not cage.MODEL_RE.fullmatch(model)):
        raise EasyStateError("installation_model_invalid")
    selected["model"] = model
    if role == "server":
        selected["root"] = str(_absolute(value.get("root")))
        if value.get("mode") not in {"tunnel", "private"}:
            raise EasyStateError("installation_plan_invalid")
        selected["mode"] = value["mode"]
        domain = value.get("domain")
        if not isinstance(domain, str) or (value["mode"] == "private" and domain != ""):
            raise EasyStateError("installation_domain_invalid")
        if value["mode"] == "tunnel" and not core.DOMAIN_RE.fullmatch(domain):
            raise EasyStateError("installation_domain_invalid")
        selected["domain"] = domain
    else:
        url = _text(value.get("url"), maximum=2048)
        normalized = configure_client.normalize_url(url) if role == "native-client" else cage.normalize_url(url)
        if normalized != url:
            raise EasyStateError("installation_url_invalid")
        selected["url"] = url
        if value.get("privacy") not in {None, "minimal", "strict", "off"}:
            raise EasyStateError("installation_privacy_invalid")
        selected["privacy"] = value.get("privacy")
        fields = ("profile_state", "bin_dir") if role == "native-client" else ("config", "binding_state")
        for name in fields:
            selected[name] = str(_absolute(value.get(name)))
        if role == "native-client":
            version = value.get("claude_version")
            if version is not None and (not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)):
                raise EasyStateError("installation_plan_invalid")
            selected["claude_version"] = version
        else:
            if type(value.get("new_profile")) is not bool:
                raise EasyStateError("installation_plan_invalid")
            selected["new_profile"] = value["new_profile"]
    return selected


def _runtime_prepared(value, role, plan, directory):
    """Recognize a finished runtime whose only remaining failure is scheduling.

    This is historical installation evidence, never a live health assertion.
    A prior summary alone cannot hide an earlier failure during a rerun.
    """
    if value["status"] == "complete":
        return True
    maintenance = "定期仓库与组件更新任务"
    stages = value["stages"]
    if (value["status"] not in {"failed", "action_required"}
            or value.get("current_stage") != maintenance
            or stages.get(maintenance) not in {"failed", "action_required"}
            or any(state != "verified" for stage, state in stages.items() if stage != maintenance)):
        return False
    proof = {"server": {"本机入口与用户权限检查", "生成私有客户端连接文件"},
             "client": {"客机 Claude CLI 检查"},
             "native-client": {"ccg 实际鉴权与模型检查"}}[role]
    if role == "server" and plan["mode"] == "tunnel":
        proof = proof | {"公网 HTTPS 与用户连通检查"}
    if not proof <= set(stages):
        return False
    saved = value.get("summary")
    if (not isinstance(saved, dict) or saved.get("user") != plan["user"]
            or saved.get("inference_tested") is not False):
        return False
    if role == "server":
        endpoint = saved.get("endpoint")
        if not isinstance(endpoint, str):
            return False
        if plan["mode"] == "tunnel":
            endpoint_matches = endpoint == "https://" + plan["domain"]
        else:
            try:
                normalized = configure_client.normalize_url(endpoint)
                parsed = urllib.parse.urlsplit(normalized)
                endpoint_matches = endpoint == normalized and parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost", "::1"}
            except Exception:
                return False
        model = saved.get("model")
        return (endpoint_matches and saved.get("gateway_root") == plan["root"]
                and saved.get("connection_file") == str(directory / "clients" / (plan["user"] + ".connection.json"))
                and isinstance(model, str) and bool(cage.MODEL_RE.fullmatch(model))
                and saved.get("connection_scope") == ("public_https" if plan["mode"] == "tunnel" else "local_server_only")
                and saved.get("cage_client_ready") is (plan["mode"] == "tunnel"))
    if saved.get("endpoint") != plan["url"] or saved.get("model") != plan["model"]:
        return False
    if role == "native-client":
        return saved.get("client_mode") == "native" and saved.get("profile_state") == plan["profile_state"]
    return saved.get("cage_config") == plan["config"] and saved.get("start_command") == "claude-gateway"


def read_installation(state_dir):
    """Return a fixed non-secret record, accepting no persisted command text."""
    directory = _directory(state_dir)
    value = json_object(read_private(directory / "installer.json"))
    role = value.get("role")
    if type(value.get("schema")) is not int or value["schema"] != 1:
        raise EasyStateError("installation_schema_invalid")
    _require_role(role)
    plan = _plan(role, value.get("plan"))
    identity = plan["root"] if role == "server" else plan["user"]
    if value.get("identity") != identity:
        raise EasyStateError("installation_identity_mismatch")
    if role == "server" and directory != Path(plan["root"] + ".installer"):
        raise EasyStateError("installation_directory_identity_mismatch")
    if value.get("status") not in INSTALL_STATES or not isinstance(value.get("stages"), dict):
        raise EasyStateError("installation_status_invalid")
    stages = {}
    for key, stage in value["stages"].items():
        _text(key, maximum=160)
        if stage not in STAGE_STATES:
            raise EasyStateError("installation_stage_invalid")
        if key in STAGES:
            stages[key] = stage
    stage = value.get("current_stage")
    if stage is not None:
        _text(stage, maximum=160)
    stage = stage if stage in STAGES else "其他安装步骤" if stage is not None else None
    toolkit = _optional_path(value, "toolkit_directory")
    if role == "server":
        target = {"gateway_root": plan["root"]}
    elif role == "native-client":
        target = {"profile_name": plan["user"], "profile_state": plan["profile_state"]}
    else:
        target = {"profile_name": plan["user"], "binding_state": plan["binding_state"], "cage_config": plan["config"]}
    updates_dir = directory / "updates"
    saved_summary = value.get("summary")
    if isinstance(saved_summary, dict) and isinstance(saved_summary.get("updates"), dict):
        candidate = saved_summary["updates"].get("state_dir")
        if candidate is not None:
            updates_dir = _absolute(candidate)
    return {"state_dir": str(directory), "role": role, "identity": identity, "name": plan["user"],
            "status": value["status"], "current_stage": stage, "toolkit_directory": toolkit,
            "updates_state_dir": str(updates_dir), "target": target, "plan": plan, "stages": stages,
            "runtime_prepared": _runtime_prepared(value, role, plan, directory)}


def _issue(directory, reason):
    try:
        label = _text(str(directory))
    except EasyStateError:
        label = "无法显示的安装目录"
    return {"path": label, "code": reason}


def discover(*, home=None, server_state=None, explicit=None):
    """Inspect only known roots or one explicit path; never create state."""
    result = {"installations": [], "issues": []}

    def inspect(directory):
        try:
            result["installations"].append(read_installation(directory))
        except Exception as error:
            code = error.reason if isinstance(error, EasyStateError) else "installation_state_invalid"
            result["issues"].append(_issue(directory, code))

    if explicit is not None:
        inspect(explicit)
        return result
    if _is_root():
        directory = Path(server_state or "/opt/claude-gateway.installer")
        if directory.exists() or directory.is_symlink():
            inspect(directory)
        return result
    base = Path(home) if home is not None else Path.home()
    for name in ("claude-gateway-native-installer", "claude-gateway-installer"):
        directory = base / ".config" / name
        try:
            if not directory.exists() and not directory.is_symlink():
                continue
            # This grouping directory holds only separate private installer
            # directories and may predate the kit with ordinary 0755 mode.
            _directory(directory, private=False)
            children = []
            for child in directory.iterdir():
                if NAME.fullmatch(child.name):
                    children.append(child)
                if len(children) > MAX_DISCOVERED:
                    raise EasyStateError("too_many_installations")
            for child in sorted(children):
                if (child / "installer.json").exists() or child.is_symlink():
                    inspect(child)
        except Exception as error:
            code = error.reason if isinstance(error, EasyStateError) else "installation_state_invalid"
            result["issues"].append(_issue(directory, code))
    return result


def _fresh(record):
    if not isinstance(record, dict) or "state_dir" not in record:
        raise EasyStateError("installation_selection_invalid")
    current = read_installation(record["state_dir"])
    if any(current[key] != record.get(key) for key in ("role", "identity", "target")):
        raise EasyStateError("installation_selection_changed")
    if "_expected_toolkit_directory" in record:
        expected = record["_expected_toolkit_directory"]
        if current.get("toolkit_directory") != expected:
            raise EasyStateError("restart_required")
        # This guard is process-local. Preserve it across facade refreshes,
        # while read_installation continues to return only persisted fields.
        current["_expected_toolkit_directory"] = expected
    return current


@contextlib.contextmanager
def installer_guard(record):
    """Fence Web writes against program switches using the installer lock.

    Ordinary CLI calls keep their original locking behavior. Guarded callers
    acquire this lock before gateway locks and receive the freshly checked
    record; never nest this context around an already locked installer action.
    """
    if not isinstance(record, dict) or "_expected_toolkit_directory" not in record:
        yield record
        return
    if "state_dir" not in record:
        raise EasyStateError("installation_selection_invalid")
    with contextlib.ExitStack() as locked:
        try:
            locked.enter_context(lock(record["state_dir"]))
        except (SetupError, OSError):
            raise EasyStateError("operation_busy") from None
        yield _fresh(record)


def _time(value):
    if value is None:
        return None
    try:
        if not isinstance(value, str) or len(value) > 40 or dt.datetime.fromisoformat(value).tzinfo is None:
            raise ValueError()
    except (ValueError, TypeError):
        raise EasyStateError("update_report_invalid") from None
    return value


def _components(values):
    if not isinstance(values, list) or len(values) > 32:
        raise EasyStateError("update_report_invalid")
    result = []
    for item in values:
        if not isinstance(item, dict):
            raise EasyStateError("update_report_invalid")
        component, state = item.get("component"), item.get("status")
        if component not in COMPONENTS or state not in UPDATE_STATES:
            continue
        reason = item.get("reason")
        result.append({"component": component, "status": state,
                       "reason": reason if reason in REASONS else None})
        if component == "sources" and "results" in item:
            result.extend(_components(item["results"]))
    return result


def _updates(current):
    import updates
    from provisioning import update_schedule
    directory = _absolute(current["updates_state_dir"])
    empty = {"status": "not_configured", "mode": None, "hour": None, "minute": None,
             "scheduler_active": False, "schedule_status": "not_installed", "schedule_reason": None,
             "last_status": None, "last_started_utc": None, "last_finished_utc": None, "components": [],
             "message": "尚未设置定期更新。"}
    if not (directory / "policy.json").exists() and not (directory / "policy.json").is_symlink():
        return empty
    try:
        _directory(directory)
        policy = updates.load_policy(directory)
        if any(policy[key] != current[key] for key in ("role", "identity", "target")):
            raise EasyStateError("update_target_mismatch")
        scheduler = update_schedule.status(directory)
        state = scheduler.get("status")
        active = scheduler.get("scheduler_active") is True and state == "enabled"
        reason = scheduler.get("reason")
        result = {**empty, "status": "configured", "mode": policy["mode"], "hour": policy["hour"],
                  "minute": policy["minute"], "scheduler_active": active,
                  "schedule_status": state if state in {"enabled", "disabled", "not_installed", "action_required"} else "error",
                  "schedule_reason": reason if reason in REASONS else None}
        if policy["mode"] == "off":
            if state in {"disabled", "not_installed"}:
                result["message"] = "定期更新已暂停；仍可手动检查或更新。"
            else:
                result["status"] = "action_required"
                result["message"] = "更新策略已暂停，系统任务状态仍需处理；新任务会跳过更新。"
        elif active:
            result["message"] = "定期任务已启用；请另查看最近一次执行结果。"
        else:
            result["status"] = "action_required"
            result["message"] = "更新任务尚未正常启用；打开更新设置查看并重试。"
        raw = read_private(directory / "last-run.json", missing=True, maximum=8 * 1024 * 1024)
        if raw is not None:
            last = json_object(raw)
            if (last.get("status") not in UPDATE_STATES or last.get("role", current["role"]) != current["role"]):
                raise EasyStateError("update_report_invalid")
            result.update(last_status=last["status"], last_started_utc=_time(last.get("started_utc")),
                          last_finished_utc=_time(last.get("finished_utc")), components=_components(last.get("components", [])))
        return result
    except Exception:
        return {**empty, "status": "error", "schedule_status": "error",
                "message": "更新记录或任务状态无法核验；原软件保持不变。"}


_FAILURE_GUIDANCE = {
    "authentication_rejected": ("入口拒绝了当前用户 Key 或访问策略。", "核对用户是否启用、连接文件中的 Key 是否仍有效，以及入口访问策略；更新连接后重试。"),
    "gateway_unreachable": ("未能建立到网关的连接；当前结果无法区分域名解析、TLS 证书、隧道或网络故障。", "先核对入口地址，再检查网络、服务器时间、证书和 Cloudflare Tunnel 状态。"),
    "model_not_authorized": ("当前 Key 读到的模型列表不包含本机所选模型。", "请管理员核对该用户的模型授权，再使用授权列表中的完整模型 ID 更新连接。"),
    "profile_unavailable": ("所选本机 profile 不存在或已停用；未尝试向网关发送请求。", "核对所选 profile 名称及启用状态；使用该用户原有的安装记录处理。"),
    "configuration_access_invalid": ("所需本机配置未通过安全读取检查；权限、所有者、文件类型、链接或大小可能不符合要求。", "使用原安装用户核对配置文件；私有目录应为 0700、私有文件应为 0600，并检查文件类型及大小后重试。"),
    "configuration_invalid": ("本机配置损坏、不完整，或与已登记的身份不一致。", "核对所选环境和原安装记录，恢复一致的配置后重新检查。"),
    "configuration_missing": ("所选环境缺少必需的本机配置文件或目录。", "在这个环境的原安装记录中选择继续安装，补齐后重新检查。"),
    "configuration_unavailable": ("所需本机目录不存在或无法读取；当前结果不能确定是哪一种情况。", "核对该环境登记的本机路径、所有者和权限，再检查连接。"),
    "configuration_policy_conflict": ("本机或组织策略与当前网关配置冲突。", "由相应管理员核对原策略，再通过受支持的配置流程处理。"),
    "native_cli_unavailable": ("所选开发引擎不可用、权限不安全，或不是支持的原生程序。", "检查该环境登记的开发引擎路径及权限，再选择检查连接。"),
    "installation_user_mismatch": ("当前系统用户或操作系统不适用于所选安装。", "客户端使用原安装的普通用户操作；服务器管理使用对应 Linux 管理员环境。"),
    "installation_selection_changed": ("所选安装的身份或目标已变化，检查已停止。", "返回环境列表重新选择，并核对原有身份与安装目录。"),
    "configuration_changed": ("当前接入或工作台绑定与所选安装记录不一致。", "核对原安装目标和实际配置，再返回环境列表重新选择。"),
    "connection_not_verified": ("检查没有返回完整的鉴权、模型和当前配置证据。", "重新检查所选环境；如仍出现此结果，导出不含密钥的诊断信息。"),
    "gateway_response_invalid": ("入口返回的模型列表响应无法验证。", "核对入口是否指向兼容网关，并检查网关服务及模型列表状态。"),
    "gateway_http_error": ("入口返回了未通过检查的 HTTP 状态。", "检查网关服务、用户限额和入口访问策略，确认状态恢复后重试。"),
    "gateway_redirect_rejected": ("入口要求跳转，检查已停止且未跟随跳转发送 Key。", "核对最终 HTTPS 网关根地址及入口策略，再更新连接。"),
    "tunnel_not_ready": ("服务器的 Cloudflare Tunnel 尚未就绪。", "检查 Tunnel 配置、出站网络和服务器时间，再检查连接。"),
    "user_inactive": ("所选服务器用户当前不是启用状态。", "在用户管理中核对该用户状态，完成授权或启用后重新检查。"),
    "cage_not_ready": ("Red Magic 独立工作台、客机或启动器尚未就绪。", "在工作台中检查安装版本、账户解锁和原环境状态，再重新检查。"),
    "connection_check_failed": ("连接检查未通过，现有信息不足以确定原因。", "核对所选环境和服务状态后重试；如仍失败，导出不含密钥的诊断信息。"),
}

# Only these locally defined exception messages are diagnostic evidence. An
# unknown message (even from a familiar exception class) is never displayed or
# classified by keywords. In particular, remote bodies and command output must
# not become a reason or a proposed command.
_SAFE_ERROR_REASONS = {
    SetupError: {
        "安装状态和配置路径不能经过链接。": "configuration_access_invalid",
        "安装状态目录必须属于当前用户，且为 0700。": "configuration_access_invalid",
        "需要当前用户持有的 0600 普通文件。": "configuration_access_invalid",
        "私有文件在读取期间改变。": "configuration_access_invalid",
        "必需的私有文件不存在。": "configuration_missing",
        "安装状态不是受支持的 JSON 对象。": "configuration_invalid",
        "安装输入文件超过大小限制。": "configuration_invalid",
    },
    configure_client.ClientError: {
        "无法连接网关；请检查域名、证书、隧道和网络。": "gateway_unreachable",
        "网关返回了重定向，已停止，以免密钥被发送到其他地址。": "gateway_redirect_rejected",
        "网关响应过大，已停止读取。": "gateway_response_invalid",
        "网关响应不是有效 JSON，已拒绝覆盖。": "gateway_response_invalid",
        "网关响应的顶层必须是 JSON 对象，已拒绝覆盖。": "gateway_response_invalid",
        "模型列表格式无效：需要包含 data 数组的 JSON 对象。": "gateway_response_invalid",
        "本地或组织设置不是有效 JSON，已拒绝覆盖。": "configuration_invalid",
        "本地或组织设置的顶层必须是 JSON 对象，已拒绝覆盖。": "configuration_invalid",
        "网关密钥为空、过长或包含空白/控制字符。": "configuration_invalid",
        "网关密钥必须是 ASCII 字符。": "configuration_invalid",
    },
    cc_gateway.CCGatewayError: {
        "此 Key 的真实授权模型列表不包含所选模型，配置未启用。": "model_not_authorized",
        "该 ccg profile 不存在或已停用。": "profile_unavailable",
        "所需目录不存在或无法读取。": "configuration_unavailable",
        "客户端目录的所有者或权限不正确；私有状态须为 0700，命令目录不能允许他人写入。": "configuration_access_invalid",
        "本地或组织设置文件权限、类型或大小异常，未改写该设置。": "configuration_access_invalid",
        "ccg 源码文件的所有者或写权限不正确。": "configuration_access_invalid",
        "指定的 Claude CLI 不可用、权限不安全或属于 Cage 订阅切换器。": "native_cli_unavailable",
        "该 profile 尚无完整可运行配置。": "configuration_invalid",
        "ccg 目录归属标识损坏。": "configuration_invalid",
        "ccg 注册表损坏或不属于此目录。": "configuration_invalid",
        "ccg profile 登记无效。": "configuration_invalid",
        "ccg profile 入口格式不正确。": "configuration_invalid",
        "ccg 配置代标识无效。": "configuration_invalid",
        "ccg 默认 profile 登记无效。": "configuration_invalid",
        "ccg 启动器登记不完整。": "configuration_invalid",
        "ccg 启动器登记路径无效。": "configuration_invalid",
        "ccg 启动器登记已损坏。": "configuration_invalid",
        "ccg 启动器登记不完整或目录冲突。": "configuration_invalid",
        "ccg 命令已被修改或不属于本安装，未覆盖。": "configuration_invalid",
        "profile 目录属于另一身份或入口，未改绑。": "configuration_invalid",
        "profile 配置与已登记身份不一致。": "configuration_invalid",
        "profile 模型标识无效。": "configuration_invalid",
        "profile 的 Claude CLI 路径无效。": "configuration_invalid",
        "profile 接入设置已被修改，未运行。": "configuration_invalid",
        "本地或组织设置的环境字段无效。": "configuration_invalid",
        "本地或组织设置规定了不同认证方式；请由相应管理员核对，安装器未绕过策略。": "configuration_policy_conflict",
        "本地或组织设置与此网关连接冲突；请核对原策略，未自动覆盖。": "configuration_policy_conflict",
        "本地或组织设置关闭了 TLS 校验；ccg 不会沿用该连接方式。": "configuration_policy_conflict",
        "本地或组织设置注入了额外运行时参数；请核对策略，未自动覆盖。": "configuration_policy_conflict",
    },
    cc_privacy.PrivacyError: {"隐私模式必须是 minimal、strict 或 off。": "configuration_invalid"},
    core.DeployError: {
        "HTTP 连接失败：检查域名、证书、Tunnel 路由及服务器连通性。": "gateway_unreachable",
        "Cloudflare Tunnel 未就绪；检查 token、出站连接及服务器时间。": "tunnel_not_ready",
        "该用户不是 active 状态。": "user_inactive",
        "配置字段或 schema 不受支持。请使用 init 生成配置。": "configuration_invalid",
        "该目录不是本程序初始化的部署目录；请先运行 init 或 wizard。": "configuration_missing",
    },
    cage.CageError: {
        "私有配置必须是当前用户拥有的普通文件。": "configuration_access_invalid",
        "私有文件权限过宽，请先设为 0600。": "configuration_access_invalid",
        "Cage profile 目录必须属于当前用户并具有 0700 权限。": "configuration_access_invalid",
        "配置和状态路径不能经过符号链接或重解析点。": "configuration_access_invalid",
        "Cage 注册表格式不受支持。": "configuration_invalid",
        "Cage 注册表包含无效绑定，已停止操作。": "configuration_invalid",
        "该 NAME 尚未绑定 Cage profile。": "configuration_missing",
        "找不到指定的 Cage 后台 CLI。": "cage_not_ready",
        "Cage 调用失败或超时；请在 Cage 中检查原状态，未自动重试。": "cage_not_ready",
        "Cage 未完成操作；请检查安装版本、账户解锁与环境状态。原始输出已隐藏。": "cage_not_ready",
        "Cage 未返回已完成的状态；请在工作台检查并解锁环境。": "cage_not_ready",
        "此 Cage 构建缺少所需的 status / proxy.status 能力。": "cage_not_ready",
    },
}


def _check_failure(error):
    reason, http_status = "connection_check_failed", None
    # Avoid formatting an arbitrary exception or retaining its message.
    message = error.args[0] if len(error.args) == 1 and type(error.args[0]) is str else ""
    reason = _SAFE_ERROR_REASONS.get(type(error), {}).get(message, reason)
    if type(error) is configure_client.ClientError:
        match = re.fullmatch(r"网关拒绝认证（HTTP (401|403)）；请检查设备密钥和访问策略。", message)
        generic = re.fullmatch(r"网关返回 HTTP ([1-5][0-9]{2})；为保护密钥，不显示远端错误正文。", message)
        if match or generic:
            http_status = int((match or generic)[1])
            reason = "authentication_rejected" if http_status in (401, 403) else "gateway_http_error"
    elif type(error) is core.DeployError:
        match = re.fullmatch(r"合法设备未拿到非空模型列表（HTTP ([1-5][0-9]{2})）。检查上游登录和模型范围。", message)
        if match:
            http_status = int(match[1])
            reason = ("authentication_rejected" if http_status in (401, 403)
                      else "gateway_response_invalid" if http_status == 200 else "gateway_http_error")
    elif isinstance(error, EasyStateError):
        if error.reason in {"installation_directory_not_private"}:
            reason = "configuration_access_invalid"
        elif error.reason == "installation_not_found":
            reason = "configuration_missing"
        elif error.reason in {"server_requires_linux_root", "client_requires_regular_user"}:
            reason = "installation_user_mismatch"
        elif error.reason in {"installation_selection_changed", "installation_selection_invalid"}:
            reason = "installation_selection_changed"
        elif error.reason in {"gateway_configuration_changed", "cage_binding_changed"}:
            reason = "configuration_changed"
        elif error.reason in {"connection_not_verified", "current_configuration_unverified"}:
            reason = "connection_not_verified"
        elif error.reason in {"installation_schema_invalid", "installation_identity_mismatch",
                "installation_directory_identity_mismatch", "installation_status_invalid",
                "installation_stage_invalid", "installation_plan_invalid", "installation_user_invalid",
                "installation_model_invalid", "installation_text_invalid", "installation_path_not_absolute",
                "installation_path_not_canonical"}:
            reason = "configuration_invalid"
    elif isinstance(error, PermissionError):
        reason = "configuration_access_invalid"
    explanation, next_step = _FAILURE_GUIDANCE[reason]
    result = {"status": "failed", "reason": reason, "message": explanation, "next_step": next_step}
    if http_status is not None:
        result["http_status"] = http_status
    if reason == "authentication_rejected":
        result["gateway_authenticated"] = False
    elif reason == "model_not_authorized":
        result.update(gateway_authenticated=True, model_available=False)
    return result


def _native_configuration(checked, plan):
    """Copy only validated public fields from the actual ccg status result."""
    if (not isinstance(checked, dict) or checked.get("name") != plan["user"]
            or checked.get("state_dir") != plan["profile_state"]):
        raise EasyStateError("current_configuration_unverified")
    endpoint, model, privacy = checked.get("endpoint"), checked.get("model"), checked.get("privacy")
    if (not isinstance(endpoint, str) or configure_client.normalize_url(endpoint) != endpoint
            or not isinstance(model, str) or not cage.MODEL_RE.fullmatch(model)
            or not isinstance(privacy, str) or privacy not in cc_privacy.MODES):
        raise EasyStateError("current_configuration_unverified")
    result = {"name": plan["user"], "endpoint": endpoint, "model": model, "privacy": privacy}
    for name in ("managed_cli", "is_default", "identity_rewriting", "network_isolation_enforced"):
        if name in checked:
            if type(checked[name]) is not bool:
                raise EasyStateError("current_configuration_unverified")
            result[name] = checked[name]
    return result


def _current_config(current):
    """Read an existing native profile only; never initialize or probe it."""
    if current["role"] != "native-client":
        return None
    plan = current["plan"]
    result = {"scope": "local_configuration", "source": "local_profile",
              "checked_at": dt.datetime.now(dt.timezone.utc).isoformat(), "inference_tested": False,
              "gateway_authenticated": None, "model_available": None}
    try:
        directory = Path(plan["profile_state"])
        if not directory.exists() and not directory.is_symlink():
            return None
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            checked = cc_gateway.status(plan["profile_state"], plan["user"], probe=False)
            if not isinstance(checked, dict) or checked.get("status") != "configured":
                raise EasyStateError("current_configuration_unverified")
            public = _native_configuration(checked, plan)
        return {**result, **public, "status": "configured", "reason": "local_configuration_verified",
                "message": "已读取当前本机配置；尚未检查网关鉴权或模型可用性。",
                "next_step": "选择检查连接，验证当前 Key 和模型授权。"}
    except Exception as error:
        return {**result, **_check_failure(error)}


def summary(record):
    """Fast local metadata and real scheduler state, without remote queries."""
    current = _fresh(record)
    labels = {"planned": "等待安装", "running": "上次安装尚未结束", "complete": "安装记录已完成",
              "failed": "上次安装未完成", "action_required": "有一步需要处理"}
    return {"role": current["role"], "name": current["name"], "state_dir": current["state_dir"],
            "installation_status": current["status"], "installation_label": labels[current["status"]],
            "current_stage": stage_label(current["current_stage"]), "runtime_status": "unchecked",
            "installation_guidance": installation_guidance(current),
            "runtime_prepared": current["runtime_prepared"],
            "plan_label": "安装计划（历史记录，不代表当前配置）", "current_config": _current_config(current),
            "runtime_message": ("运行环境已准备，维护任务待处理；请选择检查连接。"
                if current["runtime_prepared"] and current["status"] != "complete"
                else "当前连接尚未检查；请选择检查连接。"), "updates": _updates(current)}


def installation_guidance(record):
    """Return fixed next steps from historical stages, never an error body.

    The same adapter is consumed by the terminal and safe diagnostic export.
    A running record may still belong to a live process, so it must not be
    described as a confirmed failure or invitation to remove an active lock.
    """
    if not isinstance(record, dict):
        return None
    state = record.get("status")
    if not isinstance(state, str) or state not in INSTALL_STATES - {"complete"}:
        return None
    value = record.get("current_stage")
    stage = value if isinstance(value, str) and value in STAGES else None
    next_step = _INSTALL_GUIDANCE.get(stage,
        "核对所选安装与原有记录，选择继续同一安装；保留原配置和已完成步骤。")
    if state == "running":
        next_step = "先确认另一终端的安装任务是否仍在运行；仍在运行时等待结束，不要删除锁文件。" + next_step
    return {"basis": "last_recorded_stage", "cause_verified": False, "stage": stage_label(stage),
            "message": "以下建议依据上次安装步骤，不代表已确认当前故障原因。",
            "next_step": next_step}


def check_connection(record):
    """Run role-specific read-only checks. Cage reports its narrower scope."""
    checked_at = dt.datetime.now(dt.timezone.utc).isoformat()
    result = {"scope": "installation", "checked_at": checked_at, "inference_tested": False,
              "gateway_authenticated": None, "model_available": None}
    try:
        current = _fresh(record)
        if not current["runtime_prepared"]:
            return {**result, "status": "action_required", "reason": "installation_incomplete",
                    "message": "安装尚未完成。", "next_step": "选择继续安装，完成所需步骤后再检查连接。"}
        role, plan = current["role"], current["plan"]
        result["scope"] = "workbench" if role == "client" else "gateway"
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            if role == "server":
                gateway = core.Gateway(plan["root"])
                if gateway.c["mode"] != plan["mode"] or gateway.c["domain"] != plan["domain"]:
                    raise EasyStateError("gateway_configuration_changed")
                original_compose = gateway.compose

                def quiet_compose(*args, **kwargs):
                    kwargs["capture"] = True
                    return original_compose(*args, **kwargs)

                gateway.compose = quiet_compose
                gateway.doctor(user=plan["user"])
                if plan["mode"] == "tunnel":
                    gateway.doctor(external=True, user=plan["user"])
                return {**result, "status": "ready", "scope": "gateway", "gateway_authenticated": True,
                        "model_available": True, "reason": "gateway_verified",
                        "message": "网关鉴权、授权模型列表和入口检查通过；未执行真实模型调用。",
                        "next_step": "可使用该用户的连接文件接入；真实模型生成仍需单独验证。"}
            if role == "native-client":
                checked = cc_gateway.status(plan["profile_state"], plan["user"], probe=True)
                if (not isinstance(checked, dict) or checked.get("status") != "ready" or checked.get("gateway_authenticated") is not True
                        or checked.get("model_available") is not True):
                    raise EasyStateError("connection_not_verified")
                public = _native_configuration(checked, plan)
                return {**result, **public, "status": "ready", "scope": "gateway", "gateway_authenticated": True,
                        "model_available": True, "reason": "gateway_verified",
                        "message": "当前客户端配置、网关鉴权和所选模型授权检查通过；未执行真实模型调用。",
                        "next_step": "可选择开始使用；真实模型生成仍需单独验证。"}
            binding = cage.get_binding(Path(plan["binding_state"]), plan["user"])
            if binding.get("config") != plan["config"]:
                raise EasyStateError("cage_binding_changed")
            checked = cage.status(binding)
            if checked.get("usable") is not True or checked.get("installed") is not True:
                return {**result, "status": "action_required", "scope": "workbench", "reason": "cage_not_ready",
                        "message": "Red Magic 独立工作台或启动器尚未就绪。",
                        "next_step": "在工作台中检查原环境、账户解锁和启动器状态，然后重试。"}
            if checked.get("launcher_upgrade_required") is True:
                return {**result, "status": "action_required", "scope": "workbench", "reason": "cage_launcher_upgrade_required",
                        "message": "Red Magic 独立工作台已就绪，启动器需要兼容性升级。",
                        "next_step": "按独立工作台维护说明更新启动器，然后重新检查。"}
            return {**result, "status": "configured", "scope": "workbench", "reason": "workbench_configured",
                    "message": "Red Magic 独立工作台和启动器已就绪；本项未验证网关 Key 的当前授权。",
                    "next_step": "在原工作台核对网关连接；当前结果不代表真实模型调用成功。"}
    except Exception as error:
        return {**result, **_check_failure(error)}

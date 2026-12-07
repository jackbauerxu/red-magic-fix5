"""Local operations and acceptance hub for explicitly selected installations.

The browser offers six fixed, previewed maintenance actions. It cannot choose
filesystem paths, execute arbitrary commands, read customer messages, or mark
acceptance steps passed. Merely opening the page remains strictly read-only.
"""
from __future__ import annotations

import hashlib
import os
import re
import shlex
import socket
import stat
import time
import webbrowser
import uuid

from provisioning.common import SetupError, json_object, path, read_private
from provisioning import web_admin


DEFAULT_PORT = 17647
COOKIE_NAME = "red_magic_operations"
ROLES = ("desk", "audit", "personal_acceptance", "desk_acceptance")
LABELS = {"desk": "受管工作区", "audit": "消息记录中心",
          "personal_acceptance": "个人项目验收", "desk_acceptance": "受管工作区验收"}
_BIDI = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
_ACTIONS = frozenset({"overview", "check", "extension_status", "extension_preview", "extension_apply"})
CONTROL_LABELS = {"service-start": "启动已登记服务", "service-stop": "停止当前服务",
                  "service-disable": "停用服务和自动启动", "update-check": "立即检查仓库",
                  "update-enable": "开启每日仓库检查", "update-disable": "关闭每日仓库检查"}
_OPERATION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z")
_STEPS = {"installation": "安装与运行条件", "model_task": "真实模型任务",
          "reconnection": "断线重新连接", "file_recovery": "文件备份与恢复", "reboot": "系统重启后恢复"}
_TEXT = {"not_selected": "没有选择此模块；可在启动入口中指定已有目录。",
         "not_prepared": "目录尚未准备，不会自动创建或接管。",
         "state_invalid": "原安装记录、归属或权限需要核对；没有自动修复。",
         "selected": "已选择现有安装；运行和网络状态需要明确点击检查。"}


def _safe(value, maximum=500):
    return "".join(c for c in str(value) if c.isprintable() and c not in _BIDI)[:maximum]


def _selection(**values):
    selected = {}
    for role in ROLES:
        value = values.get(role + "_state")
        if value is None:
            selected[role] = None
            continue
        text = str(value)
        if not text or len(text) > 4096 or any(not c.isprintable() or c in _BIDI for c in text):
            raise SetupError("运行中心目录必须是明确、可显示的本地路径。")
        selected[role] = path(value)
    if selected["desk_acceptance"] is not None and selected["desk"] is None:
        raise SetupError("受管工作区验收需要同时指定原工作区目录。")
    if not any(value is not None for value in selected.values()):
        raise SetupError("请先明确选择至少一个已有工作区、记录中心或验收目录。")
    return selected


def _directory(folder):
    info = path(folder).lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise SetupError("所选目录必须由当前用户持有且为私有目录。")
    return folder


def _metadata(role, state):
    """Only noncredential installation records; never load connection files."""
    if not state.exists():
        return {"status": "not_prepared"}
    _directory(state)
    if role == "desk":
        from integrations import cc_desk
        if not (state / "instance").exists():
            return {"status": "not_prepared"}
        instance = _directory(state / "instance")
        raw = read_private(instance / "instance.json", missing=True, maximum=2 * 1024 * 1024)
        if raw is None:
            return {"status": "not_prepared"}
        value = json_object(raw)
        if (type(value.get("schema")) is not int or value["schema"] != 1 or value.get("format") != cc_desk.FORMAT
                or type(value.get("port")) is not int or not 1024 <= value["port"] <= 65535
                or type(value.get("build_complete")) is not bool
                or any(not isinstance(value.get(key), str) or not cc_desk.NAME.fullmatch(value[key])
                       for key in ("customer_id", "binding_id"))):
            raise SetupError("工作区记录未通过核验。")
        return {"status": "selected", "customer_id": value["customer_id"], "binding_id": value["binding_id"],
                "build_complete": value["build_complete"], "version": _safe(value.get("version", "未知版本"), 40),
                "local_url": "http://127.0.0.1:" + str(value["port"])}
    if role == "audit":
        raw = read_private(state / "installation.json", missing=True, maximum=1024 * 1024)
        if raw is None:
            return {"status": "not_prepared"}
        value = json_object(raw)
        if (type(value.get("schema")) is not int or value["schema"] != 1
                or value.get("kind") != "red-magic-audit-installation-v1"
                or value.get("state_dir") != str(state) or value.get("status") != "prepared"
                or type(value.get("port")) is not int or not 1024 <= value["port"] <= 65535):
            raise SetupError("记录中心安装记录未通过核验。")
        return {"status": "selected", "local_url": "http://127.0.0.1:" + str(value["port"])}
    raise SetupError("此模块没有应用安装记录。")


def _acceptance(role, selected):
    state = selected[role]
    if state.exists():
        _directory(state)
    if role == "personal_acceptance":
        from provisioning import acceptance
        # Older code repaired missing machine-id on status. Refuse that case
        # before calling it, so this hub stays read-only across old records.
        if (state / "acceptance.json").exists():
            read_private(state / "machine-id", maximum=128)
        raw = acceptance.status(state)
        names = ("installation", "model_task", "reconnection", "file_recovery")
    else:
        from provisioning import desk_acceptance
        raw = desk_acceptance.status(selected["desk"], state)
        names = tuple(_STEPS)
    if not isinstance(raw, dict) or raw.get("result") not in {"not_started", "pending", "user_acceptance_recorded"}:
        raise SetupError("验收状态无法核验。")
    rows = []
    for name in names:
        item = raw.get("steps", {}).get(name)
        if (not isinstance(item, dict) or item.get("status") not in {"not_run", "passed", "failed"}
                or item.get("evidence_type") not in {"not_run", "automated", "user_attested"}):
            raise SetupError("验收步骤无法核验。")
        rows.append({"id": name, "label": _STEPS[name], "status": item["status"], "evidence_type": item["evidence_type"]})
    return {"status": "selected", "result": raw["result"], "steps": rows,
            "pending_steps": [item["label"] for item in rows if item["status"] != "passed"],
            "automated_production_acceptance": False, "actual_model_provider_verified": False,
            "public_workspace_verified": False,
            "message": "仅展示原验收记录；本人确认不等于程序验证供应商或生产环境。"}


def _command(role, state, action, selected):
    values = ["bash", "./Red-Magic-Setup.run"]
    if role in {"desk", "audit"}:
        values += ["--" + role, "--state-dir", str(state), "--action", action]
    elif role == "personal_acceptance":
        values += ["--acceptance", "--state-dir", str(state), "--action", action, "--simple"]
    else:
        values += ["--desk-acceptance", "--desk-state-dir", str(selected["desk"]),
                   "--state-dir", str(state), "--action", action]
    return shlex.join(values)


def _snapshot(selected):
    cards = []
    for role in ROLES:
        state = selected[role]
        card = {"id": role, "label": LABELS[role], "selected": state is not None,
                "status": "not_selected", "message": _TEXT["not_selected"], "actions": []}
        if state is not None:
            card["directory"] = str(state)
            try:
                result = _acceptance(role, selected) if role.endswith("acceptance") else _metadata(role, state)
                card.update(result)
            except (SetupError, OSError, ValueError, TypeError, KeyError, ImportError):
                card.update(status="state_invalid", message=_TEXT["state_invalid"])
            card.setdefault("message", _TEXT.get(card["status"], _TEXT["selected"]))
            if card["message"] == _TEXT["not_selected"]:
                card["message"] = _TEXT.get(card["status"], _TEXT["selected"])
            if role == "desk":
                card["actions"] = [{"id": "offline", "label": "一键离线检查"}, {"id": "online", "label": "检查实际连接"},
                                   {"id": "service", "label": "后台状态"}, {"id": "updates", "label": "仓库检查状态"},
                                   {"id": "upgrade-history", "label": "升级记录"}]
                card["next_command"] = _command(role, state, "manage", selected)
            elif role == "audit":
                card["actions"] = [{"id": "online", "label": "检查本机连接"}, {"id": "service", "label": "后台状态"},
                                   {"id": "updates", "label": "仓库检查状态"}]
                card["next_command"] = _command(role, state, "manage", selected)
            else:
                card["next_command"] = _command(role, state, "status" if role == "personal_acceptance" else "menu", selected)
        cards.append(card)
    return {"schema": 1, "product": "Red Magic", "scope": "explicitly_selected_local_installations",
            "checked_at": time.time(), "cards": cards, "configuration_modified": False,
            "network_probe_performed": False, "customer_messages_read": False, "model_called": False,
            "production_acceptance": False,
            "message": "这是运行与验收总览。网络诊断需明确点击；真实任务、重连、恢复及重启应在对应环境完成。"}


def snapshot(*, desk_state=None, audit_state=None, personal_acceptance_state=None, desk_acceptance_state=None):
    return _snapshot(_selection(desk_state=desk_state, audit_state=audit_state,
        personal_acceptance_state=personal_acceptance_state, desk_acceptance_state=desk_acceptance_state))


def _safe_result(value, keys):
    if not isinstance(value, dict):
        raise web_admin.WebAdminError("operation_failed")
    return {key: value[key] for key in keys if key in value}


def _anchor(state, role):
    """Bind the startup selection without reading any connection or API file."""
    if state is None:
        return None
    try:
        _directory(state)
        info = state.lstat()
        record = state / ("instance/instance.json" if role == "desk" else "installation.json")
        instance_identity = None
        if role == "desk":
            _directory(state / "instance")
            instance_info = (state / "instance").lstat()
            instance_identity = (instance_info.st_dev, instance_info.st_ino)
        record_info = record.lstat()
        raw = read_private(record, maximum=2 * 1024 * 1024)
        # Metadata validation is deliberately independent of service readiness.
        if _metadata(role, state).get("status") != "selected":
            return None
        after = record.lstat()
        if (record_info.st_dev, record_info.st_ino) != (after.st_dev, after.st_ino):
            return None
        return (info.st_dev, info.st_ino, instance_identity, record_info.st_dev, record_info.st_ino,
                hashlib.sha256(raw).hexdigest())
    except (SetupError, OSError, ValueError, TypeError):
        return None


class HubApplication(web_admin.WebApplication):
    def __init__(self, selected, *, toolkit_resolver=None, selection_guard=None, selection_writer=None, workflow_state=None, clock=time.monotonic):
        if toolkit_resolver is not None and not callable(toolkit_resolver):
            raise SetupError("持久程序准备入口不正确。")
        if selection_guard is not None and not callable(selection_guard):
            raise SetupError("安装范围检查入口不正确。")
        self.selected = dict(selected)
        self.toolkit_resolver = toolkit_resolver
        self.selection_guard = selection_guard
        self.selection_writer = selection_writer
        self.anchors = {role: _anchor(self.selected[role], role) for role in ("desk", "audit")}
        from provisioning import operations_control
        self.control = operations_control.Controller(clock=clock)
        self.scope_tokens = {role: self._scope_token(role) for role in ("desk", "audit")}
        self.workflows = None
        if workflow_state is not None:
            from provisioning import operations_workflows
            self.workflows = operations_workflows.Controller(self.selected, workflow_state, clock=clock)
        super().__init__({"toolkit_directory": None}, clock=clock)

    def _scope_token(self, role):
        """Read only the controller's fixed ownership identity, never expose it."""
        if self.selected[role] is None:
            return None
        try:
            return self.control.scope_token(self.selected[role], role)
        except (SetupError, OSError, ValueError, TypeError):
            return None

    def _scope_matches(self, role):
        return self.scope_tokens[role] is not None and self._scope_token(role) == self.scope_tokens[role]

    def overview(self):
        value = _snapshot(self.selected)
        for card in value["cards"]:
            if card["id"] in {"desk", "audit"} and card["selected"]:
                role = card["id"]
                scope_ready = self._scope_matches(role)
                card["maintenance_ready"] = (scope_ready and not self.restart_required and self.anchors[role] is not None
                    and _anchor(self.selected[role], role) == self.anchors[role])
                card["history_ready"] = scope_ready
                card["maintenance_actions"] = ([{"id": key, "label": label} for key, label in CONTROL_LABELS.items()
                    if key != "update-enable" or self.toolkit_resolver is not None] if card["maintenance_ready"] else [])
        return value

    def _check_context(self, session, target=None):
        self.authenticate(session)
        if self.restart_required:
            raise web_admin.WebAdminError("restart_required")
        if self.selection_guard is not None:
            try:
                self.selection_guard()
            except Exception:
                self.restart_required = True
                raise web_admin.WebAdminError("restart_required") from None
        self.control.check_source()
        if target is not None:
            if (target not in {"desk", "audit"} or self.selected[target] is None
                    or not self._scope_matches(target)
                    or self.anchors[target] is None or _anchor(self.selected[target], target) != self.anchors[target]):
                self.restart_required = True
                raise web_admin.WebAdminError("restart_required")

    def change_selection(self, session, values):
        """Explicit authenticated GUI choice; cancel all earlier previews."""
        if not callable(self.selection_writer) or self.workflows is None:
            raise web_admin.WebAdminError("extension_unavailable")
        if not isinstance(values, dict) or set(values) - {role + "_state" for role in ROLES}:
            raise web_admin.WebAdminError("invalid_request")
        from provisioning import operations_workflows
        from provisioning.operations_cli import _targets
        selected = _selection(**_targets(values))
        for folder in selected.values():
            if folder is not None:
                operations_workflows._anchor(folder)
        desk, audit = selected.get("desk"), selected.get("audit")
        if desk is not None and audit is not None and (desk == audit or desk.is_relative_to(audit) or audit.is_relative_to(desk)):
            raise web_admin.WebAdminError("invalid_request")
        with self.guard:
            self._check_context(session)
            if any(item.get("state") in {"queued", "running"} for item in self.jobs.values()):
                raise web_admin.WebAdminError("busy")
            current = {role + "_state": str(value) for role, value in selected.items() if value is not None}
            guard = self.selection_writer(current)
            if not callable(guard):
                self.restart_required = True
                raise web_admin.WebAdminError("restart_required")
            self.tickets.clear()
            self.resume_plans.clear()
            for item in self.jobs.values():
                if item.get("state") == "prepared":
                    self._update_job(item, state="canceled")
            self.selected = selected
            self.selection_guard = guard
            self.anchors = {role: _anchor(selected[role], role) for role in ("desk", "audit")}
            self.scope_tokens = {role: self._scope_token(role) for role in ("desk", "audit")}
            self.workflows = operations_workflows.Controller(selected, self.workflows.journal, clock=self.clock)
            return {"saved": True, "targets": current, "old_previews_revoked": True, "instances_created": False}

    def _error(self, error):
        from provisioning import operations_control, operations_workflows
        if isinstance(error, operations_workflows.WorkflowError):
            return {"reason": error.reason, "message": str(error)}
        if isinstance(error, operations_control.OperationsControlError):
            if error.reason in {"source_changed", "toolkit_changed", "program_changed"}:
                self.restart_required = True
                return {"reason": "restart_required", "message": web_admin.MESSAGES["restart_required"]}
            return {"reason": error.reason, "message": str(error)}
        return super()._error(error)

    def prepare_submission(self, session, operation):
        if operation != "extension_apply":
            raise web_admin.WebAdminError("invalid_request")
        self._check_context(session)
        # The base preparation uses a gateway-specific installation facade.
        # This hub owns an explicit selection, not a gateway record.
        with self.guard:
            self._check_context(session)
            self._cleanup()
            if not any(ticket["owner"] == session and ticket["kind"] == "maintenance"
                       for ticket in self.tickets.values()):
                raise web_admin.WebAdminError("invalid_request")
            item = self._new_job(session, operation, state="prepared")
            return {"job_id": item["id"], "expires_in": web_admin.CONFIRM_TTL}

    def submit(self, session, operation, arguments, *, download=False, intent_id=None):
        if download or not isinstance(operation, str) or operation not in _ACTIONS:
            raise web_admin.WebAdminError("invalid_request")
        if operation == "extension_apply":
            web_admin._keys(arguments, ("confirmation_id", "operation_id", "confirmed"))
            if (arguments["confirmed"] is not True or not isinstance(arguments["operation_id"], str)
                    or not _OPERATION_ID.fullmatch(arguments["operation_id"])
                    or not isinstance(arguments["confirmation_id"], str)
                    or not web_admin.ID_RE.fullmatch(arguments["confirmation_id"])):
                raise web_admin.WebAdminError("invalid_request")
            self._check_context(session)
        elif operation == "extension_preview":
            if isinstance(arguments, dict) and arguments.get("target") == "workflow":
                web_admin._keys(arguments, ("target", "action", "values"))
                if self.workflows is None or not isinstance(arguments["action"], str) or not isinstance(arguments["values"], dict):
                    raise web_admin.WebAdminError("invalid_request")
            else:
                self._target(arguments, ("action",))
                if not isinstance(arguments["action"], str) or arguments["action"] not in CONTROL_LABELS:
                    raise web_admin.WebAdminError("invalid_request")
            if intent_id is not None:
                raise web_admin.WebAdminError("invalid_request")
        elif intent_id is not None:
            raise web_admin.WebAdminError("invalid_request")
        return super().submit(session, operation, arguments, intent_id=intent_id)

    def cancel_preview(self, session, confirmation_id):
        self.authenticate(session)
        if not isinstance(confirmation_id, str) or not web_admin.ID_RE.fullmatch(confirmation_id):
            raise web_admin.WebAdminError("invalid_request")
        with self.guard:
            self._cleanup()
            ticket = self.tickets.get(confirmation_id)
            if ticket is None:
                return {"canceled": False, "status": "expired"}
            if ticket["owner"] != session or ticket["kind"] != "maintenance":
                raise web_admin.WebAdminError("forbidden")
            self.tickets.pop(confirmation_id)
            return {"canceled": True}

    def maintenance_history(self, session, target, operation_id=None):
        self.authenticate(session)
        if target not in {"desk", "audit"} or self.selected[target] is None:
            raise web_admin.WebAdminError("not_found")
        if not self._scope_matches(target):
            raise web_admin.WebAdminError("restart_required")
        if operation_id is None:
            return self.control.history(self.selected[target], target)
        if not isinstance(operation_id, str) or not _OPERATION_ID.fullmatch(operation_id):
            raise web_admin.WebAdminError("invalid_request")
        return self.control.lookup(self.selected[target], target, operation_id)

    def _target(self, arguments, extra=()):
        web_admin._keys(arguments, ("target", *extra))
        target = arguments["target"]
        if not isinstance(target, str) or target not in {"desk", "audit"} or self.selected[target] is None:
            raise web_admin.WebAdminError("invalid_request")
        return target, self.selected[target]

    def _dispatch(self, operation, args, session):
        self.authenticate(session)
        if operation == "overview":
            web_admin._keys(args, ())
            return self.overview()
        if operation == "extension_preview":
            if args.get("target") == "workflow":
                web_admin._keys(args, ("target", "action", "values"))
                if self.workflows is None:
                    raise web_admin.WebAdminError("extension_unavailable")
                self._check_context(session)
                preview = self.workflows.preview(args["action"], args["values"])
                self._check_context(session)
                operation_id = str(uuid.uuid4())
                result = self._ticket("maintenance", {"preview": preview, "target": "workflow", "operation_id": operation_id}, preview.summary, session)
                return {**result, "operation_id": operation_id, "target": "workflow", "action": args["action"], "action_label": preview.summary["label"]}
            target, state = self._target(args, ("action",))
            if not isinstance(args["action"], str) or args["action"] not in CONTROL_LABELS:
                raise web_admin.WebAdminError("invalid_request")
            if args["action"] == "update-enable" and self.toolkit_resolver is None:
                raise web_admin.WebAdminError("extension_unavailable")
            self._check_context(session, target)
            preview = self.control.preview(state, target, args["action"])
            self._check_context(session, target)
            operation_id = str(uuid.uuid4())
            payload = {"preview": preview, "target": target, "operation_id": operation_id}
            result = self._ticket("maintenance", payload, preview.summary, session)
            return {**result, "operation_id": operation_id, "target": target,
                    "action": args["action"], "action_label": CONTROL_LABELS[args["action"]]}
        if operation == "extension_apply":
            web_admin._keys(args, ("confirmation_id", "operation_id", "confirmed"))
            if args["confirmed"] is not True or not isinstance(args["operation_id"], str) or not _OPERATION_ID.fullmatch(args["operation_id"]):
                raise web_admin.WebAdminError("invalid_request")
            self._check_context(session)
            ticket = self._consume(args["confirmation_id"], session, "maintenance")["payload"]
            if ticket["operation_id"] != args["operation_id"]:
                raise web_admin.WebAdminError("invalid_request")
            target = ticket["target"]
            if target == "workflow":
                if self.workflows is None:
                    raise web_admin.WebAdminError("extension_unavailable")
                result = self.workflows.apply(ticket["preview"], ticket["operation_id"],
                    toolkit_resolver=self.toolkit_resolver, guard=lambda: self._check_context(session))
                role = ticket["preview"].target
                if role in {"desk", "audit"}:
                    self.anchors[role] = _anchor(self.selected[role], role)
                    self.scope_tokens[role] = self._scope_token(role)
                return result
            self._check_context(session, target)
            return self.control.apply(ticket["preview"], ticket["operation_id"],
                toolkit_resolver=self.toolkit_resolver, guard=lambda: self._check_context(session, target))
        if operation == "check":
            target, state = self._target(args, ("offline",))
            if type(args["offline"]) is not bool or target == "audit" and args["offline"]:
                raise web_admin.WebAdminError("invalid_request")
            if target == "desk":
                from provisioning import desk_doctor
                value = desk_doctor.check(state, offline=args["offline"])
                return _safe_result(value, {"schema", "product", "role", "checked_at", "status", "scope", "offline", "checks",
                    "next_actions", "elapsed_seconds", "local_application_ready", "audit_ingress_ready", "model_called",
                    "provider_verified", "public_workspace_verified", "production_acceptance", "configuration_modified",
                    "customer_messages_created", "admission_reserved", "persistent_check_record_written", "message"})
            from provisioning import managed_readiness
            value = managed_readiness.check(state, "audit")
            return _safe_result(value, {"status", "reason", "message", "role", "checked_at", "elapsed_seconds",
                "authenticated", "protocol_verified", "application_ready_verified", "model_called", "provider_verified",
                "public_access_verified", "maintenance_verified", "scope"})
        if operation == "extension_status":
            target, state = self._target(args, ("section",))
            section = args["section"]
            if section == "service":
                from provisioning import managed_services
                value = managed_services.status(state, target)
                return _safe_result(value, {"product", "role", "status", "reason", "enabled", "active", "runtime_verified",
                    "application_ready_verified", "startup", "backend", "process_id", "restart_count", "auto_restart", "message"})
            if section == "updates":
                from provisioning import managed_maintenance
                value = managed_maintenance.status(state, target)
                return _safe_result(value, {"product", "role", "status", "enabled", "scheduler_active", "schedule",
                    "last_check", "source_cache", "remote_checked"})
            if section == "upgrade-history" and target == "desk":
                from provisioning import desk_upgrade_history
                return desk_upgrade_history.snapshot(state)
            raise web_admin.WebAdminError("invalid_request")
        raise web_admin.WebAdminError("invalid_request")


class _Handler(web_admin._Handler):
    def do_GET(self):
        workflow_path = re.fullmatch(r"/api/workflows(?:/(history|[0-9a-f-]{36}))?", self.path)
        if workflow_path:
            try:
                self._headers_valid()
                self._session()
                if self.server.app.workflows is None:
                    value = {"enabled": False, "workflows": [], "operations": []}
                elif workflow_path[1] == "history":
                    value = self.server.app.workflows.history()
                elif workflow_path[1]:
                    value = self.server.app.workflows.lookup(workflow_path[1])
                else:
                    value = {"enabled": True, **self.server.app.workflows.catalog()}
                self._send(200, web_admin._public(value))
            except (BrokenPipeError, ConnectionResetError, socket.timeout):
                self.close_connection = True
            except Exception as error:
                self._failure(error)
            return
        history = re.fullmatch(r"/api/maintenance/(desk|audit)(?:/([0-9a-f-]{36}))?", self.path)
        if self.path != "/api/overview" and history is None:
            return super().do_GET()
        try:
            self._headers_valid()
            session = self._session()
            result = (self.server.app.overview() if history is None else
                      self.server.app.maintenance_history(session["id"], history[1], history[2]))
            self._send(200, web_admin._public(result))
        except (BrokenPipeError, ConnectionResetError, socket.timeout):
            self.close_connection = True
        except Exception as error:
            self._failure(error)

    def do_POST(self):
        if self.path == "/api/selection":
            try:
                self._headers_valid(post=True)
                session = self._session(csrf=True)
                body = self._body()
                web_admin._keys(body, ("targets", "confirmed"))
                if body["confirmed"] is not True:
                    raise web_admin.WebAdminError("invalid_request")
                self._send(200, web_admin._public(self.server.app.change_selection(session["id"], body["targets"])))
            except (BrokenPipeError, ConnectionResetError, socket.timeout):
                self.close_connection = True
            except Exception as error:
                self._failure(error)
            return
        if self.path != "/api/maintenance-cancel":
            return super().do_POST()
        try:
            self._headers_valid(post=True)
            session = self._session(csrf=True)
            body = self._body()
            web_admin._keys(body, ("confirmation_id",))
            self._send(200, self.server.app.cancel_preview(session["id"], body["confirmation_id"]))
        except (BrokenPipeError, ConnectionResetError, socket.timeout):
            self.close_connection = True
        except Exception as error:
            self._failure(error)

    def _failure(self, error):
        from provisioning import operations_control, operations_workflows
        if isinstance(error, operations_workflows.WorkflowError) and not getattr(self, "_response_started", False):
            self._send(400, {"error": web_admin._public(self.server.app._error(error))})
            return
        if isinstance(error, operations_control.OperationsControlError) and not getattr(self, "_response_started", False):
            problem = self.server.app._error(error)
            status = error.status if error.status in {400, 403, 404, 409, 429, 503} else 400
            self._send(status, {"error": web_admin._public(problem)})
            return
        return super()._failure(error)


def create_server(*, desk_state=None, audit_state=None, personal_acceptance_state=None, desk_acceptance_state=None,
                  port=DEFAULT_PORT, toolkit_resolver=None, selection_guard=None, selection_writer=None, workflow_state=None):
    if type(port) is not int or not 0 <= port <= 65535:
        raise SetupError("运行中心端口应为 0–65535 的整数。")
    from provisioning import operations_hub_ui
    selected = _selection(desk_state=desk_state, audit_state=audit_state,
        personal_acceptance_state=personal_acceptance_state, desk_acceptance_state=desk_acceptance_state)
    app = HubApplication(selected, toolkit_resolver=toolkit_resolver, selection_guard=selection_guard, selection_writer=selection_writer, workflow_state=workflow_state)
    try:
        server = web_admin._Server(("127.0.0.1", port), app, renderer=operations_hub_ui.render, cookie_name=COOKIE_NAME)
        server.RequestHandlerClass = _Handler
        return server
    except BaseException:
        app.close()
        raise


def run(*, desk_state=None, audit_state=None, personal_acceptance_state=None, desk_acceptance_state=None,
        port=DEFAULT_PORT, open_browser=False, toolkit_resolver=None, selection_guard=None, selection_writer=None, workflow_state=None):
    server = create_server(desk_state=desk_state, audit_state=audit_state,
        personal_acceptance_state=personal_acceptance_state, desk_acceptance_state=desk_acceptance_state, port=port,
        toolkit_resolver=toolkit_resolver, selection_guard=selection_guard, selection_writer=selection_writer, workflow_state=workflow_state)
    print("\nRed Magic 运行与验收中心：" + server.origin + "/")
    print("一次性登录码（10 分钟内使用）：" + server.bootstrap_code)
    print("只监听本机。首页只读；服务与仓库维护先预览再明确确认。不会调用模型或代填人工验收。")
    print("远程查看时，在自己的电脑建立 SSH 转发：")
    print(f"  ssh -N -L {server.server_address[1]}:127.0.0.1:{server.server_address[1]} 用户名@服务器地址")
    print("保持终端运行，按 Ctrl+C 关闭。", flush=True)
    try:
        if open_browser:
            try:
                opened = webbrowser.open(server.origin + "/")
            except Exception:
                opened = False
            if not opened:
                print("未能自动打开浏览器，请在本机手动访问上方地址。", flush=True)
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        print("正在关闭运行中心，等待已受理的检查与维护结束。")
    finally:
        server.server_close()
    return 0

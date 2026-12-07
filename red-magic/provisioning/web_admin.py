"""Loopback-only authenticated browser console for the local operator.

Business operations run on one worker because the existing private facades
redirect process stdout. HTTP threads never call them directly. This is not a
public admin service: use its printed loopback URL locally or over SSH forwarding.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from dataclasses import dataclass
import datetime as dt
import hashlib
import hmac
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import threading
import time
from urllib.parse import urlsplit
import webbrowser

import gateway as core
import multiuser
from provisioning import easy_add_user, easy_admin, easy_state, web_ui
from provisioning.common import SetupError, json_object, path, read_private


DEFAULT_PORT = 17644
BODY_LIMIT = 65536
JOB_LIMIT = 32
QUEUE_LIMIT = 8
JOB_TTL = 900
CONFIRM_TTL = 600
SESSION_IDLE = 1800
SESSION_TTL = 28800
BOOTSTRAP_TTL = 600
READ_ONLY_OPERATIONS = frozenset({"overview", "check", "users", "usage", "new_tasks", "extension_status", "extension_download"})
MUTATING_OPERATIONS = frozenset({"user_apply", "new_apply", "extension_apply"})
FINISHED_JOB_STATES = frozenset({"complete", "failed", "canceled", "expired"})
OPERATION_LABELS = {
    "overview": "读取总览", "check": "检查连接", "users": "读取用户列表", "usage": "查询用量",
    "user_preview": "预览用户修改", "user_apply": "执行用户修改", "connection_download": "导出连接文件",
    "new_preview": "预览新增用户", "new_tasks": "读取未完成的新增任务", "new_resume_preview": "预览继续新增",
    "new_apply": "执行新增用户", "extension_status": "读取功能状态", "extension_download": "下载已有备份",
    "extension_preview": "预览维护操作", "extension_apply": "执行维护操作",
}
ID_RE = re.compile(r"[A-Za-z0-9_-]{20,100}\Z")
ACTION_RE = re.compile(r"[a-z][a-z0-9_]{0,47}\Z")
SECRET_NAMES = {"key", "token", "password", "passphrase", "api_key", "secret", "authorization",
                "bootstrap_code", "csrf", "cookie", "signature", "snapshot", "key_generation",
                "secrets", "private", "credentials", "credential", "preview_secrets"}
MESSAGES = {
    "invalid_request": "输入不完整或格式不正确，请检查后重试。",
    "forbidden": "请求来源或确认信息无效，请从终端显示的地址重新打开。",
    "not_authenticated": "请使用终端显示的一次性登录码登录。",
    "login_unavailable": "登录码已使用、过期或尝试过多。请在终端重新启动管理界面。",
    "login_failed": "登录码不正确，请核对终端中的登录码。",
    "too_many_attempts": "登录尝试过于频繁，请稍后再试。",
    "busy": "已有较多管理任务正在处理，请等待当前任务完成。",
    "not_found": "这项记录已不存在或过期，请刷新页面。",
    "confirmation_expired": "确认内容已过期或已提交，请重新预览。",
    "user_changed": "用户的稳定身份已变化，请刷新列表后重新选择。",
    "operation_failed": "操作未能完成，请刷新状态后核验。原始错误和凭证不会显示。",
    "operation_timeout": "任务仍可能在处理，请先刷新状态核验，避免重复提交。",
    "session_expired": "登录已过期。已开始的操作仍可能完成；请从终端重新打开管理界面。",
    "server_required": "用户管理需要选择已经准备好的严格多用户网关。",
    "extension_unavailable": "这项功能当前不可用，请核对安装角色和配置。",
    "restart_required": "Red Magic 程序已切换，请关闭旧管理界面，从新版 Red Magic 菜单重新打开浏览器管理台后再修改。",
    "submission_closed": "此提交凭据已受理、取消或过期。请查看原任务结果，不要重复执行。",
}


class WebAdminError(SetupError):
    def __init__(self, reason):
        self.reason = reason if reason in MESSAGES else "operation_failed"
        super().__init__(MESSAGES[self.reason])


@dataclass(frozen=True)
class Download:
    name: str
    body: bytes
    scope: str = "unknown"


@dataclass(frozen=True)
class FileDownload:
    name: str
    stream: object
    size: int


def _public(value, *, depth=0):
    """Never serialize service tickets, credentials, errors or terminal controls."""
    if depth > 16:
        raise WebAdminError("operation_failed")
    if value is None or type(value) in (bool, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise WebAdminError("operation_failed")
        return value
    if isinstance(value, str):
        text = core.redact(value)
        return "".join(c for c in text if c.isprintable() or c in "\n\t")[:16000]
    if isinstance(value, list):
        if len(value) > 2000:
            raise WebAdminError("operation_failed")
        return [_public(item, depth=depth + 1) for item in value]
    if isinstance(value, dict):
        if len(value) > 200:
            raise WebAdminError("operation_failed")
        return {str(key): _public(item, depth=depth + 1) for key, item in value.items()
                if isinstance(key, str) and key.lower() not in SECRET_NAMES}
    raise WebAdminError("operation_failed")


def _keys(value, required, optional=()):
    if not isinstance(value, dict) or set(value) - set(required) - set(optional) or not set(required) <= set(value):
        raise WebAdminError("invalid_request")
    return value


def _fields(spec, record):
    items = spec(record) if callable(spec) else spec
    if items is None:
        return []
    if not isinstance(items, (list, tuple)) or len(items) > 20:
        raise WebAdminError("extension_unavailable")
    result, seen = [], set()
    for item in items:
        if not isinstance(item, dict) or not ACTION_RE.fullmatch(str(item.get("name", ""))) or item["name"] in seen:
            raise WebAdminError("extension_unavailable")
        seen.add(item["name"])
        kind = item.get("type", "text")
        if kind not in {"text", "textarea", "password", "number", "select"}:
            raise WebAdminError("extension_unavailable")
        selected = {"name": item["name"], "label": str(item.get("label", item["name"])),
                    "type": kind, "required": bool(item.get("required", False))}
        if "default" in item and kind != "password":
            selected["default"] = item["default"]
        if kind == "select":
            options = item.get("options", [])
            if not isinstance(options, (list, tuple)) or len(options) > 200:
                raise WebAdminError("extension_unavailable")
            selected["options"] = [{"value": str(option["value"]), "label": str(option["label"])} for option in options]
        result.append(selected)
    return result


def _values(value, fields):
    if not isinstance(value, dict) or set(value) - {field["name"] for field in fields}:
        raise WebAdminError("invalid_request")
    result = {}
    for field in fields:
        name, kind = field["name"], field["type"]
        item = value.get(name, field.get("default", ""))
        if field["required"] and item in (None, ""):
            raise WebAdminError("invalid_request")
        if item in (None, "") and not field["required"]:
            result[name] = ""
            continue
        if kind == "number":
            if type(item) is not int or not -10**12 <= item <= 10**12:
                raise WebAdminError("invalid_request")
        elif not isinstance(item, str) or len(item) > 16384 or "\x00" in item:
            raise WebAdminError("invalid_request")
        if kind == "select" and item not in {option["value"] for option in field["options"]}:
            raise WebAdminError("invalid_request")
        result[name] = item
    return result


class WebApplication:
    """One login session and bounded serialized jobs for one selected install."""
    def __init__(self, record, *, extensions=None, clock=time.monotonic):
        self.record = record
        # Compare the persisted pointer with its launch value. A refreshed menu
        # may run newer source before the installation pointer itself changes.
        self.started_toolkit_directory = record.get("toolkit_directory")
        self.extensions = dict(extensions or {})
        for key, spec in self.extensions.items():
            if (not ACTION_RE.fullmatch(key) or not isinstance(spec, dict) or not callable(spec.get("status"))
                    or not isinstance(spec.get("actions", {}), dict)):
                raise WebAdminError("extension_unavailable")
        self.clock = clock
        self.bootstrap_code = secrets.token_urlsafe(32)
        self._bootstrap_hash = hashlib.sha256(self.bootstrap_code.encode()).digest()
        self.bootstrap_expires = clock() + BOOTSTRAP_TTL
        self.bootstrap_used = False
        self.attempts = []
        self.total_attempts = 0
        self.session = None
        self.guard = threading.RLock()
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="cgk-admin")
        self.slots = threading.BoundedSemaphore(QUEUE_LIMIT)
        self.jobs = {}
        self.tickets = {}
        self.resume_plans = {}
        self.closed = False
        self.restart_required = False

    def close(self):
        with self.guard:
            self.closed = True
            self.session = None
            self.tickets.clear()
            self.resume_plans.clear()
        self.executor.shutdown(wait=True, cancel_futures=True)

    def login(self, code):
        with self.guard:
            now = self.clock()
            self.attempts = [at for at in self.attempts if now - at < 60]
            if self.bootstrap_used or now >= self.bootstrap_expires or self.total_attempts >= 20:
                raise WebAdminError("login_unavailable")
            if len(self.attempts) >= 5:
                raise WebAdminError("too_many_attempts")
            self.attempts.append(now)
            self.total_attempts += 1
            if not isinstance(code, str) or len(code) > 200 or not hmac.compare_digest(
                    hashlib.sha256(code.encode()).digest(), self._bootstrap_hash):
                raise WebAdminError("login_failed")
            self.bootstrap_used = True
            self.bootstrap_code = ""
            self._bootstrap_hash = secrets.token_bytes(32)
            self.session = {"id": secrets.token_urlsafe(32), "csrf": secrets.token_urlsafe(32),
                            "created": now, "seen": now}
            return dict(self.session)

    def authenticate(self, token, csrf=None):
        with self.guard:
            now, current = self.clock(), self.session
            if (not current or not isinstance(token, str) or not hmac.compare_digest(token, current["id"])
                    or now - current["created"] >= SESSION_TTL or now - current["seen"] >= SESSION_IDLE):
                raise WebAdminError("not_authenticated")
            if csrf is not None and (not isinstance(csrf, str) or not hmac.compare_digest(csrf, current["csrf"])):
                raise WebAdminError("forbidden")
            current["seen"] = now
            return dict(current)

    def logout(self, token):
        self.authenticate(token)
        with self.guard:
            self.session = None
            self.tickets.clear()
            self.resume_plans.clear()

    def _error(self, error):
        if getattr(error, "reason", None) == "restart_required":
            with self.guard:
                self.restart_required = True
            return {"reason": "restart_required", "message": MESSAGES["restart_required"]}
        allowed = (WebAdminError, easy_state.EasyStateError, easy_admin.EasyAdminError, easy_add_user.EasyAddUserError)
        extra = tuple(cls for extension in self.extensions.values() for cls in extension.get("safe_errors", ())
                      if isinstance(cls, type) and issubclass(cls, Exception))
        if isinstance(error, allowed + extra):
            return {"reason": str(getattr(error, "reason", "action_required"))[:100], "message": str(error)[:1000]}
        return {"reason": "operation_failed", "message": MESSAGES["operation_failed"]}

    def _cleanup(self):
        now = self.clock()
        for key in list(self.jobs):
            item = self.jobs[key]
            if item["state"] == "prepared" and item["expires"] <= now:
                self._update_job(item, state="expired")
            if item["state"] in FINISHED_JOB_STATES and now - item["updated"] >= JOB_TTL:
                del self.jobs[key]
        for key in list(self.tickets):
            if self.tickets[key]["expires"] <= now:
                del self.tickets[key]

    def _update_job(self, job, **changes):
        job.update(changes, updated=self.clock(), updated_at=dt.datetime.now(dt.timezone.utc).isoformat())

    def _new_job(self, session, operation, *, state):
        """Called with guard held. No submitted arguments or secrets are retained."""
        self._cleanup()
        if self.closed:
            raise WebAdminError("busy")
        if len(self.jobs) >= JOB_LIMIT:
            finished = sorted((v["updated"], key) for key, v in self.jobs.items()
                              if v["state"] in FINISHED_JOB_STATES)
            if not finished:
                raise WebAdminError("busy")
            del self.jobs[finished[0][1]]
        now = self.clock()
        stamp = dt.datetime.now(dt.timezone.utc).isoformat()
        job_id = secrets.token_urlsafe(24)
        job = {"id": job_id, "operation": operation, "label": OPERATION_LABELS[operation],
               "mutating": operation in MUTATING_OPERATIONS, "state": state, "owner": session,
               "created": now, "updated": now, "created_at": stamp, "updated_at": stamp}
        if state == "prepared":
            job["expires"] = now + CONFIRM_TTL
        self.jobs[job_id] = job
        return job

    def _job_public(self, item, *, detail=False):
        result = {key: item[key] for key in ("id", "operation", "label", "mutating", "state", "created_at", "updated_at")}
        result["elapsed_seconds"] = max(0, int((self.clock() if item["state"] in {"prepared", "queued", "running"}
                                               else item["updated"]) - item["created"]))
        if item["state"] == "prepared":
            result["expires_in"] = max(0, int(item["expires"] - self.clock()))
        if detail:
            result.update({key: item[key] for key in ("result", "error") if key in item})
        return result

    def prepare_submission(self, session, operation):
        """Reserve an expiring, session-owned handle before an execution POST.

        A lost preparation reply cannot execute anything: the reservation never
        contains business arguments. A lost execution reply can be reconciled by
        this same handle; cancellation and acceptance share the guard.
        """
        self.authenticate(session)
        if not isinstance(operation, str) or operation not in MUTATING_OPERATIONS:
            raise WebAdminError("invalid_request")
        current = easy_state._fresh(self.record)
        with self.guard:
            if current.get("toolkit_directory") != self.started_toolkit_directory:
                self.restart_required = True
            if self.restart_required:
                raise WebAdminError("restart_required")
            item = self._new_job(session, operation, state="prepared")
            return {"job_id": item["id"], "expires_in": CONFIRM_TTL}

    def cancel_submission(self, session, job_id):
        """Cancel only an unaccepted submission, never an executing operation."""
        self.authenticate(session)
        with self.guard:
            self._cleanup()
            item = self.jobs.get(job_id)
            if not item or item["owner"] != session or not item["mutating"]:
                raise WebAdminError("not_found")
            if item["state"] == "prepared":
                self._update_job(item, state="canceled")
            return {"canceled": item["state"] == "canceled", "job": self._job_public(item),
                    "restart_required": self.restart_required}

    def recent_jobs(self, session):
        self.authenticate(session)
        with self.guard:
            self._cleanup()
            return {"scope": "current_session", "retention_seconds": JOB_TTL, "limit": JOB_LIMIT,
                    "jobs": [self._job_public(item) for item in reversed(list(self.jobs.values()))
                             if item["owner"] == session], "restart_required": self.restart_required}

    def submit(self, session, operation, arguments, *, download=False, intent_id=None):
        self.authenticate(session)
        if not isinstance(operation, str) or operation not in OPERATION_LABELS or not isinstance(arguments, dict):
            raise WebAdminError("invalid_request")
        if operation in MUTATING_OPERATIONS:
            if download or not isinstance(intent_id, str) or not ID_RE.fullmatch(intent_id):
                raise WebAdminError("invalid_request")
        elif intent_id is not None:
            raise WebAdminError("invalid_request")
        if not self.slots.acquire(blocking=False):
            raise WebAdminError("busy")
        try:
            with self.guard:
                self._cleanup()
                if self.closed:
                    raise WebAdminError("busy")
                if operation in MUTATING_OPERATIONS:
                    if self.restart_required:
                        raise WebAdminError("restart_required")
                    job = self.jobs.get(intent_id)
                    if (not job or job["owner"] != session or job["operation"] != operation
                            or job["state"] != "prepared"):
                        raise WebAdminError("submission_closed")
                    self._update_job(job, state="queued")
                elif download:
                    job = {"state": "queued"}
                else:
                    job = self._new_job(session, operation, state="queued")
                job_id = job.get("id")
        except Exception:
            self.slots.release()
            raise

        def work():
            try:
                self.authenticate(session)
                with self.guard:
                    self._update_job(job, state="running")
                result = self._dispatch(operation, arguments, session)
                if download:
                    if not isinstance(result, (Download, FileDownload)):
                        raise WebAdminError("operation_failed")
                    return result
                with self.guard:
                    if isinstance(result, dict) and (result.get("restart_required") is True
                                                    or result.get("reason") == "restart_required"):
                        self.restart_required = True
                    if self.restart_required and isinstance(result, dict):
                        result = {**result, "restart_required": True}
                    self._update_job(job, state="complete", result=_public(result))
            except Exception as error:
                problem = self._error(error)
                if download:
                    if problem["reason"] == "restart_required":
                        raise WebAdminError("restart_required") from None
                    raise WebAdminError("operation_failed") from None
                with self.guard:
                    self._update_job(job, state="failed", error=_public(problem))
            finally:
                arguments.clear()
                self.slots.release()
        try:
            future = self.executor.submit(work)
        except Exception:
            with self.guard:
                self._update_job(job, state="failed", error={"reason": "busy", "message": MESSAGES["busy"]})
            self.slots.release()
            raise WebAdminError("busy") from None
        return future if download else job_id

    def job(self, session, job_id):
        self.authenticate(session)
        with self.guard:
            self._cleanup()
            item = self.jobs.get(job_id)
            if not item or item["owner"] != session:
                raise WebAdminError("not_found")
            return self._job_public(item, detail=True)

    def _ticket(self, kind, payload, summary, session, *, secret_fields=()):
        with self.guard:
            self._cleanup()
            if len(self.tickets) >= 64:
                raise WebAdminError("busy")
            ticket_id = secrets.token_urlsafe(24)
            self.tickets[ticket_id] = {"kind": kind, "payload": payload, "owner": session,
                                       "expires": self.clock() + CONFIRM_TTL}
            return {"confirmation_id": ticket_id, "summary": summary, "secret_fields": list(secret_fields),
                    "expires_in": CONFIRM_TTL, "requires_confirmation": True}

    def _consume(self, ticket_id, session, kind=None):
        with self.guard:
            self._cleanup()
            item = self.tickets.pop(ticket_id, None) if isinstance(ticket_id, str) else None
            if not item or item["owner"] != session or kind is not None and item["kind"] != kind:
                raise WebAdminError("confirmation_expired")
            return item

    def _server(self):
        if self.record.get("role") != "server":
            raise WebAdminError("server_required")

    def _selected_user(self, name, key_id, *, record=None):
        self._server()
        if not isinstance(name, str) or not isinstance(key_id, (str, type(None))):
            raise WebAdminError("invalid_request")
        users = easy_admin.list_users(self.record if record is None else record)
        current = next((row for row in users if row["name"] == name), None)
        if not current or current["key_id"] != key_id:
            raise WebAdminError("user_changed")
        return current

    def _extension(self, key, action=None):
        spec = self.extensions.get(key) if isinstance(key, str) else None
        if not spec:
            raise WebAdminError("extension_unavailable")
        if action is None:
            return spec
        selected = spec.get("actions", {}).get(action) if isinstance(action, str) else None
        if not selected or not callable(selected.get("preview")) or not callable(selected.get("apply")):
            raise WebAdminError("extension_unavailable")
        return spec, selected

    def _dispatch(self, operation, args, session):
        # Run inside the worker, after queueing, so an external scheduled/CLI
        # switch also invalidates pending confirmations before they can write.
        current = easy_state._fresh(self.record)
        if current.get("toolkit_directory") != self.started_toolkit_directory:
            with self.guard:
                self.restart_required = True
        if self.restart_required and operation not in READ_ONLY_OPERATIONS:
            raise WebAdminError("restart_required")
        # Only mutating/preparing calls carry the process-local pin. Native
        # backends enforce it under their installer lock immediately before writes.
        record = self.record if operation in READ_ONLY_OPERATIONS else {
            **self.record, "_expected_toolkit_directory": self.started_toolkit_directory}
        if operation == "overview":
            _keys(args, ())
            result = easy_state.summary(current)
            result["selection"] = {"role": current["role"], "name": current["name"],
                                   "mode": current["plan"].get("mode"), "kit_version": core.VERSION}
            result["extensions"] = [{"id": key, "title": spec.get("title", key)} for key, spec in self.extensions.items()]
            result["restart_required"] = self.restart_required
            return result
        if operation == "check":
            _keys(args, ())
            return easy_state.check_connection(record)
        if operation == "users":
            _keys(args, ())
            self._server()
            return {"users": easy_admin.list_users(record)}
        if operation == "usage":
            _keys(args, ("name", "key_id", "period"))
            self._selected_user(args["name"], args["key_id"], record=record)
            return easy_admin.usage(record, args["name"], args["period"])
        if operation == "user_preview":
            _keys(args, ("name", "key_id", "action"), ("values",))
            self._selected_user(args["name"], args["key_id"], record=record)
            ticket = easy_admin.preview_change(record, args["name"], args["action"], args.get("values"))
            return self._ticket("user", ticket, {"user": ticket["user"]["name"], "action": ticket["action"],
                                "before": ticket["before"], "after": ticket["after"]}, session)
        if operation == "user_apply":
            _keys(args, ("confirmation_id",))
            ticket = self._consume(args["confirmation_id"], session, "user")
            return easy_admin.apply_change(record, ticket["payload"])
        if operation == "connection_download":
            _keys(args, ("name", "key_id"))
            current = self._selected_user(args["name"], args["key_id"], record=record)
            if current["status"] != "active":
                raise WebAdminError("user_changed")
            target = easy_admin.export_connection(record, args["name"])
            raw = read_private(target, maximum=32768)
            document = json_object(raw)
            if document.get("name") != current["name"] or document.get("kind") != "claude-gateway-connection":
                raise WebAdminError("operation_failed")
            endpoint = urlsplit(document.get("url", ""))
            scope = "local_server_only" if endpoint.hostname in {"127.0.0.1", "localhost", "::1"} else "public_https"
            return Download(current["name"] + ".connection.json", raw, scope)
        if operation == "new_preview":
            _keys(args, ("name", "limits"))
            self._server()
            try:
                multiuser.name_ok(args["name"])
                limits = easy_add_user._limits(args["limits"])
            except Exception:
                raise WebAdminError("invalid_request") from None
            if any(user["name"] == args["name"] for user in easy_admin.list_users(record)):
                raise WebAdminError("user_changed")
            data = {"name": args["name"], "limits": limits}
            return self._ticket("new", data, data, session, secret_fields=[
                {"name": "api_key", "label": "该用户获授权的 Anthropic Console API Key", "type": "password", "required": True}])
        if operation == "new_tasks":
            _keys(args, ())
            self._server()
            items = easy_add_user.list_operations(record)
            self.resume_plans = {item["plan"]["operation_id"]: item["plan"] for item in items}
            return {"tasks": [{"id": item["plan"]["operation_id"], "name": item["name"], "status": item["status"],
                               "reason": item["reason"], "limits": item["plan"]["limits"]} for item in items]}
        if operation == "new_resume_preview":
            _keys(args, ("id",))
            self._server()
            plan = self.resume_plans.get(args["id"])
            if not plan:
                raise WebAdminError("not_found")
            fields = [{"name": "api_key", "label": "原计划获授权的 Console API Key", "type": "password", "required": True}]
            required = easy_add_user.needs_credential(record, plan)
            return self._ticket("resume", plan, {"name": plan["name"], "limits": plan["limits"],
                                "message": "沿用原任务；后来修改的 Key、额度和停用状态会保留。"}, session,
                                secret_fields=fields if required else [])
        if operation == "new_apply":
            _keys(args, ("confirmation_id",), ("secrets",))
            item = self._consume(args["confirmation_id"], session)
            if item["kind"] not in {"new", "resume"}:
                raise WebAdminError("confirmation_expired")
            supplied = _keys(args.get("secrets", {}), (), ("api_key",))
            if item["kind"] == "new":
                plan = easy_add_user.prepare(record, item["payload"]["name"], item["payload"]["limits"])
            else:
                plan = item["payload"]
            key = supplied.get("api_key") or None
            try:
                return easy_add_user.apply(record, plan, key)
            finally:
                supplied.clear()
                key = None
        if operation == "extension_status":
            _keys(args, ("extension",))
            spec = self._extension(args["extension"])
            actions = []
            for name, action in spec["actions"].items():
                if not ACTION_RE.fullmatch(name):
                    raise WebAdminError("extension_unavailable")
                actions.append({"id": name, "label": action.get("label", name),
                                "fields": _fields(action.get("fields", []), record),
                                "preview_secret_fields": _fields(action.get("preview_secret_fields", []), record)})
            return {"title": spec.get("title", args["extension"]), "status": spec["status"](record), "actions": actions}
        if operation == "extension_download":
            _keys(args, ("extension", "id"))
            spec = self._extension(args["extension"])
            if (not callable(spec.get("download")) or not isinstance(args["id"], str)
                    or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,159}", args["id"]) or ".." in args["id"]):
                raise WebAdminError("invalid_request")
            filename = path(spec["download"](record, args["id"]))
            if filename.suffix != ".gpg":
                raise WebAdminError("operation_failed")
            before = filename.lstat()
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or before.st_mode & 0o077
                    or before.st_nlink != 1 or not 1 <= before.st_size <= 64 * 1024**3):
                raise WebAdminError("operation_failed")
            fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                after = os.fstat(fd)
                if ((before.st_dev, before.st_ino, before.st_size) != (after.st_dev, after.st_ino, after.st_size)
                        or not stat.S_ISREG(after.st_mode) or after.st_uid != os.geteuid()
                        or after.st_mode & 0o077 or after.st_nlink != 1):
                    raise WebAdminError("operation_failed")
                safe_name = filename.name if re.fullmatch(r"[A-Za-z0-9_.-]{1,200}", filename.name) else "red-magic-backup.gpg"
                stream = os.fdopen(fd, "rb")
                fd = None
                return FileDownload(safe_name, stream, after.st_size)
            finally:
                if fd is not None:
                    os.close(fd)
        if operation == "extension_preview":
            _keys(args, ("extension", "action", "values"), ("secrets",))
            _, action = self._extension(args["extension"], args["action"])
            values = _values(args["values"], _fields(action.get("fields", []), record))
            private = _values(args.get("secrets", {}), _fields(action.get("preview_secret_fields", []), record))
            try:
                result = action["preview"](record, values, private)
            finally:
                private.clear()
            if not isinstance(result, dict) or set(result) != {"summary", "ticket"}:
                raise WebAdminError("extension_unavailable")
            return self._ticket("extension", {"extension": args["extension"], "action": args["action"],
                                "ticket": result["ticket"]}, result["summary"], session,
                                secret_fields=_fields(action.get("secret_fields", []), record))
        if operation == "extension_apply":
            _keys(args, ("confirmation_id",), ("secrets",))
            item = self._consume(args["confirmation_id"], session, "extension")["payload"]
            _, action = self._extension(item["extension"], item["action"])
            private = _values(args.get("secrets", {}), _fields(action.get("secret_fields", []), record))
            try:
                return action["apply"](record, item["ticket"], private)
            finally:
                private.clear()
        raise WebAdminError("invalid_request")


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = True
    allow_reuse_address = False
    request_queue_size = 8

    def __init__(self, address, app, *, renderer=None, cookie_name="cgk_admin"):
        if (renderer is not None and not callable(renderer)) or not isinstance(cookie_name, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,39}", cookie_name):
            raise WebAdminError("invalid_request")
        self.app = app
        self.renderer = renderer or web_ui.render
        self.cookie_name = cookie_name
        self.connections = threading.BoundedSemaphore(16)
        super().__init__(address, _Handler)
        self.origin = "http://127.0.0.1:" + str(self.server_address[1])
        self.expected_host = "127.0.0.1:" + str(self.server_address[1])

    @property
    def bootstrap_code(self):
        return self.app.bootstrap_code

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(10)
        return connection, address

    def process_request(self, request, client_address):
        if not self.connections.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.connections.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.connections.release()

    def handle_error(self, request, client_address):
        # No request body, credential or exception traceback in console logs.
        pass

    def server_close(self):
        self.app.close()
        super().server_close()


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, format, *args):
        pass

    def version_string(self):
        return "Red Magic"

    def _headers_valid(self, *, post=False):
        hosts = self.headers.get_all("Host", [])
        if hosts != [self.server.expected_host]:
            raise WebAdminError("forbidden")
        origins = self.headers.get_all("Origin", [])
        if post and origins != [self.server.origin] or origins and origins != [self.server.origin]:
            raise WebAdminError("forbidden")
        if self.headers.get("Sec-Fetch-Site") in {"cross-site", "same-site"}:
            raise WebAdminError("forbidden")
        if self.headers.get("Transfer-Encoding") or self.headers.get("Expect"):
            raise WebAdminError("invalid_request")
        if self.path.startswith("http") or "?" in self.path or "#" in self.path:
            raise WebAdminError("invalid_request")

    def _token(self):
        values = self.headers.get_all("Cookie", [])
        if len(values) != 1:
            raise WebAdminError("not_authenticated")
        jar = cookies.SimpleCookie()
        try:
            jar.load(values[0])
            token = jar[self.server.cookie_name].value
        except (KeyError, cookies.CookieError):
            raise WebAdminError("not_authenticated") from None
        if not ID_RE.fullmatch(token):
            raise WebAdminError("not_authenticated")
        return token

    def _session(self, *, csrf=False):
        token = self._token()
        if csrf:
            values = self.headers.get_all("X-CGK-CSRF", [])
            if len(values) != 1:
                raise WebAdminError("forbidden")
            return self.server.app.authenticate(token, values[0])
        return self.server.app.authenticate(token)

    def _body(self):
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,6}", lengths[0]):
            raise WebAdminError("invalid_request")
        size = int(lengths[0])
        if not 2 <= size <= BODY_LIMIT or self.headers.get_content_type() != "application/json":
            raise WebAdminError("invalid_request")
        raw = self.rfile.read(size)
        if len(raw) != size:
            raise WebAdminError("invalid_request")
        try:
            return json_object(raw)
        except Exception:
            raise WebAdminError("invalid_request") from None

    def _send(self, code, content, *, kind="application/json; charset=utf-8", cookie=None, nonce=None, filename=None, scope=None):
        if not isinstance(content, bytes):
            content = json.dumps(content, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
        self._response_started = True
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        policy = "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; connect-src 'self'"
        if nonce:
            policy += "; script-src 'nonce-" + nonce + "'; style-src 'nonce-" + nonce + "'"
        self.send_header("Content-Security-Policy", policy)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        if filename:
            self.send_header("Content-Disposition", 'attachment; filename="' + filename + '"')
        if scope in {"local_server_only", "public_https"}:
            self.send_header("X-CGK-Connection-Scope", scope)
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(content)
        self.close_connection = True

    def _send_file(self, result):
        with result.stream as source:
            self._response_started = True
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(result.size))
            self.send_header("Cache-Control", "no-store, max-age=0")
            self.send_header("Pragma", "no-cache")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
            self.send_header("Content-Disposition", 'attachment; filename="' + result.name + '"')
            self.send_header("Connection", "close")
            self.end_headers()
            remaining = result.size
            while remaining:
                data = source.read(min(1024 * 1024, remaining))
                if not data:
                    break
                self.wfile.write(data)
                remaining -= len(data)
        self.close_connection = True

    def _failure(self, error):
        if getattr(self, "_response_started", False):
            self.close_connection = True
            return
        reason = error.reason if isinstance(error, WebAdminError) else "operation_failed"
        status = 401 if reason in {"not_authenticated", "login_failed", "login_unavailable"} else 403 if reason == "forbidden" else 429 if reason in {"too_many_attempts", "busy"} else 404 if reason == "not_found" else 400
        self._send(status, {"error": {"reason": reason, "message": MESSAGES[reason]}})

    def do_GET(self):
        try:
            self._headers_valid()
            if self.path == "/":
                nonce = secrets.token_urlsafe(24)
                self._send(200, self.server.renderer(nonce).encode("utf-8"), kind="text/html; charset=utf-8", nonce=nonce)
            elif self.path == "/api/session":
                session = self._session()
                self._send(200, {"csrf": session["csrf"], "expires_in": SESSION_IDLE})
            elif self.path == "/api/jobs":
                session = self._session()
                self._send(200, self.server.app.recent_jobs(session["id"]))
            elif self.path.startswith("/api/jobs/") and ID_RE.fullmatch(self.path[10:]):
                session = self._session()
                self._send(200, self.server.app.job(session["id"], self.path[10:]))
            else:
                raise WebAdminError("not_found")
        except (BrokenPipeError, ConnectionResetError, socket.timeout):
            self.close_connection = True
        except Exception as error:
            self._failure(error)

    def do_POST(self):
        body = None
        try:
            self._headers_valid(post=True)
            if self.path == "/api/login":
                body = self._body()
                _keys(body, ("code",))
                session = self.server.app.login(body["code"])
                cookie = self.server.cookie_name + "=" + session["id"] + "; Path=/; HttpOnly; SameSite=Strict"
                self._send(200, {"csrf": session["csrf"], "expires_in": SESSION_IDLE}, cookie=cookie)
                return
            session = self._session(csrf=True)
            body = self._body()
            if self.path == "/api/logout":
                _keys(body, ())
                self.server.app.logout(session["id"])
                self._send(200, {"status": "logged_out"}, cookie=self.server.cookie_name + "=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict")
            elif self.path == "/api/job-intents":
                _keys(body, ("operation",))
                self._send(201, self.server.app.prepare_submission(session["id"], body["operation"]))
            elif (self.path.startswith("/api/job-intents/") and self.path.endswith("/cancel")
                  and ID_RE.fullmatch(self.path[len("/api/job-intents/"):-len("/cancel")])):
                _keys(body, ())
                job_id = self.path[len("/api/job-intents/"):-len("/cancel")]
                self._send(200, self.server.app.cancel_submission(session["id"], job_id))
            elif self.path == "/api/jobs":
                _keys(body, ("operation", "arguments"), ("intent_id",))
                if not isinstance(body["operation"], str) or body["operation"] in {"connection_download", "extension_download"} or not isinstance(body["arguments"], dict):
                    raise WebAdminError("invalid_request")
                job_id = self.server.app.submit(session["id"], body["operation"], body["arguments"], intent_id=body.get("intent_id"))
                # The worker owns arguments; do not clear them in the HTTP thread.
                body = None
                self._send(202, {"job_id": job_id})
            elif self.path in {"/api/download", "/api/extension-download"}:
                operation = "connection_download" if self.path == "/api/download" else "extension_download"
                _keys(body, ("name", "key_id") if operation == "connection_download" else ("extension", "id"))
                future = self.server.app.submit(session["id"], operation, dict(body), download=True)
                try:
                    result = future.result(timeout=210)
                except FutureTimeout:
                    def release_late(completed):
                        try:
                            value = completed.result()
                            if isinstance(value, FileDownload):
                                value.stream.close()
                        except Exception:
                            pass
                    future.add_done_callback(release_late)
                    raise WebAdminError("operation_timeout") from None
                if isinstance(result, FileDownload):
                    self._send_file(result)
                else:
                    self._send(200, result.body, kind="application/json", filename=result.name, scope=result.scope)
            else:
                raise WebAdminError("not_found")
        except (BrokenPipeError, ConnectionResetError, socket.timeout):
            self.close_connection = True
        except Exception as error:
            self._failure(error)
        finally:
            if isinstance(body, dict):
                body.clear()

    def do_OPTIONS(self):
        self._send(405, {"error": {"reason": "forbidden", "message": MESSAGES["forbidden"]}})

    do_HEAD = do_OPTIONS
    do_PUT = do_OPTIONS
    do_DELETE = do_OPTIONS
    do_PATCH = do_OPTIONS
    do_TRACE = do_OPTIONS


def create_server(record, *, port=DEFAULT_PORT, extensions=None):
    if type(port) is not int or not 0 <= port <= 65535:
        raise WebAdminError("invalid_request")
    current = easy_state._fresh(record)
    if current.get("role") != "server" or current.get("runtime_prepared") is not True:
        raise WebAdminError("server_required")
    app = WebApplication(current, extensions=extensions)
    try:
        return _Server(("127.0.0.1", port), app)
    except BaseException:
        app.close()
        raise


def run(record, *, port=DEFAULT_PORT, open_browser=False, extensions=None):
    """Foreground command; the caller selects/validates an installation first."""
    current = easy_state._fresh(record)
    server = create_server(current, port=port, extensions=extensions)
    print("\n浏览器管理界面已启动：" + server.origin + "/")
    print("一次性登录码（10 分钟内使用）：" + server.bootstrap_code)
    print("只监听服务器本机。远程管理时，先在自己电脑建立 SSH 转发：")
    print(f"  ssh -N -L {server.server_address[1]}:127.0.0.1:{server.server_address[1]} 用户名@服务器地址")
    print("再在自己电脑打开上面的地址。终端保持运行；按 Ctrl+C 停止管理界面。", flush=True)
    if open_browser:
        webbrowser.open(server.origin + "/")
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        print("\n正在关闭管理界面，已开始的操作会等待完成。")
    finally:
        server.server_close()
    return 0

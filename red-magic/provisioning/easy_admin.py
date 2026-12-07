"""Small, credential-safe server administration API for the terminal console.

Previews are read-only and expire after ten minutes. Their process-local HMAC
prevents edited previews from becoming a different write, and the digest binds
both the persisted user and the native authorization/key generation. Writes
repeat every check while holding the existing gateway controller lock. The
native Manager still owns ingress closure, mutation, readback and recovery.

This module is a local operator interface, not an HTTP authorization service.
Its temporary stdout redirection is intended for the single-threaded console.
"""
from __future__ import annotations

import contextlib
import copy
import fnmatch
import functools
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import re
import secrets
import time
from types import SimpleNamespace
import unicodedata

import gateway as core
import multiuser
from integrations import cage
from provisioning import easy_state
from provisioning.common import SetupError, json_object, private_dir, read_private, write_json
from usage_report import MAX_CSV_BYTES, PERIODS, build_report


LIMIT_FIELDS = ("daily_tokens", "monthly_cost", "max_concurrency", "rpm")
ACTIONS = frozenset({"limits", "disable", "enable", "rotate"})
TICKET_TTL = 600
_TICKET_KEY = secrets.token_bytes(32)
_TICKET_FIELDS = {"schema", "kind", "installation", "user", "action", "values", "before",
                  "after", "snapshot", "created_at", "expires_at", "signature"}
_MESSAGES = {
    "installation_selection_invalid": "请先选择一个有效的服务端安装。",
    "installation_selection_changed": "所选安装身份已经改变；请返回安装列表重新选择。",
    "restart_required": "工具包已切换，请重启管理界面后再修改。",
    "operation_busy": "其他安装或维护操作正在执行，或私有状态不能锁定；请稍后重试。",
    "server_installation_required": "用户管理只适用于当前管理员持有的 Linux 服务端安装。",
    "installation_not_ready": "此安装尚未完成网关准备；请先继续安装或检查安装状态。",
    "gateway_identity_changed": "网关入口与所选安装记录不一致；请核对安装后重新选择。",
    "user_state_invalid": "用户记录无法安全读取；请刷新用户列表并检查该用户状态。",
    "native_policy_mismatch": "用户 Key、账户或原生权限不一致；未执行本次操作，请先检查用户状态。",
    "action_not_supported": "简单管理仅支持修改限额、停用、启用和轮换 Key。",
    "user_not_manageable": "此用户当前状态不支持该操作；请刷新用户列表。",
    "invalid_limits": "限额无效；请填写允许范围内的整数和最多两位小数的美元金额。",
    "change_not_needed": "设置与当前值相同，无需执行操作。",
    "confirmation_invalid": "确认内容已失效或被改变；请重新预览后确认。",
    "confirmation_expired": "本次预览已过期；请刷新用户状态并重新确认。",
    "user_changed_refresh": "预览后用户、Key 或权限已经改变；本次操作未执行，请刷新后重新确认。",
    "audit_unavailable": "无法创建私有操作记录；本次变更未执行，请检查安装状态目录。",
    "audit_incomplete": "操作已完成，但结果记录未能保存；请刷新状态，避免直接重复操作。",
    "operation_failed": "操作未能全部完成；已执行的步骤可能保留，请刷新状态检查，用户可能保持停用。",
    "operation_interrupted": "操作已中断；请刷新用户状态检查，用户可能保持停用。",
    "authentication_failed": "此用户的实际入口鉴权或模型检查未通过；没有生成连接文件。",
    "model_not_authorized": "所选模型不在此用户当前获准使用的模型列表中；没有生成连接文件。",
    "export_failed": "未能生成新的私有连接文件；请检查安装状态目录后重试。",
    "usage_unavailable": "无法安全读取此用户的用量统计；请检查服务状态或缩短查询时段。",
}


class EasyAdminError(SetupError):
    """Only fixed, credential-free messages may cross the console boundary."""

    def __init__(self, reason):
        self.reason = reason if reason in _MESSAGES else "operation_failed"
        super().__init__(_MESSAGES[self.reason])


class _Discard(io.TextIOBase):
    def write(self, value):
        return len(value)

    def flush(self):
        pass


def _safe(reason):
    def decorate(function):
        @functools.wraps(function)
        def call(*args, **kwargs):
            # Captured text is deliberately discarded, never included in errors,
            # audit JSON or diagnostic attachments.
            with contextlib.redirect_stdout(_Discard()), contextlib.redirect_stderr(_Discard()):
                try:
                    return function(*args, **kwargs)
                except EasyAdminError as error:
                    raise error from None
                except easy_state.EasyStateError as error:
                    raise EasyAdminError(error.reason if error.reason in {"restart_required", "operation_busy"} else reason) from None
                except KeyboardInterrupt:
                    raise EasyAdminError("operation_interrupted") from None
                except Exception:
                    raise EasyAdminError(reason) from None
        return call
    return decorate


@contextlib.contextmanager
def _quiet_gateway(gateway):
    original = gateway.compose

    def captured(*args, **kwargs):
        # Python redirect_stdout alone does not capture inherited child fds.
        kwargs["capture"] = True
        return original(*args, **kwargs)

    gateway.compose = captured
    try:
        yield
    finally:
        gateway.compose = original


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def _digest(value):
    return hashlib.sha256(_canonical(value)).hexdigest()


def _fresh(record, *, ready=False):
    try:
        current = easy_state._fresh(record)
    except easy_state.EasyStateError as error:
        raise EasyAdminError(error.reason if error.reason in {"restart_required", "operation_busy"} else "installation_selection_changed") from None
    except Exception:
        raise EasyAdminError("installation_selection_changed") from None
    if current["role"] != "server":
        raise EasyAdminError("server_installation_required")
    if ready and not current["runtime_prepared"]:
        raise EasyAdminError("installation_not_ready")
    return current


def _check_gateway(current, gateway):
    # Inspect existing directories/files without repairing permissions or
    # creating state. In particular, preview must not even create a lock file.
    easy_state._directory(gateway.root)
    easy_state._directory(gateway.root / "users")
    read_private(gateway.root / "config.json")
    gateway.require_initialized()
    config = gateway.c
    plan = current["plan"]
    if (str(gateway.root) != current["target"]["gateway_root"]
            or config["mode"] != plan["mode"] or config["domain"] != plan["domain"]):
        raise EasyAdminError("gateway_identity_changed")
    return config


def _context(record, *, ready=False):
    current = _fresh(record, ready=ready)
    gateway = core.Gateway(current["target"]["gateway_root"])
    _check_gateway(current, gateway)
    return current, gateway


def _locked_current(record, gateway, *, ready=False):
    current = _fresh(record, ready=ready)
    _check_gateway(current, gateway)
    return current


def _installation(current, gateway):
    directories = [Path(current["state_dir"]), gateway.root]
    generation = [(str(item), item.stat().st_dev, item.stat().st_ino) for item in directories]
    return {"state_dir": current["state_dir"], "gateway_root": str(gateway.root),
            "identity": current["identity"], "generation": _digest(generation)}


def _user(manager, name):
    try:
        multiuser.name_ok(name)
        user = manager.record(name)
        disk = json_object(read_private(manager.g.root / "users" / (name + ".json")))
        multiuser.validate_user(disk)
        if user != disk:
            raise EasyAdminError("user_changed_refresh")
        return copy.deepcopy(user)
    except EasyAdminError:
        raise
    except Exception:
        raise EasyAdminError("user_state_invalid") from None


def _row(user):
    row = {"name": user["name"], "status": user["status"], "key_id": user["key_id"],
           "account": user["resolved_account"] or user["account"], "models": list(user["models"]),
           "limits": {field: user[field] for field in LIMIT_FIELDS}}
    # A native/state metadata field must not be a backdoor to printing a Key.
    rendered = _canonical(row).decode("utf-8")
    if (user["token"] and user["token"] in rendered) or core.redact(rendered) != rendered:
        raise EasyAdminError("user_state_invalid")
    return row


def _snapshot(current, manager, user):
    if user["status"] not in {"active", "disabled"}:
        raise EasyAdminError("user_not_manageable")
    try:
        before = manager.native_state(user)
        manager.verify_policy(user, full=user["status"] == "active")
        after = manager.native_state(user)
        if before != after or _user(manager, user["name"]) != user:
            raise EasyAdminError("user_changed_refresh")
        if (after.get("readOnly", False) is not (user["status"] == "disabled")
                or after.get("enabled", True) is not True):
            raise EasyAdminError("native_policy_mismatch")
        # Include configuration/window metadata, not native usage counters or
        # last-access timestamps which may change while a preview is displayed.
        native = {field: after.get(field) for field in (
            "id", "name", "accounts", "models", "mcp", "admin", "quotas", "issues", "off",
            "readOnly", "enabled", "maxConcurrency", "expires", "expiresAt", "limit", "moreLimits")}
        native["key_generation"] = hashlib.sha256(after["secret"].encode("utf-8")).hexdigest()
        return _digest({"installation": _installation(current, manager.g),
                        "config": manager.g.c, "user": user, "native": native})
    except EasyAdminError:
        raise
    except Exception:
        raise EasyAdminError("native_policy_mismatch") from None


def _change(user, action, values):
    if action not in ACTIONS:
        raise EasyAdminError("action_not_supported")
    if user["status"] not in {"active", "disabled"}:
        raise EasyAdminError("user_not_manageable")
    updated = copy.deepcopy(user)
    if action == "limits":
        if not isinstance(values, dict) or not values or set(values) - set(LIMIT_FIELDS):
            raise EasyAdminError("invalid_limits")
        selected = {}
        try:
            for field, value in values.items():
                selected[field] = multiuser.cost_value(value) if field == "monthly_cost" else value
            updated.update(selected)
            multiuser.validate_user(updated)
        except Exception:
            raise EasyAdminError("invalid_limits") from None
        if updated == user:
            raise EasyAdminError("change_not_needed")
        return updated, selected
    if values not in (None, {}):
        raise EasyAdminError("action_not_supported")
    if action in {"disable", "enable"}:
        target = "disabled" if action == "disable" else "active"
        if user["status"] == target:
            raise EasyAdminError("change_not_needed")
        updated["status"] = target
    return updated, {}


def _sign(ticket):
    return hmac.new(_TICKET_KEY, _canonical(ticket), hashlib.sha256).hexdigest()


def _validated_ticket(value):
    try:
        if not isinstance(value, dict) or set(value) != _TICKET_FIELDS:
            raise ValueError()
        ticket = json.loads(_canonical(value))
        signature = ticket.pop("signature")
        if (not isinstance(signature, str) or not re.fullmatch(r"[a-f0-9]{64}", signature)
                or not hmac.compare_digest(signature, _sign(ticket))
                or type(ticket["schema"]) is not int or ticket["schema"] != 1
                or ticket["kind"] != "gateway-user-change-preview"
                or type(ticket["created_at"]) is not int or type(ticket["expires_at"]) is not int
                or ticket["expires_at"] - ticket["created_at"] != TICKET_TTL):
            raise ValueError()
        now = int(time.time())
        if ticket["created_at"] > now or ticket["expires_at"] <= now:
            raise EasyAdminError("confirmation_expired")
        ticket["signature"] = signature
        return ticket
    except EasyAdminError:
        raise
    except Exception:
        raise EasyAdminError("confirmation_invalid") from None


def _exclusive_json(directory, name, suffix, document):
    directory = private_dir(directory)
    raw = _canonical(document) + b"\n"
    dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for _ in range(12):
            filename = name + "-" + secrets.token_hex(12) + suffix
            try:
                fd = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             0o600, dir_fd=dfd)
            except FileExistsError:
                continue
            try:
                with os.fdopen(fd, "wb") as handle:
                    os.fchmod(handle.fileno(), 0o600)
                    handle.write(raw)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.fsync(dfd)
            except BaseException:
                os.unlink(filename, dir_fd=dfd)
                raise
            return directory / filename
        raise OSError("exclusive destination unavailable")
    finally:
        os.close(dfd)


def _audit_start(current, user, action, values, before, after):
    # An explicit whitelist: no token, native response, exception text, model
    # response or request body can become an audit field.
    document = {"schema": 1, "kind": "gateway-user-operation", "phase": "prepared",
                "created_at": int(time.time()), "updated_at": int(time.time()),
                "installation": current["identity"], "name": user["name"], "key_id": user["key_id"],
                "action": action, "values": dict(values),
                "before": {key: copy.deepcopy(before[key]) for key in ("status", "limits")},
                "after": {key: copy.deepcopy(after[key]) for key in ("status", "limits")}, "result": None}
    try:
        target = _exclusive_json(Path(current["state_dir"]) / "admin-audit", user["name"], ".json", document)
        return target, document
    except Exception:
        raise EasyAdminError("audit_unavailable") from None


def _audit_finish(target, document, phase, result):
    finished = {**document, "phase": phase, "result": result, "updated_at": int(time.time())}
    write_json(target, finished)


def _contain(manager, previous):
    """Never write an obsolete user back while containing a failed operation."""
    try:
        latest = _user(manager, previous["name"])
        if any(latest[field] != previous[field] for field in ("name", "native_name", "key_id", "created_utc")):
            raise ValueError()
        manager.contain_failure(latest)
        closed = _user(manager, previous["name"])
        if (closed["status"] != "disabled"
                or any(closed[field] != previous[field] for field in ("name", "native_name", "key_id", "created_utc"))
                or manager.native_state(closed).get("readOnly") is not True):
            raise ValueError()
        return
    except BaseException:
        pass
    try:
        manager.g.compose("stop", "--timeout", "10", "edge", check=False)
    except BaseException:
        pass


@_safe("user_state_invalid")
def list_users(record):
    """Return only name/status/key_id/account/models/limits for each user."""
    _, gateway = _context(record)
    manager = multiuser.Manager(gateway, core)
    with _quiet_gateway(gateway):
        users = manager.require()
        return [_row(_user(manager, user["name"])) for user in users]


@_safe("user_state_invalid")
def preview_change(record, name, action, values=None):
    """Read current policy and return a signed, non-secret ten-minute ticket."""
    current, gateway = _context(record, ready=True)
    with _quiet_gateway(gateway):
        manager = multiuser.Manager(gateway, core)
        user = _user(manager, name)
        updated, selected = _change(user, action, values)
        snapshot = _snapshot(current, manager, user)
        now = int(time.time())
        ticket = {"schema": 1, "kind": "gateway-user-change-preview",
                  "installation": _installation(current, gateway),
                  "user": {"name": user["name"], "key_id": user["key_id"],
                           "key_generation": hashlib.sha256(user["token"].encode("utf-8")).hexdigest()},
                  "action": action, "values": selected, "before": _row(user), "after": _row(updated),
                  "snapshot": snapshot, "created_at": now, "expires_at": now + TICKET_TTL}
        ticket["signature"] = _sign(ticket)
        return ticket


@_safe("operation_failed")
def apply_change(record, ticket):
    """Recheck the preview under gateway.lock and invoke the existing Manager."""
    ticket = _validated_ticket(ticket)
    _, gateway = _context(record, ready=True)
    with easy_state.installer_guard(record), _quiet_gateway(gateway), gateway.lock():
        current = _locked_current(record, gateway, ready=True)
        if ticket["installation"] != _installation(current, gateway):
            raise EasyAdminError("installation_selection_changed")
        manager = multiuser.Manager(gateway, core)
        user = _user(manager, ticket["user"]["name"])
        # A changed policy must be a stale preview, including changes that make
        # the new policy invalid. Do not try to repair it back to the old view.
        try:
            snapshot = _snapshot(current, manager, user)
        except EasyAdminError:
            raise EasyAdminError("user_changed_refresh") from None
        if (not hmac.compare_digest(snapshot, ticket["snapshot"])
                or user["key_id"] != ticket["user"]["key_id"]):
            raise EasyAdminError("user_changed_refresh")
        expected, selected = _change(user, ticket["action"], ticket["values"])
        if _row(user) != ticket["before"] or _row(expected) != ticket["after"]:
            raise EasyAdminError("confirmation_invalid")
        audit_file, audit = _audit_start(current, user, ticket["action"], selected,
                                         ticket["before"], ticket["after"])
        try:
            if ticket["action"] == "limits":
                args = SimpleNamespace(name=user["name"], **{field: selected.get(field) for field in LIMIT_FIELDS})
                manager.limits(args)
            elif ticket["action"] == "enable":
                manager.activate(user["name"])
            else:
                getattr(manager, ticket["action"])(user["name"])
            actual = _user(manager, user["name"])
            _snapshot(current, manager, actual)
            if ticket["action"] == "rotate":
                if hmac.compare_digest(actual["token"], user["token"]):
                    raise ValueError()
                expected["token"] = actual["token"]
            if actual != expected:
                raise ValueError()
            result_user = _row(actual)
        except BaseException as error:
            _contain(manager, user)
            reason = "operation_interrupted" if isinstance(error, KeyboardInterrupt) else "operation_failed"
            try:
                _audit_finish(audit_file, audit, "failed", reason)
            except BaseException:
                pass  # The durable prepared record still marks an incomplete operation.
            raise EasyAdminError(reason) from None
        try:
            _audit_finish(audit_file, audit, "complete", "completed")
        except Exception:
            raise EasyAdminError("audit_incomplete") from None
        return {"status": "complete", "name": user["name"], "action": ticket["action"],
                "user": result_user, "audit_file": str(audit_file),
                "connection_export_required": ticket["action"] in {"enable", "rotate"}
                    and result_user["status"] == "active"}


def _authorized_models(gateway, user):
    url = core.public_url(gateway.c)
    try:
        # These are authentication/boundary and model-list probes only. No
        # valid authenticated inference request is made by an export.
        core.security_probe(url)
        code, body, _ = core.http_request(url + "/v1/models", token=user["token"])
        if code != 200 or len(body) > 2_000_000:
            raise ValueError()
        data = json_object(body).get("data")
        if not isinstance(data, list):
            raise ValueError()
        models = []
        for item in data:
            model = item.get("id") if isinstance(item, dict) else None
            if (isinstance(model, str) and cage.MODEL_RE.fullmatch(model)
                    and model.startswith(user["provider"] + "/")
                    and any(fnmatch.fnmatchcase(model, pattern) for pattern in user["models"])
                    and user["token"] not in model and core.redact(model) == model):
                models.append(model)
        models = sorted(set(models))
        if not models:
            raise ValueError()
        return url, models
    except Exception:
        raise EasyAdminError("authentication_failed") from None


@_safe("export_failed")
def export_connection(record, name, model=None):
    """Return a new 0600 six-field connection file after real user probes."""
    _, gateway = _context(record, ready=True)
    with easy_state.installer_guard(record), _quiet_gateway(gateway), gateway.lock():
        current = _locked_current(record, gateway, ready=True)
        manager = multiuser.Manager(gateway, core)
        user = _user(manager, name)
        if user["status"] != "active":
            raise EasyAdminError("user_not_manageable")
        snapshot = _snapshot(current, manager, user)
        url, models = _authorized_models(gateway, user)
        chosen = model if model is not None else current["plan"].get("model")
        if isinstance(chosen, str) and "/" not in chosen:
            chosen = user["provider"] + "/" + chosen
        if model is None and chosen not in models:
            chosen = models[0]
        if chosen not in models:
            raise EasyAdminError("model_not_authorized")
        # A native UI may mutate independently of the controller lock. A
        # response obtained with yesterday's key must never become an export.
        latest = _user(manager, name)
        if _snapshot(_locked_current(record, gateway, ready=True), manager, latest) != snapshot:
            raise EasyAdminError("user_changed_refresh")
        row = _row(user)
        audit_file, audit = _audit_start(current, user, "export", {}, row, row)
        document = {"schema": 1, "kind": "claude-gateway-connection", "name": user["name"],
                    "url": url, "model": chosen, "key": user["token"]}
        try:
            target = _exclusive_json(Path(current["state_dir"]) / "exports", user["name"],
                                     ".connection.json", document)
        except BaseException:
            try:
                _audit_finish(audit_file, audit, "failed", "export_failed")
            except BaseException:
                pass
            raise EasyAdminError("export_failed") from None
        try:
            _audit_finish(audit_file, audit, "complete", "completed")
        except Exception:
            # No ready export is handed to the UI without a completed receipt.
            try:
                target.unlink()
            except OSError:
                pass
            raise EasyAdminError("export_failed") from None
        return target


def _safe_report(value, tokens):
    if isinstance(value, str):
        for token in tokens:
            if token:
                value = value.replace(token, "[已隐藏密钥]")
        value = core.redact(value)
        return "".join(char if not unicodedata.category(char).startswith("C") else "?" for char in value)
    if isinstance(value, list):
        return [_safe_report(item, tokens) for item in value]
    if isinstance(value, dict):
        return {key: _safe_report(item, tokens) for key, item in value.items()}
    return value


@_safe("usage_unavailable")
def usage(record, name, period="today"):
    """Use the immutable native key ID, including disabled/revoked history."""
    if period not in PERIODS:
        raise EasyAdminError("usage_unavailable")
    _, gateway = _context(record)
    with _quiet_gateway(gateway), gateway.lock():
        _locked_current(record, gateway)
        manager = multiuser.Manager(gateway, core)
        user = _user(manager, name)
        if not user["key_id"]:
            raise EasyAdminError("usage_unavailable")
        raw = gateway.magpie("usage", "--csv", period)
        if not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_CSV_BYTES:
            raise EasyAdminError("usage_unavailable")
        report = build_report(raw, user["key_id"], user["name"], period)
        latest = _user(manager, name)
        if any(latest[field] != user[field] for field in ("name", "native_name", "key_id", "created_utc")):
            raise EasyAdminError("user_changed_refresh")
        return _safe_report(report, [row["token"] for row in manager.require()])

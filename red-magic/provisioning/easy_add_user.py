"""Durable, narrowly scoped add-user operations for the simple server menu.

An operation owns one upstream receipt and one native caller-key identity.  It
never replays an ambiguous creation, repairs a pending key, re-enables a user,
or reapplies an old limit after the first attempt.  Recovery reads the current
user policy.  No upstream or caller credential is stored in this journal.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import stat

import gateway as core
import multiuser
from provisioning import easy_state, upstream_account
from provisioning.common import SetupError, json_object, lock, path, read_private, write_json


DEFAULT_LIMITS = {"daily_tokens": 200000, "monthly_cost": "20.00", "max_concurrency": 2, "rpm": 30}
LIMIT_FIELDS = set(DEFAULT_LIMITS)
PLAN_FIELDS = {"schema", "operation_id", "name", "gateway_root", "endpoint", "limits"}
JOURNAL_FIELDS = {"schema", "plan", "owner", "status", "reason", "account_started", "provider_id",
                  "account", "user_started", "user_identity", "completed"}
STATES = {"prepared", "running", "action_required", "completed"}
MESSAGES = {
    "invalid_name": "用户名需为小写字母开头的 1–32 位小写字母、数字、_ 或 -。",
    "invalid_limits": "四项限额格式或范围无效；金额需用最多两位小数的字符串。",
    "server_not_ready": "只能在已完成准备的 Linux 严格多用户服务端增加用户。",
    "installation_changed": "安装身份、入口或目录发生变化；未执行新增。",
    "restart_required": "工具包已切换，请重启管理界面后再修改。",
    "state_invalid": "新增用户记录无法安全核验；未重复创建或修改用户。",
    "operation_busy": "其他安装或维护操作正在执行，或私有状态不能锁定；请稍后重试。",
    "plan_changed": "输入与已保存的新增计划不同；不会覆盖原计划或用户额度。",
    "name_unavailable": "用户名已存在、保留或达到用户上限；不会接管已有用户。",
    "console_api_key_required": "只接受获授权的 Anthropic Console API Key，不接受订阅 OAuth Token。",
    "credential_required": "此新上游尚未提交，需要通过隐藏输入提供获授权的 Anthropic Console API Key。",
    "upstream_creation_unknown": "上游录入结果尚不能唯一核验；保留原操作，请在私有后台人工核验，不会重复提交。",
    "upstream_identity_changed": "原专属上游、凭证或账户身份已变化；不会重新创建、覆盖或改绑。",
    "user_creation_unknown": "用户创建结果尚不能唯一核验；保留原身份，请在私有后台人工核验，不会重复创建。",
    "user_creation_incomplete": "用户创建未完成；请核验原生 Key 与权限。本向导不会自动激活 pending 用户。",
    "user_identity_changed": "用户的稳定身份或固定账户与本操作不符；不会接管、重建或改绑。",
    "user_disabled": "此用户当前已停用；保留当前 Key 和额度，不会自动重新启用。",
    "user_revoked": "此用户已撤销；保留历史记录，不会重新创建或启用。",
    "user_policy_invalid": "当前用户与原生权限尚未通过读回核验；没有报告可用，也未自动修复。",
    "operation_failed": "本次新增未能完成核验；保留私有操作记录，请继续原任务核对结果。",
    "completed": "用户及固定账户权限已读回核验；未调用模型推理。",
}


class EasyAddUserError(SetupError):
    def __init__(self, reason):
        self.reason = reason if reason in MESSAGES else "state_invalid"
        super().__init__(MESSAGES[self.reason])


class _Quiet:
    def write(self, value):
        return len(value)

    def flush(self):
        pass


@contextlib.contextmanager
def _quiet():
    with contextlib.redirect_stdout(_Quiet()), contextlib.redirect_stderr(_Quiet()):
        yield


def _limits(value):
    try:
        if not isinstance(value, dict) or set(value) != LIMIT_FIELDS:
            raise ValueError()
        for field, minimum, maximum in (("daily_tokens", 1, 10**12), ("max_concurrency", 1, 100), ("rpm", 1, 60000)):
            if type(value[field]) is not int or not minimum <= value[field] <= maximum:
                raise ValueError()
        return {**value, "monthly_cost": multiuser.cost_value(value["monthly_cost"])}
    except (ValueError, TypeError, KeyError):
        raise EasyAddUserError("invalid_limits") from None


def _plan(value, current):
    if (not isinstance(value, dict) or set(value) != PLAN_FIELDS or type(value.get("schema")) is not int
            or value["schema"] != 1 or not isinstance(value.get("operation_id"), str)
            or not re.fullmatch(r"[a-f0-9]{32}", value["operation_id"])
            or value.get("gateway_root") != current["identity"]):
        raise EasyAddUserError("state_invalid")
    try:
        multiuser.name_ok(value["name"])
    except (ValueError, TypeError):
        raise EasyAddUserError("state_invalid") from None
    if _limits(value.get("limits")) != value["limits"]:
        raise EasyAddUserError("state_invalid")
    if not isinstance(value.get("endpoint"), str):
        raise EasyAddUserError("state_invalid")
    return value


def _read_journal(filename, current):
    value = json_object(read_private(filename))
    if (set(value) != JOURNAL_FIELDS or type(value.get("schema")) is not int or value["schema"] != 1
            or value.get("status") not in STATES or value.get("reason") not in MESSAGES
            or any(type(value.get(field)) is not bool for field in ("account_started", "user_started", "completed"))):
        raise EasyAddUserError("state_invalid")
    plan = _plan(value.get("plan"), current)
    if filename.stem != plan["name"] or value.get("owner") != "easyadd-" + plan["operation_id"]:
        raise EasyAddUserError("state_invalid")
    provider, account = value.get("provider_id"), value.get("account")
    if ((provider is None) != (account is None)
            or provider is not None and (not isinstance(provider, str) or not upstream_account.PROVIDER_RE.fullmatch(provider)
                or not isinstance(account, str) or not re.fullmatch(re.escape(provider) + r"/[a-f0-9]{10}", account))
            or provider is not None and not value["account_started"]):
        raise EasyAddUserError("state_invalid")
    identity = value.get("user_identity")
    if value["user_started"]:
        if (not provider or not isinstance(identity, dict)
                or set(identity) != {"native_name", "token_sha256", "created_utc", "key_id"}
                or identity.get("native_name") != "u-" + plan["name"] + "-" + plan["operation_id"][:8]
                or not isinstance(identity.get("token_sha256"), str)
                or not re.fullmatch(r"[a-f0-9]{64}", identity["token_sha256"])
                or not isinstance(identity.get("created_utc"), str)
                or not re.fullmatch(r"[0-9T:.+Z-]{20,40}", identity["created_utc"])
                or identity.get("key_id") is not None and (not isinstance(identity["key_id"], str)
                    or not multiuser.NATIVE_ID_RE.fullmatch(identity["key_id"]))):
            raise EasyAddUserError("state_invalid")
    elif identity is not None:
        raise EasyAddUserError("state_invalid")
    if value["completed"] and (not value["user_started"] or not identity["key_id"]):
        raise EasyAddUserError("state_invalid")
    return value


@contextlib.contextmanager
def _locked(record):
    """Revalidate the selected installation before and after acquiring locks."""
    try:
        current = easy_state._fresh(record)
        if current["role"] != "server" or current.get("runtime_prepared") is not True:
            raise EasyAddUserError("server_not_ready")
        directory = path(current["identity"])
        info = directory.stat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise EasyAddUserError("installation_changed")
        g = core.Gateway(directory)
        g.require_initialized()
        with easy_state.installer_guard(record), g.lock():
            current = easy_state._fresh(record)
            if current["role"] != "server" or current.get("runtime_prepared") is not True:
                raise EasyAddUserError("server_not_ready")
            config = g.c
            if (config["mode"] != current["plan"]["mode"] or config["domain"] != current["plan"]["domain"]
                    or read_private(g.root / ".gateway-kit").decode("utf-8") != multiuser.MULTI_MARKER):
                raise EasyAddUserError("installation_changed")
            manager = multiuser.Manager(g, core)
            manager.require()
            state = path(Path(current["state_dir"]) / "add-users")
            with lock(state):
                yield current, g, manager, state
    except EasyAddUserError:
        raise
    except easy_state.EasyStateError as error:
        raise EasyAddUserError("restart_required" if error.reason == "restart_required" else "operation_busy") from None
    except Exception:
        raise EasyAddUserError("operation_busy") from None


def _operation(plan, current, g, state):
    plan = _plan(plan, current)
    journal = _read_journal(state / (plan["name"] + ".json"), current)
    if journal["plan"] != plan:
        raise EasyAddUserError("plan_changed")
    if plan["endpoint"] != core.public_url(g.c):
        raise EasyAddUserError("installation_changed")
    return journal


def prepare(record, name, limits):
    """Persist and return a secret-free plan. No provider or user is created."""
    try:
        multiuser.name_ok(name)
    except (ValueError, TypeError):
        raise EasyAddUserError("invalid_name") from None
    desired = _limits(limits)
    with _quiet(), _locked(record) as (current, g, manager, state):
        filename = state / (name + ".json")
        if read_private(filename, missing=True) is not None:
            journal = _read_journal(filename, current)
            if journal["plan"]["limits"] != desired:
                raise EasyAddUserError("plan_changed")
            _operation(journal["plan"], current, g, state)
            return journal["plan"]
        users = manager.require()
        if (len(users) >= multiuser.MAX_USERS or len(list(state.glob("*.json"))) >= multiuser.MAX_USERS
                or any(item["name"] == name for item in users)):
            raise EasyAddUserError("name_unavailable")
        operation_id = secrets.token_hex(16)
        owner = "easyadd-" + operation_id
        if read_private(g.root / "secrets/upstream-provisioning" / (owner + ".json"), missing=True) is not None:
            raise EasyAddUserError("state_invalid")
        plan = {"schema": 1, "operation_id": operation_id, "name": name, "gateway_root": str(g.root),
                "endpoint": core.public_url(g.c), "limits": desired}
        journal = {"schema": 1, "plan": plan, "owner": owner, "status": "prepared", "reason": "credential_required",
                   "account_started": False, "provider_id": None, "account": None,
                   "user_started": False, "user_identity": None, "completed": False}
        write_json(filename, journal)
        return plan


def list_operations(record):
    """Return unfinished plans, never API credentials, caller keys, or traces."""
    with _quiet(), _locked(record) as (current, g, _manager, state):
        files = sorted(state.glob("*.json"))
        if len(files) > multiuser.MAX_USERS:
            raise EasyAddUserError("state_invalid")
        result = []
        for filename in files:
            journal = _read_journal(filename, current)
            _operation(journal["plan"], current, g, state)
            if not journal["completed"]:
                result.append({"name": journal["plan"]["name"], "status": journal["status"],
                               "reason": journal["reason"], "plan": journal["plan"]})
        return result


def needs_credential(record, plan):
    """An ambiguous prior write needs manual review, never a fresh API key."""
    with _quiet(), _locked(record) as (current, g, _manager, state):
        return not _operation(plan, current, g, state)["account_started"]


def _receipt(g, journal):
    raw = read_private(g.root / "secrets/upstream-provisioning" / (journal["owner"] + ".json"), missing=True)
    if raw is None:
        return None
    if not journal["account_started"]:
        raise EasyAddUserError("upstream_identity_changed")
    receipt = upstream_account._receipt(raw, journal["owner"])
    provider = receipt["provider_id"]
    account = provider + "/" + receipt["key_sha256"][:10]
    if (journal["provider_id"] is not None and journal["provider_id"] != provider
            or journal["account"] is not None and journal["account"] != account):
        raise EasyAddUserError("upstream_identity_changed")
    journal["provider_id"], journal["account"] = provider, account
    return receipt


def _result(journal, reason, user=None):
    return {"status": "completed" if reason == "completed" else "action_required",
            "operation_id": journal["plan"]["operation_id"], "name": journal["plan"]["name"],
            "user_status": user["status"] if user is not None else None,
            "provider_id": journal["provider_id"], "account": journal["account"],
            "limits": {field: user[field] for field in DEFAULT_LIMITS} if user is not None else journal["plan"]["limits"],
            "reason": reason, "message": MESSAGES[reason], "inference_tested": False}


def _owned_user(manager, journal):
    identity = journal["user_identity"]
    user = manager.record(journal["plan"]["name"])
    if (user["native_name"] != identity["native_name"] or user["created_utc"] != identity["created_utc"]
            or user["account"] != journal["account"] or user["provider"] != journal["provider_id"]
            or user["models"] != [journal["provider_id"] + "/*"]
            or user["resolved_account"] not in {None, journal["account"]}
            or identity["key_id"] is not None and user["key_id"] != identity["key_id"]):
        raise EasyAddUserError("user_identity_changed")
    # Before a native ID is durably known, the initial token fingerprint is
    # additional ownership evidence. Once known, legitimate rotations survive.
    if identity["key_id"] is None and not hmac.compare_digest(
            hashlib.sha256(user["token"].encode()).hexdigest(), identity["token_sha256"]):
        raise EasyAddUserError("user_identity_changed")
    return user


def _recheck_user(manager, journal):
    user = _owned_user(manager, journal)
    if user["status"] == "revoked":
        return "user_revoked", user
    if not journal["user_identity"]["key_id"] or not user["key_id"]:
        return "user_creation_incomplete", user
    manager.native_state(user)
    if user["status"] == "disabled":
        return "user_disabled", user
    if user["status"] == "pending":
        return "user_creation_incomplete", user
    manager.verify_policy(user, full=True)
    return "completed", user


def _create_user(g, manager, journal, save):
    plan = journal["plan"]
    users = manager.require()
    if len(users) >= multiuser.MAX_USERS or any(user["name"] == plan["name"] for user in users):
        raise EasyAddUserError("name_unavailable")
    user = multiuser.validate_user({"schema": 1, "name": plan["name"],
        "native_name": "u-" + plan["name"] + "-" + plan["operation_id"][:8],
        "key_id": None, "token": "cg_" + secrets.token_urlsafe(36),
        "account": journal["account"], "resolved_account": None,
        "provider": journal["provider_id"], "models": [journal["provider_id"] + "/*"],
        **plan["limits"], "status": "pending", "created_utc": dt.datetime.now(dt.timezone.utc).isoformat()})
    native_file = path(g.root / "state/magpie/magpie/caller-keys.json")
    values = multiuser._read(native_file, maximum=16 * 1024**2) if native_file.exists() else []
    if (not isinstance(values, list) or any(not isinstance(item, dict) for item in values)
            or any(item.get("name") == user["native_name"] for item in values)):
        raise EasyAddUserError("user_identity_changed")
    journal["user_started"] = True
    journal["user_identity"] = {"native_name": user["native_name"], "created_utc": user["created_utc"],
                                "token_sha256": hashlib.sha256(user["token"].encode()).hexdigest(), "key_id": None}
    save()  # Ownership is durable before even the local pending user appears.
    manager.save(user)
    try:
        g.magpie("gateway-key", "add", user["native_name"], "--key", "-", "--read-only",
                 data=(user["token"] + "\n").encode())
        user["key_id"] = g.find_key_id(user["native_name"])
        multiuser.validate_user(user)
        native = manager.native_state(user)
        if (native.get("readOnly") is not True or not hmac.compare_digest(str(native.get("secret", "")), user["token"])):
            # Do not use somebody else's matching name as a containment target.
            user["key_id"] = None
            raise EasyAddUserError("user_identity_changed")
        journal["user_identity"]["key_id"] = user["key_id"]
        save()  # The stable native ID precedes policy changes and activation.
        manager.save(user)
        manager.apply_policy(user, new=True)
        if user["resolved_account"] != journal["account"]:
            raise EasyAddUserError("user_identity_changed")
        manager.native(user, "access", "full")
        manager.verify_policy(user, full=True)
        user["status"] = "active"
        manager.save(user)
        manager.refresh_ingress()
        manager.key_file(user)
        return user
    except BaseException:
        if user["key_id"] and journal["user_identity"]["key_id"] == user["key_id"]:
            # This containment is confined to the first attempt's proven key.
            # Recovery paths never call it or issue a mutation.
            manager.contain_failure(user)
        raise


def apply(record, plan, api_key=None):
    """Apply once, or verify this operation's resources without replaying writes.

    Input/selection errors raise EasyAddUserError. Operational failures return
    action_required with a fixed reason/message. Passing no credential is valid
    for recovery; a fresh plan returns credential_required without submitting.
    """
    if api_key is not None and (not isinstance(api_key, str)
            or not re.fullmatch(r"sk-ant-api[A-Za-z0-9_-]{20,230}", api_key)):
        raise EasyAddUserError("console_api_key_required")
    with _quiet(), _locked(record) as (current, g, manager, state):
        journal = _operation(plan, current, g, state)
        filename = state / (plan["name"] + ".json")
        save = lambda: write_json(filename, journal)
        user = None
        reason = "operation_failed"
        try:
            if not journal["account_started"]:
                users = manager.require()
                if len(users) >= multiuser.MAX_USERS or any(item["name"] == plan["name"] for item in users):
                    raise EasyAddUserError("name_unavailable")
                if api_key is None:
                    raise EasyAddUserError("credential_required")
                if _receipt(g, journal) is not None:
                    raise EasyAddUserError("upstream_identity_changed")
                journal["status"] = "running"
                journal["account_started"] = True
                save()
                try:
                    scope = upstream_account.ensure_anthropic(g, journal["owner"], api_key)
                finally:
                    _receipt(g, journal)
                    save()
            else:
                receipt = _receipt(g, journal)
                save()
                if receipt is None or receipt["status"] == "prepared":
                    raise EasyAddUserError("upstream_creation_unknown")
                scope = upstream_account.ensure_anthropic(g, journal["owner"], api_key)
            if (scope.get("provider_id") != journal["provider_id"] or scope.get("account") != journal["account"]
                    or scope.get("models") != journal["provider_id"] + "/*"):
                raise EasyAddUserError("upstream_identity_changed")
            if journal["user_started"]:
                reason, user = _recheck_user(manager, journal)
            else:
                user = _create_user(g, manager, journal, save)
                reason = "completed"
        except EasyAddUserError as error:
            reason = error.reason
        except upstream_account.AccountProvisionError:
            reason = "upstream_identity_changed" if journal["user_started"] else "upstream_creation_unknown"
        except Exception:
            reason = ("user_policy_invalid" if journal["user_identity"]["key_id"] else "user_creation_unknown") \
                if journal["user_started"] else "upstream_creation_unknown"
        journal["status"] = "completed" if reason == "completed" else "action_required"
        journal["reason"] = reason
        if reason == "completed":
            journal["completed"] = True
        save()
        return _result(journal, reason, user)

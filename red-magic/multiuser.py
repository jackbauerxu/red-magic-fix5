"""Fixed-account users for Red Magic.

Magpie owns account authorization, token/cost limits and the usage ledger.
Nginx owns the published credential allowlist and per-user admission limits.
No request bodies, prompts or provider credentials are parsed by this module.
"""
from __future__ import annotations

import argparse
from decimal import Decimal, InvalidOperation
import hmac
import json
from pathlib import Path
import re
import secrets
import sys
import time
from types import SimpleNamespace

NAME_RE = re.compile(r"[a-z][a-z0-9_-]{0,31}\Z")
KEY_RE = re.compile(r"cg_[A-Za-z0-9_-]{32,128}\Z")
NATIVE_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
ACCOUNT_RE = re.compile(r"([a-z0-9][a-z0-9_-]{0,63})/([A-Za-z0-9][A-Za-z0-9@._:+-]{0,199})\Z")
MAX_USERS = 100
POLICY_NAME = "_policy.json"
MULTI_MARKER = "claude-gateway-kit-v2-multiuser\n"
PERIODS = ("today", "7d", "30d", "all")
STATUSES = {"pending", "active", "disabled", "revoked"}
FIELDS = {"schema", "name", "native_name", "key_id", "token", "account", "resolved_account", "provider", "models", "daily_tokens", "monthly_cost", "max_concurrency", "rpm", "status", "created_utc"}


def container_states(gateway):
    """Read every project container, including paused/restarting instances.

    Compose versions emit either one JSON array or newline-separated objects.
    Neither a failed command nor an unrecognized/duplicate service is proof of
    a closed ingress. Keep this usable while recovery swaps config.json.
    """
    result = gateway.compose("ps", "--all", "--format", "json", timeout=30)
    raw = result.stdout
    if result.returncode != 0 or not isinstance(raw, bytes) or len(raw) > 65536:
        raise ValueError("无法核验入口状态；请先检查服务。")
    text = raw.decode("utf-8", "strict")
    if not text.strip(): return {}
    try: values = json.loads(text)
    except json.JSONDecodeError:
        values = [json.loads(line) for line in text.splitlines()]
    if isinstance(values, dict): values = [values]
    if not isinstance(values, list) or len(values) > 4:
        raise ValueError("无法核验入口状态；请先检查服务。")
    states = {}
    for row in values:
        if (not isinstance(row, dict) or row.get("Service") not in {"magpie", "edge", "cloudflared", "caddy"}
                or row.get("State") not in {"created", "exited", "running", "paused", "restarting", "removing", "dead"}
                or row["Service"] in states):
            raise ValueError("无法核验入口状态；请先检查服务。")
        states[row["Service"]] = row["State"]
    return states


def name_ok(name):
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise ValueError("用户名需为小写字母开头的 1–32 位小写字母、数字、_ 或 -。")
    return name


def cost_value(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,7}(?:\.[0-9]{1,2})?", value):
        raise ValueError("每月费用限额使用正数美元金额，最多两位小数。")
    try:
        amount = Decimal(value)
    except InvalidOperation:
        raise ValueError("费用限额格式无效。") from None
    if not Decimal("0") < amount <= Decimal("1000000"):
        raise ValueError("每月费用限额范围为 0.01–1000000 美元。")
    return format(amount.quantize(Decimal("0.01")), "f")


def binding(account, models=None):
    match = ACCOUNT_RE.fullmatch(account) if isinstance(account, str) else None
    if not match or match.group(2).lower() in {"all", "none"}:
        raise ValueError("账户需明确指定 provider/account，例如 anthropic/实际凭证ID；不接受 all、组、排除或通配符。")
    provider = match.group(1)
    models = models if models is not None else [provider + "/*"]
    if not isinstance(models, list) or not 1 <= len(models) <= 20:
        raise ValueError("需提供 1–20 项模型范围。")
    for item in models:
        if (not isinstance(item, str) or not re.fullmatch(r"[A-Za-z0-9_./*:-]{1,200}", item)
                or not item.startswith(provider + "/") or len(item) <= len(provider) + 1
                or ".." in item or "//" in item):
            raise ValueError("模型范围必须全部属于绑定账户的同一 provider；不能包含路由组或其他供应商。")
    return provider, models


def validate_user(record):
    if not isinstance(record, dict) or set(record) != FIELDS or type(record.get("schema")) is not int or record["schema"] != 1:
        raise ValueError("用户配置 schema 或字段不受支持。")
    name_ok(record["name"])
    if not re.fullmatch(r"u-[a-z][a-z0-9_-]{0,31}-[a-f0-9]{8}", str(record["native_name"])):
        raise ValueError("原生 Key 名称无效。")
    if record["status"] not in STATUSES:
        raise ValueError("用户状态无效。")
    if record["key_id"] is not None and (not isinstance(record["key_id"], str) or not NATIVE_ID_RE.fullmatch(record["key_id"])):
        raise ValueError("原生 Key ID 无效。")
    if record["status"] in {"active", "disabled", "revoked"} and not record["key_id"]:
        raise ValueError("该用户缺少稳定 Key ID。")
    if record["status"] == "revoked":
        if record["token"] != "":
            raise ValueError("已撤销用户不能保留可发布凭证。")
    elif not isinstance(record["token"], str) or not KEY_RE.fullmatch(record["token"]):
        raise ValueError("用户 Key 格式无效。")
    provider, _ = binding(record["account"], record["models"])
    if record["provider"] != provider:
        raise ValueError("账户与模型的 provider 不一致。")
    if record["resolved_account"] is not None:
        resolved = record["resolved_account"]
        if (not isinstance(resolved, str) or not resolved.startswith(provider + "/")
                or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}/[A-Za-z0-9][A-Za-z0-9@._:+-]{0,255}", resolved)):
            raise ValueError("已绑定的稳定账户 ID 无效。")
        binding(resolved, record["models"])
    if record["status"] == "active" and not record["resolved_account"]:
        raise ValueError("启用前必须完成稳定账户 ID 绑定。")
    for field, minimum, maximum in (("daily_tokens", 1, 10**12), ("max_concurrency", 1, 100), ("rpm", 1, 60000)):
        if type(record[field]) is not int or not minimum <= record[field] <= maximum:
            raise ValueError(f"{field} 超出范围 {minimum}–{maximum}。")
    cost_value(record["monthly_cost"])
    if not isinstance(record["created_utc"], str) or not re.fullmatch(r"[0-9T:.+Z-]{20,40}", record["created_utc"]):
        raise ValueError("用户创建时间无效。")
    return record


def _read(path, maximum=128 * 1024):
    path = Path(path)
    if any(p.is_symlink() for p in [path, *path.parents]):
        raise ValueError("用户配置不能通过符号链接读取。")
    if not path.is_file() or path.stat().st_size > maximum:
        raise ValueError("用户配置文件缺失或过大。")
    try:
        return json.loads(path.read_text("utf-8"))
    except (ValueError, UnicodeError):
        raise ValueError("用户配置不是合法 JSON。") from None


def enabled(root):
    directory = Path(root) / "users"
    if directory.is_symlink():
        raise ValueError("users 目录不能是符号链接。")
    policy = directory / POLICY_NAME
    if not policy.exists() and not policy.is_symlink():
        # Once user records exist, losing the policy must never revert to the
        # permissive legacy ingress and accept unrestricted device keys.
        marker = Path(root) / ".gateway-kit"
        if marker.is_symlink():
            raise ValueError("部署标识不能为符号链接。")
        locked = marker.is_file() and marker.read_text("utf-8") == MULTI_MARKER
        if locked or (directory.exists() and any(directory.iterdir())):
            raise ValueError("用户策略文件缺失；拒绝回退到旧版入口。请恢复 users/_policy.json。")
        return False
    value = _read(policy)
    if (not isinstance(value, dict) or set(value) != {"schema", "enabled"}
            or type(value["schema"]) is not int or value["schema"] != 1 or value["enabled"] is not True):
        raise ValueError("多用户策略无效；本工具不会自动降级到旧版入口。")
    return True


def load_users(root):
    if not enabled(root):
        return []
    directory = Path(root) / "users"
    records, names, native_ids, tokens = [], set(), set(), set()
    for path in sorted(directory.glob("*.json")):
        if path.name == POLICY_NAME:
            continue
        record = validate_user(_read(path))
        if path.stem != record["name"] or record["name"] in names:
            raise ValueError("用户文件名、用户名冲突。")
        if record["key_id"] and record["key_id"] in native_ids:
            raise ValueError("两个用户不能共用同一个原生 Key ID。")
        if record["token"] and record["token"] in tokens:
            raise ValueError("两个用户不能共用同一个 Key。")
        records.append(record)
        names.add(record["name"])
        native_ids.add(record["key_id"])
        tokens.add(record["token"])
    if len(records) > MAX_USERS:
        raise ValueError(f"此单机部署包最多管理 {MAX_USERS} 个保留用户记录。")
    return records


def verify_published_users(root):
    """Read-only cross-check before an ingress or restored state is published."""
    users = load_users(root)
    checker = Manager(SimpleNamespace(root=Path(root)), None)
    for record in users:
        if record["status"] == "active":
            checker.verify_policy(record, full=True)
    return users


class Manager:
    def __init__(self, gateway, core):
        self.g, self.core = gateway, core
        self.directory = gateway.root / "users"

    def require(self):
        if not enabled(self.g.root):
            raise ValueError("先运行 enable-multiuser 启用严格入口；旧设备 Key 将不再获准从公网调用。")
        return load_users(self.g.root)

    def record(self, name):
        name_ok(name)
        self.require()
        return validate_user(_read(self.directory / (name + ".json")))

    def save(self, record):
        validate_user(record)
        self.core.write_json(self.directory / (record["name"] + ".json"), record)

    def native(self, record, *args, **kwargs):
        if not record["key_id"]:
            raise ValueError("尚未记录原生 Key ID；运行 remove-user 清理未完成的用户，或通过私有管理页核对。")
        # Verify identity before any mutation, including read-only and remove.
        # A corrupted backup must not let one record modify somebody else's key.
        self.native_state(record)
        return self.g.magpie("gateway-key", args[0], record["key_id"], *args[1:], **kwargs)

    def native_state(self, record):
        # Read the exact supported Magpie state layout, never search for a
        # convenient alternative or write the upstream-owned JSON ourselves.
        path = self.g.root / "state/magpie/magpie/caller-keys.json"
        values = _read(path, maximum=16 * 1024**2)
        if not isinstance(values, list) or any(not isinstance(x, dict) for x in values):
            raise ValueError("原生 Key 状态格式不受支持；请核对 Magpie 版本。")
        matches = [x for x in values if x.get("id") == record["key_id"]]
        if len(matches) != 1 or matches[0].get("name") != record["native_name"]:
            raise ValueError("无法唯一核验该用户的原生 Key 身份；拒绝放行。")
        return matches[0]

    @staticmethod
    def native_limits(state):
        first, more = state.get("limit"), state.get("moreLimits", [])
        if not isinstance(more, list) or (first is not None and not isinstance(first, dict)):
            raise ValueError("原生额度格式不受支持。")
        values = ([first] if first is not None else []) + more
        if any(not isinstance(x, dict) for x in values):
            raise ValueError("原生额度格式不受支持。")
        return values

    def ensure_credential(self, record):
        value = self.native_state(record)
        existing = value.get("secret")
        if not isinstance(existing, str):
            raise ValueError("原生 Key 状态缺少可核验凭证。")
        if not hmac.compare_digest(existing, record["token"]):
            # This also recovers a rotate whose CLI result was lost. The
            # persisted target token is authoritative; never adopt an unknown
            # upstream token or create a different key identity.
            if value.get("readOnly") is not True:
                raise ValueError("恢复 Key 一致性前必须处于原生 read-only 状态。")
            self.native(record, "rotate", "--key", "-", data=(record["token"] + "\n").encode())
            value = self.native_state(record)
            if not hmac.compare_digest(str(value.get("secret", "")), record["token"]):
                raise ValueError("Key 轮换未能完成原生读回校验；用户保持停用。")

    def verify_policy(self, record, *, full=False):
        value = self.native_state(record)
        if (value.get("accounts") != [record["resolved_account"]]
                or sorted(value.get("models", [])) != sorted(record["models"])
                or value.get("mcp") != ["-"] or value.get("admin", "") != ""
                or value.get("quotas", False) is not False or value.get("issues", False) is not False
                or value.get("off", False) is not False):
            raise ValueError("原生账户/模型/管理权限读回校验失败；拒绝发布用户 Key。")
        if full and value.get("readOnly", False) is not False:
            raise ValueError("原生 Key 仍为只读；拒绝报告启用成功。")
        if not hmac.compare_digest(str(value.get("secret", "")), record["token"]):
            raise ValueError("本地 Key 与原生凭证不一致；拒绝放行。")
        limits = self.native_limits(value)
        day = [x for x in limits if x.get("period") == "day" and not x.get("models")]
        month = [x for x in limits if x.get("period") == "month" and not x.get("models")]
        if (len(day) != 1 or len(month) != 1 or day[0].get("tokens") != record["daily_tokens"]
                or day[0].get("cacheReads") is not True or month[0].get("cacheReads") is not True
                or Decimal(str(month[0].get("cost", 0))) != Decimal(record["monthly_cost"])):
            raise ValueError("每日/月度额度读回校验失败；拒绝发布用户 Key。")

    def refresh_ingress(self, *, bootstrap=False):
        # Bind the whole generated directory so atomic replacements are visible
        # in the running container. Reload preserves shared concurrency zones.
        try:
            if bootstrap:
                self.g.render()
                self.g.compose("up", "-d", "--wait", "--wait-timeout", "90", "edge", capture=False, timeout=180)
            else:
                self.g.write_ingress()
                # During recovery review only Magpie is running. Persist the
                # new allowlist without starting an ingress the operator has
                # deliberately kept closed. Unknown/failed status is never
                # evidence that edge is stopped.
                states = container_states(self.g)
                allowed = {"magpie", "edge"} | ({"cloudflared"} if self.g.c["mode"] == "tunnel"
                          else {"caddy"} if self.g.c["mode"] == "direct" else set())
                if set(states) - allowed or states.get("edge") not in {None, "created", "exited", "running"}:
                    raise ValueError("无法核验入口状态；请先检查服务。")
                if states.get("edge") != "running":
                    return
            self.g.compose("exec", "-T", "edge", "nginx", "-c", "/etc/gateway/nginx.conf", "-t")
            self.g.compose("exec", "-T", "edge", "nginx", "-c", "/etc/gateway/nginx.conf", "-s", "reload")
        except BaseException:
            # Do not leave a stale, more permissive configuration serving while
            # local policy says that a credential or user is disabled.
            self.g.compose("stop", "--timeout", "10", "edge", check=False)
            raise

    def enable(self):
        if enabled(self.g.root):
            self.core.atomic_write(self.g.root / ".gateway-kit", MULTI_MARKER)
            self.core.info("多用户入口已启用；使用 sync-users 重新应用受控权限。")
            return
        self.g.require_initialized()
        if not (self.g.root / "compose.json").is_file():
            raise ValueError("请先运行 up 启动现有服务，再启用多用户入口。")
        self.core.private_dir(self.directory)
        self.core.write_json(self.directory / POLICY_NAME, {"schema": 1, "enabled": True})
        self.core.atomic_write(self.g.root / ".gateway-kit", MULTI_MARKER)
        self.refresh_ingress(bootstrap=True)
        try:
            self.core.security_probe(f"http://127.0.0.1:{self.g.c['local_port']}")
        except BaseException:
            self.g.compose("stop", "--timeout", "10", "edge", check=False)
            raise
        self.core.info("已启用严格多用户入口。旧设备 Key 已被入口拒绝；逐一运行 add-user 绑定获授权账户。")

    def apply_policy(self, record, *, new=False):
        # Explicit inclusion of exactly one account AND only that provider's
        # models is essential: Magpie account scopes don't restrict providers
        # that are not mentioned in an account scope.
        self.native(record, "accounts", record["resolved_account"] or record["account"])
        accounts = self.native_state(record).get("accounts")
        if not isinstance(accounts, list) or len(accounts) != 1:
            raise ValueError("绑定后没有得到唯一稳定账户 ID；拒绝放行。")
        if record["resolved_account"] and accounts != [record["resolved_account"]]:
            raise ValueError("原生稳定账户 ID 已改变；禁止自动绑定到另一个账户。")
        record["resolved_account"] = accounts[0]
        self.save(record)
        self.native(record, "models", *record["models"])
        self.native(record, "admin", "off")
        self.native(record, "mcp", "none")
        self.native(record, "quotas", "off")
        self.native(record, "issuer", "off")
        for window, cap in (("day", ("--tokens", str(record["daily_tokens"]))), ("month", ("--cost", record["monthly_cost"]))):
            limits = self.native_limits(self.native_state(record))
            present = any(x.get("period") == window and not x.get("models") for x in limits)
            # Without explicit add, Magpie changes its sole limit's window.
            # Reconcile each existing window instead of trusting local status.
            operation = (window,) if present else ("add", window)
            self.native(record, "limit", *operation, *cap, "--cache-reads")
        self.verify_policy(record)

    def key_file(self, record):
        path = self.directory / (record["name"] + ".key")
        self.core.atomic_write(path, record["token"] + "\n")
        self.core.info(f"用户 {record['name']} 已启用；Endpoint: {self.core.public_url(self.g.c)}")
        self.core.info(f"该用户的 Key 文件：{path}（0600）。通过受控 SSH/SFTP 分发；不用传上游凭证。")

    def contain_failure(self, record):
        """Best effort per-user containment, falling back to closing ingress."""
        failed = False
        try:
            self.native(record, "access", "read-only")
        except Exception:
            failed = True
        record["status"] = "disabled"
        try:
            self.save(record)
            (self.directory / (record["name"] + ".key")).unlink(missing_ok=True)
        except Exception:
            failed = True
        if failed:
            self.g.compose("stop", "--timeout", "10", "edge", check=False)

    def add(self, args):
        users = self.require()
        name_ok(args.name)
        if len(users) >= MAX_USERS or (self.directory / (args.name + ".json")).exists():
            raise ValueError("用户名已经存在，或已达到保留用户记录上限；用户名不会回收复用。")
        provider, models = binding(args.account, args.models)
        record = validate_user({"schema": 1, "name": args.name, "native_name": f"u-{args.name}-{secrets.token_hex(4)}",
            "key_id": None, "token": "cg_" + secrets.token_urlsafe(36), "account": args.account, "resolved_account": None,
            "provider": provider, "models": models, "daily_tokens": args.daily_tokens,
            "monthly_cost": cost_value(args.monthly_cost), "max_concurrency": args.max_concurrency,
            "rpm": args.rpm, "status": "pending", "created_utc": self.core.dt.datetime.now(self.core.dt.timezone.utc).isoformat()})
        self.save(record)
        try:
            # No window where a new key can make unrestricted model calls.
            self.g.magpie("gateway-key", "add", record["native_name"], "--key", "-", "--read-only", data=(record["token"] + "\n").encode())
            record["key_id"] = self.g.find_key_id(record["native_name"])
            self.save(record)
            self.apply_policy(record, new=True)
            self.native(record, "access", "full")
            self.verify_policy(record, full=True)
            record["status"] = "active"
            self.save(record)
            self.refresh_ingress()
            self.key_file(record)
        except BaseException:
            if record["key_id"]:
                self.contain_failure(record)
            else:
                record["status"] = "pending"
                self.save(record)
            (self.directory / (record["name"] + ".key")).unlink(missing_ok=True)
            raise

    def disable(self, name):
        record = self.record(name)
        if record["status"] == "revoked":
            raise ValueError("已撤销的用户不能操作。")
        self.native(record, "access", "read-only")
        record["status"] = "disabled"
        self.save(record)
        self.refresh_ingress()
        (self.directory / (name + ".key")).unlink(missing_ok=True)
        self.core.info(f"已停用 {name} 的新请求；已经转发的请求可以完成。历史用量和固定账户绑定保留。")

    def activate(self, name):
        record = self.record(name)
        if record["status"] in {"revoked", "pending"}:
            raise ValueError("未完成或已撤销的用户不能直接启用；请先核对原生 Key。")
        self.native(record, "access", "read-only")
        record["status"] = "disabled"
        self.save(record)
        try:
            self.refresh_ingress()
            self.ensure_credential(record)
            self.apply_policy(record)
            self.native(record, "access", "full")
            self.verify_policy(record, full=True)
            record["status"] = "active"
            self.save(record)
            self.refresh_ingress()
            self.key_file(record)
        except BaseException:
            self.contain_failure(record)
            raise

    def limits(self, args):
        record = self.record(args.name)
        if record["status"] not in {"active", "disabled"}:
            raise ValueError("只能修改 active/disabled 用户的限额。")
        updated = dict(record)
        for name in ("daily_tokens", "monthly_cost", "max_concurrency", "rpm"):
            value = getattr(args, name)
            if value is not None:
                updated[name] = cost_value(value) if name == "monthly_cost" else value
        validate_user(updated)
        was_active = record["status"] == "active"
        self.native(record, "access", "read-only")
        record["status"] = "disabled"
        self.save(record)
        self.refresh_ingress()
        updated["status"] = "disabled"
        self.save(updated)
        self.apply_policy(updated)
        if was_active:
            self.activate(args.name)
        else:
            self.refresh_ingress()
        self.core.info("限额已更新，日/月窗口和历史用量保持不变；RPM 变更会使用新的漏桶状态。")

    def rotate(self, name):
        record = self.record(name)
        if record["status"] not in {"active", "disabled"}:
            raise ValueError("只能轮换 active/disabled 用户的 Key。")
        was_active = record["status"] == "active"
        self.native(record, "access", "read-only")
        record["status"] = "disabled"
        self.save(record)
        self.refresh_ingress()
        # Save before the native mutation: even an interrupted CLI leaves the
        # replacement recoverable, and the key remains read-only until enabled.
        record["token"] = "cg_" + secrets.token_urlsafe(36)
        self.save(record)
        (self.directory / (name + ".key")).unlink(missing_ok=True)
        self.native(record, "rotate", "--key", "-", data=(record["token"] + "\n").encode())
        if was_active:
            self.activate(name)
        else:
            self.refresh_ingress()
        self.core.info("Key 已轮换；原生 Key ID 和历史用量保持不变。旧 Key 失效，已有在途请求可以结束。")

    def remove(self, name):
        record = self.record(name)
        if record["status"] == "revoked":
            self.core.info("该用户已经撤销。")
            return
        if not record["key_id"]:
            record["key_id"] = self.g.find_key_id(record["native_name"])
        self.native(record, "remove")
        record["status"], record["token"] = "revoked", ""
        self.save(record)
        (self.directory / (name + ".key")).unlink(missing_ok=True)
        self.refresh_ingress()
        self.core.info("用户已撤销；保留 ID 与历史记录供审计。用户名不会重新分配。")

    def sync(self):
        users = self.require()
        # Close ingress during reconciliation. An unsupported Magpie command
        # stops the operation instead of silently dropping an authorization rule.
        self.g.compose("stop", "--timeout", "60", "edge", capture=False)
        for record in users:
            if record["status"] in {"active", "disabled"}:
                self.native(record, "access", "read-only")
                self.ensure_credential(record)
                self.apply_policy(record)
                if record["status"] == "active":
                    self.native(record, "access", "full")
                    self.verify_policy(record, full=True)
        self.refresh_ingress(bootstrap=True)
        self.core.info("用户的固定账户、模型、额度和入口策略已重新应用。")

    def listing(self):
        rows = self.require()
        self.core.info("USER\tSTATUS\tACCOUNT\tDAILY_TOKENS\tMONTHLY_USD_EST\tCONCURRENCY\tRPM")
        for row in rows:
            self.core.info("\t".join(str(row[k]) for k in ("name", "status", "account", "daily_tokens", "monthly_cost", "max_concurrency", "rpm")))

    def show(self, name):
        record = self.record(name)
        if record["status"] != "active":
            raise ValueError("只有 active 用户可以查看用于分发的 Key。")
        self.core.info(f"Endpoint: {self.core.public_url(self.g.c)}\nGateway Key（敏感）: {record['token']}\nModels: {', '.join(record['models'])}")

    def audit(self, name):
        record = self.record(name)
        self.core.info(json.dumps({k: v for k, v in record.items() if k != "token"}, ensure_ascii=False, indent=2))
        if record["status"] == "revoked":
            return
        for command in ("accounts", "models", "access"):
            self.core.info(self.core.redact(self.native(record, command)).strip())
        self.core.info(self.core.redact(self.native(record, "limit", "list")).strip())
        self.verify_policy(record, full=record["status"] == "active")
        self.core.info("以上为原生当前权限；固定映射按原生稳定账户 ID 生效，显示别名可能变化。入口限制以受控用户配置为准。")

    def usage(self, args):
        from usage_report import build_report, filtered_csv
        record = self.record(args.name)
        if not record["key_id"]:
            raise ValueError("该用户没有稳定 Key ID，无法归属用量。")
        raw = self.g.magpie("usage", "--csv", args.period)
        if len(raw.encode("utf-8")) > 64 * 1024**2:
            raise ValueError("导出范围过大；请使用 today/7d 等较短范围。")
        if args.format == "csv":
            output = filtered_csv(raw, record["key_id"])
        else:
            output = json.dumps(build_report(raw, record["key_id"], record["name"], args.period), ensure_ascii=False, indent=2) + "\n"
        if args.output:
            destination = self.core.no_symlink(args.output)
            if destination.exists():
                raise ValueError("输出文件已存在；请使用新的文件名，避免覆盖已有报告。")
            self.core.atomic_write(destination, output)
            self.core.info(f"已导出该用户的 {args.period} 用量：{destination}")
        else:
            print(output, end="")


COMMANDS = {"enable-multiuser", "add-user", "list-users", "show-user", "set-user-limits", "disable-user", "enable-user", "rotate-user-key", "remove-user", "sync-users", "user-audit", "user-usage"}


def add_subcommands(sub):
    sub.add_parser("enable-multiuser", help="启用严格多用户入口；旧设备 Key 不再从公网获准")
    sub.add_parser("list-users", help="查看用户固定绑定与额度，不显示密钥")
    sub.add_parser("sync-users", help="短暂停止入口，重新应用全部用户授权与额度")
    q = sub.add_parser("add-user", help="创建一人一 Key，并固定绑定一个已获授权的上游账户")
    q.add_argument("name")
    q.add_argument("--account", required=True, help="精确 provider/account，复制自 Magpie Routing/账户页面")
    q.add_argument("--models", nargs="+", help="全部属于同一 provider；默认 provider/*")
    q.add_argument("--daily-tokens", type=int, default=200000)
    q.add_argument("--monthly-cost", default="20.00", help="美元估计费用，默认20；未知模型价格不计费，不能视为财务硬预算")
    q.add_argument("--max-concurrency", type=int, default=2)
    q.add_argument("--rpm", type=int, default=30, help="每分钟平均漏桶速率，允许小突发")
    q = sub.add_parser("set-user-limits", help="更改限额，保留用户ID和历史用量")
    q.add_argument("name")
    for flag in ("daily-tokens", "max-concurrency", "rpm"):
        q.add_argument("--" + flag, type=int)
    q.add_argument("--monthly-cost")
    for command in ("show-user", "disable-user", "enable-user", "rotate-user-key", "remove-user", "user-audit"):
        q = sub.add_parser(command)
        q.add_argument("name")
    q = sub.add_parser("user-usage", help="按稳定 Key ID 精确归属，输出统计或CSV，不输出提示词")
    q.add_argument("name")
    q.add_argument("--period", choices=PERIODS, default="today")
    q.add_argument("--format", choices=("json", "csv"), default="json")
    q.add_argument("--output", type=Path)


def dispatch(gateway, core, args):
    manager = Manager(gateway, core)
    if args.command == "enable-multiuser": manager.enable()
    elif args.command == "add-user": manager.add(args)
    elif args.command == "list-users": manager.listing()
    elif args.command == "show-user": manager.show(args.name)
    elif args.command == "set-user-limits": manager.limits(args)
    elif args.command == "disable-user": manager.disable(args.name)
    elif args.command == "enable-user": manager.activate(args.name)
    elif args.command == "rotate-user-key": manager.rotate(args.name)
    elif args.command == "remove-user": manager.remove(args.name)
    elif args.command == "sync-users": manager.sync()
    elif args.command == "user-audit": manager.audit(args.name)
    elif args.command == "user-usage": manager.usage(args)
    else: raise ValueError("未知多用户命令。")

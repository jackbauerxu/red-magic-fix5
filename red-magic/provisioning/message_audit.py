"""Red Magic's opt-in, encrypted, bounded-scope message audit ledger.

Only a trusted adapter may ingest and update execution receipts. This is not a
keylogger, a model proxy, an exactly-once execution service or evidence that an
arbitrary external application is covered. SQLite commits precede receipts;
unknown executions are never automatically retried.
"""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import threading
import time

from provisioning.common import SetupError, json_object, path, private_dir, read_private, write_json, write_private
from provisioning.audit_transcripts import TranscriptMixin, PROTOCOL as CAPTURE_PROTOCOL, DB_SCHEMA


FORMAT = "red-magic-message-audit-v1"
SCHEMA = 1
POLICY_VERSION = "2026-11-23.3"
MAX_TEXT_BYTES = 256 * 1024
MAX_ATTACHMENTS = 32
REPLAY_DAYS = 90
MAX_CUSTOMERS = 100
MAX_TOKENS = 10000
MAX_EVENTS = 100000
MAX_PENDING_PER_CUSTOMER = 1000
MAX_LEDGER_BYTES = 512 * 1024 * 1024
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
CUSTOMER_RE = re.compile(r"[a-z][a-z0-9_-]{0,31}\Z")
KINDS = frozenset({"message", "edit", "approval", "scheduled_message", "api_request", "control"})
FINAL_STATES = frozenset({"completed", "failed", "unknown"})
ROLES = frozenset({"customer", "ingest", "admin"})
EVENT_FIELDS = frozenset({"event_id", "session_id", "kind", "text", "binding_id", "customer_id", "attachments", "capture_protocol", "continuation_of", "source_run_id"})
TOKEN_RE = re.compile(r"rm_(?:customer|ingest|admin)_[A-Za-z0-9_-]{43}\Z")
# These are review priorities, not a classifier proving forwarding or resale.
# Only existing server authorization results and granted task starts enter the
# correlation. IP headers, device names, message text and claimed environments
# are deliberately not additional inputs.
RISK_WINDOW_SECONDS = 300
AUTHORIZATION_REJECTION_THRESHOLD = 8
CORRELATED_REJECTION_THRESHOLD = 5
CORRELATED_AUTHORIZATION_THRESHOLD = 3
AUTHORIZATION_RISK_RULES = frozenset({
    "binding_mismatch", "credential_scope", "revoked_credential",
    "disabled_customer", "event_id_conflict",
})
LIMIT_RISK_RULES = frozenset({
    "audit_ingest_rate_exceeded", "request_rate_exceeded", "concurrency_exceeded",
})
TASK_RISK_KINDS = ("message", "edit", "scheduled_message", "api_request")
RISK_EXPLANATIONS = {
    "many_sessions": (
        "短时间内记录到较多会话标识。标识由已认证适配器提交，不等于独立设备；"
        "请核对正常多项目工作、测试或自动任务。仅此信号不证明共享、反代或转售。"),
    "authorization_rejection_burst": (
        "同一固定客户在五分钟固定窗口内反复触发身份、权限或消息一致性拒绝。"
        "请先核对凭据轮换后的旧客户端、停用状态和适配器配置；它不证明转售。"),
    "suspected_credential_relay": (
        "同一固定客户的多个任务会话已取得执行许可，同时反复出现访问或限额拒绝。"
        "请核对授权并行工作、自动任务、限额设置与中断后未释放的占用，再核查凭据共享。"
        "此为组合异常提示，不证明反代或转售，不会自动停用客户。"),
    "suspected_credential_relay_high": (
        "多个获准任务会话和反复拒绝同时伴随重复的身份、权限或内容一致性冲突。"
        "这是需要优先核查的新提醒；先排除旧凭据、配置错误和适配器重试故障。"
        "高优先级不等于已经证实转售，不会额外停用客户。"),
}
MESSAGES = {
    "storage_capacity": "Red Magic 记录容量已达上限；请检查保留期限并备份归档，未放行新消息。",
    "audit_unavailable": "Red Magic 记录服务不可用；消息未获准执行。",
    "encryption_unavailable": "Red Magic 加密组件不可用；没有启用明文记录。",
    "state_invalid": "Red Magic 记录目录、密钥或数据库无效。",
    "invalid_request": "Red Magic 请求字段或格式无效。",
    "unauthorized": "Red Magic 凭据无效、已停用或已撤销。",
    "forbidden": "当前 Red Magic 凭据没有此操作权限。",
    "customer_exists": "这个 Red Magic 客户或固定环境已存在。",
    "not_found": "Red Magic 记录不存在或已到期。",
    "binding_mismatch": "客户与授权环境不匹配；已阻止并记录告警。",
    "consent_required": "请由客户先阅读并主动同意当前消息记录说明。",
    "policy_changed": "消息记录说明已经变化，请重新阅读并确认。",
    "event_conflict": "这个消息编号已对应其他内容；未重复执行。",
    "event_already_started": "这个消息已经开始或结果未知；不会自动再次执行。",
    "event_state_conflict": "消息执行状态不允许此操作。",
    "rate_limited": "客户的每分钟请求限额已达到。",
    "concurrency_limited": "客户当前并行任务已达到上限。",
    "content_integrity_failed": "记录完整性校验失败；没有返回不可信内容。",
    "capture_required": "此入口尚未提供当前完整可见对话采集协议，请更新受管适配器后重新提交。",
    "content_blocked": "当前内容规则已阻止这条新输入执行；记录已加密保存，请核查命中规则。",
    "transcript_capacity": "对话片段或批量超过明确上限；没有截断内容或确认完整。",
    "transcript_conflict": "对话编号、原文摘要或结束链不一致，未确认该批记录。",
    "transcript_gap": "对话顺序或分片存在缺口，请按原编号补传；未标记完整。",
    "transcript_binding": "对话未绑定同一客户、会话和已授权执行，已拒绝。",
    "transcript_closed": "对话链已经结束或到期，不能追加新内容。",
    "review_policy_changed": "审查配置、客户授权或对话版本已变化，未采用旧审查结果。",
}


class AuditError(SetupError):
    def __init__(self, reason, status=400, *, _persist=False):
        self.reason = reason if reason in MESSAGES else "audit_unavailable"
        self.status = status
        self._persist = _persist
        super().__init__(MESSAGES[self.reason])


def _canonical(value):
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                          allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError):
        raise AuditError("invalid_request") from None


def _identifier(value, *, customer=False):
    if not isinstance(value, str) or not (CUSTOMER_RE if customer else ID_RE).fullmatch(value):
        raise AuditError("invalid_request")
    return value


def _integer(value, lower, upper):
    if type(value) is not int or not lower <= value <= upper:
        raise AuditError("invalid_request")
    return value


def _redact(text):
    """Best-effort known credential filtering, never a universal secret detector."""
    patterns = (
        (r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----", "[REDACTED PRIVATE KEY]"),
        (r"\b(?:sk-ant-[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9_-]{20,}|cg_[A-Za-z0-9_-]{32,}|rm_(?:customer|ingest|admin)_[A-Za-z0-9_-]{32,})\b", "[REDACTED KEY]"),
        (r"(?i)\bBearer[ \t]+[A-Za-z0-9._~+/-]{12,}=*", "Bearer [REDACTED]"),
        (r"(?i)(\b(?:api[_-]?key|access[_-]?token|client[_-]?secret|password)\b[\"']?\s*[:=]\s*)[\"']?[^\s\"',;]{8,}[\"']?", r"\1[REDACTED]"),
    )
    for pattern, replacement in patterns:
        text = re.sub(pattern, replacement, text)
    return text


class AuditStore(TranscriptMixin):
    def __init__(self, state_dir, create=False, clock=time.time):
        self.clock = clock
        self._guard = threading.RLock()
        self._proof_key = secrets.token_bytes(32)
        self._db = None
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError:
            raise AuditError("encryption_unavailable", 503) from None
        try:
            self.directory = path(state_dir)
            if not self.directory.exists() and not create:
                raise AuditError("state_invalid", 503)
            private_dir(self.directory)
            if not create and json_object(read_private(self.directory / "owner.json")) != {"format": FORMAT, "schema": SCHEMA}:
                raise AuditError("state_invalid", 503)
            with self._initialization_lock():
                self._initialize(create, AESGCM)
        except AuditError:
            self.close()
            raise
        except (OSError, SetupError, ValueError, sqlite3.Error):
            self.close()
            raise AuditError("state_invalid", 503) from None

    @contextlib.contextmanager
    def _initialization_lock(self):
        target = self.directory / ".audit-init.lock"
        if target.exists():
            read_private(target)
        fd = os.open(target, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_nlink != 1:
                raise AuditError("state_invalid", 503)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise AuditError("audit_unavailable", 503) from None
            yield
        finally:
            os.close(fd)

    def _initialize(self, create, AESGCM):
        marker = self.directory / "owner.json"
        key_path = self.directory / "encryption.key"
        database = self.directory / "audit.sqlite3"
        # Never generate a replacement key for an existing ledger.
        fresh = not marker.exists()
        if fresh:
            if not create or any(item.name != ".audit-init.lock" for item in self.directory.iterdir()):
                raise AuditError("state_invalid", 503)
            write_private(key_path, secrets.token_bytes(32))
            write_json(marker, {"format": FORMAT, "schema": SCHEMA})
        if json_object(read_private(marker)) != {"format": FORMAT, "schema": SCHEMA}:
            raise AuditError("state_invalid", 503)
        self._key = read_private(key_path, maximum=32)
        if len(self._key) != 32:
            raise AuditError("state_invalid", 503)
        self._cipher = AESGCM(self._key)
        self._token_key = hmac.digest(self._key, b"Red Magic token hashes v1", "sha256")
        self._event_key = hmac.digest(self._key, b"Red Magic event digests v1", "sha256")
        self._check_files(database, missing=fresh)
        if not database.exists():
            fd = os.open(database, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            os.close(fd)
        self.database = database
        self._db = sqlite3.connect(database, timeout=10, isolation_level=None, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.execute("PRAGMA busy_timeout=10000")
        self._db.execute("PRAGMA secure_delete=ON")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.execute("PRAGMA journal_mode=WAL")
        page_size = self._db.execute("PRAGMA page_size").fetchone()[0]
        self._db.execute("PRAGMA max_page_count=" + str(MAX_LEDGER_BYTES // page_size))
        self._db.execute("PRAGMA wal_autocheckpoint=256")
        self._schema(create)
        self._check_files(database)

    def _check_files(self, database, *, missing=False):
        for item in (database, Path(str(database) + "-wal"), Path(str(database) + "-shm")):
            if item.is_symlink():
                raise AuditError("state_invalid", 503)
            if not item.exists():
                if item == database and not missing:
                    raise AuditError("state_invalid", 503)
                continue
            path(item)
            info = item.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077 or info.st_nlink != 1):
                raise AuditError("state_invalid", 503)

    def _schema(self, create):
        exists = self._db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='metadata'").fetchone()
        if not exists and not create:
            raise AuditError("state_invalid", 503)
        if not exists:
            self._db.executescript("""
                BEGIN IMMEDIATE;
                CREATE TABLE metadata (name TEXT PRIMARY KEY, value BLOB NOT NULL);
                CREATE TABLE customers (
                    customer_id TEXT PRIMARY KEY, display_name TEXT NOT NULL, binding_id TEXT UNIQUE NOT NULL,
                    rpm INTEGER NOT NULL, max_concurrency INTEGER NOT NULL, retention_days INTEGER NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1, created_at REAL NOT NULL,
                    consent_hash TEXT, consent_at REAL
                );
                CREATE TABLE tokens (
                    token_id TEXT PRIMARY KEY, digest TEXT UNIQUE NOT NULL, role TEXT NOT NULL,
                    customer_id TEXT REFERENCES customers(customer_id), binding_id TEXT,
                    active INTEGER NOT NULL DEFAULT 1, created_at REAL NOT NULL
                );
                CREATE TABLE events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    customer_id TEXT NOT NULL REFERENCES customers(customer_id), event_id TEXT NOT NULL,
                    binding_id TEXT NOT NULL, session_id TEXT NOT NULL, kind TEXT NOT NULL,
                    digest TEXT NOT NULL, ciphertext BLOB NOT NULL, recorded_at REAL NOT NULL,
                    expires_at REAL NOT NULL, status TEXT NOT NULL DEFAULT 'recorded', started_at REAL,
                    finished_at REAL, UNIQUE(customer_id,event_id)
                );
                CREATE INDEX event_expiry ON events(expires_at);
                CREATE INDEX event_activity ON events(customer_id,status,started_at);
                CREATE TABLE tombstones (
                    customer_id TEXT NOT NULL, event_id TEXT NOT NULL, digest TEXT NOT NULL,
                    status TEXT NOT NULL, recorded_at REAL NOT NULL, expires_at REAL NOT NULL,
                    PRIMARY KEY(customer_id,event_id)
                );
                CREATE TABLE alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, customer_id TEXT, rule TEXT NOT NULL,
                    severity TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', created_at REAL NOT NULL,
                    last_seen REAL NOT NULL, count INTEGER NOT NULL DEFAULT 1, evidence TEXT NOT NULL,
                    dedup_key TEXT UNIQUE NOT NULL,
                    delivery_status TEXT NOT NULL DEFAULT 'pending', delivery_attempts INTEGER NOT NULL DEFAULT 0,
                    next_attempt_at REAL NOT NULL DEFAULT 0, delivered_at REAL
                );
                CREATE TABLE admin_actions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, actor_role TEXT NOT NULL, actor_id TEXT NOT NULL,
                    customer_id TEXT, action TEXT NOT NULL, at REAL NOT NULL, details TEXT NOT NULL
                );
                COMMIT;
            """)
            nonce = secrets.token_bytes(12)
            self._db.execute("INSERT INTO metadata(name,value) VALUES('key_check',?)",
                             (nonce + self._cipher.encrypt(nonce, FORMAT.encode(), b"Red Magic key check v1"),))
            self._db.execute("INSERT INTO metadata(name,value) VALUES('schema',?)", (str(SCHEMA),))
        schema = self._db.execute("SELECT value FROM metadata WHERE name='schema'").fetchone()
        check = self._db.execute("SELECT value FROM metadata WHERE name='key_check'").fetchone()
        if not schema or str(schema[0]) not in {str(SCHEMA), str(DB_SCHEMA)} or not check:
            raise AuditError("state_invalid", 503)
        try:
            data = bytes(check[0])
            if self._cipher.decrypt(data[:12], data[12:], b"Red Magic key check v1") != FORMAT.encode():
                raise ValueError()
        except Exception:
            raise AuditError("state_invalid", 503) from None
        self._upgrade_transcripts(int(schema[0]))

    @contextlib.contextmanager
    def _transaction(self):
        with self._guard:
            if self._db is None:
                raise AuditError("audit_unavailable", 503)
            try:
                self._check_files(self.database)
                self._db.execute("BEGIN IMMEDIATE")
                yield
                self._db.commit()
            except AuditError as error:
                if error._persist:
                    self._db.commit()
                else:
                    self._db.rollback()
                raise
            except (sqlite3.Error, OSError):
                self._db.rollback()
                raise AuditError("audit_unavailable", 503) from None
            except BaseException:
                self._db.rollback()
                raise

    def close(self):
        with self._guard:
            if self._db is not None:
                self._db.close()
                self._db = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def _token_digest(self, token):
        return hmac.new(self._token_key, token.encode("ascii"), hashlib.sha256).hexdigest()

    def _new_token(self, role, customer_id=None, binding_id=None):
        if self._db.execute("SELECT COUNT(*) FROM tokens").fetchone()[0] >= MAX_TOKENS:
            raise AuditError("storage_capacity", 503)
        token = "rm_" + role + "_" + secrets.token_urlsafe(32)
        self._db.execute("INSERT INTO tokens(token_id,digest,role,customer_id,binding_id,created_at) VALUES(?,?,?,?,?,?)",
                         (secrets.token_urlsafe(18), self._token_digest(token), role, customer_id, binding_id, self.clock()))
        return token

    def _action(self, principal, action, customer_id=None, details=None):
        self._db.execute("INSERT INTO admin_actions(actor_role,actor_id,customer_id,action,at,details) VALUES(?,?,?,?,?,?)",
                         (principal.get("role", "local"), principal.get("token_id", "local-operator"),
                          customer_id, action, self.clock(), _canonical(details or {}).decode()))

    def create_admin_token(self):
        """Local trusted setup only; callers must never expose this unauthenticated over HTTP."""
        with self._transaction():
            token = self._new_token("admin")
            self._action({}, "admin_token_created")
            return token

    def create_customer(self, customer_id, display_name, binding_id, *, rpm=30, max_concurrency=2, retention_days=14):
        """Local trusted setup, or an already authorized admin service operation."""
        _identifier(customer_id, customer=True)
        _identifier(binding_id)
        if (not isinstance(display_name, str) or not 1 <= len(display_name) <= 80
                or any(ord(c) < 32 for c in display_name)):
            raise AuditError("invalid_request")
        _integer(rpm, 1, 60000)
        _integer(max_concurrency, 1, 100)
        _integer(retention_days, 1, 365)
        with self._transaction():
            if self._db.execute("SELECT 1 FROM customers WHERE customer_id=? OR binding_id=?", (customer_id, binding_id)).fetchone():
                raise AuditError("customer_exists", 409)
            if self._db.execute("SELECT COUNT(*) FROM customers").fetchone()[0] >= MAX_CUSTOMERS:
                raise AuditError("storage_capacity", 503)
            self._db.execute("INSERT INTO customers(customer_id,display_name,binding_id,rpm,max_concurrency,retention_days,created_at) VALUES(?,?,?,?,?,?,?)",
                             (customer_id, display_name, binding_id, rpm, max_concurrency, retention_days, self.clock()))
            result = {"customer_id": customer_id, "binding_id": binding_id,
                      "customer_token": self._new_token("customer", customer_id, binding_id),
                      "ingest_token": self._new_token("ingest", customer_id, binding_id)}
            self._action({}, "customer_created", customer_id)
            return result

    def _proof(self, principal):
        data = {name: principal.get(name) for name in ("role", "customer_id", "binding_id", "token_id")}
        return hmac.new(self._proof_key, _canonical(data), hashlib.sha256).hexdigest()

    def _risk_key(self, customer_id, rule, now):
        return hashlib.sha256(_canonical([
            customer_id, rule, int(now // RISK_WINDOW_SECONDS),
        ])).hexdigest()

    def _alert(self, customer_id, rule, severity, evidence, *, correlate=True):
        now = self.clock()
        # One alert per customer/rule/fixed five-minute window. Retain the latest
        # bounded evidence as well as the count; the former implementation kept
        # only the first observation even when the visible count kept rising.
        start = int(now // RISK_WINDOW_SECONDS) * RISK_WINDOW_SECONDS
        evidence = dict(evidence)
        evidence.update({"aggregation_window_seconds": RISK_WINDOW_SECONDS,
                         "aggregation_window_start": start,
                         "aggregation_window_end": start + RISK_WINDOW_SECONDS,
                         "aggregation_window_kind": "fixed", "observed_at": now})
        dedup = self._risk_key(customer_id, rule, now)
        existing = self._db.execute("SELECT id,severity FROM alerts WHERE dedup_key=?", (dedup,)).fetchone()
        if existing:
            severity = "high" if "high" in (severity, existing["severity"]) else severity
            self._db.execute("UPDATE alerts SET last_seen=?,count=count+1,severity=?,evidence=? WHERE id=?",
                             (now, severity, _canonical(evidence).decode(), existing["id"]))
        else:
            self._db.execute("INSERT INTO alerts(customer_id,rule,severity,created_at,last_seen,evidence,dedup_key) VALUES(?,?,?,?,?,?,?)",
                             (customer_id, rule, severity, now, now, _canonical(evidence).decode(), dedup))
        if correlate and rule in AUTHORIZATION_RISK_RULES | LIMIT_RISK_RULES:
            self._review_customer_risk(customer_id, observed_rule=rule)

    def _review_customer_risk(self, customer_id, *, observed_rule=None):
        """Correlate authenticated observations inside the surrounding transaction.

        No new collection or per-device identity is introduced. A customer has
        one fixed binding in this ledger, so a caller's different environment
        string is a rejected claim, never proof of a second real environment.
        Source counters are durable alert rows; reads, duplicate receipts and
        process restarts cannot invent more observations.
        """
        if customer_id is None:
            return
        customer = self._db.execute("SELECT * FROM customers WHERE customer_id=?", (customer_id,)).fetchone()
        if customer is None:
            return
        now = self.clock()
        start = int(now // RISK_WINDOW_SECONDS) * RISK_WINDOW_SECONDS
        rules = sorted(AUTHORIZATION_RISK_RULES | LIMIT_RISK_RULES)
        keys = [self._risk_key(customer_id, rule, now) for rule in rules]
        rows = self._db.execute(
            "SELECT rule,count FROM alerts WHERE dedup_key IN (" + ",".join("?" for _ in keys) + ")",
            keys,
        ).fetchall()
        counts = {row["rule"]: row["count"] for row in rows}
        authorization = sum(counts.get(rule, 0) for rule in AUTHORIZATION_RISK_RULES)
        rejected = sum(counts.values())
        evidence = {
            "window_seconds": RISK_WINDOW_SECONDS,
            "window_kind": "fixed", "window_start": start,
            "window_end": start + RISK_WINDOW_SECONDS,
            "evidence_source": "server_authorization_and_execution_ledger",
            "rejected_requests": rejected,
            "authorization_rejections": authorization,
            "signal_counts": {rule: counts[rule] for rule in rules if rule in counts},
            "conclusion": "human_review_required", "proxy_or_resale_proven": False,
            "automatic_customer_suspension": False, "network_or_device_identity_used": False,
        }
        if authorization >= AUTHORIZATION_REJECTION_THRESHOLD and observed_rule in AUTHORIZATION_RISK_RULES:
            self._alert(customer_id, "authorization_rejection_burst", "high", dict(
                evidence, authorization_rejection_threshold=AUTHORIZATION_REJECTION_THRESHOLD,
                review_factors=["old_credentials_after_rotation", "disabled_client_retries", "adapter_configuration"],
            ), correlate=False)
        if rejected < CORRELATED_REJECTION_THRESHOLD:
            return
        # Count actual server grants, not unexecuted submissions or repeated
        # approvals/control operations. Session IDs remain adapter claims, not
        # hardware identity. Use the same fixed window as rejection counters.
        tasks = self._db.execute(
            "SELECT COUNT(*) AS starts,COUNT(DISTINCT session_id) AS sessions FROM events "
            "WHERE customer_id=? AND status IN ('executing','completed','failed','unknown') "
            "AND started_at>=? AND started_at<? AND kind IN (?,?,?,?)",
            (customer_id, start, start + RISK_WINDOW_SECONDS, *TASK_RISK_KINDS),
        ).fetchone()
        session_threshold = max(4, customer["max_concurrency"] * 2)
        if tasks["sessions"] < session_threshold:
            return
        evidence.update({
            "authorized_task_starts": tasks["starts"],
            "distinct_task_sessions": tasks["sessions"],
            "session_identity": "authenticated_adapter_supplied_not_device_identity",
            "task_session_threshold": session_threshold,
            "rejection_threshold": CORRELATED_REJECTION_THRESHOLD,
            "high_priority_authorization_threshold": CORRELATED_AUTHORIZATION_THRESHOLD,
            "review_factors": ["authorized_parallel_work", "scheduled_tasks", "quota_configuration",
                               "unfinished_execution_occupancy", "old_credentials_after_rotation", "adapter_configuration"],
        })
        rule, severity = "suspected_credential_relay", "review"
        if authorization >= CORRELATED_AUTHORIZATION_THRESHOLD:
            rule, severity = "suspected_credential_relay_high", "high"
            previous = self._db.execute("SELECT id FROM alerts WHERE dedup_key=?", (
                self._risk_key(customer_id, "suspected_credential_relay", now),
            )).fetchone()
            if previous:
                evidence["previous_review_alert_id"] = previous["id"]
        # High priority has a different rule and alert ID. An already delivered
        # lower-priority summary must not suppress the new escalation. Existing
        # acknowledgement/delivery receipts are not reset or replayed.
        self._alert(customer_id, rule, severity, evidence, correlate=False)

    def _reject(self, principal, reason, status, *, rule=None, evidence=None):
        if rule:
            self._alert(principal.get("customer_id"), rule, "high" if reason == "binding_mismatch" else "review",
                        evidence or {"action": "rejected"})
        raise AuditError(reason, status, _persist=bool(rule))

    def authenticate(self, token, roles=None):
        if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
            raise AuditError("unauthorized", 401)
        with self._transaction():
            row = self._db.execute("SELECT * FROM tokens WHERE digest=?", (self._token_digest(token),)).fetchone()
            if row is None:
                raise AuditError("unauthorized", 401)
            principal = {name: row[name] for name in ("role", "customer_id", "binding_id", "token_id")}
            if not row["active"]:
                self._reject(principal, "unauthorized", 401, rule="revoked_credential", evidence={"role": row["role"]})
            if row["customer_id"]:
                customer = self._db.execute("SELECT active FROM customers WHERE customer_id=?", (row["customer_id"],)).fetchone()
                if customer is None or not customer[0]:
                    self._reject(principal, "unauthorized", 401, rule="disabled_customer", evidence={"role": row["role"]})
            selected = {roles} if isinstance(roles, str) else set(roles or ROLES)
            if principal["role"] not in selected:
                self._reject(principal, "forbidden", 403, rule="credential_scope", evidence={"role": principal["role"]})
            principal["_proof"] = self._proof(principal)
            return principal

    def fork_admin(self, principal):
        """Give an already authenticated admin an independent worker handle.

        Principal proofs belong to one store instance. Validate the original
        proof here, then issue a fresh child proof and check the current token
        row again in the child's connection. This never copies proof keys or
        promotes a caller-supplied role. The caller owns and must close the
        returned store, and must revalidate its principal before side effects.
        """
        with self._transaction():
            self._principal(principal, {"admin"})
            identity = {name: principal[name] for name in ("role", "customer_id", "binding_id", "token_id")}
        child = None
        try:
            child = AuditStore(self.directory, clock=self.clock)
            identity["_proof"] = child._proof(identity)
            with child._transaction():
                child._principal(identity, {"admin"})
            return child, identity
        except BaseException:
            if child is not None:
                child.close()
            raise

    def _principal(self, principal, roles):
        if not isinstance(principal, dict) or not isinstance(principal.get("_proof"), str):
            raise AuditError("unauthorized", 401)
        if not hmac.compare_digest(principal["_proof"], self._proof(principal)):
            raise AuditError("unauthorized", 401)
        row = self._db.execute("SELECT * FROM tokens WHERE token_id=?", (principal.get("token_id"),)).fetchone()
        if (row is None or any(row[name] != principal.get(name)
                for name in ("role", "customer_id", "binding_id"))):
            raise AuditError("unauthorized", 401)
        if not row["active"]:
            self._reject(principal, "unauthorized", 401, rule="revoked_credential", evidence={"role": row["role"]})
        customer = None
        if row["customer_id"]:
            customer = self._db.execute("SELECT * FROM customers WHERE customer_id=?", (row["customer_id"],)).fetchone()
            if customer is None or not customer["active"]:
                self._reject(principal, "unauthorized", 401, rule="disabled_customer", evidence={"role": row["role"]})
        if row["role"] not in roles:
            self._reject(principal, "forbidden", 403, rule="credential_scope", evidence={"role": row["role"]})
        return customer

    def _policy(self, customer):
        days = customer["retention_days"] if customer is not None else 14
        semantic = self._semantic_settings()
        text = (
            "Red Magic 会记录已适配入口中完整的可见双向对话：客户输入、编辑重发、模型可见回答、"
            "可见工具调用/输入/输出、审批反馈、任务状态，以及已明确支持的附件元数据与可见文本内容。"
            "不支持完整采集的附件或消息会明确拒绝或标记缺口，不会静默截断后声称完整。"
            "输入先在中央记录并通过当前内容规则检查，才允许受管任务执行；不同意时不会转发新任务。"
            "仅覆盖已适配的 Red Magic 入口，不读取其他应用、键盘输入或屏幕。"
            "不读取或保存隐藏推理，也不自动遍历整个项目或设备文件。"
            "可见原文按原始字节加密保存，可能包含你提交的秘密；默认页面预览尝试遮盖已知凭据，"
            "经授权明确查看的原文不作不可逆遮盖，不能保证识别所有秘密。"
            "中央自动执行可解释的凭据格式和管理员字面文本规则；新输入可被规则阻断，"
            "已生成的回答或工具结果只能留下检查标记和告警，不能追回已执行副作用。"
            f"消息内容使用认证加密保存，保留 {days} 天；最小去重回执（消息编号、不可逆校验值和执行状态）"
            f"最长保留至记录后 {max(REPLAY_DAYS, days)} 天。管理员可按授权查看内容，其查看操作会留痕。"
            "安全告警和管理员操作元数据保留90天；备份的到期和删除由管理员另行管理。"
            "管理员可另行启用异常摘要通知，发送到其配置的HTTPS接收端；只包含客户标识、规则、级别、时间和次数，"
            "不包含消息正文、附件、证据详情或凭据。接收端的保存与删除由管理员另行管理。"
            "固定客户与授权环境不匹配会被阻止；频率或会话异常只提示人工核查。单纯换IP、热点或VPN不作为违规证据。"
            "您可以撤回同意，撤回后停止接收新任务；已执行或正在执行的任务不会因此被撤销。"
        )
        text += ("管理员已明确启用外部语义审查，闭合会话的可见原文及同客户服务器风险元数据将发送到 "
                 + semantic["origin"] + "；它只提供待核查线索，不构成违规或转售证明。目标或配置变化后需要重新同意。"
                 if semantic["enabled"] else "外部语义审查默认关闭，当前不向第三方审查模型发送正文。")
        policy = {"version": POLICY_VERSION, "text": text, "retention_days": days,
                  "receipt_retention_days": max(REPLAY_DAYS, days), "scope": "red_magic_visible_bidirectional_transcripts",
                  "capture_protocol": CAPTURE_PROTOCOL, "semantic_review": semantic}
        policy["policy_hash"] = hashlib.sha256(_canonical(policy)).hexdigest()
        policy["consented"] = bool(customer is not None and customer["consent_hash"] == policy["policy_hash"])
        return policy

    def policy(self, principal):
        with self._transaction():
            customer = self._principal(principal, ROLES)
            return self._policy(customer)

    def ingest_health(self, principal):
        """Read the caller's admission conditions without recording or reserving.

        A successful snapshot is not an execution receipt. Revalidate the live
        token/customer inside this transaction so revocation after HTTP bearer
        authentication cannot produce a healthy response for a disabled key.
        No prompt, attachment, other customer's statistics, or token is read.
        """
        with self._transaction():
            customer = self._principal(principal, {"ingest"})
            if customer["binding_id"] != principal["binding_id"]:
                raise AuditError("binding_mismatch", 403)
            cid = customer["customer_id"]
            policy = self._policy(customer)
            now = self.clock()
            counts = self._db.execute(
                "SELECT COALESCE(SUM(status='executing' AND kind!='approval'),0),"
                "COALESCE(SUM(started_at>?),0),COALESCE(SUM(recorded_at>?),0),"
                "COALESCE(SUM(status='recorded'),0) FROM events WHERE customer_id=?",
                (now - 60, now - 60, cid)).fetchone()
            _event_slots, recent, admitted, pending = map(int, counts)
            active = self._active_task_count(cid)
            slots = max(0, customer["max_concurrency"] - active)
            requests = max(0, customer["rpm"] - recent)
            storage = (pending < MAX_PENDING_PER_CUSTOMER and
                       self._db.execute("SELECT COUNT(*) FROM events").fetchone()[0] < MAX_EVENTS)
            ingest_rate = admitted < max(60, customer["rpm"] * 2)
            status = ("consent_required" if not policy["consented"] else
                      "storage_capacity" if not storage else
                      "rate_limited" if not requests or not ingest_rate else
                      "concurrency_limited" if not slots else "ready")
            return {"schema": 1, "service": "red-magic-audit-ingest", "status": status,
                    "scope": "ingest_permission_snapshot", "customer_id": cid,
                    "binding_id": customer["binding_id"], "ingest_authenticated": True,
                    "customer_active": True, "consented": policy["consented"],
                    "policy_version": policy["version"], "storage_readable": True,
                    "recording_available": storage, "ingest_rate_available": ingest_rate,
                    "max_concurrency": customer["max_concurrency"], "active_tasks": active,
                    "available_slots": slots, "rpm": customer["rpm"],
                    "recent_starts": recent, "available_requests": requests,
                    "admission_reserved": False, "message_recorded": False, "model_called": False}

    def consent(self, principal, policy_hash, accepted=True):
        if type(accepted) is not bool or not isinstance(policy_hash, str):
            raise AuditError("invalid_request")
        with self._transaction():
            customer = self._principal(principal, {"customer"})
            policy = self._policy(customer)
            if not hmac.compare_digest(policy_hash, policy["policy_hash"]):
                raise AuditError("policy_changed", 409)
            now = self.clock()
            self._db.execute("UPDATE customers SET consent_hash=?,consent_at=? WHERE customer_id=?",
                             (policy_hash if accepted else None, now, customer["customer_id"]))
            self._action(principal, "consent_accepted" if accepted else "consent_withdrawn", customer["customer_id"],
                         {"policy_hash": policy_hash})
            return {"accepted": accepted, "policy_hash": policy_hash, "at": now}

    def _require_consent(self, customer):
        if not self._policy(customer)["consented"]:
            raise AuditError("consent_required", 428)

    def _event_input(self, event):
        if not isinstance(event, dict) or set(event) - EVENT_FIELDS:
            raise AuditError("invalid_request")
        result = {"event_id": _identifier(event.get("event_id")), "session_id": _identifier(event.get("session_id")),
                  "binding_id": _identifier(event.get("binding_id")), "kind": event.get("kind")}
        if not isinstance(result["kind"], str) or result["kind"] not in KINDS:
            raise AuditError("invalid_request")
        if result["kind"] != "control" and event.get("capture_protocol") != CAPTURE_PROTOCOL:
            raise AuditError("capture_required", 428)
        if "capture_protocol" in event:
            if event["capture_protocol"] != CAPTURE_PROTOCOL:
                raise AuditError("capture_required", 428)
            result["capture_protocol"] = CAPTURE_PROTOCOL
        if "continuation_of" in event or "source_run_id" in event:
            if (result["kind"] not in TASK_RISK_KINDS or not isinstance(event.get("continuation_of"), str)
                    or not re.fullmatch(r"[a-f0-9]{64}", event["continuation_of"])
                    or event["continuation_of"] == result["event_id"]):
                raise AuditError("invalid_request")
            result["continuation_of"] = event["continuation_of"]
            result["source_run_id"] = _identifier(event.get("source_run_id"))
        text = event.get("text", "" if result["kind"] == "control" else None)
        if not isinstance(text, str) or len(text.encode("utf-8", errors="replace")) > MAX_TEXT_BYTES:
            raise AuditError("invalid_request")
        result["text"] = text
        attachments = event.get("attachments", [])
        if not isinstance(attachments, list) or len(attachments) > MAX_ATTACHMENTS:
            raise AuditError("invalid_request")
        result["attachments"] = []
        for attachment in attachments:
            if not isinstance(attachment, dict) or set(attachment) - {"name", "size", "sha256", "media_type"}:
                raise AuditError("invalid_request")
            value = {}
            for key in ("name", "media_type"):
                if key in attachment:
                    if not isinstance(attachment[key], str) or len(attachment[key]) > 255 or any(ord(c) < 32 for c in attachment[key]):
                        raise AuditError("invalid_request")
                    value[key] = attachment[key]
            if "size" in attachment:
                value["size"] = _integer(attachment["size"], 0, 10**12)
            if "sha256" in attachment:
                if not isinstance(attachment["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", attachment["sha256"]):
                    raise AuditError("invalid_request")
                value["sha256"] = attachment["sha256"]
            result["attachments"].append(value)
        return result

    def _aad(self, customer_id, event):
        return _canonical([FORMAT, customer_id, event["event_id"], event["binding_id"], event["session_id"], event["kind"]])

    def _receipt(self, row, duplicate=False):
        return {"event_id": row["event_id"], "customer_id": row["customer_id"], "binding_id": row["binding_id"],
                "status": row["status"], "duplicate": duplicate, "recorded_at": row["recorded_at"],
                "expires_at": row["expires_at"]}

    def ingest(self, principal, event):
        value = self._event_input(event)
        with self._transaction():
            customer = self._principal(principal, {"ingest"})
            cid = customer["customer_id"]
            if value["binding_id"] != customer["binding_id"] or event.get("customer_id", cid) != cid:
                self._reject(principal, "binding_mismatch", 403, rule="binding_mismatch",
                             evidence={"role": "ingest", "action": "message_rejected"})
            self._require_consent(customer)
            digest = hmac.new(self._event_key, _canonical(value), hashlib.sha256).hexdigest()
            row = self._db.execute("SELECT * FROM events WHERE customer_id=? AND event_id=?", (cid, value["event_id"])).fetchone()
            if row:
                if not hmac.compare_digest(row["digest"], digest):
                    self._reject(principal, "event_conflict", 409, rule="event_id_conflict",
                                 evidence={"action": "changed_event_rejected"})
                if row["expires_at"] <= self.clock():
                    raise AuditError("not_found", 410)
                if row["status"] == "blocked":
                    raise AuditError("content_blocked", 403)
                return self._receipt(row, True)
            old = self._db.execute("SELECT * FROM tombstones WHERE customer_id=? AND event_id=? AND expires_at>?",
                                   (cid, value["event_id"], self.clock())).fetchone()
            if old:
                if not hmac.compare_digest(old["digest"], digest):
                    self._reject(principal, "event_conflict", 409, rule="event_id_conflict")
                raise AuditError("not_found", 410)
            if "continuation_of" in value:
                self._continuation_target(principal, value["continuation_of"], value["source_run_id"], value["session_id"])
            now = self.clock()
            admitted = self._db.execute("SELECT COUNT(*) FROM events WHERE customer_id=? AND recorded_at>?",
                                        (cid, now - 60)).fetchone()[0]
            ingest_limit = max(60, customer["rpm"] * 2)
            if admitted >= ingest_limit:
                self._reject(principal, "rate_limited", 429, rule="audit_ingest_rate_exceeded",
                             evidence={"window_seconds": 60, "limit": ingest_limit, "conclusion": "human_review_required"})
            if (self._db.execute("SELECT COUNT(*) FROM events").fetchone()[0] >= MAX_EVENTS
                    or self._db.execute("SELECT COUNT(*) FROM events WHERE customer_id=? AND status='recorded'", (cid,)).fetchone()[0] >= MAX_PENDING_PER_CUSTOMER):
                raise AuditError("storage_capacity", 503)
            nonce = secrets.token_bytes(12)
            review_result = self._inspect_content(value["text"], "user") if value["kind"] != "control" else self._inspect_content("", "system")
            payload = {"text": _redact(value["text"]), "_review_text": value["text"],
                "_capture_protocol": value.get("capture_protocol"), "review": review_result, "attachments": [
                {key: _redact(item) if isinstance(item, str) else item for key, item in attachment.items()}
                for attachment in value["attachments"]]}
            if "continuation_of" in value:
                payload.update({"_continuation_of": value["continuation_of"], "_source_run_id": value["source_run_id"]})
            encrypted = nonce + self._cipher.encrypt(nonce, _canonical(payload), self._aad(cid, value))
            now = self.clock()
            self._db.execute("INSERT INTO events(customer_id,event_id,binding_id,session_id,kind,digest,ciphertext,recorded_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?)",
                             (cid, value["event_id"], customer["binding_id"], value["session_id"], value["kind"],
                              digest, encrypted, now, now + customer["retention_days"] * 86400))
            self._save_continuation(cid, value, digest)
            self._review_alert(cid, review_result, event_id=value["event_id"], already_executed=False)
            if review_result["outcome"] == "block" and value["kind"] != "control":
                self._db.execute("UPDATE events SET status='blocked' WHERE customer_id=? AND event_id=?", (cid, value["event_id"]))
                raise AuditError("content_blocked", 403, _persist=True)
            sessions = self._db.execute("SELECT COUNT(DISTINCT session_id) FROM events WHERE customer_id=? AND recorded_at>?",
                                        (cid, now - 300)).fetchone()[0]
            if sessions > max(8, customer["max_concurrency"] * 4):
                self._alert(cid, "many_sessions", "review", {"window_seconds": 300, "distinct_sessions": sessions,
                            "conclusion": "human_review_required"})
            row = self._db.execute("SELECT * FROM events WHERE customer_id=? AND event_id=?", (cid, value["event_id"])).fetchone()
            return self._receipt(row)

    def _own_event(self, principal, event_id, *, allow_expired=False):
        _identifier(event_id)
        row = self._db.execute("SELECT * FROM events WHERE customer_id=? AND event_id=?", (principal["customer_id"], event_id)).fetchone()
        if row is None or (not allow_expired and row["expires_at"] <= self.clock()):
            raise AuditError("not_found", 404)
        if row["binding_id"] != principal["binding_id"]:
            self._reject(principal, "binding_mismatch", 403, rule="binding_mismatch")
        return row

    def begin_execution(self, principal, event_id, capture_protocol=None):
        with self._transaction():
            customer = self._principal(principal, {"ingest"})
            self._require_consent(customer)
            row = self._own_event(principal, event_id)
            if row["status"] != "recorded":
                raise AuditError("event_already_started", 409)
            relation = self._db.execute("SELECT * FROM transcript_admissions WHERE customer_id=? AND event_id=?", (customer["customer_id"], event_id)).fetchone()
            if relation is not None:
                self._check_admission(relation, row)
                self._continuation_target(principal, relation["root_event_id"], relation["source_run_id"], row["session_id"])
            now = self.clock()
            recent = self._db.execute("SELECT COUNT(*) FROM events WHERE customer_id=? AND started_at>?",
                                      (customer["customer_id"], now - 60)).fetchone()[0]
            if recent >= customer["rpm"]:
                self._reject(principal, "rate_limited", 429, rule="request_rate_exceeded",
                             evidence={"window_seconds": 60, "limit": customer["rpm"], "conclusion": "human_review_required"})
            # Approval feedback belongs to an existing task and cannot consume
            # a second model-run slot. It still has its own receipt and RPM cost.
            if row["kind"] != "approval":
                active = self._active_task_count(customer["customer_id"])
                if relation is None and active >= customer["max_concurrency"]:
                    self._reject(principal, "concurrency_limited", 429, rule="concurrency_exceeded",
                                 evidence={"limit": customer["max_concurrency"], "conclusion": "human_review_required"})
            elif not self._db.execute("SELECT 1 FROM events WHERE customer_id=? AND session_id=? AND status='executing' AND kind!='approval'",
                                      (customer["customer_id"], row["session_id"])).fetchone():
                raise AuditError("event_state_conflict", 409)
            # Quota/authentication risk checks remain independent of plaintext.
            # Only a candidate that could otherwise start reaches content review.
            payload = self._event_payload(row)
            if (payload.get("_continuation_of") != (relation["root_event_id"] if relation is not None else None)
                    or payload.get("_source_run_id") != (relation["source_run_id"] if relation is not None else None)):
                raise AuditError("content_integrity_failed", 503)
            if row["kind"] != "control" and (payload.get("_capture_protocol") != CAPTURE_PROTOCOL
                    or capture_protocol not in (None, CAPTURE_PROTOCOL)):
                raise AuditError("capture_required", 428)
            if row["kind"] != "control":
                checked = self._inspect_content(payload.get("_review_text", payload["text"]), "user")
                if checked["outcome"] == "block":
                    self._review_alert(customer["customer_id"], checked, event_id=event_id, already_executed=False)
                    self._db.execute("UPDATE events SET status='blocked' WHERE sequence=?", (row["sequence"],))
                    raise AuditError("content_blocked", 403, _persist=True)
            self._db.execute("UPDATE events SET status='executing',started_at=? WHERE sequence=?", (now, row["sequence"]))
            if row["kind"] in TASK_RISK_KINDS:
                self._review_customer_risk(customer["customer_id"])
            return self._receipt(self._db.execute("SELECT * FROM events WHERE sequence=?", (row["sequence"],)).fetchone())

    def finish_execution(self, principal, event_id, status):
        if not isinstance(status, str) or status not in FINAL_STATES:
            raise AuditError("invalid_request")
        with self._transaction():
            self._principal(principal, {"ingest"})
            row = self._own_event(principal, event_id, allow_expired=True)
            if row["status"] == status:
                return self._receipt(row, True)
            if row["status"] != "executing":
                raise AuditError("event_state_conflict", 409)
            self._db.execute("UPDATE events SET status=?,finished_at=? WHERE sequence=?", (status, self.clock(), row["sequence"]))
            return self._receipt(self._db.execute("SELECT * FROM events WHERE sequence=?", (row["sequence"],)).fetchone())

    def _event_payload(self, row):
        try:
            blob = bytes(row["ciphertext"])
            data = self._cipher.decrypt(blob[:12], blob[12:], self._aad(row["customer_id"], row))
            return json.loads(data)
        except Exception:
            raise AuditError("content_integrity_failed", 503) from None

    def _event_view(self, row, include_text):
        result = self._receipt(row)
        result.pop("duplicate")
        result.update({"sequence": row["sequence"], "session_id": row["session_id"], "kind": row["kind"],
                       "started_at": row["started_at"], "finished_at": row["finished_at"]})
        if include_text:
            result.update({key: value for key, value in self._event_payload(row).items() if not key.startswith("_")})
        return result

    def list_events(self, principal, limit=50, before=None, include_text=False):
        _integer(limit, 1, 200)
        if before is not None:
            _integer(before, 1, 2**63 - 1)
        if type(include_text) is not bool:
            raise AuditError("invalid_request")
        with self._transaction():
            self._principal(principal, {"admin"})  # fix5: customers cannot read message records
            sql, params = "SELECT * FROM events WHERE expires_at>?", [self.clock()]
            if before is not None:
                sql += " AND sequence<?"
                params.append(before)
            rows = self._db.execute(sql + " ORDER BY sequence DESC LIMIT ?", (*params, limit)).fetchall()
            values = [self._event_view(row, include_text) for row in rows]
            self._action(principal, "events_content_viewed" if include_text else "events_listed", principal["customer_id"],
                         {"count": len(values)})
            return values

    def get_event(self, principal, event_id, *, customer_id=None, include_text=True):
        _identifier(event_id)
        if type(include_text) is not bool:
            raise AuditError("invalid_request")
        with self._transaction():
            self._principal(principal, {"admin"})  # fix5: customers cannot read message records
            _identifier(customer_id, customer=True)
            row = self._db.execute("SELECT * FROM events WHERE customer_id=? AND event_id=? AND expires_at>?",
                                   (customer_id, event_id, self.clock())).fetchone()
            if row is None:
                raise AuditError("not_found", 404)
            value = self._event_view(row, include_text)
            self._action(principal, "event_content_viewed" if include_text else "event_viewed", customer_id,
                         {"sequence": row["sequence"]})
            return value

    def _customer_view(self, row):
        result = {name: row[name] for name in ("customer_id", "display_name", "binding_id", "rpm", "max_concurrency", "retention_days", "created_at")}
        result.update({"active": bool(row["active"]), "consented": self._policy(row)["consented"]})
        return result

    def list_customers(self, principal):
        with self._transaction():
            self._principal(principal, {"admin"})
            rows = self._db.execute("SELECT * FROM customers ORDER BY customer_id").fetchall()
            self._action(principal, "customers_listed", details={"count": len(rows)})
            return [self._customer_view(row) for row in rows]

    def set_customer_active(self, principal, customer_id, active):
        _identifier(customer_id, customer=True)
        if type(active) is not bool:
            raise AuditError("invalid_request")
        with self._transaction():
            self._principal(principal, {"admin"})
            row = self._db.execute("SELECT * FROM customers WHERE customer_id=?", (customer_id,)).fetchone()
            if row is None:
                raise AuditError("not_found", 404)
            self._db.execute("UPDATE customers SET active=? WHERE customer_id=?", (int(active), customer_id))
            self._action(principal, "customer_enabled" if active else "customer_disabled", customer_id)
            return {"customer_id": customer_id, "active": active}

    def revoke_customer(self, principal, customer_id):
        _identifier(customer_id, customer=True)
        with self._transaction():
            self._principal(principal, {"admin"})
            if self._db.execute("SELECT 1 FROM customers WHERE customer_id=?", (customer_id,)).fetchone() is None:
                raise AuditError("not_found", 404)
            self._db.execute("UPDATE customers SET active=0 WHERE customer_id=?", (customer_id,))
            self._db.execute("UPDATE tokens SET active=0 WHERE customer_id=?", (customer_id,))
            self._action(principal, "customer_credentials_revoked", customer_id)
            return {"customer_id": customer_id, "active": False, "credentials_revoked": True}

    def rotate_customer_tokens(self, principal, customer_id):
        _identifier(customer_id, customer=True)
        with self._transaction():
            self._principal(principal, {"admin"})
            row = self._db.execute("SELECT * FROM customers WHERE customer_id=?", (customer_id,)).fetchone()
            if row is None:
                raise AuditError("not_found", 404)
            self._db.execute("UPDATE tokens SET active=0 WHERE customer_id=?", (customer_id,))
            result = {"customer_id": customer_id, "binding_id": row["binding_id"],
                      "customer_token": self._new_token("customer", customer_id, row["binding_id"]),
                      "ingest_token": self._new_token("ingest", customer_id, row["binding_id"])}
            self._action(principal, "customer_credentials_rotated", customer_id)
            return result

    def update_policy(self, principal, customer_id, *, retention_days):
        _identifier(customer_id, customer=True)
        _integer(retention_days, 1, 365)
        with self._transaction():
            self._principal(principal, {"admin"})
            row = self._db.execute("SELECT * FROM customers WHERE customer_id=?", (customer_id,)).fetchone()
            if row is None:
                raise AuditError("not_found", 404)
            if row["retention_days"] != retention_days:
                for run in self._db.execute("SELECT * FROM transcript_runs WHERE customer_id=?", (customer_id,)).fetchall():
                    self._check_run(run)
                self._db.execute("UPDATE customers SET retention_days=?,consent_hash=NULL,consent_at=NULL WHERE customer_id=?", (retention_days, customer_id))
                # Never silently extend retention of already collected content.
                self._db.execute("UPDATE events SET expires_at=MIN(expires_at,recorded_at+?) WHERE customer_id=?", (retention_days * 86400, customer_id))
                for table, timestamp in (("transcript_entries", "recorded_at"), ("transcript_runs", "created_at"), ("transcript_review_jobs", "created_at")):
                    self._db.execute("UPDATE " + table + " SET expires_at=MIN(expires_at," + timestamp + "+?) WHERE customer_id=?", (retention_days * 86400, customer_id))
                self._db.execute("UPDATE transcript_groups SET expires_at=MIN(expires_at,COALESCE((SELECT r.expires_at FROM transcript_runs r WHERE r.customer_id=transcript_groups.customer_id AND r.run_id=transcript_groups.run_id),expires_at)) WHERE customer_id=?", (customer_id,))
                for run in self._db.execute("SELECT run_id FROM transcript_runs WHERE customer_id=?", (customer_id,)).fetchall():
                    self._seal_run(customer_id, run["run_id"])
                self._action(principal, "retention_policy_changed", customer_id, {"retention_days": retention_days})
            return self._policy(self._db.execute("SELECT * FROM customers WHERE customer_id=?", (customer_id,)).fetchone())

    def recover_executions(self, principal, customer_id=None):
        if customer_id is not None:
            _identifier(customer_id, customer=True)
        with self._transaction():
            self._principal(principal, {"admin"})
            sql, params = "UPDATE events SET status='unknown',finished_at=? WHERE status='executing'", [self.clock()]
            if customer_id is not None:
                sql += " AND customer_id=?"
                params.append(customer_id)
            count = self._db.execute(sql, params).rowcount
            self._action(principal, "executions_marked_unknown", customer_id, {"count": count})
            return {"changed": count, "status": "unknown", "resubmitted": False}

    def _alert_view(self, row):
        result = {name: row[name] for name in ("id", "customer_id", "rule", "severity", "status", "created_at", "last_seen", "count", "delivery_status", "delivery_attempts", "next_attempt_at", "delivered_at")}
        result["evidence"] = json.loads(row["evidence"])
        if row["rule"] in RISK_EXPLANATIONS:
            result["explanation"] = RISK_EXPLANATIONS[row["rule"]]
        return result

    def list_alerts(self, principal, limit=50, before=None):
        _integer(limit, 1, 200)
        if before is not None:
            _integer(before, 1, 2**63 - 1)
        with self._transaction():
            self._principal(principal, {"admin"})
            rows = self._db.execute("SELECT * FROM alerts WHERE (? IS NULL OR id<?) ORDER BY id DESC LIMIT ?", (before, before, limit)).fetchall()
            self._action(principal, "alerts_listed", details={"count": len(rows)})
            return [self._alert_view(row) for row in rows]

    def acknowledge_alert(self, principal, alert_id):
        _integer(alert_id, 1, 2**63 - 1)
        with self._transaction():
            self._principal(principal, {"admin"})
            row = self._db.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
            if row is None:
                raise AuditError("not_found", 404)
            self._db.execute("UPDATE alerts SET status='acknowledged' WHERE id=?", (alert_id,))
            self._action(principal, "alert_acknowledged", row["customer_id"], {"alert_id": alert_id})
            return self._alert_view(self._db.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone())

    def notification_watermark(self, principal):
        """Admin-only snapshot used when explicitly enabling a new destination."""
        with self._transaction():
            self._principal(principal, {"admin"})
            return self._db.execute("SELECT COALESCE(MAX(id),0) FROM alerts").fetchone()[0]

    def pending_alert_deliveries(self, principal, limit=20, *, after=0):
        _integer(limit, 1, 100)
        _integer(after, 0, 2**63 - 1)
        with self._transaction():
            self._principal(principal, {"admin"})
            rows = self._db.execute("SELECT * FROM alerts WHERE delivery_status='pending' AND next_attempt_at<=? AND id>? ORDER BY id LIMIT ?", (self.clock(), after, limit)).fetchall()
            return [self._alert_view(row) for row in rows]

    def record_alert_delivery(self, principal, alert_id, *, delivered, next_attempt_at=None):
        _integer(alert_id, 1, 2**63 - 1)
        if type(delivered) is not bool or (next_attempt_at is not None and (type(next_attempt_at) not in {int, float}
                or not self.clock() <= next_attempt_at <= self.clock() + 86400)):
            raise AuditError("invalid_request")
        with self._transaction():
            self._principal(principal, {"admin"})
            row = self._db.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
            if row is None:
                raise AuditError("not_found", 404)
            if row["delivery_status"] == "delivered":
                return self._alert_view(row)
            now = self.clock()
            retry = next_attempt_at if next_attempt_at is not None else now + min(3600, 15 * 2 ** min(row["delivery_attempts"], 8))
            self._db.execute("UPDATE alerts SET delivery_status=?,delivery_attempts=delivery_attempts+1,next_attempt_at=?,delivered_at=? WHERE id=?",
                             ("delivered" if delivered else "pending", 0 if delivered else retry, now if delivered else None, alert_id))
            return self._alert_view(self._db.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone())

    def stats(self, principal):
        with self._transaction():
            self._principal(principal, {"customer", "admin"})
            sql, params = "SELECT status,COUNT(*) AS total FROM events WHERE expires_at>?", [self.clock()]
            if principal["role"] == "customer":
                sql += " AND customer_id=?"
                params.append(principal["customer_id"])
            rows = self._db.execute(sql + " GROUP BY status", params).fetchall()
            result = {state: 0 for state in ("recorded", "executing", "completed", "failed", "unknown")}
            result.update({row["status"]: row["total"] for row in rows})
            result["events"] = sum(result.values())
            result["customers"] = self._db.execute("SELECT COUNT(*) FROM customers").fetchone()[0] if principal["role"] == "admin" else 1
            if principal["role"] == "admin":
                result["open_alerts"] = self._db.execute("SELECT COUNT(*) FROM alerts WHERE status='open'").fetchone()[0]
            else:
                result["open_alerts"] = self._db.execute("SELECT COUNT(*) FROM alerts WHERE status='open' AND customer_id=?", (principal["customer_id"],)).fetchone()[0]
            return result

    def list_admin_actions(self, principal, limit=50):
        _integer(limit, 1, 200)
        with self._transaction():
            self._principal(principal, {"admin"})
            rows = self._db.execute("SELECT * FROM admin_actions ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            result = [dict(row) for row in rows]
            for row in result:
                row["details"] = json.loads(row["details"])
            self._action(principal, "admin_log_viewed", details={"count": len(rows)})
            return result

    def purge_expired(self):
        """Run at service startup, periodically, and after restoring a backup.

        Deletion is logical expiry plus SQLite secure_delete/checkpoint; external
        snapshots/backups and storage-device forensic erasure are out of scope.
        Minimal executing receipts are retained until resolved so expiry never
        frees a live concurrency slot; their ciphertext is erased at expiry.
        """
        with self._transaction():
            now = self.clock()
            transcript_deleted = self._purge_transcripts(now)
            rows = self._db.execute("SELECT * FROM events WHERE expires_at<=? AND status!='executing'", (now,)).fetchall()
            erased = self._db.execute("UPDATE events SET ciphertext=X'' WHERE expires_at<=? AND status='executing' AND length(ciphertext)>0", (now,)).rowcount
            for row in rows:
                until = max(row["expires_at"], row["recorded_at"] + REPLAY_DAYS * 86400)
                if until > now:
                    self._db.execute("INSERT OR REPLACE INTO tombstones(customer_id,event_id,digest,status,recorded_at,expires_at) VALUES(?,?,?,?,?,?)",
                                     (row["customer_id"], row["event_id"], row["digest"], row["status"], row["recorded_at"], until))
                self._db.execute("DELETE FROM events WHERE sequence=?", (row["sequence"],))
            self._db.execute("DELETE FROM transcript_admissions WHERE NOT EXISTS(SELECT 1 FROM events e WHERE e.customer_id=transcript_admissions.customer_id AND e.event_id=transcript_admissions.event_id)")
            self._db.execute("DELETE FROM tombstones WHERE expires_at<=?", (now,))
            self._db.execute("DELETE FROM alerts WHERE last_seen<=?", (now - 90 * 86400,))
            self._db.execute("DELETE FROM admin_actions WHERE at<=?", (now - 90 * 86400,))
            count = len(rows)
        with self._guard:
            try:
                self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error:
                raise AuditError("audit_unavailable", 503) from None
        return {"events_deleted": count, "active_payloads_deleted": erased, "transcript_entries_deleted": transcript_deleted, "at": now}

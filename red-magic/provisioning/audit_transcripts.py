"""Encrypted visible-protocol ledger and bounded review jobs for AuditStore.

The trusted adapter declares what it observed. A continuous committed chain is
proof of that chain's integrity, not proof of an arbitrary application's hidden
state, and never a claim that a customer resells or forwards access.
"""
from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import hmac
import json
import math
import re
import secrets
from urllib.parse import urlsplit

from provisioning import audit_content_review as review

PROTOCOL = "red-magic-visible-transcript-v1"
DB_SCHEMA = 2
MAX_PAYLOAD_BYTES = 64 * 1024
MAX_BATCH_BYTES = 256 * 1024
MAX_RECORDS = 32
MAX_ENTRIES = 500000
MAX_RUN_ENTRIES = 100000
MAX_GROUP_BYTES = 8 * 1024 * 1024
MAX_ATTACHMENT_BYTES = 96 * 1024
ZERO_HEAD = "0" * 64
HEX = re.compile(r"[a-f0-9]{64}\Z")
KINDS = frozenset({
    "message.user", "message.delivery", "text.delta", "tool.requested", "tool.input",
    "tool.input.delta", "tool.output", "tool.result", "tool.progress", "tool.task",
    "approval.requested", "approval.resolved", "approval.reply", "run.status", "run.error",
    "native.notice", "native.compact", "native.progress", "native.tasks",
    "transcript.end", "transcript.gap", "transcript.part",
})
RECORD_FIELDS = frozenset({"entry_id", "parent_event_id", "session_id", "run_id", "sequence",
                           "previous_id", "kind", "payload_json", "payload_sha256"})
TABLES = frozenset({"transcript_sessions", "transcript_runs", "transcript_entries",
                    "transcript_tombstones", "transcript_review_policies", "transcript_review_jobs", "transcript_groups", "transcript_admissions"})
DDL = (
    """CREATE TABLE transcript_sessions (
        id INTEGER PRIMARY KEY AUTOINCREMENT, customer_id TEXT NOT NULL REFERENCES customers(customer_id),
        session_id TEXT NOT NULL, binding_id TEXT NOT NULL, created_at REAL NOT NULL,
        last_recorded_at REAL NOT NULL, UNIQUE(customer_id,session_id))""",
    """CREATE TABLE transcript_runs (
        customer_id TEXT NOT NULL REFERENCES customers(customer_id), run_id TEXT NOT NULL,
        parent_event_id TEXT NOT NULL, session_id TEXT NOT NULL, binding_id TEXT NOT NULL,
        source_run_id TEXT, last_sequence INTEGER NOT NULL DEFAULT 0, last_entry_id TEXT,
        chain_sha256 TEXT NOT NULL, entry_count INTEGER NOT NULL DEFAULT 0,
        payload_bytes INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'open',
        gap_detected INTEGER NOT NULL DEFAULT 0, ended INTEGER NOT NULL DEFAULT 0,
        integrity_tag TEXT NOT NULL DEFAULT '',
        created_at REAL NOT NULL, updated_at REAL NOT NULL, expires_at REAL NOT NULL,
        PRIMARY KEY(customer_id,run_id), UNIQUE(customer_id,parent_event_id))""",
    "CREATE INDEX transcript_run_session ON transcript_runs(customer_id,session_id,expires_at)",
    """CREATE TABLE transcript_entries (
        id INTEGER PRIMARY KEY AUTOINCREMENT, customer_id TEXT NOT NULL REFERENCES customers(customer_id),
        entry_id TEXT NOT NULL, parent_event_id TEXT NOT NULL, session_id TEXT NOT NULL,
        run_id TEXT NOT NULL, sequence INTEGER NOT NULL, previous_id TEXT, kind TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL, digest TEXT NOT NULL, ciphertext BLOB NOT NULL,
        recorded_at REAL NOT NULL, expires_at REAL NOT NULL, review_revision INTEGER NOT NULL,
        review_outcome TEXT NOT NULL, review_ciphertext BLOB NOT NULL,
        UNIQUE(customer_id,entry_id), UNIQUE(customer_id,run_id,sequence))""",
    "CREATE INDEX transcript_entry_session ON transcript_entries(customer_id,session_id,id)",
    "CREATE INDEX transcript_entry_expiry ON transcript_entries(expires_at)",
    """CREATE TABLE transcript_tombstones (
        customer_id TEXT NOT NULL, entry_id TEXT NOT NULL, run_id TEXT NOT NULL,
        sequence INTEGER NOT NULL, digest TEXT NOT NULL, expires_at REAL NOT NULL,
        PRIMARY KEY(customer_id,entry_id))""",
    """CREATE TABLE transcript_review_policies (
        revision INTEGER PRIMARY KEY AUTOINCREMENT, policy_sha256 TEXT NOT NULL,
        ciphertext BLOB NOT NULL, created_at REAL NOT NULL, actor_id TEXT NOT NULL)""",
    """CREATE TABLE transcript_review_jobs (
        id INTEGER PRIMARY KEY AUTOINCREMENT, job_id TEXT UNIQUE NOT NULL,
        customer_id TEXT NOT NULL, run_id TEXT NOT NULL, expected_head_id TEXT NOT NULL,
        policy_generation TEXT NOT NULL, status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
        next_attempt_at REAL NOT NULL DEFAULT 0, lease_until REAL NOT NULL DEFAULT 0,
        error_code TEXT, result_ciphertext BLOB, created_at REAL NOT NULL,
        updated_at REAL NOT NULL, expires_at REAL NOT NULL,
        UNIQUE(customer_id,run_id,expected_head_id,policy_generation))""",
    "CREATE INDEX transcript_review_due ON transcript_review_jobs(policy_generation,status,next_attempt_at)",
    """CREATE TABLE transcript_groups (
        customer_id TEXT NOT NULL, run_id TEXT NOT NULL, group_id TEXT NOT NULL,
        source_kind TEXT NOT NULL, first_sequence INTEGER NOT NULL, last_sequence INTEGER NOT NULL,
        parts INTEGER NOT NULL, received INTEGER NOT NULL, payload_sha256 TEXT NOT NULL,
        payload_bytes INTEGER NOT NULL, complete INTEGER NOT NULL DEFAULT 0,
        expires_at REAL NOT NULL, PRIMARY KEY(customer_id,run_id,group_id))""",
    """CREATE TABLE transcript_admissions (
        customer_id TEXT NOT NULL, event_id TEXT NOT NULL, root_event_id TEXT NOT NULL,
        session_id TEXT NOT NULL, binding_id TEXT NOT NULL, source_run_id TEXT NOT NULL,
        event_digest TEXT NOT NULL, integrity_tag TEXT NOT NULL,
        PRIMARY KEY(customer_id,event_id))""",
)


def audit():
    from provisioning import message_audit
    return message_audit


def fail(reason="invalid_request", status=400):
    raise audit().AuditError(reason, status)


def digest(value):
    if not isinstance(value, str) or not HEX.fullmatch(value):
        fail()
    return value


def json_object_strict(text):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError()
            result[key] = value
        return result
    try:
        value = json.loads(text, object_pairs_hook=pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        if not isinstance(value, dict):
            raise ValueError()
        stack, count = [(value, 0)], 0
        while stack:
            item, depth = stack.pop()
            count += 1
            if depth > 32 or count > 10000:
                raise ValueError()
            if isinstance(item, dict):
                stack.extend((child, depth + 1) for child in item.values())
            elif isinstance(item, list):
                stack.extend((child, depth + 1) for child in item)
            elif isinstance(item, str):
                item.encode("utf-8", errors="strict")
            elif isinstance(item, float) and not math.isfinite(item):
                raise ValueError()
        return value
    except (ValueError, TypeError, UnicodeError, RecursionError):
        fail()


def entry_identity(binding, value):
    joined = "\n".join((binding, value["run_id"], str(value["sequence"]),
                        value["previous_id"] or "", value["kind"], value["payload_sha256"]))
    return hashlib.sha256(joined.encode()).hexdigest()


def attachment_text(value):
    if "attachment" not in value:
        return ""
    item = value["attachment"]
    if value.get("type") != "message.user" or not isinstance(item, dict) or set(item) != {"name", "mime", "bytes", "sha256", "data_base64"}:
        fail()
    if (not isinstance(item["name"], str) or not 1 <= len(item["name"]) <= 255
            or any(ord(char) < 32 or ord(char) == 127 or char in "/\\" for char in item["name"])
            or not isinstance(item["mime"], str) or item["mime"] not in {"text/plain", "text/markdown", "application/json", "image/png", "image/jpeg", "image/gif", "image/webp"}
            or not isinstance(item["data_base64"], str)):
        fail()
    audit()._integer(item["bytes"], 1, MAX_ATTACHMENT_BYTES)
    digest(item["sha256"])
    if len(item["data_base64"]) > (MAX_ATTACHMENT_BYTES + 2) // 3 * 4:
        fail("transcript_capacity", 413)
    try:
        data = base64.b64decode(item["data_base64"], validate=True)
        if (len(data) != item["bytes"] or base64.b64encode(data).decode("ascii") != item["data_base64"]
                or hashlib.sha256(data).hexdigest() != item["sha256"]):
            raise ValueError()
        kind = item["mime"]
        if kind in {"text/plain", "text/markdown", "application/json"}:
            return data.decode("utf-8", errors="strict")
        valid = ((kind == "image/png" and data.startswith(b"\x89PNG\r\n\x1a\n"))
                 or (kind == "image/jpeg" and data.startswith(b"\xff\xd8\xff"))
                 or (kind == "image/gif" and data[:6] in {b"GIF87a", b"GIF89a"})
                 or (kind == "image/webp" and len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"))
        if not valid:
            raise ValueError()
        return ""
    except (ValueError, UnicodeError, binascii.Error):
        fail("transcript_conflict", 409)


def preview_payload(value):
    if isinstance(value, str):
        return audit()._redact(value)
    if isinstance(value, list):
        return [preview_payload(item) for item in value]
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if key == "data_base64":
                result["attachment_content_omitted"] = True
            elif key == "text" and value.get("type") == "transcript.part":
                result[key] = "[分片正文仅在明确查看原文后提供]"
            elif re.sub(r"[^a-z]", "", key.lower()) in {"password", "apikey", "accesstoken", "clientsecret", "authorization"}:
                result[key] = "[REDACTED]"
            else:
                result[key] = preview_payload(item)
        return result
    return value


def normalized_batch(payload):
    if (not isinstance(payload, dict) or set(payload) != {"schema", "binding_id", "records"}
            or type(payload["schema"]) is not int or payload["schema"] != 1
            or not isinstance(payload["records"], list) or not 1 <= len(payload["records"]) <= MAX_RECORDS):
        fail()
    binding = audit()._identifier(payload["binding_id"])
    if len(audit()._canonical(payload)) > MAX_BATCH_BYTES:
        fail("transcript_capacity", 413)
    records = []
    for original in payload["records"]:
        if not isinstance(original, dict) or set(original) != RECORD_FIELDS:
            fail()
        value = dict(original)
        for key in ("entry_id", "parent_event_id", "run_id", "payload_sha256"):
            digest(value[key])
        audit()._identifier(value["session_id"])
        audit()._integer(value["sequence"], 1, MAX_RUN_ENTRIES)
        if value["previous_id"] is not None:
            digest(value["previous_id"])
        if value["run_id"] != value["parent_event_id"] or not isinstance(value["kind"], str) or value["kind"] not in KINDS:
            fail()
        text = value["payload_json"]
        try:
            raw = text.encode("utf-8", errors="strict") if isinstance(text, str) else b""
        except UnicodeError:
            fail()
        if not 0 < len(raw) <= MAX_PAYLOAD_BYTES:
            fail("transcript_capacity", 413)
        if hashlib.sha256(raw).hexdigest() != value["payload_sha256"]:
            fail("transcript_conflict", 409)
        if entry_identity(binding, value) != value["entry_id"]:
            fail("transcript_conflict", 409)
        parsed = json_object_strict(text)
        if parsed.get("type") != value["kind"]:
            fail()
        if "source_run_id" in parsed:
            audit()._identifier(parsed["source_run_id"])
        if "admission_event_id" in parsed:
            digest(parsed["admission_event_id"])
        records.append((value, parsed, raw))
    return binding, records


class TranscriptMixin:
    @contextlib.contextmanager
    def _transcript_atomic_batch(self, principal):
        # Revalidate before establishing the savepoint, so an invalid/forged
        # principal is never used to attribute a rejection to a customer.
        self._principal(principal, {"ingest"})
        self._db.execute("SAVEPOINT transcript_batch")
        try:
            yield
        except audit().AuditError as error:
            self._db.execute("ROLLBACK TO transcript_batch")
            if error._persist:
                rule = "binding_mismatch" if error.reason in {"binding_mismatch", "transcript_binding"} else "event_id_conflict"
                self._alert(principal["customer_id"], rule, "high", {"action": "transcript_batch_rejected"})
            raise
        finally:
            self._db.execute("RELEASE transcript_batch")

    def _upgrade_transcripts(self, version):
        actual = {row[0] for row in self._db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if version == DB_SCHEMA:
            if not TABLES.issubset(actual):
                fail("state_invalid", 503)
            return
        if version != 1 or actual & TABLES:
            fail("state_invalid", 503)
        self._db.execute("BEGIN IMMEDIATE")
        try:
            for statement in DDL:
                self._db.execute(statement)
            self._db.execute("UPDATE customers SET consent_hash=NULL,consent_at=NULL")
            self._db.execute("UPDATE metadata SET value=? WHERE name='schema'", (str(DB_SCHEMA),))
            self._db.commit()
        except BaseException:
            self._db.rollback()
            raise

    def _transcript_encrypt(self, content, aad):
        nonce = secrets.token_bytes(12)
        return nonce + self._cipher.encrypt(nonce, content, audit()._canonical(aad))

    def _transcript_decrypt(self, content, aad):
        try:
            blob = bytes(content)
            return self._cipher.decrypt(blob[:12], blob[12:], audit()._canonical(aad))
        except Exception:
            fail("content_integrity_failed", 503)

    @staticmethod
    def _entry_aad(row, cid=None):
        return [PROTOCOL, cid if cid is not None else row["customer_id"], row["entry_id"],
                row["parent_event_id"], row["session_id"], row["run_id"], row["sequence"],
                row["previous_id"], row["kind"], row["payload_sha256"]]

    def _run_tag(self, row):
        value = {key: row[key] for key in row.keys() if key != "integrity_tag"}
        return hmac.new(self._event_key, b"transcript-run-v1\n" + audit()._canonical(value), hashlib.sha256).hexdigest()

    def _seal_run(self, cid, run_id):
        row = self._db.execute("SELECT * FROM transcript_runs WHERE customer_id=? AND run_id=?", (cid, run_id)).fetchone()
        self._db.execute("UPDATE transcript_runs SET integrity_tag=? WHERE customer_id=? AND run_id=?", (self._run_tag(row), cid, run_id))

    def _check_run(self, row):
        if not isinstance(row["integrity_tag"], str) or not hmac.compare_digest(row["integrity_tag"], self._run_tag(row)):
            fail("content_integrity_failed", 503)

    def _review_settings(self):
        row = self._db.execute("SELECT * FROM transcript_review_policies ORDER BY revision DESC LIMIT 1").fetchone()
        if row is None:
            return 0, review.validate_policy(review.DEFAULT_POLICY)
        settings = json_object_strict(self._transcript_decrypt(row["ciphertext"], ["review-policy-v1", row["revision"]]).decode())
        try:
            settings = review.validate_policy(settings)
        except ValueError:
            fail("content_integrity_failed", 503)
        if review.policy_digest(settings) != row["policy_sha256"]:
            fail("content_integrity_failed", 503)
        return row["revision"], settings

    def _semantic_settings(self):
        row = self._db.execute("SELECT value FROM metadata WHERE name='semantic_review_policy'").fetchone()
        if row is None:
            return {"schema": 1, "enabled": False, "origin": None, "generation": None}
        return json_object_strict(self._transcript_decrypt(row[0], ["semantic-review-policy-v1"]).decode())

    def review_policy(self, principal):
        with self._transaction():
            self._principal(principal, {"admin"})
            revision, settings = self._review_settings()
            return {"schema": 1, "engine": review.ENGINE, "revision": revision,
                    "policy_sha256": review.policy_digest(settings), "settings": settings,
                    "semantic": self._semantic_settings()}

    def configure_review_policy(self, principal, policy):
        try:
            settings = review.validate_policy(policy)
        except (ValueError, TypeError, UnicodeError):
            fail()
        with self._transaction():
            self._principal(principal, {"admin"})
            old_revision, old = self._review_settings()
            if settings != old:
                revision = self._db.execute("SELECT COALESCE(MAX(revision),0)+1 FROM transcript_review_policies").fetchone()[0]
                self._db.execute("INSERT INTO transcript_review_policies VALUES(?,?,?,?,?)", (
                    revision, review.policy_digest(settings),
                    self._transcript_encrypt(audit()._canonical(settings), ["review-policy-v1", revision]),
                    self.clock(), principal["token_id"]))
                self._action(principal, "content_review_policy_changed", details={"revision": revision,
                             "policy_sha256": review.policy_digest(settings), "rules": len(settings["rules"])})
            else:
                revision = old_revision
            return {"schema": 1, "engine": review.ENGINE, "revision": revision,
                    "policy_sha256": review.policy_digest(settings), "settings": settings,
                    "semantic": self._semantic_settings()}

    def _inspect_content(self, text, role):
        revision, policy = self._review_settings()
        return review.inspect_text(text, role, policy, revision=revision)

    def _review_alert(self, cid, result, *, run_id=None, entry_id=None, event_id=None, already_executed=False):
        if result["outcome"] == "clear":
            return
        rule = "content_policy_block" if result["outcome"] == "block" else "content_policy_alert"
        self._alert(cid, rule, "high" if result["outcome"] == "block" else "review", {
            "engine": result["engine"], "policy_revision": result["policy_revision"],
            "policy_sha256": result["policy_sha256"], "rule_ids": [item["rule_id"] for item in result["findings"]],
            "run_id": run_id, "entry_id": entry_id, "event_id": event_id,
            "already_executed": already_executed, "conclusion": "human_review_required",
            "false_positive_boundary": "格式或字面规则命中不等于秘密有效、恶意意图或已证实转售。"}, correlate=False)

    def transcript_capabilities(self, principal, body):
        if (not isinstance(body, dict) or set(body) != {"schema", "binding_id", "protocol"}
                or type(body["schema"]) is not int or body["schema"] != 1 or body["protocol"] != PROTOCOL):
            fail()
        with self._transaction():
            customer = self._principal(principal, {"ingest"})
            if body["binding_id"] != customer["binding_id"]:
                self._reject(principal, "binding_mismatch", 403, rule="binding_mismatch")
            self._require_consent(customer)
            return {"schema": 1, "protocol": PROTOCOL, "customer_id": customer["customer_id"],
                    "binding_id": customer["binding_id"], "consent_status": "accepted",
                    "max_records": MAX_RECORDS, "max_payload_bytes": MAX_PAYLOAD_BYTES,
                    "max_batch_bytes": MAX_BATCH_BYTES, "hidden_reasoning_collected": False}

    def _transcript_parent(self, principal, event_id, session_id):
        row = self._own_event(principal, event_id)
        if row["session_id"] != session_id or row["started_at"] is None:
            self._reject(principal, "transcript_binding", 403, rule="binding_mismatch",
                         evidence={"action": "transcript_parent_rejected"})
        if self._event_payload(row).get("_capture_protocol") != PROTOCOL:
            fail("capture_required", 428)
        return row

    def _continuation_target(self, principal, root_event_id, source_run_id, session_id):
        digest(root_event_id)
        audit()._identifier(source_run_id)
        parent = self._transcript_parent(principal, root_event_id, session_id)
        run = self._db.execute("SELECT * FROM transcript_runs WHERE customer_id=? AND run_id=?", (principal["customer_id"], root_event_id)).fetchone()
        if (parent["status"] != "executing" or parent["kind"] == "approval" or run is None
                or run["ended"] or run["status"] != "open" or run["source_run_id"] != source_run_id
                or run["session_id"] != session_id or run["binding_id"] != principal["binding_id"]):
            fail("transcript_binding", 403)
        self._check_run(run)
        return run

    def _admission_tag(self, value):
        fields = ("customer_id", "event_id", "root_event_id", "session_id", "binding_id", "source_run_id", "event_digest")
        return hmac.new(self._event_key, b"transcript-admission-v1\n" + audit()._canonical({key: value[key] for key in fields}), hashlib.sha256).hexdigest()

    def _save_continuation(self, cid, event, event_digest):
        if "continuation_of" not in event:
            return
        value = {"customer_id": cid, "event_id": event["event_id"], "root_event_id": event["continuation_of"],
                 "session_id": event["session_id"], "binding_id": event["binding_id"],
                 "source_run_id": event["source_run_id"], "event_digest": event_digest}
        self._db.execute("INSERT INTO transcript_admissions VALUES(?,?,?,?,?,?,?,?)", (*value.values(), self._admission_tag(value)))

    def _check_admission(self, relation, event):
        if (not isinstance(relation["integrity_tag"], str)
                or not hmac.compare_digest(relation["integrity_tag"], self._admission_tag(relation))
                or any(relation[key] != event[key] for key in ("customer_id", "event_id", "session_id", "binding_id"))
                or relation["event_digest"] != event["digest"]):
            fail("content_integrity_failed", 503)

    def _active_task_count(self, cid):
        # Signed, content-free mappings group only proven continuations. This
        # function never decrypts prompts to compute quotas or relay signals.
        rows = self._db.execute("SELECT * FROM events WHERE customer_id=? AND status='executing' AND kind!='approval'", (cid,)).fetchall()
        roots = set()
        for row in rows:
            relation = self._db.execute("SELECT * FROM transcript_admissions WHERE customer_id=? AND event_id=?", (cid, row["event_id"])).fetchone()
            if relation is None:
                roots.add(row["event_id"])
            else:
                self._check_admission(relation, row)
                roots.add(relation["root_event_id"])
        return len(roots)

    def ingest_transcripts(self, principal, payload):
        binding, records = normalized_batch(payload)
        with self._transaction(), self._transcript_atomic_batch(principal):
            customer = self._principal(principal, {"ingest"})
            cid, now = customer["customer_id"], self.clock()
            if binding != customer["binding_id"]:
                self._reject(principal, "binding_mismatch", 403, rule="binding_mismatch")
            self._require_consent(customer)
            accepted, touched = [], set()
            for value, parsed, raw in records:
                parent = self._transcript_parent(principal, value["parent_event_id"], value["session_id"])
                if value["kind"] in {"message.user", "approval.reply"} and "admission_event_id" not in parsed:
                    fail("transcript_binding", 403)
                if "admission_event_id" in parsed:
                    self._transcript_parent(principal, parsed["admission_event_id"], value["session_id"])
                identity = hmac.new(self._event_key, audit()._canonical(value), hashlib.sha256).hexdigest()
                old = self._db.execute("SELECT * FROM transcript_entries WHERE customer_id=? AND entry_id=?", (cid, value["entry_id"])).fetchone()
                if old is not None:
                    if not hmac.compare_digest(old["digest"], identity):
                        self._reject(principal, "transcript_conflict", 409, rule="event_id_conflict")
                    if old["expires_at"] <= now:
                        fail("not_found", 410)
                    accepted.append(self._transcript_ack(old, True))
                    touched.add(value["run_id"])
                    continue
                tombstone = self._db.execute("SELECT * FROM transcript_tombstones WHERE customer_id=? AND entry_id=? AND expires_at>?", (cid, value["entry_id"], now)).fetchone()
                if tombstone is not None:
                    if not hmac.compare_digest(tombstone["digest"], identity):
                        self._reject(principal, "transcript_conflict", 409, rule="event_id_conflict")
                    fail("not_found", 410)
                run = self._db.execute("SELECT * FROM transcript_runs WHERE customer_id=? AND run_id=?", (cid, value["run_id"])).fetchone()
                if run is None:
                    if value["sequence"] != 1 or value["previous_id"] is not None:
                        fail("transcript_gap", 409)
                    self._db.execute("INSERT INTO transcript_sessions(customer_id,session_id,binding_id,created_at,last_recorded_at) VALUES(?,?,?,?,?) ON CONFLICT(customer_id,session_id) DO NOTHING", (cid, value["session_id"], binding, now, now))
                    self._db.execute("INSERT INTO transcript_runs(customer_id,run_id,parent_event_id,session_id,binding_id,source_run_id,chain_sha256,created_at,updated_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?)", (cid, value["run_id"], value["parent_event_id"], value["session_id"], binding, parsed.get("source_run_id"), ZERO_HEAD, now, now, parent["expires_at"]))
                    self._seal_run(cid, value["run_id"])
                    run = self._db.execute("SELECT * FROM transcript_runs WHERE customer_id=? AND run_id=?", (cid, value["run_id"])).fetchone()
                self._check_run(run)
                if (run["session_id"] != value["session_id"] or run["parent_event_id"] != value["parent_event_id"]
                        or run["binding_id"] != binding or (parsed.get("source_run_id") is not None
                        and run["source_run_id"] is not None and parsed["source_run_id"] != run["source_run_id"])):
                    self._reject(principal, "transcript_binding", 403, rule="binding_mismatch")
                if run["ended"] or run["expires_at"] <= now:
                    fail("transcript_closed", 409)
                if value["sequence"] != run["last_sequence"] + 1 or value["previous_id"] != run["last_entry_id"]:
                    fail("transcript_gap", 409)
                if self._db.execute("SELECT COUNT(*) FROM transcript_entries").fetchone()[0] >= MAX_ENTRIES:
                    fail("storage_capacity", 503)
                gap = bool(run["gap_detected"] or value["kind"] == "transcript.gap")
                ended, status = value["kind"] == "transcript.end", "incomplete" if gap else "open"
                if value["kind"] == "transcript.gap" and (not isinstance(parsed.get("reason"), str) or not 1 <= len(parsed["reason"]) <= 80):
                    fail()
                if ended:
                    if (type(parsed.get("complete")) is not bool or parsed.get("status") not in {"completed", "failed", "cancelled", "interrupted"}
                            or type(parsed.get("previous_sequence")) is not int
                            or parsed["previous_sequence"] != run["last_sequence"]
                            or parsed.get("previous_entry_id") != run["last_entry_id"]
                            or parsed.get("chain_sha256") != run["chain_sha256"]):
                        fail("transcript_conflict", 409)
                    if parsed["complete"] and (parsed.get("reason") is not None or parsed["status"] == "interrupted"):
                        fail()
                    status = "complete" if parsed["complete"] and not gap and run["entry_count"] > 0 else "incomplete"
                    incomplete_group = self._db.execute("SELECT 1 FROM transcript_groups WHERE customer_id=? AND run_id=? AND complete=0", (cid, value["run_id"])).fetchone()
                    if incomplete_group and parsed["complete"]:
                        fail("transcript_gap", 409)
                    if incomplete_group:
                        status, gap = "incomplete", True
                    if parsed["complete"] and parent["kind"] in audit().TASK_RISK_KINDS:
                        normal_input = self._db.execute("SELECT 1 FROM transcript_entries WHERE customer_id=? AND run_id=? AND kind='message.user' LIMIT 1", (cid, value["run_id"])).fetchone()
                        grouped_input = self._db.execute("SELECT 1 FROM transcript_groups WHERE customer_id=? AND run_id=? AND source_kind='message.user' AND complete=1 LIMIT 1", (cid, value["run_id"])).fetchone()
                        if not normal_input and not grouped_input:
                            fail("transcript_gap", 409)
                    for group in self._db.execute("SELECT * FROM transcript_groups WHERE customer_id=? AND run_id=? AND complete=1", (cid, value["run_id"])).fetchall():
                        self._assemble_group(group)
                unfinished = self._db.execute("SELECT 1 FROM transcript_groups WHERE customer_id=? AND run_id=? AND complete=0", (cid, value["run_id"])).fetchone()
                if unfinished and value["kind"] not in {"transcript.part", "transcript.gap", "transcript.end"}:
                    fail("transcript_gap", 409)
                outcome = (self._transcript_part(principal, value, parsed, run) if value["kind"] == "transcript.part" else
                           self._inspect_content("\n".join(review.visible_strings(parsed)) + "\n" + attachment_text(parsed), review.role_for_kind(value["kind"])))
                aad = self._entry_aad(value, cid)
                encrypted = self._transcript_encrypt(raw, aad)
                encrypted_review = self._transcript_encrypt(audit()._canonical(outcome), [*aad, "review"])
                self._db.execute("INSERT INTO transcript_entries(customer_id,entry_id,parent_event_id,session_id,run_id,sequence,previous_id,kind,payload_sha256,digest,ciphertext,recorded_at,expires_at,review_revision,review_outcome,review_ciphertext) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (cid, value["entry_id"], value["parent_event_id"], value["session_id"], value["run_id"], value["sequence"], value["previous_id"], value["kind"], value["payload_sha256"], identity, encrypted, now, run["expires_at"], outcome["policy_revision"], outcome["outcome"], encrypted_review))
                head = hashlib.sha256((run["chain_sha256"] + "\n" + value["entry_id"]).encode()).hexdigest()
                self._db.execute("UPDATE transcript_runs SET source_run_id=COALESCE(source_run_id,?),last_sequence=?,last_entry_id=?,chain_sha256=?,entry_count=entry_count+1,payload_bytes=payload_bytes+?,status=?,gap_detected=?,ended=?,updated_at=? WHERE customer_id=? AND run_id=?", (parsed.get("source_run_id"), value["sequence"], value["entry_id"], head, len(raw), status, int(gap), int(ended), now, cid, value["run_id"]))
                self._seal_run(cid, value["run_id"])
                self._db.execute("UPDATE transcript_sessions SET last_recorded_at=? WHERE customer_id=? AND session_id=?", (now, cid, value["session_id"]))
                self._review_alert(cid, outcome, run_id=value["run_id"], entry_id=value["entry_id"], already_executed=True)
                row = self._db.execute("SELECT * FROM transcript_entries WHERE customer_id=? AND entry_id=?", (cid, value["entry_id"])).fetchone()
                accepted.append(self._transcript_ack(row, False))
                touched.add(value["run_id"])
            runs = [self._run_view(self._db.execute("SELECT * FROM transcript_runs WHERE customer_id=? AND run_id=?", (cid, run_id)).fetchone(), verify_entries=False) for run_id in sorted(touched)]
            return {"schema": 1, "customer_id": cid, "binding_id": binding, "accepted": accepted, "runs": runs}

    def _transcript_ack(self, row, duplicate):
        aad = [*self._entry_aad(row), "review"]
        outcome = json_object_strict(self._transcript_decrypt(row["review_ciphertext"], aad).decode())
        return {"entry_id": row["entry_id"], "run_id": row["run_id"], "sequence": row["sequence"],
                "payload_sha256": row["payload_sha256"], "duplicate": duplicate,
                "review": {"status": outcome.get("status", "blocked" if outcome["outcome"] == "block" else "allowed"),
                           "outcome": outcome["outcome"], "policy_revision": outcome["policy_revision"],
                           "policy_sha256": outcome["policy_sha256"]}}

    def _run_view(self, row, *, verify_entries=True):
        self._check_run(row)
        if verify_entries:
            count, maximum = self._db.execute("SELECT COUNT(*),COALESCE(MAX(sequence),0) FROM transcript_entries WHERE customer_id=? AND run_id=?", (row["customer_id"], row["run_id"])).fetchone()
            if count != row["entry_count"] or maximum != row["last_sequence"]:
                fail("content_integrity_failed", 503)
        value = {name: row[name] for name in ("run_id", "parent_event_id", "session_id", "binding_id", "source_run_id",
                 "last_sequence", "last_entry_id", "chain_sha256", "entry_count", "payload_bytes", "status", "created_at", "updated_at", "expires_at")}
        value.update({"gap_detected": bool(row["gap_detected"]), "ended": bool(row["ended"]),
                      "capture_complete": row["status"] == "complete", "scope": "adapter_observed_visible_protocol",
                      "causal_input_output_mapping": False})
        return value

    def _transcript_scope(self, principal, customer_id=None, *, required=False):
        self._principal(principal, {"admin"})  # fix5: customers cannot read message records
        if customer_id is not None or required:
            audit()._identifier(customer_id, customer=True)
        return customer_id

    def _entry_view(self, row, include_content=False):
        aad = self._entry_aad(row)
        raw = self._transcript_decrypt(row["ciphertext"], aad)
        if hashlib.sha256(raw).hexdigest() != row["payload_sha256"]:
            fail("content_integrity_failed", 503)
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeError:
            fail("content_integrity_failed", 503)
        outcome = json_object_strict(self._transcript_decrypt(row["review_ciphertext"], [*aad, "review"]).decode())
        if outcome["outcome"] != row["review_outcome"] or outcome["policy_revision"] != row["review_revision"]:
            fail("content_integrity_failed", 503)
        value = {name: row[name] for name in ("id", "entry_id", "customer_id", "parent_event_id", "session_id",
                 "run_id", "sequence", "previous_id", "kind", "payload_sha256", "recorded_at", "expires_at")}
        value.update({"payload_json": text if include_content else json.dumps(preview_payload(json_object_strict(text)), ensure_ascii=False, separators=(",", ":")),
                      "redacted": not include_content, "review": outcome})
        return value

    def get_transcript_entry(self, principal, entry_id, *, customer_id=None, include_content=False):
        digest(entry_id)
        if type(include_content) is not bool:
            fail()
        with self._transaction():
            cid = self._transcript_scope(principal, customer_id, required=True)
            row = self._db.execute("SELECT * FROM transcript_entries WHERE customer_id=? AND entry_id=? AND expires_at>?", (cid, entry_id, self.clock())).fetchone()
            if row is None:
                fail("not_found", 404)
            value = self._entry_view(row, include_content)
            if include_content and row["kind"] == "transcript.part":
                parsed = json_object_strict(value["payload_json"])
                group = self._db.execute("SELECT * FROM transcript_groups WHERE customer_id=? AND run_id=? AND group_id=?", (cid, row["run_id"], parsed["group_id"])).fetchone()
                value["assembled"] = self._assemble_group(group) if group is not None and group["complete"] else None
                value["assembly_status"] = "complete" if value["assembled"] else "incomplete"
            self._action(principal, "transcript_original_viewed" if include_content else "transcript_preview_viewed", cid,
                         {"entry_id": entry_id, "run_id": row["run_id"]})
            return value

    def _session_counts(self, cid, session_id):
        now = self.clock()
        for run in self._db.execute("SELECT * FROM transcript_runs WHERE customer_id=? AND session_id=? AND expires_at>?", (cid, session_id, now)).fetchall():
            self._run_view(run)
        runs = self._db.execute("SELECT COUNT(*),COALESCE(SUM(status='complete'),0),COALESCE(SUM(status='incomplete'),0),COALESCE(SUM(status='open'),0) FROM transcript_runs WHERE customer_id=? AND session_id=? AND expires_at>?", (cid, session_id, now)).fetchone()
        entries = self._db.execute("SELECT COUNT(*),COALESCE(SUM(review_outcome='alert'),0),COALESCE(SUM(review_outcome='block'),0) FROM transcript_entries WHERE customer_id=? AND session_id=? AND expires_at>?", (cid, session_id, now)).fetchone()
        return dict(zip(("run_count", "complete_runs", "incomplete_runs", "open_runs", "entry_count", "review_alerts", "review_blocks"), [*runs, *entries]))

    def list_transcript_sessions(self, principal, *, customer_id=None, cursor=None, limit=50):
        audit()._integer(limit, 1, 100)
        if cursor is not None:
            audit()._integer(cursor, 1, 2**63 - 1)
        with self._transaction():
            cid = self._transcript_scope(principal, customer_id)
            sql = "SELECT s.* FROM transcript_sessions s WHERE EXISTS(SELECT 1 FROM transcript_runs r WHERE r.customer_id=s.customer_id AND r.session_id=s.session_id AND r.expires_at>?)"
            params = [self.clock()]
            if cid is not None:
                sql += " AND s.customer_id=?"
                params.append(cid)
            if cursor is not None:
                sql += " AND s.id<?"
                params.append(cursor)
            rows = self._db.execute(sql + " ORDER BY s.id DESC LIMIT ?", (*params, limit + 1)).fetchall()
            items = [dict(row, **self._session_counts(row["customer_id"], row["session_id"])) for row in rows[:limit]]
            self._action(principal, "transcript_sessions_listed", cid, {"count": len(items)})
            return {"items": items, "next_cursor": rows[limit - 1]["id"] if len(rows) > limit else None}

    def _transcript_risk_context(self, cid, session_id, start, end):
        # These are authenticated server observations. IP, user-agent, client
        # claimed device identity, and message content never create relay proof.
        left, right = start - 300, end + 300
        rules = sorted(audit().AUTHORIZATION_RISK_RULES | audit().LIMIT_RISK_RULES | set(audit().RISK_EXPLANATIONS))
        rows = self._db.execute("SELECT * FROM alerts WHERE customer_id=? AND last_seen>=? AND created_at<=? AND rule IN (" + ",".join("?" for _ in rules) + ") ORDER BY id DESC LIMIT 50", (cid, left, right, *rules)).fetchall()
        alerts = []
        for row in rows:
            value = self._alert_view(row)
            value["association"] = "same_customer_time_window_not_causal"
            alerts.append(value)
        kinds = audit().TASK_RISK_KINDS
        activity = self._db.execute("SELECT COUNT(*),COUNT(DISTINCT session_id),COALESCE(SUM(status='executing'),0) FROM events WHERE customer_id=? AND status IN ('executing','completed','failed','unknown') AND started_at>=? AND started_at<=? AND kind IN (" + ",".join("?" for _ in kinds) + ")", (cid, left, right, *kinds)).fetchone()
        return {"customer_id": cid, "session_id": session_id, "window_start": left, "window_end": right,
                "granted_tasks": activity[0], "granted_sessions": activity[1], "currently_executing_in_window": activity[2],
                "related_alert_ids": [row["id"] for row in rows], "related_alerts": alerts,
                "association": "same_customer_time_window_not_causal", "proves_forwarding_or_resale": False,
                "uses_ip_or_user_agent": False,
                "explanation": "同客户、同时间窗的获准任务与服务器拒绝/告警仅用于人工关联核查；正常多项目、自动任务、旧凭据和配置错误可能产生相同信号。"}

    def list_transcript_entries(self, principal, session_id, *, customer_id=None, cursor=None, limit=100):
        audit()._identifier(session_id)
        audit()._integer(limit, 1, 200)
        if cursor is not None:
            audit()._integer(cursor, 0, 2**63 - 1)
        with self._transaction():
            cid = self._transcript_scope(principal, customer_id, required=True)
            rows = self._db.execute("SELECT * FROM transcript_entries WHERE customer_id=? AND session_id=? AND expires_at>? AND id>? ORDER BY id LIMIT ?", (cid, session_id, self.clock(), cursor or 0, limit + 1)).fetchall()
            runs = self._db.execute("SELECT * FROM transcript_runs WHERE customer_id=? AND session_id=? AND expires_at>? ORDER BY created_at,run_id", (cid, session_id, self.clock())).fetchall()
            items = [self._entry_view(row) for row in rows[:limit]]
            context = (self._transcript_risk_context(cid, session_id, min(row["created_at"] for row in runs), max(row["updated_at"] for row in runs)) if runs and principal["role"] == "admin" else None)
            self._action(principal, "transcript_previews_listed", cid, {"session_id": session_id, "count": len(items)})
            return {"items": items, "next_cursor": rows[limit - 1]["id"] if len(rows) > limit else None,
                    "runs": [self._run_view(row) for row in runs], "risk_context": context,
                    "related_alerts": context["related_alerts"] if context else [],
                    "semantic_reviews": self._semantic_review_views(cid, session_id)}

    def transcript_status(self, principal, *, customer_id=None):
        with self._transaction():
            cid = self._transcript_scope(principal, customer_id)
            condition, params = "expires_at>?", [self.clock()]
            if cid is not None:
                condition += " AND customer_id=?"
                params.append(cid)
            for run in self._db.execute("SELECT * FROM transcript_runs WHERE " + condition, params).fetchall():
                self._run_view(run)
            runs = self._db.execute("SELECT COUNT(*),COALESCE(SUM(status='complete'),0),COALESCE(SUM(status='incomplete'),0),COALESCE(SUM(status='open'),0),COALESCE(SUM(payload_bytes),0) FROM transcript_runs WHERE " + condition, params).fetchone()
            entries = self._db.execute("SELECT COUNT(*),COALESCE(SUM(review_outcome='alert'),0),COALESCE(SUM(review_outcome='block'),0) FROM transcript_entries WHERE " + condition, params).fetchone()
            sessions = self._db.execute("SELECT COUNT(*) FROM (SELECT customer_id,session_id FROM transcript_runs WHERE " + condition + " GROUP BY customer_id,session_id)", params).fetchone()[0]
            return {"schema": 1, "protocol": PROTOCOL, "scope": "customer" if cid else "all", "sessions": sessions,
                    **dict(zip(("runs", "complete_runs", "incomplete_runs", "open_runs", "payload_bytes", "entries", "review_alerts", "review_blocks"), [*runs, *entries])),
                    "hidden_reasoning_collected": False, "automatic_external_review": self._semantic_settings()["enabled"]}

    def _purge_transcripts(self, now):
        rows = self._db.execute("SELECT customer_id,entry_id,run_id,sequence,digest,recorded_at,expires_at FROM transcript_entries WHERE expires_at<=?", (now,)).fetchall()
        for row in rows:
            until = max(row["expires_at"], row["recorded_at"] + 90 * 86400)
            if until > now:
                self._db.execute("INSERT OR REPLACE INTO transcript_tombstones VALUES(?,?,?,?,?,?)", (row["customer_id"], row["entry_id"], row["run_id"], row["sequence"], row["digest"], until))
        self._db.execute("DELETE FROM transcript_entries WHERE expires_at<=?", (now,))
        self._db.execute("DELETE FROM transcript_runs WHERE expires_at<=?", (now,))
        self._db.execute("DELETE FROM transcript_review_jobs WHERE expires_at<=?", (now,))
        self._db.execute("DELETE FROM transcript_groups WHERE expires_at<=?", (now,))
        self._db.execute("DELETE FROM transcript_admissions WHERE NOT EXISTS(SELECT 1 FROM events e WHERE e.customer_id=transcript_admissions.customer_id AND e.event_id=transcript_admissions.event_id)")
        self._db.execute("DELETE FROM transcript_tombstones WHERE expires_at<=?", (now,))
        self._db.execute("DELETE FROM transcript_sessions WHERE NOT EXISTS(SELECT 1 FROM transcript_runs r WHERE r.customer_id=transcript_sessions.customer_id AND r.session_id=transcript_sessions.session_id)")
        return len(rows)

    def _transcript_part(self, principal, value, parsed, run):
        """Verify one contiguous group; no assembled plaintext is persisted."""
        required = {"type", "source_run_id", "source_kind", "group_id", "part", "parts", "payload_sha256", "payload_bytes", "text"}
        if set(parsed) != required or parsed["source_kind"] not in KINDS - {"transcript.part", "transcript.end", "transcript.gap"}:
            fail()
        digest(parsed["group_id"])
        digest(parsed["payload_sha256"])
        audit()._integer(parsed["part"], 1, 1024)
        audit()._integer(parsed["parts"], 1, 1024)
        audit()._integer(parsed["payload_bytes"], 1, MAX_GROUP_BYTES)
        if parsed["part"] > parsed["parts"] or not isinstance(parsed["text"], str):
            fail()
        cid = principal["customer_id"]
        group = self._db.execute("SELECT * FROM transcript_groups WHERE customer_id=? AND run_id=? AND group_id=?", (cid, value["run_id"], parsed["group_id"])).fetchone()
        if group is None:
            expected = hashlib.sha256((value["run_id"] + "\n" + str(value["sequence"]) + "\n" + parsed["payload_sha256"]).encode()).hexdigest()
            if parsed["part"] != 1 or parsed["group_id"] != expected:
                fail("transcript_gap", 409)
            if self._db.execute("SELECT 1 FROM transcript_groups WHERE customer_id=? AND run_id=? AND complete=0", (cid, value["run_id"])).fetchone():
                fail("transcript_gap", 409)
            self._db.execute("INSERT INTO transcript_groups VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (cid, value["run_id"], parsed["group_id"], parsed["source_kind"], value["sequence"], value["sequence"], parsed["parts"], 0, parsed["payload_sha256"], parsed["payload_bytes"], 0, run["expires_at"]))
            group = self._db.execute("SELECT * FROM transcript_groups WHERE customer_id=? AND run_id=? AND group_id=?", (cid, value["run_id"], parsed["group_id"])).fetchone()
        if (group["complete"] or parsed["part"] != group["received"] + 1
                or value["sequence"] != group["first_sequence"] + parsed["part"] - 1
                or any(parsed[key] != group[key] for key in ("source_kind", "parts", "payload_sha256", "payload_bytes"))):
            fail("transcript_gap", 409)
        outcome = self._inspect_content("", review.role_for_kind(parsed["source_kind"]))
        outcome["status"] = "pending"
        if parsed["part"] == parsed["parts"]:
            chunks = []
            rows = self._db.execute("SELECT * FROM transcript_entries WHERE customer_id=? AND run_id=? AND sequence>=? AND sequence<? ORDER BY sequence", (cid, value["run_id"], group["first_sequence"], value["sequence"])).fetchall()
            if len(rows) != parsed["parts"] - 1:
                fail("transcript_gap", 409)
            for row in rows:
                previous = json_object_strict(self._entry_view(row, True)["payload_json"])
                if previous.get("group_id") != parsed["group_id"]:
                    fail("transcript_conflict", 409)
                chunks.append(previous["text"])
            chunks.append(parsed["text"])
            text = "".join(chunks)
            raw = text.encode("utf-8", errors="strict")
            if len(raw) != parsed["payload_bytes"] or hashlib.sha256(raw).hexdigest() != parsed["payload_sha256"]:
                fail("transcript_conflict", 409)
            original = json_object_strict(text)
            if original.get("type") != parsed["source_kind"] or original.get("source_run_id") != parsed["source_run_id"]:
                fail("transcript_conflict", 409)
            if "admission_event_id" in original:
                digest(original["admission_event_id"])
                self._transcript_parent(principal, original["admission_event_id"], value["session_id"])
            elif original["type"] in {"message.user", "approval.reply"}:
                fail("transcript_binding", 403)
            outcome = self._inspect_content("\n".join(review.visible_strings(original)) + "\n" + attachment_text(original), review.role_for_kind(parsed["source_kind"]))
            outcome["status"] = "blocked" if outcome["outcome"] == "block" else "allowed"
        self._db.execute("UPDATE transcript_groups SET received=?,last_sequence=?,complete=? WHERE customer_id=? AND run_id=? AND group_id=?", (parsed["part"], value["sequence"], int(parsed["part"] == parsed["parts"]), cid, value["run_id"], parsed["group_id"]))
        return outcome

    def _assemble_group(self, group, *, allow_expired=False):
        if group is None or not group["complete"] or (group["expires_at"] <= self.clock() and not allow_expired):
            fail("transcript_gap", 409)
        rows = self._db.execute("SELECT * FROM transcript_entries WHERE customer_id=? AND run_id=? AND sequence>=? AND sequence<=? ORDER BY sequence", (group["customer_id"], group["run_id"], group["first_sequence"], group["last_sequence"])).fetchall()
        if not 1 <= group["parts"] <= 1024 or len(rows) != group["parts"] or group["received"] != group["parts"]:
            fail("content_integrity_failed", 503)
        chunks, size, source = [], 0, None
        for part, row in enumerate(rows, 1):
            value = json_object_strict(self._entry_view(row, True)["payload_json"])
            if (row["kind"] != "transcript.part" or value.get("part") != part
                    or row["sequence"] != group["first_sequence"] + part - 1
                    or any(value.get(key) != group[key] for key in ("group_id", "source_kind", "parts", "payload_sha256", "payload_bytes"))
                    or not isinstance(value.get("text"), str)):
                fail("content_integrity_failed", 503)
            if source is None:
                source = value.get("source_run_id")
            elif source != value.get("source_run_id"):
                fail("content_integrity_failed", 503)
            size += len(value["text"].encode("utf-8", errors="strict"))
            if size > MAX_GROUP_BYTES:
                fail("content_integrity_failed", 503)
            chunks.append(value["text"])
        text = "".join(chunks)
        if size != group["payload_bytes"] or hashlib.sha256(text.encode()).hexdigest() != group["payload_sha256"]:
            fail("content_integrity_failed", 503)
        original = json_object_strict(text)
        if original.get("type") != group["source_kind"] or original.get("source_run_id") != source:
            fail("content_integrity_failed", 503)
        attachment_text(original)
        return {"source_kind": group["source_kind"], "group_id": group["group_id"],
                "payload_sha256": group["payload_sha256"], "payload_bytes": size, "payload_json": text}

    def _semantic_review_views(self, cid, session_id):
        rows = self._db.execute("SELECT j.* FROM transcript_review_jobs j JOIN transcript_runs r ON r.customer_id=j.customer_id AND r.run_id=j.run_id WHERE r.customer_id=? AND r.session_id=? AND j.expires_at>? ORDER BY j.id DESC LIMIT 50", (cid, session_id, self.clock())).fetchall()
        results = []
        for row in rows:
            value = {key: row[key] for key in ("job_id", "run_id", "expected_head_id", "policy_generation", "status", "attempts", "next_attempt_at", "error_code", "created_at", "updated_at")}
            value.update({"result": None, "redacted": True, "proves_forwarding_or_resale": False})
            if row["result_ciphertext"] is not None:
                result = json_object_strict(self._transcript_decrypt(row["result_ciphertext"], ["semantic-review-result-v1", row["job_id"], row["policy_generation"], row["expected_head_id"]]).decode())
                result["summary"] = audit()._redact(result["summary"])
                result["findings"] = [dict(item, rule_id=audit()._redact(item["rule_id"]), reason=audit()._redact(item["reason"])) for item in result["findings"]]
                value["result"] = result
            results.append(value)
        return results

    def _stop_transcript_review_for_restore(self):
        """Recovery-only helper; caller holds AuditStore's existing transaction."""
        disabled = {"schema": 1, "enabled": False, "origin": None, "generation": None}
        blob = self._transcript_encrypt(audit()._canonical(disabled), ["semantic-review-policy-v1"])
        self._db.execute("INSERT INTO metadata(name,value) VALUES('semantic_review_policy',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value", (blob,))
        changed = self._db.execute("UPDATE transcript_review_jobs SET status='retry',lease_until=0,next_attempt_at=0,error_code='configuration_changed',updated_at=? WHERE status='in_progress'", (self.clock(),)).rowcount
        return {"semantic_review_enabled": False, "review_leases_cleared": changed, "review_results_preserved": True}

    def semantic_review_policy(self, principal):
        with self._transaction():
            self._principal(principal, {"admin"})
            return self._semantic_settings()

    def set_semantic_review_policy(self, principal, policy):
        if (not isinstance(policy, dict) or set(policy) != {"schema", "enabled", "origin", "generation"}
                or type(policy["schema"]) is not int or policy["schema"] != 1 or type(policy["enabled"]) is not bool):
            fail()
        if policy["enabled"]:
            digest(policy["generation"])
            try:
                origin = urlsplit(policy["origin"])
                secure = origin.scheme == "https" and origin.port in (None, 443)
                loopback = origin.scheme == "http" and origin.hostname in {"127.0.0.1", "::1"}
                if (not (secure or loopback) or not origin.hostname or origin.username or origin.password
                        or origin.path or origin.query or origin.fragment
                        or policy["origin"] != origin.scheme + "://" + origin.netloc):
                    raise ValueError()
            except (ValueError, TypeError, AttributeError):
                fail()
        elif policy["origin"] is not None or policy["generation"] is not None:
            fail()
        with self._transaction():
            self._principal(principal, {"admin"})
            previous = self._semantic_settings()
            if previous != policy:
                ciphertext = self._transcript_encrypt(audit()._canonical(policy), ["semantic-review-policy-v1"])
                self._db.execute("INSERT INTO metadata(name,value) VALUES('semantic_review_policy',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value", (ciphertext,))
                self._db.execute("UPDATE customers SET consent_hash=NULL,consent_at=NULL")
                self._action(principal, "semantic_review_policy_changed", details={"enabled": policy["enabled"], "origin": policy["origin"], "generation": policy["generation"]})
            return dict(policy)

    def _semantic_policy_matches(self, generation):
        digest(generation)
        settings = self._semantic_settings()
        if not settings["enabled"] or settings["generation"] != generation:
            fail("review_policy_changed", 409)

    def next_transcript_review(self, principal, generation, *, max_payload_bytes=262144, lease_seconds=120):
        audit()._integer(max_payload_bytes, 1, 1024 * 1024)
        audit()._integer(lease_seconds, 10, 600)
        with self._transaction():
            self._principal(principal, {"admin"})
            self._semantic_policy_matches(generation)
            now = self.clock()
            consented = [row["customer_id"] for row in self._db.execute("SELECT * FROM customers WHERE active=1").fetchall() if self._policy(row)["consented"]]
            if not consented:
                return None
            candidates = self._db.execute("SELECT r.* FROM transcript_runs r JOIN customers c ON c.customer_id=r.customer_id LEFT JOIN transcript_review_jobs j ON j.customer_id=r.customer_id AND j.run_id=r.run_id AND j.expected_head_id=r.last_entry_id AND j.policy_generation=? WHERE r.ended=1 AND r.expires_at>? AND c.active=1 AND c.customer_id IN (" + ",".join("?" for _ in consented) + ") AND (j.id IS NULL OR (j.status NOT IN ('completed','blocked_oversize') AND j.next_attempt_at<=? AND j.lease_until<=?)) ORDER BY r.updated_at,r.run_id LIMIT 500", (generation, now, *consented, now, now)).fetchall()
            for run in candidates:
                self._check_run(run)
                customer = self._db.execute("SELECT * FROM customers WHERE customer_id=?", (run["customer_id"],)).fetchone()
                if not self._policy(customer)["consented"]:
                    continue
                job = self._db.execute("SELECT * FROM transcript_review_jobs WHERE customer_id=? AND run_id=? AND expected_head_id=? AND policy_generation=?", (run["customer_id"], run["run_id"], run["last_entry_id"], generation)).fetchone()
                if job is not None and (job["status"] in {"completed", "blocked_oversize"} or job["next_attempt_at"] > now or job["lease_until"] > now):
                    continue
                if job is None:
                    job_id = secrets.token_hex(16)
                    self._db.execute("INSERT INTO transcript_review_jobs(job_id,customer_id,run_id,expected_head_id,policy_generation,status,created_at,updated_at,expires_at) VALUES(?,?,?,?,?,'pending',?,?,?)", (job_id, run["customer_id"], run["run_id"], run["last_entry_id"], generation, now, now, run["expires_at"]))
                    job = self._db.execute("SELECT * FROM transcript_review_jobs WHERE job_id=?", (job_id,)).fetchone()
                if run["payload_bytes"] > max_payload_bytes:
                    self._db.execute("UPDATE transcript_review_jobs SET status='blocked_oversize',error_code='payload_budget_exceeded',updated_at=? WHERE id=?", (now, job["id"]))
                    continue
                rows = self._db.execute("SELECT * FROM transcript_entries WHERE customer_id=? AND run_id=? AND expires_at>? ORDER BY sequence", (run["customer_id"], run["run_id"], now)).fetchall()
                if len(rows) != run["entry_count"]:
                    fail("content_integrity_failed", 503)
                entries = [self._entry_view(row, True) for row in rows]
                records = [{name: entry[name] for name in ("entry_id", "payload_json", "sequence", "kind")} for entry in entries]
                context = self._transcript_risk_context(run["customer_id"], run["session_id"], run["created_at"], run["updated_at"])
                envelope = {"run_id": run["run_id"], "head_id": run["last_entry_id"], "records": records, "risk_context": context}
                size = len(audit()._canonical(envelope))
                if size > max_payload_bytes:
                    self._db.execute("UPDATE transcript_review_jobs SET status='blocked_oversize',error_code='payload_budget_exceeded',updated_at=? WHERE id=?", (now, job["id"]))
                    continue
                self._db.execute("UPDATE transcript_review_jobs SET status='in_progress',attempts=attempts+1,lease_until=?,updated_at=? WHERE id=?", (now + lease_seconds, now, job["id"]))
                self._action(principal, "semantic_review_snapshot_prepared", run["customer_id"], {"job_id": job["job_id"], "run_id": run["run_id"], "policy_generation": generation, "entry_count": len(entries)})
                return {"schema": 1, "job_id": job["job_id"], "customer_id": run["customer_id"], "session_id": run["session_id"], "run_id": run["run_id"], "expected_head_id": run["last_entry_id"], "head_id": run["last_entry_id"], "policy_generation": generation, "generation": generation, "records": records, "payload_bytes": size, "run": self._run_view(run), "risk_context": context}
            return None

    def _review_job(self, principal, job_id, expected_head_id, generation):
        self._principal(principal, {"admin"})
        self._semantic_policy_matches(generation)
        if not isinstance(job_id, str) or not re.fullmatch(r"[a-f0-9]{32}", job_id):
            fail()
        digest(expected_head_id)
        job = self._db.execute("SELECT * FROM transcript_review_jobs WHERE job_id=? AND expires_at>?", (job_id, self.clock())).fetchone()
        if job is None:
            fail("not_found", 404)
        run = self._db.execute("SELECT * FROM transcript_runs WHERE customer_id=? AND run_id=?", (job["customer_id"], job["run_id"])).fetchone()
        customer = self._db.execute("SELECT * FROM customers WHERE customer_id=?", (job["customer_id"],)).fetchone()
        if (job["expected_head_id"] != expected_head_id or job["policy_generation"] != generation
                or run is None or not run["ended"] or run["last_entry_id"] != expected_head_id
                or not customer["active"] or not self._policy(customer)["consented"]):
            fail("review_policy_changed", 409)
        self._check_run(run)
        return job

    def validate_transcript_review(self, principal, job_id, expected_head_id, generation):
        with self._transaction():
            job = self._review_job(principal, job_id, expected_head_id, generation)
            if job["status"] != "in_progress" or job["lease_until"] <= self.clock():
                fail("review_policy_changed", 409)
            return {"job_id": job_id, "run_id": job["run_id"], "head_id": expected_head_id,
                    "policy_generation": generation, "authorized": True}

    def complete_transcript_review(self, principal, job_id, expected_head_id, generation, result):
        if (not isinstance(result, dict) or set(result) != {"schema", "verdict", "risk_level", "summary", "findings"}
                or type(result["schema"]) is not int or result["schema"] != 1
                or result["verdict"] not in {"clear", "review"} or result["risk_level"] not in {"low", "medium", "high"}
                or not isinstance(result["summary"], str) or len(result["summary"]) > 2000
                or not isinstance(result["findings"], list) or len(result["findings"]) > 16
                or (result["verdict"] == "clear" and (result["risk_level"] != "low" or result["findings"]))):
            fail()
        audit()._canonical(result)
        with self._transaction():
            job = self._review_job(principal, job_id, expected_head_id, generation)
            ids = {row[0] for row in self._db.execute("SELECT entry_id FROM transcript_entries WHERE customer_id=? AND run_id=?", (job["customer_id"], job["run_id"]))}
            for finding in result["findings"]:
                if (not isinstance(finding, dict) or set(finding) != {"rule_id", "reason", "entry_ids"}
                        or not isinstance(finding["rule_id"], str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}", finding["rule_id"])
                        or not isinstance(finding["reason"], str) or len(finding["reason"]) > 1000
                        or not isinstance(finding["entry_ids"], list) or len(finding["entry_ids"]) > 32
                        or any(not isinstance(item, str) or item not in ids for item in finding["entry_ids"])):
                    fail()
            aad = ["semantic-review-result-v1", job_id, generation, expected_head_id]
            if job["status"] == "completed":
                if self._transcript_decrypt(job["result_ciphertext"], aad) != audit()._canonical(result):
                    fail("transcript_conflict", 409)
                return {"job_id": job_id, "status": "completed", "duplicate": True}
            if job["status"] != "in_progress" or job["lease_until"] <= self.clock():
                fail("review_policy_changed", 409)
            self._db.execute("UPDATE transcript_review_jobs SET status='completed',result_ciphertext=?,lease_until=0,error_code=NULL,updated_at=? WHERE id=?", (self._transcript_encrypt(audit()._canonical(result), aad), self.clock(), job["id"]))
            if result["verdict"] == "review":
                self._alert(job["customer_id"], "semantic_content_review", "high" if result["risk_level"] == "high" else "review", {"job_id": job_id, "run_id": job["run_id"], "expected_head_id": expected_head_id, "policy_generation": generation, "conclusion": "human_review_required", "findings": len(result["findings"]), "proves_forwarding_or_resale": False}, correlate=False)
            return {"job_id": job_id, "status": "completed", "duplicate": False}

    def fail_transcript_review(self, principal, job_id, expected_head_id, generation, error_code, *, retry_after=60):
        if error_code not in {"transport_failed", "response_invalid", "rate_limited", "configuration_changed"}:
            fail()
        audit()._integer(retry_after, 1, 86400)
        with self._transaction():
            job = self._review_job(principal, job_id, expected_head_id, generation)
            if job["status"] != "in_progress":
                fail("review_policy_changed", 409)
            next_at = self.clock() + max(retry_after, min(3600, 5 * 2 ** min(job["attempts"], 10)))
            self._db.execute("UPDATE transcript_review_jobs SET status='retry',error_code=?,next_attempt_at=?,lease_until=0,updated_at=? WHERE id=?", (error_code, next_at, self.clock(), job["id"]))
            return {"job_id": job_id, "status": "retry", "attempts": job["attempts"], "next_attempt_at": next_at}

    def _verify_transcript_snapshot(self):
        """Read-only recovery verification; no plaintext leaves this method."""
        counts = {"runs": 0, "entries": 0, "groups": 0, "semantic_results": 0, "admissions": 0}
        with self._transaction():
            for run in self._db.execute("SELECT * FROM transcript_runs ORDER BY customer_id,run_id"):
                self._run_view(run)
                counts["runs"] += 1
                sequence, previous, head, last = 0, None, ZERO_HEAD, None
                for row in self._db.execute("SELECT * FROM transcript_entries WHERE customer_id=? AND run_id=? ORDER BY sequence", (run["customer_id"], run["run_id"])):
                    value = self._entry_view(row, True)
                    parsed = json_object_strict(value["payload_json"])
                    record = {key: value[key] for key in RECORD_FIELDS}
                    expected_digest = hmac.new(self._event_key, audit()._canonical(record), hashlib.sha256).hexdigest()
                    if (row["sequence"] != sequence + 1 or row["previous_id"] != previous
                            or row["session_id"] != run["session_id"] or row["parent_event_id"] != run["parent_event_id"]
                            or parsed.get("type") != row["kind"] or row["kind"] not in KINDS
                            or entry_identity(run["binding_id"], record) != row["entry_id"]
                            or not hmac.compare_digest(row["digest"], expected_digest)):
                        fail("content_integrity_failed", 503)
                    if row["kind"] == "transcript.end" and (parsed.get("previous_sequence") != sequence
                            or parsed.get("previous_entry_id") != previous or parsed.get("chain_sha256") != head):
                        fail("content_integrity_failed", 503)
                    sequence, previous = row["sequence"], row["entry_id"]
                    head = hashlib.sha256((head + "\n" + previous).encode()).hexdigest()
                    last = row["kind"]
                    counts["entries"] += 1
                if (sequence != run["last_sequence"] or previous != run["last_entry_id"] or head != run["chain_sha256"]
                        or bool(run["ended"]) != (last == "transcript.end")):
                    fail("content_integrity_failed", 503)
            orphan = self._db.execute("SELECT 1 FROM transcript_entries e WHERE NOT EXISTS(SELECT 1 FROM transcript_runs r WHERE r.customer_id=e.customer_id AND r.run_id=e.run_id) LIMIT 1").fetchone()
            if orphan:
                fail("content_integrity_failed", 503)
            for group in self._db.execute("SELECT * FROM transcript_groups"):
                if (not 1 <= group["received"] <= group["parts"] <= 1024
                        or bool(group["complete"]) != (group["received"] == group["parts"])
                        or group["last_sequence"] != group["first_sequence"] + group["received"] - 1):
                    fail("content_integrity_failed", 503)
                if group["complete"]:
                    # Recovery validates authenticated bytes before applying
                    # expiry. This result is not a user content-read response.
                    self._assemble_group(group, allow_expired=True)
                else:
                    prefix = self._db.execute("SELECT * FROM transcript_entries WHERE customer_id=? AND run_id=? AND sequence>=? AND sequence<=? ORDER BY sequence", (group["customer_id"], group["run_id"], group["first_sequence"], group["last_sequence"])).fetchall()
                    if len(prefix) != group["received"]:
                        fail("content_integrity_failed", 503)
                    for number, row in enumerate(prefix, 1):
                        item = json_object_strict(self._entry_view(row, True)["payload_json"])
                        if (item.get("part") != number or row["kind"] != "transcript.part"
                                or any(item.get(key) != group[key] for key in ("source_kind", "parts", "group_id", "payload_sha256", "payload_bytes"))):
                            fail("content_integrity_failed", 503)
                counts["groups"] += 1
            for relation in self._db.execute("SELECT * FROM transcript_admissions"):
                event = self._db.execute("SELECT * FROM events WHERE customer_id=? AND event_id=?", (relation["customer_id"], relation["event_id"])).fetchone()
                if event is None:
                    fail("content_integrity_failed", 503)
                self._check_admission(relation, event)
                if event["ciphertext"]:
                    payload = self._event_payload(event)
                    if payload.get("_continuation_of") != relation["root_event_id"] or payload.get("_source_run_id") != relation["source_run_id"]:
                        fail("content_integrity_failed", 503)
                counts["admissions"] += 1
            for policy in self._db.execute("SELECT * FROM transcript_review_policies"):
                settings = json_object_strict(self._transcript_decrypt(policy["ciphertext"], ["review-policy-v1", policy["revision"]]).decode())
                if review.policy_digest(settings) != policy["policy_sha256"]:
                    fail("content_integrity_failed", 503)
            self._semantic_settings()
            for job in self._db.execute("SELECT * FROM transcript_review_jobs"):
                if job["result_ciphertext"] is not None:
                    json_object_strict(self._transcript_decrypt(job["result_ciphertext"], ["semantic-review-result-v1", job["job_id"], job["policy_generation"], job["expected_head_id"]]).decode())
                    counts["semantic_results"] += 1
                elif job["status"] == "completed":
                    fail("content_integrity_failed", 503)
        return {"verified": True, **counts, "plaintext_exported": False, "network_used": False}

"""Real local SQLite/AES-GCM audit boundaries; no upstream model calls."""
from concurrent.futures import ThreadPoolExecutor
import fcntl
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest import mock

from provisioning import message_audit as audit
from provisioning.common import write_private


class AuditFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name) / "audit"
        self.now = 1795300000.0
        self.store = audit.AuditStore(self.directory, create=True, clock=lambda: self.now)
        self.addCleanup(self.store.close)
        self.admin_token = self.store.create_admin_token()
        self.admin = self.store.authenticate(self.admin_token)
        self.alice = self.store.create_customer("alice", "Alice", "vm-alice", max_concurrency=1)
        self.customer = self.store.authenticate(self.alice["customer_token"])
        self.ingest = self.store.authenticate(self.alice["ingest_token"])

    def consent(self, customer=None):
        customer = customer or self.customer
        return self.store.consent(customer, self.store.policy(customer)["policy_hash"], True)

    def event(self, event_id="message-1", **changes):
        value = {"event_id": event_id, "session_id": "session-one", "kind": "message",
                 "binding_id": "vm-alice", "text": "A private customer message.",
                 "capture_protocol": audit.CAPTURE_PROTOCOL}
        value.update(changes)
        return value

    def record(self, event_id="message-1", **changes):
        self.consent()
        return self.store.ingest(self.ingest, self.event(event_id, **changes))

    def assert_reason(self, reason, call, *args, **kwargs):
        with self.assertRaises(audit.AuditError) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.reason, reason)
        return caught.exception


class StorageTests(AuditFixture):
    def test_notification_disclosure_requires_current_policy_confirmation(self):
        with mock.patch.object(audit, "POLICY_VERSION", "2026-11-22.1"):
            old = self.store.policy(self.customer)
            self.store.consent(self.customer, old["policy_hash"], True)
        current = self.store.policy(self.customer)
        self.assertFalse(current["consented"])
        self.assertIn("HTTPS接收端", current["text"])
        self.assertIn("不包含消息正文", current["text"])
        self.assert_reason("consent_required", self.store.ingest, self.ingest, self.event())
        self.store.consent(self.customer, current["policy_hash"], True)
        self.assertEqual(self.store.ingest(self.ingest, self.event())["status"], "recorded")

    def test_initialization_lock_prevents_key_replacement(self):
        key = (self.directory / "encryption.key").read_bytes()
        with (self.directory / ".audit-init.lock").open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assert_reason("audit_unavailable", audit.AuditStore, self.directory, create=True)
        self.assertEqual(key, (self.directory / "encryption.key").read_bytes())

    def test_parallel_first_initialization_keeps_one_key(self):
        directory = Path(self.temp.name) / "new-ledger"
        def initialize(_):
            try:
                with audit.AuditStore(directory, create=True) as store:
                    return store._key
            except audit.AuditError as error:
                self.assertIn(error.reason, {"audit_unavailable", "state_invalid"})
                return None
        with ThreadPoolExecutor(max_workers=8) as pool:
            keys = list(pool.map(initialize, range(16)))
        successful = set(key for key in keys if key is not None)
        self.assertEqual(len(successful), 1)
        self.assertEqual(successful.pop(), (directory / "encryption.key").read_bytes())

    def test_open_unknown_state_does_not_create_directory_or_lock(self):
        missing = Path(self.temp.name) / "missing"
        self.assert_reason("state_invalid", audit.AuditStore, missing)
        self.assertFalse(missing.exists())
        empty = Path(self.temp.name) / "empty"
        empty.mkdir(mode=0o700)
        self.assert_reason("state_invalid", audit.AuditStore, empty)
        self.assertEqual(list(empty.iterdir()), [])

    def test_data_and_tokens_never_appear_in_database_or_wal(self):
        text = "PRIVATE_UNIQUE_MESSAGE_7107 and api_key=abcdef0123456789"
        self.record(text=text)
        for item in self.directory.iterdir():
            if item.name == "encryption.key":
                self.assertEqual(item.stat().st_size, 32)
                continue
            raw = item.read_bytes()
            for secret in (text, "PRIVATE_UNIQUE_MESSAGE_7107", "abcdef0123456789", self.admin_token,
                           self.alice["customer_token"], self.alice["ingest_token"]):
                self.assertNotIn(secret.encode(), raw)
        row = self.store.get_event(self.admin, "message-1", customer_id="alice")
        self.assertIn("PRIVATE_UNIQUE_MESSAGE_7107", row["text"])
        self.assertNotIn("abcdef0123456789", row["text"])
        self.assertEqual(self.directory.stat().st_mode & 0o777, 0o700)
        for item in self.directory.iterdir():
            self.assertEqual(item.stat().st_mode & 0o077, 0)

    def test_persist_and_reopen_requires_original_key(self):
        self.record()
        self.store.close()
        with audit.AuditStore(self.directory) as reopened:
            who = reopened.authenticate(self.alice["customer_token"])
            self.assertEqual(reopened.get_event(reopened.authenticate(self.admin_token), "message-1", customer_id="alice")["text"], self.event()["text"])
        write_private(self.directory / "encryption.key", os.urandom(32))
        self.assert_reason("state_invalid", audit.AuditStore, self.directory, create=True)

    def test_missing_database_is_not_silently_recreated(self):
        self.store.close()
        (self.directory / "audit.sqlite3").unlink()
        self.assert_reason("state_invalid", audit.AuditStore, self.directory, create=True)
        self.assertFalse((self.directory / "audit.sqlite3").exists())

    def test_missing_key_is_not_replaced(self):
        self.record()
        self.store.close()
        (self.directory / "encryption.key").unlink()
        self.assert_reason("state_invalid", audit.AuditStore, self.directory, create=True)
        self.assertFalse((self.directory / "encryption.key").exists())

    def test_encryption_tampering_fails_integrity(self):
        self.record()
        self.store._db.execute("UPDATE events SET ciphertext=?", (b"bad" * 50,))
        self.assert_reason("content_integrity_failed", self.store.get_event, self.admin, "message-1", customer_id="alice")
        self.assertNotIn("text", self.store.list_events(self.admin)[0])

    def test_ciphertext_cannot_be_moved_between_events(self):
        self.record("first")
        self.record("second")
        encrypted = self.store._db.execute("SELECT ciphertext FROM events WHERE event_id='first'").fetchone()[0]
        self.store._db.execute("UPDATE events SET ciphertext=? WHERE event_id='second'", (encrypted,))
        self.assert_reason("content_integrity_failed", self.store.get_event, self.admin, "second", customer_id="alice")

    def test_public_key_file_permissions_fail_closed(self):
        self.store.close()
        (self.directory / "encryption.key").chmod(0o644)
        self.assert_reason("state_invalid", audit.AuditStore, self.directory)

    def test_database_symlink_fails_closed(self):
        self.store.close()
        original = self.directory / "saved.sqlite3"
        (self.directory / "audit.sqlite3").rename(original)
        (self.directory / "audit.sqlite3").symlink_to(original)
        self.assert_reason("state_invalid", audit.AuditStore, self.directory)

    def test_database_write_failure_returns_no_receipt(self):
        self.consent()
        self.store._db.execute("PRAGMA query_only=ON")
        self.assert_reason("audit_unavailable", self.store.ingest, self.ingest, self.event())
        self.store._db.execute("PRAGMA query_only=OFF")
        self.assertEqual(self.store.stats(self.customer)["events"], 0)

    def test_known_key_redaction_covers_multiline_private_key(self):
        secret = "sk-ant-api-" + "A" * 35
        text = f"key {secret}\n-----BEGIN RSA PRIVATE KEY-----\nABCDSECRET\n-----END RSA PRIVATE KEY-----\nBearer " + "B" * 30
        self.record(text=text)
        result = self.store.get_event(self.admin, "message-1", customer_id="alice")["text"]
        for sensitive in (secret, "ABCDSECRET", "B" * 30):
            self.assertNotIn(sensitive, result)
        self.assertIn("[REDACTED PRIVATE KEY]", result)


class ConsentAndIdentityTests(AuditFixture):
    def test_consent_is_required_and_only_customer_can_accept(self):
        self.assert_reason("consent_required", self.store.ingest, self.ingest, self.event())
        for who in (self.admin, self.ingest):
            self.assert_reason("forbidden", self.store.consent, who, self.store.policy(self.customer)["policy_hash"])
        self.consent()
        self.assertEqual(self.store.ingest(self.ingest, self.event())["status"], "recorded")

    def test_policy_change_requires_new_consent_and_never_extends_old_retention(self):
        old_hash = self.store.policy(self.customer)["policy_hash"]
        self.record()
        old_expiry = self.store.list_events(self.admin)[0]["expires_at"]
        self.store.update_policy(self.admin, "alice", retention_days=30)
        self.assert_reason("policy_changed", self.store.consent, self.customer, old_hash)
        self.assert_reason("consent_required", self.store.ingest, self.ingest, self.event("next"))
        self.assertEqual(self.store.list_events(self.admin)[0]["expires_at"], old_expiry)
        self.consent()
        self.store.update_policy(self.admin, "alice", retention_days=7)
        self.assertEqual(self.store.list_events(self.admin)[0]["expires_at"], self.now + 7 * 86400)

    def test_withdrawal_blocks_new_and_recorded_but_allows_finishing_running(self):
        self.record("running")
        self.store.begin_execution(self.ingest, "running")
        self.record("queued")
        self.store.consent(self.customer, self.store.policy(self.customer)["policy_hash"], False)
        self.assert_reason("consent_required", self.store.ingest, self.ingest, self.event("new"))
        self.assert_reason("consent_required", self.store.begin_execution, self.ingest, "queued")
        self.assertEqual(self.store.finish_execution(self.ingest, "running", "completed")["status"], "completed")

    def test_customer_cannot_read_any_event_record_admin_can(self):
        # fix5: message records are administrator-only, even the owner is refused.
        self.record()
        for call in (lambda: self.store.list_events(self.customer),
                     lambda: self.store.list_events(self.customer, include_text=True),
                     lambda: self.store.get_event(self.customer, "message-1"),
                     lambda: self.store.get_event(self.customer, "message-1", customer_id="alice")):
            with self.assertRaises(audit.AuditError) as caught:
                call()
            self.assertEqual((caught.exception.reason, caught.exception.status), ("forbidden", 403))
        self.assertEqual(len(self.store.list_events(self.admin)), 1)
        self.assertEqual(self.store.get_event(self.admin, "message-1", customer_id="alice")["text"], self.event()["text"])
        # login/consent surfaces for the customer are unchanged
        self.assertTrue(self.store.policy(self.customer)["consented"])
        self.assertEqual(self.store.stats(self.customer)["events"], 1)

    def test_customer_cannot_read_other_customer_or_ingest(self):
        bob = self.store.create_customer("bob", "Bob", "vm-bob")
        customer = self.store.authenticate(bob["customer_token"])
        ingester = self.store.authenticate(bob["ingest_token"])
        self.consent(customer)
        self.store.ingest(ingester, self.event("same-id", binding_id="vm-bob", text="bob private"))
        self.record("same-id")
        self.assertEqual(len(self.store.list_events(self.admin)), 2)  # admin sees both customers
        self.assertEqual(self.store.get_event(self.admin, "same-id", customer_id="alice")["text"], self.event()["text"])
        self.assert_reason("forbidden", self.store.get_event, self.customer, "same-id", customer_id="bob")
        self.assert_reason("forbidden", self.store.list_events, self.ingest, include_text=True)
        self.assert_reason("forbidden", self.store.ingest, self.customer, self.event("pretend"))
        self.assertEqual(self.store.get_event(self.admin, "same-id", customer_id="bob")["text"], "bob private")
        self.assert_reason("invalid_request", self.store.get_event, self.admin, "same-id")

    def test_untrusted_principal_object_is_not_an_authorization(self):
        forged = dict(self.ingest, role="admin")
        self.assert_reason("unauthorized", self.store.list_customers, forged)
        forged = {key: val for key, val in self.ingest.items() if key != "_proof"}
        self.assert_reason("unauthorized", self.store.ingest, forged, self.event())

    def test_binding_or_claimed_identity_mismatch_alerts_and_does_not_record(self):
        self.consent()
        for changes in ({"binding_id": "another-vm"}, {"customer_id": "bob"}):
            self.assert_reason("binding_mismatch", self.store.ingest, self.ingest, self.event(**changes))
        self.assertEqual(self.store.stats(self.customer)["events"], 0)
        alerts = self.store.list_alerts(self.admin)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["count"], 2)
        self.assertEqual(alerts[0]["rule"], "binding_mismatch")
        self.assertNotIn("another-vm", str(alerts))
        self.assertNotIn(self.event()["text"], str(alerts))

    def test_rotate_invalidates_old_principals_and_credentials(self):
        self.record()
        new = self.store.rotate_customer_tokens(self.admin, "alice")
        self.assert_reason("unauthorized", self.store.authenticate, self.alice["customer_token"])
        self.assert_reason("unauthorized", self.store.ingest, self.ingest, self.event("new"))
        customer = self.store.authenticate(new["customer_token"])
        self.assertEqual(self.store.get_event(self.admin, "message-1", customer_id="alice")["text"], self.event()["text"])
        self.assertTrue(self.store.policy(customer)["consented"])

    def test_revoke_remains_revoked_after_disable_enable(self):
        self.store.revoke_customer(self.admin, "alice")
        self.store.set_customer_active(self.admin, "alice", True)
        self.assert_reason("unauthorized", self.store.authenticate, self.alice["ingest_token"])
        self.assertEqual(self.store.list_alerts(self.admin)[0]["rule"], "revoked_credential")

    def test_admin_content_read_is_audited_without_content_in_log(self):
        self.record()
        self.store.get_event(self.admin, "message-1", customer_id="alice")
        rows = self.store.list_admin_actions(self.admin)
        self.assertTrue(any(row["action"] == "event_content_viewed" for row in rows))
        self.assertNotIn(self.event()["text"], str(rows))
        self.assertNotIn(self.admin_token, str(rows))


class ExecutionTests(AuditFixture):
    def test_ingest_admission_bounds_unexecuted_prompt_storage(self):
        self.consent()
        for index in range(60):
            self.store.ingest(self.ingest, self.event(f"flood-{index}"))
        self.assert_reason("rate_limited", self.store.ingest, self.ingest, self.event("new"))
        self.assertTrue(self.store.ingest(self.ingest, self.event("flood-0"))["duplicate"])
        self.assertEqual(self.store.stats(self.customer)["events"], 60)
        self.assertEqual(self.store.list_alerts(self.admin)[0]["rule"], "audit_ingest_rate_exceeded")
        self.now += 61
        self.assertFalse(self.store.ingest(self.ingest, self.event("new"))["duplicate"])

    def test_pending_and_global_capacity_fail_before_persistence(self):
        self.record()
        with mock.patch.object(audit, "MAX_PENDING_PER_CUSTOMER", 1):
            self.assert_reason("storage_capacity", self.store.ingest, self.ingest, self.event("new"))
            self.assertTrue(self.store.ingest(self.ingest, self.event())["duplicate"])
        with mock.patch.object(audit, "MAX_EVENTS", 1):
            self.assert_reason("storage_capacity", self.store.ingest, self.ingest, self.event("new"))
        self.assertEqual(self.store.stats(self.customer)["events"], 1)

    def test_durable_idempotent_ingest_and_conflicting_reuse(self):
        first = self.record()
        self.assertFalse(first["duplicate"])
        self.assertTrue(self.store.ingest(self.ingest, self.event())["duplicate"])
        self.assert_reason("event_conflict", self.store.ingest, self.ingest, self.event(text="different"))
        self.assertEqual(self.store.stats(self.customer)["events"], 1)
        self.assertEqual(self.store.list_alerts(self.admin)[0]["rule"], "event_id_conflict")

    def test_two_redacted_secrets_still_conflict(self):
        self.record(text="sk-ant-api-" + "A" * 40)
        self.assert_reason("event_conflict", self.store.ingest, self.ingest, self.event(text="sk-ant-api-" + "B" * 40))

    def test_lifecycle_never_claims_recorded_as_executed_or_retries_final(self):
        self.record()
        self.assert_reason("event_state_conflict", self.store.finish_execution, self.ingest, "message-1", "completed")
        self.assertEqual(self.store.begin_execution(self.ingest, "message-1")["status"], "executing")
        self.assert_reason("event_already_started", self.store.begin_execution, self.ingest, "message-1")
        done = self.store.finish_execution(self.ingest, "message-1", "unknown")
        self.assertEqual(done["status"], "unknown")
        self.assertTrue(self.store.finish_execution(self.ingest, "message-1", "unknown")["duplicate"])
        self.assert_reason("event_state_conflict", self.store.finish_execution, self.ingest, "message-1", "completed")
        self.assert_reason("event_already_started", self.store.begin_execution, self.ingest, "message-1")
        self.assertEqual(self.store.ingest(self.ingest, self.event())["status"], "unknown")

    def test_concurrent_begins_allow_exactly_one(self):
        self.record()
        def begin(_):
            try:
                return self.store.begin_execution(self.ingest, "message-1")["status"]
            except audit.AuditError as error:
                return error.reason
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(begin, range(8)))
        self.assertEqual(results.count("executing"), 1)
        self.assertEqual(results.count("event_already_started"), 7)

    def test_concurrency_counts_entire_run_and_does_not_count_failed_start(self):
        self.record("one")
        self.record("two")
        self.store.begin_execution(self.ingest, "one")
        self.assert_reason("concurrency_limited", self.store.begin_execution, self.ingest, "two")
        self.assertEqual(self.store.get_event(self.admin, "two", customer_id="alice")["status"], "recorded")
        self.store.finish_execution(self.ingest, "one", "completed")
        self.assertEqual(self.store.begin_execution(self.ingest, "two")["status"], "executing")

    def test_approval_can_run_during_parent_but_not_without_matching_parent(self):
        self.record("parent")
        self.record("approval", kind="approval", text="Allow")
        self.assert_reason("event_state_conflict", self.store.begin_execution, self.ingest, "approval")
        self.store.begin_execution(self.ingest, "parent")
        self.assertEqual(self.store.begin_execution(self.ingest, "approval")["status"], "executing")
        self.store.finish_execution(self.ingest, "approval", "completed")
        self.record("wrong-session", kind="approval", session_id="other-session", text="Allow")
        self.assert_reason("event_state_conflict", self.store.begin_execution, self.ingest, "wrong-session")

    def test_rpm_is_rolling_window_and_includes_approvals(self):
        self.store._db.execute("UPDATE customers SET rpm=2 WHERE customer_id='alice'")
        self.record("parent")
        self.record("approval", kind="approval")
        self.store.begin_execution(self.ingest, "parent")
        self.store.begin_execution(self.ingest, "approval")
        self.store.finish_execution(self.ingest, "approval", "completed")
        self.record("again", kind="approval")
        self.assert_reason("rate_limited", self.store.begin_execution, self.ingest, "again")
        self.now += 61
        self.assertEqual(self.store.begin_execution(self.ingest, "again")["status"], "executing")

    def test_crash_recovery_is_explicit_unknown_never_resubmission(self):
        self.record()
        self.store.begin_execution(self.ingest, "message-1")
        self.store.close()
        self.store = audit.AuditStore(self.directory, clock=lambda: self.now)
        self.addCleanup(self.store.close)
        self.admin = self.store.authenticate(self.admin_token)
        self.ingest = self.store.authenticate(self.alice["ingest_token"])
        self.assert_reason("event_already_started", self.store.begin_execution, self.ingest, "message-1")
        result = self.store.recover_executions(self.admin, "alice")
        self.assertEqual(result, {"changed": 1, "status": "unknown", "resubmitted": False})
        self.assert_reason("event_already_started", self.store.begin_execution, self.ingest, "message-1")


class RetentionAndAlertsTests(AuditFixture):
    def test_expiry_hides_content_before_purge_and_preserves_replay_fence(self):
        self.record()
        self.now += 15 * 86400
        self.assertEqual(self.store.list_events(self.admin), [])
        self.assert_reason("not_found", self.store.get_event, self.admin, "message-1", customer_id="alice")
        self.assert_reason("not_found", self.store.ingest, self.ingest, self.event())
        result = self.store.purge_expired()
        self.assertEqual(result["events_deleted"], 1)
        self.assertEqual(self.store._db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)
        self.assertEqual(self.store._db.execute("SELECT COUNT(*) FROM tombstones").fetchone()[0], 1)
        self.assert_reason("not_found", self.store.ingest, self.ingest, self.event())
        self.now += 76 * 86400
        self.store.purge_expired()
        self.assertEqual(self.store._db.execute("SELECT COUNT(*) FROM tombstones").fetchone()[0], 0)

    def test_expired_running_payload_is_erased_but_slot_not_released(self):
        self.record()
        self.store.begin_execution(self.ingest, "message-1")
        self.now += 15 * 86400
        result = self.store.purge_expired()
        self.assertEqual(result["active_payloads_deleted"], 1)
        row = self.store._db.execute("SELECT status,ciphertext FROM events").fetchone()
        self.assertEqual(tuple(row), ("executing", b""))
        self.record("new")
        self.assert_reason("concurrency_limited", self.store.begin_execution, self.ingest, "new")
        self.store.finish_execution(self.ingest, "message-1", "completed")
        self.assertEqual(self.store.purge_expired()["events_deleted"], 1)
        self.assertEqual(self.store.begin_execution(self.ingest, "new")["status"], "executing")

    def test_many_sessions_alert_requires_review_and_does_not_block(self):
        self.consent()
        for index in range(10):
            self.store.ingest(self.ingest, self.event(str(index), session_id=f"session-{index}"))
        alert = self.store.list_alerts(self.admin)[0]
        self.assertEqual(alert["rule"], "many_sessions")
        self.assertEqual(alert["severity"], "review")
        self.assertEqual(alert["evidence"]["conclusion"], "human_review_required")
        self.assertEqual(self.store.stats(self.customer)["events"], 10)
        self.assertTrue(self.store.list_customers(self.admin)[0]["active"])

    def test_no_ip_parameter_can_establish_identity_or_trigger_ip_relay_rules(self):
        self.consent()
        for name in ("ip", "source_ip", "forwarded_for", "device_id"):
            self.assert_reason("invalid_request", self.store.ingest, self.ingest, self.event(**{name: "1.2.3.4"}))
        self.assertEqual(self.store.list_alerts(self.admin), [])

    def test_alert_acknowledgment_and_delivery_are_separate(self):
        self.consent()
        self.assert_reason("binding_mismatch", self.store.ingest, self.ingest, self.event(binding_id="wrong"))
        alert = self.store.list_alerts(self.admin)[0]
        self.store.acknowledge_alert(self.admin, alert["id"])
        pending = self.store.pending_alert_deliveries(self.admin)
        self.assertEqual(pending[0]["status"], "acknowledged")
        self.assertEqual(pending[0]["delivery_status"], "pending")
        failure = self.store.record_alert_delivery(self.admin, alert["id"], delivered=False)
        self.assertEqual(failure["delivery_attempts"], 1)
        self.assertEqual(self.store.pending_alert_deliveries(self.admin), [])
        self.now += 16
        self.assertEqual(len(self.store.pending_alert_deliveries(self.admin)), 1)
        result = self.store.record_alert_delivery(self.admin, alert["id"], delivered=True)
        self.assertEqual(result["delivery_status"], "delivered")
        self.assertEqual(self.store.pending_alert_deliveries(self.admin), [])
        self.assertEqual(self.store.record_alert_delivery(self.admin, alert["id"], delivered=False)["delivery_status"], "delivered")

    def test_input_bounds_and_attachments_only_metadata(self):
        self.consent()
        invalid = [self.event(text="X" * (audit.MAX_TEXT_BYTES + 1)), self.event(kind=[]),
                   self.event(attachments=[{"body": "binary"}]), self.event(attachments=[{"size": True}]),
                   self.event(attachments=[{"sha256": "invalid"}]), self.event(extra="unexpected"),
                   self.event(session_id="../../private"), self.event(text={"not": "text"})]
        for event in invalid:
            with self.subTest(event=str(event)[:60]):
                self.assert_reason("invalid_request", self.store.ingest, self.ingest, event)
        self.store.ingest(self.ingest, self.event(attachments=[{"name": "a.py", "size": 21, "sha256": "a" * 64, "media_type": "text/plain"}]))
        self.assertEqual(self.store.get_event(self.admin, "message-1", customer_id="alice")["attachments"][0]["size"], 21)


if __name__ == "__main__":
    unittest.main()

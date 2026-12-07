"""Real HTTP ingress diagnostics: fixed identity, current consent, no admission."""
import json
import unittest
from unittest import mock

from provisioning import audit_service, message_audit
from provisioning.message_audit import AuditError
from tests import test_audit_service as fixtures


class DeskIngestHealthTests(unittest.TestCase):
    def setUp(self):
        self.fx = fixtures.AuditFixture("runTest")
        self.addCleanup(self.fx.doCleanups)
        with mock.patch.object(audit_service.AuditHTTPServer, "start_maintenance"):
            self.fx.setUp()
        self.store = self.fx.store
        self.token = self.fx.alice["ingest_token"]
        self.ingest = self.store.authenticate(self.token)
        self.customer = self.store.authenticate(self.fx.alice["customer_token"])

    def probe(self, *, token=None, nonce="a" * 32, route="/v1/ingest/health", method="GET", headers=None, body=None):
        return self.fx.request(method, route, body, bearer=token or self.token,
                               headers={"X-Red-Magic-Probe": nonce, **(headers or {})})

    def agree(self):
        self.store.consent(self.customer, self.store.policy(self.customer)["policy_hash"])

    def test_read_only_health_exposes_current_consent_without_accepting_it(self):
        before = self.store._db.total_changes
        status, payload, headers = self.probe()
        self.assertEqual(status, 200)
        value = payload["result"]
        self.assertEqual(value["status"], "consent_required")
        self.assertEqual((value["customer_id"], value["binding_id"]), ("alice", "desk-alice"))
        self.assertEqual(value["nonce"], "a" * 32)
        self.assertEqual(value["policy_version"], message_audit.POLICY_VERSION)
        self.assertFalse(value["consented"])
        self.assertEqual(value["available_slots"], 1)
        self.assertEqual(self.store._db.total_changes, before)
        self.assertEqual(headers["Cache-Control"], "no-store")
        for name in ("admission_reserved", "message_recorded", "model_called"):
            self.assertIs(value[name], False)
        serialized = json.dumps(value)
        for secret in (self.token, self.fx.bob["ingest_token"], self.fx.alice["customer_token"], "policy_hash", "text", "ciphertext"):
            self.assertNotIn(secret, serialized)

    def test_repeated_health_does_not_record_begin_finish_or_consume_quota(self):
        self.agree()
        before = self.store._db.total_changes
        with mock.patch.object(self.store, "ingest", side_effect=AssertionError("must not ingest")), \
                mock.patch.object(self.store, "begin_execution", side_effect=AssertionError("must not begin")), \
                mock.patch.object(self.store, "finish_execution", side_effect=AssertionError("must not finish")):
            for _ in range(8):
                status, payload, _ = self.probe()
                self.assertEqual(status, 200)
                self.assertEqual(payload["result"]["status"], "ready")
                self.assertEqual(payload["result"]["recent_starts"], 0)
                self.assertEqual(payload["result"]["available_requests"], 30)
        self.assertEqual(self.store._db.total_changes, before)
        self.assertEqual(self.store._db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)

    def test_active_task_is_visible_without_reading_or_completing_the_message(self):
        self.agree()
        self.store.ingest(self.ingest, self.fx.event(text="SECRET-PROMPT-NEVER-READ"))
        self.store.begin_execution(self.ingest, "event-1")
        before = self.store._db.total_changes
        with mock.patch.object(self.store, "_event_view", side_effect=AssertionError("no content access")):
            status, payload, _ = self.probe()
        self.assertEqual(status, 200)
        self.assertEqual(payload["result"]["status"], "concurrency_limited")
        self.assertEqual(payload["result"]["active_tasks"], 1)
        self.assertEqual(payload["result"]["available_slots"], 0)
        self.assertNotIn("SECRET-PROMPT", json.dumps(payload))
        self.assertEqual(self.store._db.total_changes, before)
        self.assertEqual(self.store._db.execute("SELECT status FROM events").fetchone()[0], "executing")
        self.store.finish_execution(self.ingest, "event-1", "completed")
        self.assertEqual(self.probe()[1]["result"]["status"], "ready")

    def test_policy_update_and_withdrawal_are_detected_on_each_request(self):
        self.agree()
        self.assertEqual(self.probe()[1]["result"]["status"], "ready")
        self.store.update_policy(self.fx.admin, "alice", retention_days=7)
        self.assertEqual(self.probe()[1]["result"]["status"], "consent_required")
        self.agree()
        self.store.consent(self.customer, self.store.policy(self.customer)["policy_hash"], False)
        self.assertEqual(self.probe()[1]["result"]["status"], "consent_required")

    def test_rate_limit_snapshot_does_not_reserve_a_request(self):
        user = self.store.create_customer("limited", "Limited", "limited-desk", rpm=1)
        customer = self.store.authenticate(user["customer_token"])
        ingest = self.store.authenticate(user["ingest_token"])
        self.store.consent(customer, self.store.policy(customer)["policy_hash"])
        self.store.ingest(ingest, self.fx.event(binding_id="limited-desk"))
        self.store.begin_execution(ingest, "event-1")
        self.store.finish_execution(ingest, "event-1", "completed")
        before = self.store._db.total_changes
        status, payload, _ = self.probe(token=user["ingest_token"])
        self.assertEqual(status, 200)
        self.assertEqual(payload["result"]["status"], "rate_limited")
        self.assertEqual(payload["result"]["available_requests"], 0)
        self.assertEqual(self.store._db.total_changes, before)

    def test_record_capacity_is_checked_without_exposing_other_customer_counts(self):
        self.agree()
        before = self.store._db.total_changes
        with mock.patch.object(message_audit, "MAX_EVENTS", 0):
            status, payload, _ = self.probe()
        self.assertEqual(status, 200)
        self.assertEqual(payload["result"]["status"], "storage_capacity")
        self.assertFalse(payload["result"]["recording_available"])
        self.assertEqual(self.store._db.total_changes, before)

    def test_revoked_token_and_disabled_customer_are_not_healthy(self):
        self.agree()
        self.store.set_customer_active(self.fx.admin, "alice", False)
        self.assertEqual(self.probe()[0], 401)
        self.store.set_customer_active(self.fx.admin, "alice", True)
        self.store.rotate_customer_tokens(self.fx.admin, "alice")
        self.assertEqual(self.probe()[0], 401)
        self.assertEqual(self.store._db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)

    def test_stale_authenticated_principal_rechecks_revocation_and_customer_state(self):
        self.store.set_customer_active(self.fx.admin, "alice", False)
        with self.assertRaises(AuditError) as failure:
            self.store.ingest_health(self.ingest)
        self.assertEqual(failure.exception.status, 401)
        self.store.set_customer_active(self.fx.admin, "alice", True)
        self.store.rotate_customer_tokens(self.fx.admin, "alice")
        with self.assertRaises(AuditError) as failure:
            self.store.ingest_health(self.ingest)
        self.assertEqual(failure.exception.status, 401)

    def test_inconsistent_stored_customer_and_token_binding_cannot_report_health(self):
        # A damaged/migrated ledger must not relabel an old environment key.
        with self.store._transaction():
            self.store._db.execute("UPDATE customers SET binding_id=? WHERE customer_id=?", ("unexpected-environment", "alice"))
        before = self.store._db.total_changes
        status, payload, _ = self.probe()
        self.assertEqual(status, 403)
        self.assertFalse(payload["ok"])
        self.assertEqual(self.store._db.total_changes, before)

    def test_only_ingest_role_and_only_its_bound_identity_are_returned(self):
        for token in (self.fx.alice["customer_token"], self.fx.admin_token):
            with self.subTest(role=token.split("_")[1]):
                self.assertEqual(self.probe(token=token)[0], 403)
        status, payload, _ = self.probe(token=self.fx.bob["ingest_token"])
        self.assertEqual(status, 200)
        self.assertEqual((payload["result"]["customer_id"], payload["result"]["binding_id"]), ("bob", "desk-bob"))
        self.assertNotIn("alice", json.dumps(payload))
        self.assertEqual(self.fx.request(route="/v1/ingest/health", headers={"X-Red-Magic-Probe": "a" * 32})[0], 400)

    def test_query_or_body_cannot_override_customer_binding_or_nonce(self):
        before = self.store._db.total_changes
        for route in ("/v1/ingest/health?customer_id=bob", "/v1/ingest/health?nonce=" + "b" * 32):
            self.assertEqual(self.probe(route=route)[0], 400)
        self.assertEqual(self.probe(body={"customer_id": "bob", "binding_id": "desk-bob"})[0], 400)
        self.assertEqual(self.store._db.total_changes, before)

    def test_nonce_is_required_strict_and_get_only(self):
        before = self.store._db.total_changes
        for nonce in ("", "A" * 32, "a" * 31, "a" * 33, "a" * 31 + "-"):
            self.assertEqual(self.probe(nonce=nonce)[0], 400)
        self.assertEqual(self.fx.request(route="/v1/ingest/health", bearer=self.token)[0], 400)
        self.assertEqual(self.probe(method="HEAD")[0], 400)
        self.assertEqual(self.store._db.total_changes, before)

    def test_browser_cookie_is_not_an_ingest_credential(self):
        self.fx.login()
        self.assertEqual(self.probe(headers={"Cookie": self.fx.cookie})[0], 403)
        self.assertEqual(self.fx.request(route="/v1/ingest/health", browser=True,
                                        headers={"X-Red-Magic-Probe": "a" * 32})[0], 403)


if __name__ == "__main__":
    unittest.main()

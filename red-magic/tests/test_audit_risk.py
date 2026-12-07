"""Real SQLite risk observations, without network, model or device telemetry.

The callers are explicit local customer/adapter fixtures. These tests check
observable authorization, durable aggregation and notification eligibility;
they do not assert that synthetic use is evidence of an actual reseller.
"""
import json
from unittest import mock

from provisioning import message_audit as audit
from tests.test_message_audit import AuditFixture
from tests.test_audit_service import AuditFixture as HTTPAuditFixture


class AuditRiskTests(AuditFixture):
    def setUp(self):
        super().setUp()
        self.now = (int(self.now // 300) + 1) * 300 + 10
        self.consent()

    def alerts(self, rule=None):
        rows = self.store.list_alerts(self.admin, limit=200)
        return [row for row in rows if rule is None or row["rule"] == rule]

    def reject_binding(self, times=1, *, principal=None, binding="wrong-environment"):
        for _ in range(times):
            self.assert_reason("binding_mismatch", self.store.ingest, principal or self.ingest,
                               self.event("rejected", binding_id=binding))

    def start_tasks(self, count, *, keep_last=False, kind="message", session_prefix="task"):
        for i in range(count):
            event_id = f"{session_prefix}-{i}"
            self.store.ingest(self.ingest, self.event(event_id, kind=kind, session_id=event_id))
            self.store.begin_execution(self.ingest, event_id)
            if i != count - 1 or not keep_last:
                self.store.finish_execution(self.ingest, event_id, "completed")
            self.now += 1
        return event_id

    def reject_concurrency(self, times=5):
        self.store.ingest(self.ingest, self.event("blocked-task", session_id="blocked-session"))
        for _ in range(times):
            self.assert_reason("concurrency_limited", self.store.begin_execution, self.ingest, "blocked-task")

    def test_repeated_binding_rejections_have_durable_explainable_priority(self):
        self.reject_binding(7)
        self.assertEqual(self.alerts("authorization_rejection_burst"), [])
        self.reject_binding()
        burst = self.alerts("authorization_rejection_burst")[0]
        self.assertEqual(burst["severity"], "high")
        self.assertEqual(burst["evidence"]["authorization_rejections"], 8)
        self.assertEqual(burst["evidence"]["authorization_rejection_threshold"], 8)
        self.assertEqual(burst["evidence"]["signal_counts"], {"binding_mismatch": 8})
        self.assertEqual(burst["evidence"]["window_kind"], "fixed")
        self.assertEqual(burst["evidence"]["window_end"] - burst["evidence"]["window_start"], 300)
        self.assertFalse(burst["evidence"]["proxy_or_resale_proven"])
        self.assertIn("旧客户端", burst["explanation"])
        self.assertEqual(self.store.stats(self.customer)["events"], 0)
        self.assertTrue(self.store.list_customers(self.admin)[0]["active"])
        self.reject_binding(2)
        same = self.alerts("authorization_rejection_burst")[0]
        self.assertEqual(same["id"], burst["id"])
        self.assertEqual(same["evidence"]["authorization_rejections"], 10)
        self.assertEqual(len(self.alerts()), 2)

    def test_aggregation_refreshes_observation_instead_of_freezing_first_value(self):
        for i in range(10):
            self.store.ingest(self.ingest, self.event(f"incoming-{i}", session_id=f"session-{i}"))
            self.now += 1
        item = self.alerts("many_sessions")[0]
        self.assertEqual(item["count"], 2)
        self.assertEqual(item["evidence"]["distinct_sessions"], 10)
        self.assertEqual(item["evidence"]["observed_at"], self.now - 1)
        self.assertIn("不等于独立设备", item["explanation"])
        self.assertEqual(self.alerts("suspected_credential_relay"), [])
        self.assertEqual(self.alerts("suspected_credential_relay_high"), [])

    def test_cached_revoked_principal_is_rejected_and_counted_without_writes(self):
        self.store.rotate_customer_tokens(self.admin, "alice")
        for i in range(8):
            self.assert_reason("unauthorized", self.store.ingest, self.ingest, self.event(f"revoked-{i}"))
        base = self.alerts("revoked_credential")[0]
        self.assertEqual(base["count"], 8)
        self.assertEqual(self.alerts("authorization_rejection_burst")[0]["evidence"]["signal_counts"],
                         {"revoked_credential": 8})
        self.assertEqual(self.store._db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)

    def test_cached_disabled_principal_fails_until_explicit_admin_enable(self):
        self.store.set_customer_active(self.admin, "alice", False)
        for _ in range(2):
            self.assert_reason("unauthorized", self.store.ingest, self.ingest, self.event())
        self.assertEqual(self.alerts("disabled_customer")[0]["count"], 2)
        self.assertFalse(self.store.list_customers(self.admin)[0]["active"])
        self.store.set_customer_active(self.admin, "alice", True)
        self.assertEqual(self.store.ingest(self.ingest, self.event())["status"], "recorded")

    def test_refusal_logging_failure_never_admits_revoked_principal(self):
        self.store.rotate_customer_tokens(self.admin, "alice")
        self.store._db.execute("PRAGMA query_only=ON")
        try:
            self.assert_reason("audit_unavailable", self.store.ingest, self.ingest, self.event())
        finally:
            self.store._db.execute("PRAGMA query_only=OFF")
        self.assertEqual(self.store._db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)
        self.assertEqual(self.alerts(), [])
        self.assert_reason("unauthorized", self.store.ingest, self.ingest, self.event())
        self.assertEqual(self.alerts("revoked_credential")[0]["count"], 1)

    def test_multiple_authorization_results_correlate_only_to_verified_customer(self):
        self.store.ingest(self.ingest, self.event("original", text="original private message"))
        self.reject_binding(3)
        for _ in range(3):
            self.assert_reason("forbidden", self.store.list_events, self.ingest)
        for _ in range(2):
            self.assert_reason("event_conflict", self.store.ingest, self.ingest,
                               self.event("original", text="different private message"))
        alert = self.alerts("authorization_rejection_burst")[0]
        self.assertEqual(alert["customer_id"], "alice")
        self.assertEqual(alert["evidence"]["signal_counts"], {
            "binding_mismatch": 3, "credential_scope": 3, "event_id_conflict": 2,
        })
        self.assertNotIn("private message", json.dumps(self.alerts()))

    def test_normal_task_fanout_and_single_rejection_do_not_claim_sharing(self):
        self.start_tasks(6, keep_last=True)
        self.reject_concurrency(1)
        self.assertEqual(self.alerts("suspected_credential_relay"), [])
        self.assertEqual(self.alerts("suspected_credential_relay_high"), [])
        self.assertEqual(self.alerts("authorization_rejection_burst"), [])

    def test_granted_task_sessions_and_repeated_refusals_raise_review_not_ban(self):
        active = self.start_tasks(4, keep_last=True)
        self.reject_concurrency(5)
        alert = self.alerts("suspected_credential_relay")[0]
        self.assertEqual(alert["severity"], "review")
        self.assertEqual(alert["evidence"]["authorized_task_starts"], 4)
        self.assertEqual(alert["evidence"]["distinct_task_sessions"], 4)
        self.assertEqual(alert["evidence"]["rejected_requests"], 5)
        self.assertFalse(alert["evidence"]["automatic_customer_suspension"])
        self.assertIn("中断后未释放", alert["explanation"])
        self.assertTrue(self.store.list_customers(self.admin)[0]["active"])
        self.store.finish_execution(self.ingest, active, "completed")
        self.assertEqual(self.store.begin_execution(self.ingest, "blocked-task")["status"], "executing")

    def test_major_upgrade_has_new_id_and_is_pending_after_prior_delivery(self):
        self.start_tasks(4, keep_last=True)
        self.reject_concurrency(5)
        original = self.alerts("suspected_credential_relay")[0]
        self.store.acknowledge_alert(self.admin, original["id"])
        self.store.record_alert_delivery(self.admin, original["id"], delivered=True)
        self.reject_binding(3)
        high = self.alerts("suspected_credential_relay_high")[0]
        self.assertGreater(high["id"], original["id"])
        self.assertEqual(high["severity"], "high")
        self.assertEqual(high["evidence"]["previous_review_alert_id"], original["id"])
        pending = self.store.pending_alert_deliveries(self.admin, after=original["id"])
        self.assertIn(high["id"], {row["id"] for row in pending})
        self.assertNotIn(original["id"], {row["id"] for row in pending})
        old = self.alerts("suspected_credential_relay")[0]
        self.assertEqual(old["delivery_status"], "delivered")
        self.assertEqual(old["status"], "acknowledged")
        self.reject_binding(2)
        repeated = self.alerts("suspected_credential_relay_high")
        self.assertEqual(len(repeated), 1)
        self.assertEqual(repeated[0]["id"], high["id"])
        self.assertEqual(repeated[0]["evidence"]["authorization_rejections"], 5)

    def test_unexecuted_sessions_do_not_count_as_independent_task_activity(self):
        for i in range(10):
            self.store.ingest(self.ingest, self.event(f"draft-{i}", session_id=f"draft-session-{i}"))
        self.reject_binding(5)
        self.assertEqual(len(self.alerts("many_sessions")), 1)
        self.assertEqual(self.alerts("suspected_credential_relay"), [])
        self.assertEqual(self.alerts("suspected_credential_relay_high"), [])

    def test_control_and_approval_grants_are_excluded_from_task_fanout(self):
        self.start_tasks(6, kind="control", keep_last=True)
        for i in range(4):
            event_id = f"approval-{i}"
            self.store.ingest(self.ingest, self.event(event_id, kind="approval", session_id="task-5"))
            self.store.begin_execution(self.ingest, event_id)
            self.store.finish_execution(self.ingest, event_id, "completed")
        self.reject_concurrency(5)
        self.assertEqual(self.alerts("suspected_credential_relay"), [])
        self.assertEqual(self.alerts("suspected_credential_relay_high"), [])

    def test_approval_and_control_do_not_reobserve_an_existing_combined_alert(self):
        active = self.start_tasks(4, keep_last=True)
        self.reject_concurrency(5)
        before = self.alerts("suspected_credential_relay")[0]
        self.store.ingest(self.ingest, self.event("approval", kind="approval", session_id=active))
        self.store.begin_execution(self.ingest, "approval")
        self.store.finish_execution(self.ingest, "approval", "completed")
        self.store.finish_execution(self.ingest, active, "completed")
        self.start_tasks(1, kind="control", session_prefix="operator")
        after = self.alerts("suspected_credential_relay")[0]
        self.assertEqual(after["id"], before["id"])
        self.assertEqual(after["count"], before["count"])
        self.assertEqual(after["evidence"], before["evidence"])

    def test_other_customer_activity_cannot_complete_this_customers_threshold(self):
        bob = self.store.create_customer("bob", "Bob", "vm-bob", max_concurrency=1)
        bob_principal = self.store.authenticate(bob["ingest_token"])
        self.reject_binding(4)
        self.reject_binding(4, principal=bob_principal)
        self.assertEqual(self.alerts("authorization_rejection_burst"), [])
        self.reject_binding(4)
        bursts = self.alerts("authorization_rejection_burst")
        self.assertEqual([item["customer_id"] for item in bursts], ["alice"])
        self.assertEqual(bursts[0]["evidence"]["authorization_rejections"], 8)

    def test_window_boundary_resets_correlation_and_keeps_history(self):
        self.reject_binding(8)
        first = self.alerts("authorization_rejection_burst")[0]
        self.now = first["evidence"]["window_end"] + 1
        self.reject_binding()
        self.assertEqual(len(self.alerts("authorization_rejection_burst")), 1)
        latest = self.alerts("binding_mismatch")[0]
        self.assertEqual(latest["count"], 1)
        self.assertEqual(latest["evidence"]["aggregation_window_start"], first["evidence"]["window_end"])

    def test_old_task_grants_do_not_raise_new_windows_sharing_risk(self):
        self.start_tasks(4, keep_last=True)
        self.now = (int(self.now // 300) + 1) * 300 + 1
        self.reject_concurrency(5)
        self.assertEqual(self.alerts("suspected_credential_relay"), [])
        self.assertEqual(self.alerts("suspected_credential_relay_high"), [])

    def test_process_reopen_keeps_original_refusal_count(self):
        self.reject_binding(7)
        self.store.close()
        self.store = audit.AuditStore(self.directory, clock=lambda: self.now)
        self.addCleanup(self.store.close)
        self.admin = self.store.authenticate(self.admin_token)
        self.ingest = self.store.authenticate(self.alice["ingest_token"])
        self.reject_binding()
        burst = self.alerts("authorization_rejection_burst")[0]
        self.assertEqual(burst["evidence"]["authorization_rejections"], 8)
        self.assertEqual(self.alerts("binding_mismatch")[0]["count"], 8)

    def test_ordinary_retransmission_and_reads_do_not_create_observations(self):
        value = self.event(text="User discusses proxy resale, VPN and 10.0.0.1 as ordinary project text.")
        self.store.ingest(self.ingest, value)
        for _ in range(10):
            self.assertTrue(self.store.ingest(self.ingest, value)["duplicate"])
        self.store.begin_execution(self.ingest, value["event_id"])
        for _ in range(8):
            self.assert_reason("event_already_started", self.store.begin_execution, self.ingest, value["event_id"])
            self.store.list_events(self.admin)
        self.assertEqual(self.alerts(), [])

    def test_forged_principals_and_network_claims_cannot_incriminate_a_customer(self):
        for _ in range(10):
            forged = dict(self.ingest, customer_id="bob")
            self.assert_reason("unauthorized", self.store.ingest, forged, self.event())
        for field in ("ip", "source_ip", "forwarded_for", "device_id", "user_agent"):
            self.assert_reason("invalid_request", self.store.ingest, self.ingest,
                               self.event(**{field: "spoofed-client-claim"}))
        self.assertEqual(self.alerts(), [])

    def test_risk_scan_does_not_decrypt_text_or_publish_credentials(self):
        self.start_tasks(4, keep_last=True)
        self.store.ingest(self.ingest, self.event("blocked-task", session_id="blocked-session"))
        cipher = mock.Mock(wraps=self.store._cipher)
        cipher.decrypt.side_effect = AssertionError("risk must not decrypt content")
        with mock.patch.object(self.store, "_cipher", cipher):
            for _ in range(5):
                self.assert_reason("concurrency_limited", self.store.begin_execution, self.ingest, "blocked-task")
            self.reject_binding(3, binding="private-untrusted-environment-name")
        output = json.dumps(self.alerts(), ensure_ascii=False)
        for secret in (self.admin_token, self.alice["ingest_token"], self.alice["customer_token"],
                       self.event()["text"], "private-untrusted-environment-name", "blocked-session"):
            self.assertNotIn(secret, output)
        self.assertIn("human_review_required", output)
        self.assertIn("\"network_or_device_identity_used\": false", output)


class AuditRiskHTTPTests(HTTPAuditFixture):
    def setUp(self):
        super().setUp()
        # Freeze only the ledger clock so assertions cannot cross a five-minute
        # boundary while the real loopback server handles the requests.
        self.now = (int(self.store.clock() // 300) + 1) * 300 + 10
        self.store.clock = lambda: self.now
        self.login()
        self.agree()

    def test_http_violations_bind_to_actual_credential_and_show_admin_explanation(self):
        for _ in range(8):
            status, result, _ = self.request("POST", "/v1/events",
                self.event(binding_id="claimed-other-machine", customer_id="bob"),
                bearer=self.alice["ingest_token"], headers={
                    "X-Forwarded-For": "1.2.3.4, 5.6.7.8", "User-Agent": "untrusted-device-label",
                })
            self.assertEqual(status, 403, result)
        self.login(self.admin_token)
        status, result, _ = self.request(route="/api/alerts", browser=True)
        self.assertEqual(status, 200, result)
        bursts = [row for row in result["result"] if row["rule"] == "authorization_rejection_burst"]
        self.assertEqual(len(bursts), 1)
        self.assertEqual(bursts[0]["customer_id"], "alice")
        self.assertEqual(bursts[0]["evidence"]["authorization_rejections"], 8)
        self.assertIn("不证明转售", bursts[0]["explanation"])
        response = json.dumps(result, ensure_ascii=False)
        for untrusted in ("claimed-other-machine", "1.2.3.4", "5.6.7.8", "untrusted-device-label"):
            self.assertNotIn(untrusted, response)
        self.login(self.bob["customer_token"])
        status, result, _ = self.request(route="/api/alerts", browser=True)
        self.assertEqual(status, 403, result)

    def test_changing_forwarded_headers_does_not_create_risk_or_device_identity(self):
        for i in range(12):
            status, result, _ = self.request("POST", "/v1/events", self.event(f"normal-{i}"),
                bearer=self.alice["ingest_token"], headers={
                    "X-Forwarded-For": f"203.0.113.{i + 1}", "CF-Connecting-IP": f"198.51.100.{i + 1}",
                    "User-Agent": f"example-personal-device-{i}",
                })
            self.assertEqual(status, 200, result)
        self.login(self.admin_token)
        status, result, _ = self.request(route="/api/alerts", browser=True)
        self.assertEqual(status, 200, result)
        self.assertEqual(result["result"], [])

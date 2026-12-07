"""Content/relay alert adapters keep exact metadata scope; no external messages."""
import json
from unittest import mock

from provisioning import audit_notifications as notifications, audit_telegram as telegram, audit_semantic_review as review
from provisioning.common import write_json
from tests.test_audit_semantic_review import ReviewFixture, answer


class TranscriptAlertIntegrationTests(ReviewFixture):
    def test_content_and_relay_rules_are_deliverable_as_metadata_only(self):
        key = "123456789:" + "A" * 35
        config = self.root / "telegram.json"
        write_json(config, {"schema": 1, "kind": "red-magic-alert-telegram", "bot_token": key, "chat_id": "-1001234567890"})
        notifications.configure(self.state, self.store, self.admin, config)
        rules = ("content_policy_alert", "content_policy_block", "semantic_content_review",
                 "authorization_rejection_burst", "suspected_credential_relay", "suspected_credential_relay_high")
        for rule in rules:
            with self.store._transaction():
                self.store._alert("alice", rule, "high" if rule.endswith("high") or rule.endswith("block") else "review",
                    {"private_text": "SYNTHETIC_PRIVATE_CONVERSATION", "model_summary": "SYNTHETIC_PRIVATE_SUMMARY",
                     "proves_forwarding_or_resale": False}, correlate=False)
        payloads = []
        def accepted(token, target, payload, **kwargs):
            self.assertEqual(token, key.encode())
            self.assertEqual(set(payload["alert"]), {"id", "customer_id", "rule", "severity", "created_at", "last_seen", "count"})
            body = telegram._body(target, payload)
            for forbidden in ("SYNTHETIC_PRIVATE_CONVERSATION", "SYNTHETIC_PRIVATE_SUMMARY", key, self.admin_token):
                self.assertNotIn(forbidden, body.decode())
            payloads.append(payload)
            return {"accepted": True, "message_id": 1}
        with mock.patch.object(telegram, "send_message", side_effect=accepted):
            first = notifications.dispatch_once(self.state, self.store)
            second = notifications.dispatch_once(self.state, self.store)
        self.assertEqual(first["delivered"] + second["delivered"], len(rules))
        self.assertEqual({p["alert"]["rule"] for p in payloads}, set(rules))

    def test_actual_semantic_alert_uses_existing_notification_severity_contract(self):
        self.configure()
        rows = self.seed()
        result = {"schema": 1, "verdict": "review", "risk_level": "medium", "summary": "SYNTHETIC_PRIVATE_SUMMARY",
                  "findings": [{"rule_id": "example.rule", "reason": "SYNTHETIC_PRIVATE_REASON", "entry_ids": [rows[0]["entry_id"]]}]}
        self.assertEqual(review.dispatch_once(self.state, self.store, transport=lambda *a, **k: answer(result))["status"], "reviewed")
        alert = next(row for row in self.store.list_alerts(self.admin) if row["rule"] == "semantic_content_review")
        self.assertEqual(alert["severity"], "review")
        metadata = notifications._metadata({"after_alert_id": 0, "generation": "a" * 32}, alert)
        body = telegram._body("12345678", metadata)
        self.assertNotIn("SYNTHETIC_PRIVATE", body.decode())
        self.assertNotIn("findings", json.dumps(metadata))

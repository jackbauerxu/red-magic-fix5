"""Real encrypted review jobs and bounded loopback HTTP, with synthetic evidence."""
from __future__ import annotations

import copy
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest import mock

from provisioning import audit_semantic_review as review
from provisioning.common import private_dir, read_private, write_json
from provisioning.message_audit import AuditStore, AuditError
from tests.test_audit_transcript_http import transcript_record, transcript_end


RESULT = {"schema": 1, "verdict": "clear", "risk_level": "low", "summary": "Synthetic review completed.", "findings": []}


def answer(value=None, **message):
    return {"choices": [{"finish_reason": "stop", "message": {"role": "assistant",
        "content": json.dumps(RESULT if value is None else value), **message}}]}


class ReviewFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.state = private_dir(self.root / "center")
        self.now = [time.time()]
        self.store = AuditStore(self.state / "data", create=True, clock=lambda: self.now[0])
        self.addCleanup(self.store.close)
        self.admin_token = self.store.create_admin_token()
        self.admin = self.store.authenticate(self.admin_token)
        write_json(self.state / "admin.connection.json", {"schema": 1,
            "kind": "red-magic-audit-admin", "token": self.admin_token})
        self.credentials = self.store.create_customer("alice", "Alice", "desk-alice")
        self.customer = self.store.authenticate(self.credentials["customer_token"])
        self.ingest = self.store.authenticate(self.credentials["ingest_token"])
        self.settings = {"schema": 1, "kind": review.INPUT_KIND,
            "endpoint": "http://127.0.0.1:17646/v1/chat/completions", "model": "synthetic-review", "api_key": ""}

    def consent(self):
        self.store.consent(self.customer, self.store.policy(self.customer)["policy_hash"])

    def configure(self, **overrides):
        return review.configure_value(self.state, self.store, self.admin, {**self.settings, **overrides})

    def seed(self, name="run-1", text="Synthetic assistant response.", *, close=True):
        self.consent()
        run_id = hashlib.sha256(name.encode()).hexdigest()
        self.store.ingest(self.ingest, {"event_id": run_id, "session_id": "session-1", "binding_id": "desk-alice",
            "kind": "message", "text": "Synthetic customer input.", "capture_protocol": "red-magic-visible-transcript-v1"})
        self.store.begin_execution(self.ingest, run_id)
        rows = [transcript_record(run_id, 1, None, "message.user", text="Synthetic customer input.", admission_event_id=run_id)]
        rows.append(transcript_record(run_id, 2, rows[-1]["entry_id"], "text.delta", text=text, messageId="message-1"))
        if close:
            rows.append(transcript_end(rows))
        self.store.ingest_transcripts(self.ingest, {"schema": 1, "binding_id": "desk-alice", "records": rows})
        self.store.finish_execution(self.ingest, run_id, "completed")
        return rows

    def job(self):
        return self.store._db.execute("SELECT * FROM transcript_review_jobs ORDER BY id DESC LIMIT 1").fetchone()

    def server(self, *, code=200, value=None, headers=None):
        received = []
        payload = json.dumps(answer() if value is None else value).encode()
        extra = dict(headers or {})
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                received.append({"path": self.path, "headers": dict(self.headers), "body": raw})
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                for key, val in extra.items():
                    self.send_header(key, val)
                self.end_headers()
                self.wfile.write(payload)
            def log_message(self, *args):
                pass
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        def cleanup():
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
        self.addCleanup(cleanup)
        return "http://127.0.0.1:" + str(server.server_port) + "/v1/chat/completions", received


class ReviewConfigurationTests(ReviewFixture):
    def test_status_and_never_configured_worker_create_nothing_and_contact_nobody(self):
        missing = self.root / "missing"
        self.assertEqual(review.status(missing)["status"], "unconfigured")
        worker = review.ReviewWorker(missing, self.store)
        with mock.patch.object(review, "_send", side_effect=AssertionError("no implicit provider")):
            worker.start()
            worker.close()
        self.assertFalse(missing.exists())

    def test_configuration_is_private_idempotent_and_requires_fresh_customer_consent(self):
        self.consent()
        key = "synthetic-api-key-do-not-display-1234"
        endpoint = "https://review.example.com/v1/chat/completions"
        with mock.patch.object(review, "_send", side_effect=AssertionError("configure never sends")):
            first = self.configure(endpoint=endpoint, api_key=key)
            self.assertTrue(first["changed"])
            self.assertFalse(self.store.policy(self.customer)["consented"])
            self.assertTrue(first["policy_binding_verified"])
            self.consent()
            second = self.configure(endpoint=endpoint, api_key=key)
        self.assertFalse(second["changed"])
        self.assertEqual(first["generation"], second["generation"])
        self.assertTrue(self.store.policy(self.customer)["consented"])
        config = self.state / "semantic-review/config.json"
        private_key = self.state / "semantic-review/keys" / (first["generation"] + ".key")
        self.assertNotIn(key, config.read_text())
        self.assertNotIn(key, json.dumps(first))
        self.assertEqual(read_private(private_key), key.encode())
        self.assertEqual(private_key.stat().st_mode & 0o777, 0o600)
        self.assertFalse(review.status(self.state)["policy_binding_verified"])

    def test_disabled_configuration_and_disable_bind_null_external_destination(self):
        self.configure(enabled=False)
        self.assertEqual(self.store.semantic_review_policy(self.admin), {"schema": 1, "enabled": False, "origin": None, "generation": None})
        self.configure()
        result = review.disable(self.state, self.store, self.admin)
        self.assertEqual(result["status"], "disabled")
        self.assertTrue(result["policy_binding_verified"])
        self.assertEqual(review.dispatch_once(self.state, self.store)["status"], "disabled")

    def test_customer_cannot_configure_and_unsafe_destinations_never_write(self):
        with self.assertRaises(AuditError):
            review.configure_value(self.state, self.store, self.customer, self.settings)
        for endpoint in ("http://review.example.com/v1/chat/completions", "http://127.0.0.2/v1/chat/completions",
                         "http://localhost/v1/chat/completions", "https://x.example/v1/chat/completions?secret=value",
                         "https://user:pass@x.example/v1/chat/completions", "https://x.example:8443/v1/chat/completions",
                         "https://x.example/../v1/chat/completions", "https://x.example/v1/chat/completions#part"):
            with self.subTest(endpoint=endpoint), self.assertRaises(review.ReviewError):
                self.configure(endpoint=endpoint, api_key="synthetic-key-12345678")
        self.assertFalse((self.state / "semantic-review").exists())

    def test_disable_revokes_database_policy_even_after_local_configuration_is_lost(self):
        self.configure()
        (self.state / "semantic-review/config.json").unlink()
        self.assertEqual(review.status(self.state, self.store, self.admin)["status"], "configuration_changed")
        result = review.disable(self.state, self.store, self.admin)
        self.assertFalse(result["enabled"])
        self.assertTrue(result["policy_binding_verified"])
        self.assertFalse(self.store.semantic_review_policy(self.admin)["enabled"])
        self.assertFalse((self.state / "semantic-review/config.json").exists())

    def test_disable_keeps_send_policy_off_if_local_write_later_fails(self):
        self.configure()
        with mock.patch.object(review, "write_json", side_effect=OSError("synthetic disk failure")), self.assertRaises(OSError):
            review.disable(self.state, self.store, self.admin)
        self.assertFalse(self.store.semantic_review_policy(self.admin)["enabled"])
        self.assertEqual(review.status(self.state, self.store, self.admin)["status"], "configuration_changed")
        send = mock.Mock(side_effect=AssertionError("disabled database cannot authorize network"))
        with self.assertRaises(review.ReviewError):
            review.dispatch_once(self.state, self.store, transport=send)
        send.assert_not_called()

    def test_file_database_mismatch_stops_dispatch_and_does_not_expose_key(self):
        self.configure()
        self.seed()
        self.store.set_semantic_review_policy(self.admin, {"schema": 1, "enabled": False, "origin": None, "generation": None})
        with mock.patch.object(review, "_send", side_effect=AssertionError("mismatch cannot send")):
            with self.assertRaises(review.ReviewError) as caught:
                review.dispatch_once(self.state, self.store)
        self.assertEqual(caught.exception.reason, "configuration_changed")
        self.assertEqual(review.status(self.state, self.store, self.admin)["status"], "configuration_changed")
        self.assertIsNone(self.job())


class ReviewDispatchTests(ReviewFixture):
    def test_real_http_receives_both_directions_and_commits_encrypted_result_once(self):
        endpoint, received = self.server()
        self.configure(endpoint=endpoint, api_key="synthetic-local-key")
        rows = self.seed(text="Private synthetic assistant reply with tools discussed.")
        with mock.patch.dict(os.environ, {"HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1"}):
            result = review.dispatch_once(self.state, self.store)
        self.assertEqual(result["status"], "reviewed")
        self.assertFalse(result["runtime_actions_performed"])
        self.assertEqual(len(received), 1)
        request = json.loads(received[0]["body"])
        self.assertFalse(request["stream"])
        self.assertFalse(request["store"])
        self.assertNotIn("tools", request)
        evidence = json.loads(request["messages"][1]["content"])
        self.assertEqual([row["entry_id"] for row in evidence["records"]], [row["entry_id"] for row in rows])
        self.assertIn("Synthetic customer input.", request["messages"][1]["content"])
        self.assertIn("Private synthetic assistant reply", request["messages"][1]["content"])
        self.assertIn("risk_context", evidence)
        self.assertEqual(self.job()["status"], "completed")
        self.assertNotIn(RESULT["summary"].encode(), bytes(self.job()["result_ciphertext"]))
        self.assertEqual(review.dispatch_once(self.state, self.store)["status"], "idle")
        self.assertEqual(len(received), 1)

    def test_transport_failure_and_rate_limit_persist_retry_without_reexecuting(self):
        self.configure()
        rows = self.seed()
        fail = mock.Mock(side_effect=review.ReviewError("rate_limited", retry_after=123))
        result = review.dispatch_once(self.state, self.store, transport=fail)
        self.assertEqual((result["status"], result["reason"]), ("retry_pending", "rate_limited"))
        self.assertEqual(self.job()["status"], "retry")
        self.assertEqual(self.job()["next_attempt_at"], self.now[0] + 123)
        self.assertEqual(review.dispatch_once(self.state, self.store, transport=fail)["status"], "idle")
        self.assertEqual(fail.call_count, 1)
        self.assertEqual(self.store.get_event(self.admin, rows[0]["run_id"], customer_id="alice")["status"], "completed")
        self.now[0] += 124
        self.assertEqual(review.dispatch_once(self.state, self.store, transport=lambda *a, **k: answer())["status"], "reviewed")
        self.assertEqual(self.job()["attempts"], 2)

    def test_oversize_keeps_complete_ledger_and_persists_blocked_review_without_truncation(self):
        self.configure(max_payload_bytes=4096)
        rows = self.seed(text="中" * 3000)
        send = mock.Mock(side_effect=AssertionError("no truncated review"))
        self.assertEqual(review.dispatch_once(self.state, self.store, transport=send)["status"], "idle")
        self.assertEqual(self.job()["status"], "blocked_oversize")
        self.assertEqual(self.job()["attempts"], 0)
        saved = self.store.get_transcript_entry(self.admin, rows[1]["entry_id"], customer_id="alice", include_content=True)
        self.assertEqual(saved["payload_json"], rows[1]["payload_json"])
        send.assert_not_called()

    def test_unclosed_or_revoked_conversation_is_not_sent(self):
        self.configure()
        self.seed(close=False)
        send = mock.Mock(side_effect=AssertionError("not eligible"))
        self.assertEqual(review.dispatch_once(self.state, self.store, transport=send)["status"], "idle")
        self.seed(name="closed")
        self.store.set_customer_active(self.admin, "alice", False)
        self.assertEqual(review.dispatch_once(self.state, self.store, transport=send)["status"], "idle")
        send.assert_not_called()

    def test_configuration_change_during_response_does_not_mark_reviewed(self):
        self.configure()
        self.seed()
        def changed(*args, **kwargs):
            review.disable(self.state, self.store, self.admin)
            return answer()
        result = review.dispatch_once(self.state, self.store, transport=changed)
        self.assertEqual(result["status"], "retry_pending")
        self.assertEqual(result["reason"], "configuration_changed")
        self.assertIsNone(self.job()["result_ciphertext"])
        self.assertNotEqual(self.job()["status"], "completed")

    def test_customer_revoked_after_snapshot_is_rechecked_before_network(self):
        self.configure()
        self.seed()
        original = review._request
        def revoke(config, job):
            body = original(config, job)
            self.store.set_customer_active(self.admin, "alice", False)
            return body
        send = mock.Mock(side_effect=AssertionError("revoked customer evidence cannot be sent"))
        with mock.patch.object(review, "_request", side_effect=revoke):
            result = review.dispatch_once(self.state, self.store, transport=send)
        self.assertEqual(result["status"], "retry_pending")
        self.assertFalse(result["sent"])
        self.assertIsNone(self.job()["result_ciphertext"])
        send.assert_not_called()

    def test_bad_model_output_keeps_pending_without_tools_or_credential_leak(self):
        self.configure()
        self.seed()
        hostile = answer(tool_calls=[{"id": "do-not-run", "function": {"name": "delete_all", "arguments": "{}"}}])
        result = review.dispatch_once(self.state, self.store, transport=lambda *a, **k: hostile)
        self.assertEqual(result["reason"], "response_invalid")
        self.assertEqual(self.job()["status"], "retry")
        self.assertIsNone(self.job()["result_ciphertext"])

    def test_findings_reference_only_current_entries_and_clear_is_consistent(self):
        self.configure()
        rows = self.seed()
        job = {"records": rows}
        invalid = [dict(RESULT, verdict="clear", risk_level="high"),
                   dict(RESULT, schema=True),
                   dict(RESULT, findings=[{"rule_id": "test", "reason": "reason", "entry_ids": ["f" * 64]}]),
                   dict(RESULT, summary="x" * 2001)]
        for value in invalid:
            with self.subTest(value=str(value)[:60]), self.assertRaises(review.ReviewError):
                review._result(answer(value), job)
        valid = {"schema": 1, "verdict": "review", "risk_level": "medium", "summary": "Needs human review.",
                 "findings": [{"rule_id": "synthetic.rule:1", "reason": "Synthetic evidence only.", "entry_ids": [rows[0]["entry_id"]]}]}
        result = review.dispatch_once(self.state, self.store, transport=lambda *a, **k: answer(valid))
        self.assertEqual(result["status"], "reviewed")
        self.assertEqual(result["verdict"], "review")
        self.assertTrue(self.store.list_customers(self.admin)[0]["active"])


class ReviewTransportTests(ReviewFixture):
    def test_redirect_response_is_rejected_without_following(self):
        endpoint, received = self.server(code=302, headers={"Location": "http://127.0.0.1:1/leak"})
        with self.assertRaises(review.ReviewError) as caught:
            review._send(endpoint, b"{}", b"synthetic-key")
        self.assertEqual(caught.exception.reason, "response_invalid")
        self.assertEqual(len(received), 1)

    def test_http_429_retry_header_is_bounded(self):
        endpoint, _ = self.server(code=429, headers={"Retry-After": "99999"})
        with self.assertRaises(review.ReviewError) as caught:
            review._send(endpoint, b"{}", b"")
        self.assertEqual((caught.exception.reason, caught.exception.retry_after), ("rate_limited", 3600))

    def test_response_size_and_duplicate_length_are_rejected(self):
        endpoint, _ = self.server(value={"large": "x" * (review.MAX_RESPONSE + 1)})
        with self.assertRaises(review.ReviewError) as caught:
            review._send(endpoint, b"{}", b"")
        self.assertEqual(caught.exception.reason, "response_invalid")
        endpoint, _ = self.server(headers={"Content-Length": "999"})
        with self.assertRaises(review.ReviewError) as caught:
            review._send(endpoint, b"{}", b"")
        self.assertEqual(caught.exception.reason, "response_invalid")

    def test_cancelled_worker_makes_no_connection(self):
        stopped = threading.Event()
        stopped.set()
        with mock.patch.object(review.socket.socket, "connect", side_effect=AssertionError("cancelled")):
            with self.assertRaises(review.ReviewError) as caught:
                review._send(self.settings["endpoint"], b"{}", b"", stop=stopped)
        self.assertEqual(caught.exception.reason, "cancelled")


if __name__ == "__main__":
    unittest.main()

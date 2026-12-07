"""Real authenticated loopback HTTP and encrypted-store transcript integration.

Only synthetic visible events are ingested. No model, provider, public proxy or
notification endpoint is contacted, and no production installation is changed.
"""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock

from provisioning import audit_service as web
from provisioning.message_audit import AuditStore
from tests.test_audit_service import AuditFixture


PROTOCOL = "red-magic-visible-transcript-v1"
SOURCE_RUN = "01234567-89ab-4cde-8123-456789abcdef"


def transcript_record(run_id, sequence, previous_id, kind, *, session="session-1", binding="desk-alice", **payload):
    raw = json.dumps({"type": kind, "source_run_id": SOURCE_RUN, **payload},
                     ensure_ascii=False, separators=(",", ":"))
    sha = hashlib.sha256(raw.encode()).hexdigest()
    identity = "\n".join((binding, run_id, str(sequence), previous_id or "", kind, sha))
    return {"entry_id": hashlib.sha256(identity.encode()).hexdigest(), "parent_event_id": run_id,
            "session_id": session, "run_id": run_id, "sequence": sequence, "previous_id": previous_id,
            "kind": kind, "payload_json": raw, "payload_sha256": sha}


def transcript_end(records, *, binding="desk-alice", complete=True, reason=None):
    head = "0" * 64
    for record in records:
        head = hashlib.sha256((head + "\n" + record["entry_id"]).encode()).hexdigest()
    last = records[-1]
    return transcript_record(last["run_id"], last["sequence"] + 1, last["entry_id"], "transcript.end",
        session=last["session_id"], binding=binding, complete=complete, reason=reason,
        status="completed" if complete else "interrupted", previous_sequence=last["sequence"],
        previous_entry_id=last["entry_id"], chain_sha256=head)


class TranscriptHTTPFixture(AuditFixture):
    def consent_for(self, credentials=None):
        selected = credentials or self.alice
        self.login(selected["customer_token"])
        principal = self.store.authenticate(selected["customer_token"])
        policy = self.store.policy(principal)
        if not policy["consented"]:
            self.agree()

    def begin_run(self, name="first", *, credentials=None, session="session-1", text="请说明项目结构。"):
        selected = credentials or self.alice
        self.consent_for(selected)
        run_id = hashlib.sha256(name.encode()).hexdigest()
        binding = selected["binding_id"]
        code, body, _ = self.request("POST", "/v1/events", {
            "event_id": run_id, "session_id": session, "binding_id": binding,
            "kind": "message", "text": text, "capture_protocol": PROTOCOL}, bearer=selected["ingest_token"])
        self.assertEqual(code, 200, body)
        code, body, _ = self.request("POST", "/v1/events/" + run_id + "/begin",
            {"capture_protocol": PROTOCOL}, bearer=selected["ingest_token"])
        self.assertEqual(code, 200, body)
        return run_id

    def post_records(self, records, *, credentials=None, binding=None, **kwargs):
        selected = credentials or self.alice
        return self.request("POST", "/v1/transcripts", {
            "schema": 1, "binding_id": binding or selected["binding_id"], "records": records},
            bearer=selected["ingest_token"], **kwargs)

    def seed(self, name="first", *, credentials=None, session="session-1", raw_text="这是助手的完整可见回复。", end=True):
        selected = credentials or self.alice
        run_id = self.begin_run(name, credentials=selected, session=session)
        first = transcript_record(run_id, 1, None, "message.user", session=session,
            binding=selected["binding_id"], text="请说明项目结构。", admission_event_id=run_id)
        second = transcript_record(run_id, 2, first["entry_id"], "text.delta", session=session,
            binding=selected["binding_id"], text=raw_text, messageId="reply-1")
        rows = [first, second]
        if end:
            rows.append(transcript_end(rows, binding=selected["binding_id"]))
        code, result, _ = self.post_records(rows, credentials=selected)
        self.assertEqual(code, 200, result)
        code, result, _ = self.request("POST", "/v1/events/" + run_id + "/finish", {"status": "completed"},
            bearer=selected["ingest_token"])
        self.assertEqual(code, 200, result)
        return rows

    ADMIN_ONLY_READS = ("/api/transcripts/status", "/api/transcripts/sessions", "/api/transcripts/entries/")

    def get_result(self, route):
        # fix5: message/session reads are administrator-only. Read them in a
        # temporary admin browser session (customer cookie is restored after).
        saved = (self.cookie, self.csrf)
        if route.startswith(self.ADMIN_ONLY_READS):
            self.login(self.admin_token)
            if (route.startswith(("/api/transcripts/sessions/", "/api/transcripts/entries/"))
                    and "customer_id=" not in route):
                route += ("&" if "?" in route else "?") + "customer_id=alice"
        try:
            code, data, headers = self.request(route=route, browser=True)
        finally:
            self.cookie, self.csrf = saved
        self.assertEqual(code, 200, data)
        return data["result"]


class AuditTranscriptHTTPTests(TranscriptHTTPFixture):
    def test_capabilities_requires_current_consent_and_fixed_ingest_scope(self):
        body = {"schema": 1, "binding_id": "desk-alice", "protocol": PROTOCOL}
        code, result, _ = self.request("POST", "/v1/transcripts/capabilities", body, bearer=self.alice["ingest_token"])
        self.assertEqual(code, 428, result)
        self.consent_for()
        code, result, _ = self.request("POST", "/v1/transcripts/capabilities", body, bearer=self.alice["ingest_token"])
        self.assertEqual(code, 200, result)
        self.assertEqual((result["result"]["customer_id"], result["result"]["binding_id"]), ("alice", "desk-alice"))
        self.assertEqual(result["result"]["protocol"], PROTOCOL)
        self.assertEqual(result["result"]["max_records"], 32)
        self.assertEqual(self.request("POST", "/v1/transcripts/capabilities", {}, bearer=self.alice["ingest_token"])[0], 400)
        self.assertEqual(self.request("POST", "/v1/transcripts/capabilities", {**body, "binding_id": "desk-bob"}, bearer=self.alice["ingest_token"])[0], 403)
        self.assertEqual(self.request("POST", "/v1/transcripts/capabilities", body, bearer=self.admin_token)[0], 403)

    def test_roundtrip_preserves_both_sides_and_idempotent_ack(self):
        rows = self.seed(raw_text="回复保留换行\n第二行🙂 <img src=x onerror=alert(1)>")
        code, data, _ = self.post_records(rows)
        self.assertEqual(code, 200, data)
        self.assertTrue(all(row["duplicate"] for row in data["result"]["accepted"]))
        self.assertEqual([row["entry_id"] for row in data["result"]["accepted"]], [row["entry_id"] for row in rows])
        data = self.get_result("/api/transcripts/sessions/session-1?customer_id=alice")
        self.assertEqual([row["kind"] for row in data["items"]], ["message.user", "text.delta", "transcript.end"])
        self.assertEqual(data["runs"][0]["status"], "complete")
        self.assertEqual(json.loads(data["items"][1]["payload_json"])["text"], "回复保留换行\n第二行🙂 <img src=x onerror=alert(1)>")
        self.assertEqual(self.get_result("/api/transcripts/status")["entries"], 3)

    def test_session_and_entry_pagination_uses_stored_ids_across_runs(self):
        self.seed("a", session="session-1")
        self.seed("b", session="session-1")
        self.seed("c", session="session-2")
        page = self.get_result("/api/transcripts/sessions?limit=1")
        self.assertEqual(len(page["items"]), 1)
        following = self.get_result("/api/transcripts/sessions?limit=1&cursor=" + str(page["next_cursor"]))
        self.assertNotEqual(page["items"][0]["session_id"], following["items"][0]["session_id"])
        rows, cursor = [], None
        for _ in range(4):
            page = self.get_result("/api/transcripts/sessions/session-1?limit=2" + ("&cursor=" + str(cursor) if cursor else ""))
            rows.extend(page["items"])
            cursor = page["next_cursor"]
            if cursor is None:
                break
        self.assertEqual([row["sequence"] for row in rows], [1, 2, 3, 1, 2, 3])
        self.assertEqual(len({row["id"] for row in rows}), 6)
        self.assertIsNone(cursor)

    def message_read_routes(self, owner="alice"):
        """Every endpoint that returns message or session records (fix5: admin only)."""
        alice = self.seed_rows
        event_id = hashlib.sha256(b"alice").hexdigest()
        entry = alice[1]["entry_id"]
        return ("/api/events", "/api/events?limit=5",
                "/api/events/" + event_id, "/api/events/" + event_id + "?customer_id=" + owner,
                "/api/transcripts/status", "/api/transcripts/status?customer_id=" + owner,
                "/api/transcripts/sessions", "/api/transcripts/sessions?customer_id=" + owner,
                "/api/transcripts/sessions/session-1", "/api/transcripts/sessions/session-1?customer_id=" + owner,
                "/api/transcripts/entries/" + entry + "?customer_id=" + owner,
                "/api/transcripts/entries/" + entry + "?customer_id=" + owner + "&include_content=1")

    def test_customers_cannot_read_any_message_or_session_record_admin_still_can(self):
        self.seed_rows = self.seed("alice")
        self.seed("bob", credentials=self.bob)
        routes = self.message_read_routes()
        marker = "请说明项目结构。"
        # alice reading her own data, bob reading alice's data: both refused on every route.
        for who in (self.alice, self.bob):
            self.login(who["customer_token"])
            for route in routes:
                code, data, _ = self.request(route=route, browser=True)
                self.assertEqual(code, 403, (who["customer_id"], route, data))
                self.assertEqual(data["error"]["code"], "forbidden", route)
                self.assertNotIn(marker, json.dumps(data, ensure_ascii=False), route)
            # customers keep login, session identity, policy and consent withdrawal
            self.assertEqual(self.request(route="/api/session", browser=True)[0], 200)
            self.assertEqual(self.request(route="/api/policy", browser=True)[0], 200)
        # alice's ingest credential and a missing credential are refused too.
        for route in routes:
            self.assertEqual(self.request(route=route, bearer=self.alice["ingest_token"])[0], 403, route)
            self.assertEqual(self.request(route=route)[0], 401, route)
        # administrator access is unchanged.
        self.login(self.admin_token)
        for route in routes:
            code, data, _ = self.request(route=route, browser=True)
            if "customer_id=" in route or route in ("/api/events", "/api/events?limit=5", "/api/transcripts/status", "/api/transcripts/sessions"):
                self.assertEqual(code, 200, (route, data))
            else:  # admin must name the customer for single-record routes (unchanged behaviour)
                self.assertEqual(code, 400, (route, data))
        rows = self.get_result("/api/transcripts/sessions")["items"]
        self.assertEqual({row["customer_id"] for row in rows}, {"alice", "bob"})
        self.assertIn(marker, json.dumps(self.get_result("/api/events/" + hashlib.sha256(b"alice").hexdigest() + "?customer_id=alice"), ensure_ascii=False))

    def test_customer_can_still_withdraw_consent_but_not_read_afterwards(self):
        self.seed("alice")
        self.login(self.alice["customer_token"])
        policy = self.request(route="/api/policy", browser=True)[1]["result"]
        self.assertTrue(policy["consented"])
        code, data, _ = self.request("POST", "/api/consent", {"policy_hash": policy["policy_hash"], "accepted": False}, browser=True)
        self.assertEqual(code, 200, data)
        self.assertEqual(self.request(route="/api/events", browser=True)[0], 403)

    def test_original_content_is_explicit_authorized_and_default_preview_redacted(self):
        secret = "sk-ant-" + "A" * 32
        rows = self.seed(raw_text="测试凭据 " + secret)
        preview = self.get_result("/api/transcripts/sessions/session-1")
        self.assertNotIn(secret, json.dumps(preview))
        original = self.get_result("/api/transcripts/entries/" + rows[1]["entry_id"] + "?include_content=1")
        self.assertEqual(original["payload_json"], rows[1]["payload_json"])
        self.assertIn(secret, original["payload_json"])
        self.login(self.bob["customer_token"])
        self.assertEqual(self.request(route="/api/transcripts/entries/" + rows[1]["entry_id"] + "?customer_id=alice&include_content=1", browser=True)[0], 403)

    def test_unreceived_open_and_incomplete_are_distinct_states(self):
        self.consent_for()
        empty = self.get_result("/api/transcripts/status")
        self.assertEqual(empty["entries"], 0)
        rows = self.seed(end=False)
        self.assertEqual(self.get_result("/api/transcripts/status")["open_runs"], 1)
        end = transcript_end(rows, complete=False, reason="capture_interrupted")
        code, data, _ = self.post_records([end])
        self.assertEqual(code, 200, data)
        state = self.get_result("/api/transcripts/status")
        self.assertEqual((state["complete_runs"], state["incomplete_runs"], state["open_runs"]), (0, 1, 0))

    def test_forged_record_wrong_binding_and_sequence_gap_are_not_acknowledged(self):
        run_id = self.begin_run()
        first = transcript_record(run_id, 1, None, "message.user", text="hello", admission_event_id=run_id)
        bad = {**first, "payload_json": first["payload_json"] + " "}
        self.assertEqual(self.post_records([bad])[0], 409)
        other_binding = transcript_record(run_id, 1, None, "message.user", binding="desk-bob",
                                          text="hello", admission_event_id=run_id)
        self.assertEqual(self.post_records([other_binding], binding="desk-bob")[0], 403)
        later = transcript_record(run_id, 2, first["entry_id"], "text.delta", text="late")
        self.assertEqual(self.post_records([later])[0], 409)
        self.assertEqual(self.get_result("/api/transcripts/status")["entries"], 0)
        self.assertEqual(self.post_records([first, later])[0], 200)

    def test_ingest_scope_never_accepts_browser_cookie_or_view_credentials(self):
        run_id = self.begin_run()
        first = transcript_record(run_id, 1, None, "message.user", text="hello", admission_event_id=run_id)
        body = {"schema": 1, "binding_id": "desk-alice", "records": [first]}
        self.assertEqual(self.request("POST", "/v1/transcripts", body, browser=True)[0], 403)
        self.assertEqual(self.request("POST", "/v1/transcripts", body, bearer=self.alice["customer_token"])[0], 403)
        self.assertEqual(self.request("POST", "/v1/transcripts", body, bearer=self.admin_token)[0], 403)
        self.assertEqual(self.post_records([first], headers={"Cookie": self.cookie})[0], 403)
        self.assertEqual(self.request(route="/api/transcripts/sessions", bearer=self.alice["ingest_token"])[0], 403)

    def test_host_origin_csrf_queries_and_payload_limits_remain_strict(self):
        self.consent_for()
        for query in ("limit=0", "limit=101", "cursor=0", "cursor=-1", "cursor=9223372036854775808",
                      "limit=1&limit=2", "customer_id=", "other=value"):
            self.assertEqual(self.request(route="/api/transcripts/sessions?" + query, browser=True)[0], 400, query)
        self.assertEqual(self.request(route="/api/transcripts/status", browser=True, headers={"Host": "attacker.invalid"})[0], 403)
        self.assertEqual(self.request("POST", "/v1/transcripts?x=1", {}, bearer=self.alice["ingest_token"])[0], 400)
        self.assertEqual(self.request("POST", "/v1/transcripts", {}, bearer=self.alice["ingest_token"], headers={"Content-Length": str(web.BODY_LIMIT + 1)})[0], 413)
        self.login(self.admin_token)
        settings = self.get_result("/api/transcripts/review-policy")["settings"]
        self.assertEqual(self.request("POST", "/api/transcripts/review-policy", settings, browser=True, headers={"Origin": "https://attacker.invalid"})[0], 403)
        self.assertEqual(self.request("POST", "/api/transcripts/review-policy", settings, browser=True, headers={web.CSRF_HEADER: "wrong"})[0], 403)

    def test_actual_center_address_is_configured_not_forwarded(self):
        self.login(self.admin_token)
        code, data, _ = self.request(route="/api/transcripts/status", browser=True,
            headers={"Forwarded": "host=attacker.invalid;proto=https", "X-Forwarded-Host": "attacker.invalid", "X-Forwarded-Proto": "https"})
        self.assertEqual(code, 200, data)
        center = data["result"]["central"]
        self.assertEqual(center["configured_origin"], self.server.origin)
        self.assertEqual(center["deployment_status"], "local_only")
        self.assertFalse(center["external_connectivity_verified"])
        self.assertNotIn("attacker", json.dumps(data))
        self.server.public_origin = web.normalize_public_origin("https://records.example.test")
        center = self.get_result("/api/transcripts/status")["central"]
        self.assertEqual(center["configured_origin"], "https://records.example.test")
        self.assertTrue(center["public_origin_configured"])
        self.assertFalse(center["external_connectivity_verified"])

    def test_review_policy_is_admin_only_and_stops_new_input_without_replaying(self):
        self.consent_for()
        self.assertEqual(self.request(route="/api/transcripts/review-policy", browser=True)[0], 403)
        self.assertEqual(self.request("POST", "/api/transcripts/review-policy", {}, browser=True)[0], 403)
        self.login(self.admin_token)
        settings = {"schema": 1, "enabled": True, "credential_action": "alert", "rules": [
            {"id": "fixture_block", "name": "禁止测试片段", "pattern": "FIXTURE_BLOCK", "action": "block",
             "case_sensitive": True, "roles": ["user"]}]}
        code, data, _ = self.request("POST", "/api/transcripts/review-policy", settings, browser=True)
        self.assertEqual(code, 200, data)
        self.assertEqual(data["result"]["settings"], settings)
        code, data, _ = self.request("POST", "/v1/events", {"event_id": hashlib.sha256(b"blocked").hexdigest(),
            "session_id": "session-1", "binding_id": "desk-alice", "kind": "message",
            "text": "FIXTURE_BLOCK", "capture_protocol": PROTOCOL}, bearer=self.alice["ingest_token"])
        self.assertEqual(code, 403, data)
        self.assertEqual(self.store.stats(self.admin)["executing"], 0)
        self.assertEqual(self.get_result("/api/transcripts/status")["entries"], 0)

    def test_invalid_review_configuration_does_not_replace_existing_policy(self):
        self.login(self.admin_token)
        before = self.get_result("/api/transcripts/review-policy")
        invalid = copy.deepcopy(before["settings"])
        invalid["rules"] = [{"id": "bad", "name": "bad", "pattern": "x", "action": "execute", "case_sensitive": False, "roles": ["user"]}]
        code, data, _ = self.request("POST", "/api/transcripts/review-policy", invalid, browser=True)
        self.assertEqual(code, 400, data)
        after = self.get_result("/api/transcripts/review-policy")
        self.assertEqual(before, after)

    def test_revoked_view_session_stops_content_reads_immediately(self):
        rows = self.seed()
        principal = self.store.authenticate(self.alice["customer_token"])
        with self.store._transaction():
            self.store._db.execute("UPDATE tokens SET active=0 WHERE token_id=?", (principal["token_id"],))
        code, data, _ = self.request(route="/api/transcripts/entries/" + rows[1]["entry_id"] + "?include_content=1", browser=True)
        self.assertIn(code, {401, 403})
        self.assertNotIn("完整可见回复", json.dumps(data, ensure_ascii=False))

    def test_long_visible_event_is_not_complete_until_authorized_reassembly(self):
        run_id = self.begin_run("long")
        original = json.dumps({"type": "text.delta", "source_run_id": SOURCE_RUN,
            "messageId": "large-reply", "text": "ARCHIVE-LONG-VISIBLE-" * 4000}, separators=(",", ":"))
        original_sha = hashlib.sha256(original.encode()).hexdigest()
        group_id = hashlib.sha256((run_id + "\n2\n" + original_sha).encode()).hexdigest()
        chunks = [original[start:start + 8000] for start in range(0, len(original), 8000)]
        records = [transcript_record(run_id, 1, None, "message.user", text="请完整解释。", admission_event_id=run_id)]
        for index, chunk in enumerate(chunks):
            records.append(transcript_record(run_id, index + 2, records[-1]["entry_id"],
                "transcript.part", source_kind="text.delta", group_id=group_id, part=index + 1,
                parts=len(chunks), payload_sha256=original_sha, payload_bytes=len(original.encode()), text=chunk))
        code, data, _ = self.post_records(records[:2])
        self.assertEqual(code, 200, data)
        self.assertEqual(data["result"]["accepted"][1]["review"]["status"], "pending")
        incomplete = self.get_result("/api/transcripts/entries/" + records[1]["entry_id"] + "?include_content=1")
        self.assertEqual(incomplete["assembly_status"], "incomplete")
        self.assertIsNone(incomplete["assembled"])
        code, data, _ = self.post_records(records[2:])
        self.assertEqual(code, 200, data)
        preview = self.get_result("/api/transcripts/sessions/session-1")
        self.assertNotIn("ARCHIVE-LONG-VISIBLE", json.dumps(preview))
        completed = self.get_result("/api/transcripts/entries/" + records[1]["entry_id"] + "?include_content=1")
        self.assertEqual(completed["assembly_status"], "complete")
        self.assertEqual(completed["assembled"]["payload_json"], original)
        self.assertEqual(completed["assembled"]["payload_sha256"], original_sha)
        self.assertEqual(self.get_result("/api/transcripts/status")["open_runs"], 1)
        code, response, _ = self.post_records([transcript_end(records)])
        self.assertEqual(code, 200, response)
        self.assertEqual(self.get_result("/api/transcripts/status")["complete_runs"], 1)

    def test_ciphertext_tampering_fails_without_returning_untrusted_content(self):
        rows = self.seed()
        with self.store._transaction():
            self.store._db.execute("UPDATE transcript_entries SET ciphertext=? WHERE entry_id=?", (b"tampered", rows[1]["entry_id"]))
        self.login(self.admin_token)
        code, data, _ = self.request(route="/api/transcripts/entries/" + rows[1]["entry_id"] + "?customer_id=alice&include_content=1", browser=True)
        self.assertEqual(code, 503, data)
        self.assertEqual(data["error"]["code"], "content_integrity_failed")
        self.assertNotIn("完整可见回复", json.dumps(data, ensure_ascii=False))

    def test_valid_colon_session_identifier_is_readable_without_encoded_path(self):
        self.seed("colon", session="run:one")
        data = self.get_result("/api/transcripts/sessions/run:one")
        self.assertEqual(len(data["items"]), 3)


class AuditSemanticHTTPTests(TranscriptHTTPFixture):
    """Real private configuration and consent changes, with no outbound job."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name) / "center"
        self.state.mkdir(mode=0o700)
        self.store = AuditStore(self.state / "data", create=True)
        self.addCleanup(self.store.close)
        self.admin_token = self.store.create_admin_token()
        self.admin = self.store.authenticate(self.admin_token)
        self.alice = self.store.create_customer("alice", "客户甲", "desk-alice")
        self.bob = self.store.create_customer("bob", "客户乙", "desk-bob")
        patcher = mock.patch("provisioning.audit_semantic_review._send", side_effect=AssertionError("No external request is authorized by this test"))
        self.transport = patcher.start()
        self.addCleanup(patcher.stop)
        self.server = web.create_server(self.store, port=0, installation_dir=self.state)
        self.thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=.01), daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)
        self.cookie = self.csrf = None

    def configuration(self):
        return {"schema": 1, "kind": "red-magic-semantic-review-config",
                "endpoint": "https://review.example.com/v1/chat/completions", "model": "fixture-review-model",
                "api_key": "fixture-only-private-review-key-2026", "enabled": True}

    def test_unconfigured_worker_is_idle_and_browser_status_has_no_target_or_key(self):
        self.login(self.admin_token)
        data = self.get_result("/api/transcripts/semantic-review")
        self.assertFalse(data["configured"])
        self.assertFalse(data["enabled"])
        self.assertTrue(data["configuration_available"])
        self.assertTrue(data["running"])
        self.assertNotIn("api_key", json.dumps(data))
        self.assertFalse(self.get_result("/api/stats")["semantic_review"]["enabled"])
        self.transport.assert_not_called()

    def test_admin_configuration_requires_new_customer_consent_and_disable_stays_private(self):
        self.consent_for()
        self.login(self.admin_token)
        body = self.configuration()
        code, data, _ = self.request("POST", "/api/transcripts/semantic-review/configure", body, browser=True)
        self.assertEqual(code, 200, data)
        self.assertTrue(data["result"]["customer_consent_required"])
        self.assertFalse(data["result"]["network_request_sent"])
        self.assertNotIn(body["api_key"], json.dumps(data))
        info = self.get_result("/api/transcripts/semantic-review")
        self.assertEqual(info["origin"], "https://review.example.com")
        self.assertTrue(info["enabled"])
        self.assertNotIn(body["api_key"], json.dumps(info))
        code, data, _ = self.request("POST", "/v1/transcripts/capabilities", {
            "schema": 1, "binding_id": "desk-alice", "protocol": PROTOCOL}, bearer=self.alice["ingest_token"])
        self.assertEqual(code, 428, data)
        code, data, _ = self.request("POST", "/api/transcripts/semantic-review/disable", {}, browser=True)
        self.assertEqual(code, 200, data)
        self.assertFalse(data["result"]["enabled"])
        self.assertFalse(self.get_result("/api/transcripts/semantic-review")["enabled"])
        self.transport.assert_not_called()

    def test_customer_wrong_origin_and_invalid_target_cannot_configure(self):
        self.login(self.alice["customer_token"])
        self.assertEqual(self.request(route="/api/transcripts/semantic-review", browser=True)[0], 403)
        self.assertEqual(self.request("POST", "/api/transcripts/semantic-review/configure", self.configuration(), browser=True)[0], 403)
        self.assertEqual(self.request("POST", "/api/transcripts/semantic-review/disable", {}, browser=True)[0], 403)
        self.login(self.admin_token)
        self.assertEqual(self.request("POST", "/api/transcripts/semantic-review/configure", self.configuration(), browser=True,
                                      headers={web.CSRF_HEADER: "wrong"})[0], 403)
        self.assertEqual(self.request("POST", "/api/transcripts/semantic-review/configure", self.configuration(), browser=True,
                                      headers={"Origin": "https://attacker.invalid"})[0], 403)
        invalid = {**self.configuration(), "endpoint": "http://remote.example.test/v1/chat/completions"}
        code, data, _ = self.request("POST", "/api/transcripts/semantic-review/configure", invalid, browser=True)
        self.assertNotEqual(code, 200, data)
        self.assertNotIn(invalid["api_key"], json.dumps(data))
        self.assertFalse(self.get_result("/api/transcripts/semantic-review")["configured"])
        self.transport.assert_not_called()

    def test_optional_status_failure_does_not_break_central_stats_or_leak_details(self):
        self.login(self.admin_token)
        with mock.patch("provisioning.audit_semantic_review.status", side_effect=RuntimeError("private review-key material")):
            code, data, _ = self.request(route="/api/stats", browser=True)
        self.assertEqual(code, 200, data)
        self.assertEqual(data["result"]["semantic_review"]["status"], "unavailable")
        self.assertIsNone(data["result"]["semantic_review"]["enabled"])
        self.assertNotIn("review-key", json.dumps(data))
        self.assertEqual(data["result"]["events"], 0)


if __name__ == "__main__":
    unittest.main()

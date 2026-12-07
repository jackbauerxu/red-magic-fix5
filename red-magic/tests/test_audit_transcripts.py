"""Actual SQLite, AES-GCM, deterministic review and protocol chain checks.

No model, network transport or real customer data is used. The adapter evidence
is explicitly synthetic, while persistence, migration and review leases are real.
"""
import base64
import hashlib
import json
import sqlite3
from unittest import mock

from provisioning import audit_content_review as review
from provisioning import audit_transcripts as transcripts
from provisioning import message_audit as audit
from test_message_audit import AuditFixture


def raw_json(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


class TranscriptFixture(AuditFixture):
    def setUp(self):
        super().setUp()
        self.run = "a" * 64
        self.source = "native-run-a"
        self.rows = []
        self.consent()
        self.store.ingest(self.ingest, self.event(self.run))
        self.store.begin_execution(self.ingest, self.run, audit.CAPTURE_PROTOCOL)

    def entry(self, kind="text.delta", *, text="完整可见输出。", payload=None, parent=None, session="session-one"):
        payload = payload or {"type": kind, "source_run_id": self.source, "text": text}
        if kind in {"message.user", "approval.reply"}:
            payload.setdefault("admission_event_id", parent or self.run)
        text = raw_json(payload)
        row = {"entry_id": "", "parent_event_id": parent or self.run, "session_id": session,
               "run_id": parent or self.run, "sequence": len(self.rows) + 1,
               "previous_id": self.rows[-1]["entry_id"] if self.rows else None,
               "kind": kind, "payload_json": text, "payload_sha256": hashlib.sha256(text.encode()).hexdigest()}
        row["entry_id"] = transcripts.entry_identity("vm-alice", row)
        self.rows.append(row)
        return row

    def end(self, *, complete=True, reason=None, status="completed"):
        head = transcripts.ZERO_HEAD
        for row in self.rows:
            head = hashlib.sha256((head + "\n" + row["entry_id"]).encode()).hexdigest()
        return self.entry("transcript.end", payload={"type": "transcript.end", "source_run_id": self.source,
            "status": status, "complete": complete, "reason": reason, "previous_sequence": len(self.rows),
            "previous_entry_id": self.rows[-1]["entry_id"] if self.rows else None, "chain_sha256": head})

    def send(self, *rows, principal=None, binding="vm-alice"):
        return self.store.ingest_transcripts(principal or self.ingest,
            {"schema": 1, "binding_id": binding, "records": list(rows)})

    def parts(self, original, *, chunks=None):
        text = raw_json(original)
        chunks = chunks or [text[i:i + 8192] for i in range(0, len(text), 8192)]
        original_sha = hashlib.sha256(text.encode()).hexdigest()
        group = hashlib.sha256((self.run + "\n" + str(len(self.rows) + 1) + "\n" + original_sha).encode()).hexdigest()
        result = []
        for number, chunk in enumerate(chunks, 1):
            result.append(self.entry("transcript.part", payload={"type": "transcript.part", "source_run_id": self.source,
                "source_kind": original["type"], "group_id": group, "part": number, "parts": len(chunks),
                "payload_sha256": original_sha, "payload_bytes": len(text.encode()), "text": chunk}))
        return result

    def set_rule(self, pattern="blocked phrase", action="block", roles=None):
        settings = {"schema": 1, "enabled": True, "credential_action": "alert", "rules": [
            {"id": "test-rule", "name": "Example local rule", "pattern": pattern, "action": action,
             "case_sensitive": True, "roles": roles or ["user", "assistant", "tool", "system"]}]}
        return self.store.configure_review_policy(self.admin, settings)

    def closed(self):
        self.send(self.entry("message.user", text="原始客户输入。"))
        self.send(self.entry(text="原始模型可见回答。"))
        self.send(self.end())

    def semantic(self, generation="1" * 64):
        self.store.set_semantic_review_policy(self.admin, {"schema": 1, "enabled": True,
            "origin": "https://review.example", "generation": generation})
        self.consent()
        return generation


class TranscriptStorageTests(TranscriptFixture):
    def test_exact_encrypted_both_directions_and_explicit_unmasked_read(self):
        secret = "sk-ant-api-" + "X" * 40
        one = self.entry("message.user", text="保留所有文本与换行\n" + secret)
        two = self.entry(text="这是完整回答，包含emoji 🧭。")
        result = self.send(one, two)
        self.assertEqual([item["entry_id"] for item in result["accepted"]], [one["entry_id"], two["entry_id"]])
        preview = self.store.get_transcript_entry(self.admin, one["entry_id"], customer_id="alice")
        self.assertNotIn(secret, preview["payload_json"])
        original = self.store.get_transcript_entry(self.admin, one["entry_id"], customer_id="alice", include_content=True)
        self.assertEqual(original["payload_json"], one["payload_json"])
        self.assertFalse(original["redacted"])
        for file in self.directory.iterdir():
            if file.name != "encryption.key":
                self.assertNotIn(secret.encode(), file.read_bytes())
        self.assertTrue(self.send(one)["accepted"][0]["duplicate"])

    def test_only_ingest_current_consent_and_live_principal_can_append(self):
        row = self.entry()
        self.assert_reason("forbidden", self.send, row, principal=self.customer)
        self.assert_reason("forbidden", self.send, row, principal=self.admin)
        self.store.consent(self.customer, self.store.policy(self.customer)["policy_hash"], False)
        self.assert_reason("consent_required", self.send, row)
        self.consent()
        self.store.revoke_customer(self.admin, "alice")
        self.assert_reason("unauthorized", self.send, row)

    def test_binding_session_and_unstarted_event_cannot_be_claimed(self):
        row = self.entry()
        changed_binding = {**row, "entry_id": transcripts.entry_identity("vm-elsewhere", row)}
        self.assert_reason("binding_mismatch", self.send, changed_binding, binding="vm-elsewhere")
        changed = {**row, "session_id": "another-session"}
        self.assert_reason("transcript_binding", self.send, changed)
        unstarted = "b" * 64
        self.store.ingest(self.ingest, self.event(unstarted))
        changed = {**row, "parent_event_id": unstarted, "run_id": unstarted}
        changed["entry_id"] = transcripts.entry_identity("vm-alice", changed)
        self.assert_reason("transcript_binding", self.send, changed)
        self.assertEqual(self.store.transcript_status(self.admin)["entries"], 0)

    def test_late_receipts_allowed_after_execution_finished_without_rerunning(self):
        self.store.finish_execution(self.ingest, self.run, "completed")
        result = self.send(self.entry())
        self.assertFalse(result["accepted"][0]["duplicate"])
        self.assertEqual(self.store.get_event(self.admin, self.run, customer_id="alice")["status"], "completed")

    def test_sequence_gaps_and_changed_parent_do_not_self_attest_integrity(self):
        one, two = self.entry(), self.entry(text="next")
        self.assert_reason("transcript_gap", self.send, two)
        self.assertEqual(self.store.transcript_status(self.admin)["entries"], 0)
        self.send(one)
        changed = {**two, "previous_id": "e" * 64}
        changed["entry_id"] = transcripts.entry_identity("vm-alice", changed)
        self.assert_reason("transcript_gap", self.send, changed)
        self.send(two)

    def test_end_commits_contiguous_chain_and_new_content_cannot_follow(self):
        self.send(self.entry("message.user"))
        end = self.end()
        result = self.send(end)
        self.assertEqual(result["runs"][0]["status"], "complete")
        self.assertTrue(result["runs"][0]["capture_complete"])
        self.assertTrue(self.send(end)["accepted"][0]["duplicate"])
        self.assert_reason("transcript_closed", self.send, self.entry(text="after end"))

    def test_gap_and_interrupted_end_never_become_complete(self):
        self.send(self.entry())
        self.send(self.entry("transcript.gap", payload={"type": "transcript.gap", "source_run_id": self.source, "reason": "capture_failed"}))
        result = self.send(self.end(complete=False, reason="capture_failed", status="interrupted"))
        self.assertEqual(result["runs"][0]["status"], "incomplete")
        self.assertFalse(result["runs"][0]["capture_complete"])

    def test_wrong_end_head_and_hidden_protocol_are_rejected(self):
        self.send(self.entry())
        end = self.end()
        body = json.loads(end["payload_json"])
        body["chain_sha256"] = "f" * 64
        end["payload_json"] = raw_json(body)
        end["payload_sha256"] = hashlib.sha256(end["payload_json"].encode()).hexdigest()
        end["entry_id"] = transcripts.entry_identity("vm-alice", end)
        self.assert_reason("transcript_conflict", self.send, end)
        self.rows.pop()
        self.assert_reason("invalid_request", self.send, self.entry("thinking.delta", text="must never store"))

    def test_ciphertext_metadata_and_run_status_tampering_are_detected(self):
        row = self.entry()
        self.send(row)
        self.store._db.execute("UPDATE transcript_entries SET session_id='tampered'")
        self.assert_reason("content_integrity_failed", self.store.get_transcript_entry, self.admin, row["entry_id"], customer_id="alice", include_content=True)
        self.store._db.execute("UPDATE transcript_entries SET session_id='session-one'")
        self.store._db.execute("UPDATE transcript_runs SET status='complete',ended=1")
        self.assert_reason("content_integrity_failed", self.store.list_transcript_entries, self.admin, "session-one", customer_id="alice")

    def test_customer_cannot_read_any_transcript_record_admin_can(self):
        # fix5: transcript status/sessions/entries are administrator-only.
        one = self.entry("message.user", text="客户消息")
        self.send(one)
        calls = (lambda: self.store.transcript_status(self.customer),
                 lambda: self.store.transcript_status(self.customer, customer_id="alice"),
                 lambda: self.store.list_transcript_sessions(self.customer),
                 lambda: self.store.list_transcript_sessions(self.customer, customer_id="alice"),
                 lambda: self.store.list_transcript_entries(self.customer, "session-one"),
                 lambda: self.store.list_transcript_entries(self.customer, "session-one", customer_id="alice"),
                 lambda: self.store.get_transcript_entry(self.customer, one["entry_id"]),
                 lambda: self.store.get_transcript_entry(self.customer, one["entry_id"], customer_id="alice"),
                 lambda: self.store.get_transcript_entry(self.customer, one["entry_id"], customer_id="alice", include_content=True))
        for call in calls:
            with self.assertRaises(audit.AuditError) as caught:
                call()
            self.assertEqual((caught.exception.reason, caught.exception.status), ("forbidden", 403))
        self.assertEqual(self.store.transcript_status(self.admin)["entries"], 1)
        self.assertEqual(len(self.store.list_transcript_sessions(self.admin)["items"]), 1)
        self.assertEqual(self.store.get_transcript_entry(self.admin, one["entry_id"], customer_id="alice", include_content=True)["payload_json"], one["payload_json"])

    def test_pagination_uses_global_ids_and_customer_scope(self):
        rows = [self.entry(text=str(number)) for number in range(5)]
        self.send(*rows)
        first = self.store.list_transcript_entries(self.admin, "session-one", customer_id="alice", limit=2)
        second = self.store.list_transcript_entries(self.admin, "session-one", customer_id="alice", cursor=first["next_cursor"], limit=2)
        third = self.store.list_transcript_entries(self.admin, "session-one", customer_id="alice", cursor=second["next_cursor"], limit=2)
        self.assertEqual([item["entry_id"] for page in (first, second, third) for item in page["items"]], [row["entry_id"] for row in rows])
        self.assertIsNone(third["next_cursor"])
        self.assert_reason("forbidden", self.store.list_transcript_entries, self.customer, "session-one", customer_id="bob")
        admin = self.store.list_transcript_entries(self.admin, "session-one", customer_id="alice")
        self.assertFalse(admin["risk_context"]["uses_ip_or_user_agent"])
        self.assertFalse(admin["risk_context"]["proves_forwarding_or_resale"])

    def test_expiry_removes_plaintext_access_and_keeps_minimum_receipts(self):
        row = self.entry()
        self.send(row)
        self.now += 15 * 86400
        self.assert_reason("not_found", self.store.get_transcript_entry, self.admin, row["entry_id"], customer_id="alice", include_content=True)
        result = self.store.purge_expired()
        self.assertEqual(result["transcript_entries_deleted"], 1)
        self.assertEqual(self.store._db.execute("SELECT COUNT(*) FROM transcript_tombstones").fetchone()[0], 1)
        self.assertEqual(self.store._db.execute("SELECT COUNT(*) FROM transcript_entries").fetchone()[0], 0)

    def test_policy_shortening_never_extends_transcript_and_preserves_signed_run(self):
        self.send(self.entry())
        original = self.store.list_transcript_entries(self.admin, "session-one", customer_id="alice")["runs"][0]["expires_at"]
        self.store.update_policy(self.admin, "alice", retention_days=30)
        self.assertEqual(self.store.list_transcript_entries(self.admin, "session-one", customer_id="alice")["runs"][0]["expires_at"], original)
        self.store.update_policy(self.admin, "alice", retention_days=1)
        self.assertLess(self.store.list_transcript_entries(self.admin, "session-one", customer_id="alice")["runs"][0]["expires_at"], original)

    def test_old_input_without_capability_is_rejected_before_execution(self):
        event = self.event("old-adapter")
        event.pop("capture_protocol")
        self.assert_reason("capture_required", self.store.ingest, self.ingest, event)

    def test_unauthorized_suffix_rolls_back_entire_batch_and_retains_only_alert(self):
        first, second = self.entry(), self.entry(text="second")
        second["session_id"] = "wrong-session"
        self.assert_reason("transcript_binding", self.send, first, second)
        self.assertEqual(self.store.transcript_status(self.admin)["entries"], 0)
        self.assertEqual(self.store.list_alerts(self.admin)[0]["rule"], "binding_mismatch")

    def test_reopened_store_reacks_original_id_without_replaying_model_execution(self):
        row = self.entry()
        self.send(row)
        self.store.close()
        with audit.AuditStore(self.directory, clock=lambda: self.now) as reopened:
            principal = reopened.authenticate(self.alice["ingest_token"])
            response = reopened.ingest_transcripts(principal, {"schema": 1, "binding_id": "vm-alice", "records": [row]})
            self.assertTrue(response["accepted"][0]["duplicate"])
            self.assertEqual(reopened._db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)
            self.assertEqual(reopened._db.execute("SELECT COUNT(*) FROM transcript_entries").fetchone()[0], 1)

    def test_missing_user_direction_cannot_be_marked_complete(self):
        self.send(self.entry(text="assistant-only evidence"))
        self.assert_reason("transcript_gap", self.send, self.end())

    def test_deleting_an_encrypted_entry_cannot_leave_complete_read_status(self):
        self.closed()
        self.store._db.execute("DELETE FROM transcript_entries WHERE sequence=2")
        self.assert_reason("content_integrity_failed", self.store.transcript_status, self.admin)


class TranscriptContinuationTests(TranscriptFixture):
    def setUp(self):
        super().setUp()
        self.send(self.entry("message.user", text="first admitted input"))

    def continuation(self, event_id="b" * 64, **changes):
        return self.event(event_id, continuation_of=self.run, source_run_id=self.source, **changes)

    def test_same_native_run_reuses_one_slot_but_preserves_independent_events(self):
        event = self.continuation()
        self.store.ingest(self.ingest, event)
        self.assertEqual(self.store.begin_execution(self.ingest, event["event_id"])["status"], "executing")
        self.assertEqual(self.store.ingest_health(self.ingest)["active_tasks"], 1)
        self.assertEqual(self.store.ingest_health(self.ingest)["recent_starts"], 2)
        self.store.ingest(self.ingest, self.event("independent"))
        self.assert_reason("concurrency_limited", self.store.begin_execution, self.ingest, "independent")

    def test_cross_session_source_or_ended_root_cannot_reuse_slot(self):
        for update in ({"session_id": "different"}, {"source_run_id": "different-native"}):
            event = self.continuation()
            event.update(update)
            self.assert_reason("transcript_binding", self.store.ingest, self.ingest, event)
        self.send(self.end())
        self.assert_reason("transcript_binding", self.store.ingest, self.ingest, self.continuation())

    def test_root_state_is_revalidated_between_record_and_begin(self):
        event = self.continuation()
        self.store.ingest(self.ingest, event)
        self.store.finish_execution(self.ingest, self.run, "completed")
        self.assert_reason("transcript_binding", self.store.begin_execution, self.ingest, event["event_id"])

    def test_last_continuation_receipt_keeps_slot_after_root_receipt_arrives(self):
        event = self.continuation()
        self.store.ingest(self.ingest, event)
        self.store.begin_execution(self.ingest, event["event_id"])
        self.store.finish_execution(self.ingest, self.run, "completed")
        self.assertEqual(self.store.ingest_health(self.ingest)["active_tasks"], 1)
        self.store.finish_execution(self.ingest, event["event_id"], "completed")
        self.assertEqual(self.store.ingest_health(self.ingest)["active_tasks"], 0)
        self.assertTrue(self.store.ingest(self.ingest, event)["duplicate"])

    def test_mapping_cannot_be_edited_to_bypass_concurrency(self):
        event = self.continuation()
        self.store.ingest(self.ingest, event)
        self.store._db.execute("UPDATE transcript_admissions SET root_event_id=?", ("f" * 64,))
        self.assert_reason("content_integrity_failed", self.store.begin_execution, self.ingest, event["event_id"])

    def test_continuation_still_obeys_rpm_and_content_rules(self):
        self.store._db.execute("UPDATE customers SET rpm=1 WHERE customer_id='alice'")
        event = self.continuation()
        self.store.ingest(self.ingest, event)
        self.assert_reason("rate_limited", self.store.begin_execution, self.ingest, event["event_id"])
        self.set_rule()
        self.assert_reason("content_blocked", self.store.ingest, self.ingest, self.continuation("c" * 64, text="blocked phrase"))


class TranscriptAssemblyAndReviewTests(TranscriptFixture):
    def test_large_unicode_event_is_exactly_reassembled_from_durable_parts(self):
        self.send(self.entry("message.user"))
        original = {"type": "tool.output", "source_run_id": self.source, "text": "Unicode 完整 🧭\n" * 12000}
        pieces = self.parts(original)
        for piece in pieces:
            self.send(piece)
        result = self.store.get_transcript_entry(self.admin, pieces[0]["entry_id"], customer_id="alice", include_content=True)
        self.assertEqual(result["assembly_status"], "complete")
        self.assertEqual(result["assembled"]["payload_json"], raw_json(original))
        self.assertEqual(self.send(self.end())["runs"][0]["status"], "complete")

    def test_unfinished_group_blocks_complete_end_but_can_close_incomplete(self):
        original = {"type": "tool.output", "source_run_id": self.source, "text": "X" * 16000}
        pieces = self.parts(original)
        self.send(pieces[0])
        self.rows = self.rows[:1]
        self.assert_reason("transcript_gap", self.send, self.end())
        self.rows.pop()
        result = self.send(self.end(complete=False, reason="process_restarted", status="interrupted"))
        self.assertEqual(result["runs"][0]["status"], "incomplete")
        detail = self.store.get_transcript_entry(self.admin, pieces[0]["entry_id"], customer_id="alice", include_content=True)
        self.assertIsNone(detail["assembled"])

    def test_cross_part_custom_match_is_checked_over_full_reassembled_payload(self):
        self.set_rule("CROSS_FRAGMENT_BLOCK", roles=["user"])
        original = {"type": "message.user", "source_run_id": self.source,
                    "admission_event_id": self.run, "text": "prefix CROSS_FRAGMENT_BLOCK suffix"}
        text = raw_json(original)
        split = text.index("FRAGMENT")
        parts = self.parts(original, chunks=[text[:split], text[split:]])
        first = self.send(parts[0])["accepted"][0]["review"]
        self.assertEqual(first["status"], "pending")
        last = self.send(parts[1])["accepted"][0]["review"]
        self.assertEqual(last["status"], "blocked")
        self.assertEqual(self.send(parts[1])["accepted"][0]["review"], last)

    def test_invalid_original_group_hash_never_receives_complete_ack(self):
        original = {"type": "tool.output", "source_run_id": self.source, "text": "x" * 9000}
        parts = self.parts(original)
        self.send(parts[0])
        body = json.loads(parts[1]["payload_json"])
        body["text"] += "corruption"
        parts[1]["payload_json"] = raw_json(body)
        parts[1]["payload_sha256"] = hashlib.sha256(parts[1]["payload_json"].encode()).hexdigest()
        parts[1]["entry_id"] = transcripts.entry_identity("vm-alice", parts[1])
        self.assert_reason("transcript_conflict", self.send, parts[1])
        self.assertEqual(self.store._db.execute("SELECT received FROM transcript_groups").fetchone()[0], 1)

    def test_literal_block_is_real_admission_gate_and_does_not_erase_record(self):
        self.set_rule()
        self.assert_reason("content_blocked", self.store.ingest, self.ingest, self.event("blocked-event", text="contains blocked phrase"))
        row = self.store.get_event(self.admin, "blocked-event", customer_id="alice")
        self.assertEqual(row["status"], "blocked")
        self.assertEqual(row["review"]["outcome"], "block")
        self.assert_reason("event_already_started", self.store.begin_execution, self.ingest, "blocked-event")

    def test_policy_change_between_ingest_and_begin_rechecks_full_original(self):
        self.store.finish_execution(self.ingest, self.run, "completed")
        self.store.ingest(self.ingest, self.event("waiting", text="api_key=PRIVATE_SECRET_123"))
        self.set_rule("PRIVATE_SECRET_123")
        self.assert_reason("content_blocked", self.store.begin_execution, self.ingest, "waiting")

    def test_output_block_is_annotation_not_claimed_rollback(self):
        self.set_rule()
        row = self.entry(text="already produced blocked phrase")
        result = self.send(row)
        self.assertEqual(result["accepted"][0]["review"]["status"], "blocked")
        self.assertEqual(self.store.get_event(self.admin, self.run, customer_id="alice")["status"], "executing")
        alert = next(item for item in self.store.list_alerts(self.admin) if item["rule"] == "content_policy_block")
        self.assertTrue(alert["evidence"]["already_executed"])

    def test_disabled_checks_are_visible_and_custom_patterns_not_in_alerts(self):
        self.set_rule("PRIVATE_RULE_PATTERN", action="alert")
        self.send(self.entry(text="PRIVATE_RULE_PATTERN"))
        self.assertNotIn("PRIVATE_RULE_PATTERN", json.dumps(self.store.list_alerts(self.admin)))
        self.store.configure_review_policy(self.admin, {"schema": 1, "enabled": False, "credential_action": "alert", "rules": []})
        row = self.entry(text="api_key=ABCDEFGHIJKLMNOP")
        self.send(row)
        self.assertFalse(self.store.get_transcript_entry(self.admin, row["entry_id"], customer_id="alice")["review"]["enabled"])

    def test_text_attachment_original_bytes_checked_and_included_in_local_review(self):
        self.set_rule("credential-from-file", roles=["user"])
        data = "附件原文 credential-from-file 🧭\n".encode()
        payload = {"type": "message.user", "source_run_id": self.source,
                   "admission_event_id": self.run, "text": "看一下附件",
                   "attachment": {"name": "note.md", "mime": "text/markdown", "bytes": len(data),
                                  "sha256": hashlib.sha256(data).hexdigest(), "data_base64": base64.b64encode(data).decode()}}
        row = self.entry("message.user", payload=payload)
        response = self.send(row)
        self.assertEqual(response["accepted"][0]["review"]["status"], "blocked")
        preview = json.loads(self.store.get_transcript_entry(self.admin, row["entry_id"], customer_id="alice")["payload_json"])
        self.assertNotIn("data_base64", preview["attachment"])
        original = json.loads(self.store.get_transcript_entry(self.admin, row["entry_id"], customer_id="alice", include_content=True)["payload_json"])
        self.assertEqual(base64.b64decode(original["attachment"]["data_base64"]), data)

    def test_image_signature_and_digest_are_validated_without_claiming_ocr(self):
        data = b"\x89PNG\r\n\x1a\n" + b"explicit image header fixture"
        payload = {"type": "message.user", "source_run_id": self.source, "admission_event_id": self.run,
            "text": "image fixture", "attachment": {"name": "test.png", "mime": "image/png", "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(), "data_base64": base64.b64encode(data).decode()}}
        row = self.entry("message.user", payload=payload)
        self.send(row)
        payload["attachment"]["mime"] = "image/jpeg"
        self.assert_reason("transcript_conflict", self.send, self.entry("message.user", payload=payload))

    def test_malformed_or_oversized_attachment_is_rejected_without_partial_record(self):
        item = {"name": "document.txt", "mime": "text/plain", "bytes": 2,
                "sha256": hashlib.sha256(b"ok").hexdigest(), "data_base64": "b2s="}
        for field, invalid in (("name", "../secret"), ("bytes", 98305), ("data_base64", "b2s=\n"), ("sha256", "f" * 64)):
            with self.subTest(field=field):
                self.rows = []
                payload = {"type": "message.user", "source_run_id": self.source, "admission_event_id": self.run,
                           "text": "explicit fixture", "attachment": {**item, field: invalid}}
                with self.assertRaises(audit.AuditError):
                    self.send(self.entry("message.user", payload=payload))
                self.assertEqual(self.store.transcript_status(self.admin)["entries"], 0)


class TranscriptReviewJobTests(TranscriptFixture):
    def test_semantic_enable_requires_new_consent_and_records_no_network(self):
        self.closed()
        policy = {"schema": 1, "enabled": True, "origin": "https://review.example", "generation": "1" * 64}
        self.store.set_semantic_review_policy(self.admin, policy)
        self.assertFalse(self.store.policy(self.customer)["consented"])
        self.assertIsNone(self.store.next_transcript_review(self.admin, policy["generation"]))
        self.consent()
        job = self.store.next_transcript_review(self.admin, policy["generation"])
        self.assertEqual(len(job["records"]), 3)
        self.assertIsNone(self.store.next_transcript_review(self.admin, policy["generation"]))

    def test_worker_exact_evidence_budget_persists_oversize_without_truncation(self):
        self.closed()
        generation = self.semantic()
        self.assertIsNone(self.store.next_transcript_review(self.admin, generation, max_payload_bytes=100))
        row = self.store._db.execute("SELECT * FROM transcript_review_jobs").fetchone()
        self.assertEqual(row["status"], "blocked_oversize")
        self.assertEqual(row["attempts"], 0)

    def test_retry_is_persistent_and_completed_result_uses_head_generation_cas(self):
        self.closed()
        generation = self.semantic()
        job = self.store.next_transcript_review(self.admin, generation)
        result = self.store.fail_transcript_review(self.admin, job["job_id"], job["head_id"], generation, "transport_failed", retry_after=60)
        self.assertEqual(result["attempts"], 1)
        self.assertIsNone(self.store.next_transcript_review(self.admin, generation))
        self.now += 61
        next_job = self.store.next_transcript_review(self.admin, generation)
        self.assertEqual(next_job["job_id"], job["job_id"])
        verdict = {"schema": 1, "verdict": "clear", "risk_level": "low", "summary": "No issue in fixture.", "findings": []}
        self.assert_reason("review_policy_changed", self.store.complete_transcript_review, self.admin, job["job_id"], "0" * 64, generation, verdict)
        self.store.complete_transcript_review(self.admin, job["job_id"], job["head_id"], generation, verdict)
        self.assertTrue(self.store.complete_transcript_review(self.admin, job["job_id"], job["head_id"], generation, verdict)["duplicate"])

    def test_semantic_result_references_only_own_entries_and_preview_masks_secrets(self):
        self.closed()
        generation = self.semantic()
        job = self.store.next_transcript_review(self.admin, generation)
        finding = {"rule_id": "credential.example:1", "reason": "api_key=ABCDEFGHIJKLMNOP", "entry_ids": ["f" * 64]}
        result = {"schema": 1, "verdict": "review", "risk_level": "high", "summary": "api_key=ABCDEFGHIJKLMNOP", "findings": [finding]}
        self.assert_reason("invalid_request", self.store.complete_transcript_review, self.admin, job["job_id"], job["head_id"], generation, result)
        finding["entry_ids"] = [job["records"][0]["entry_id"]]
        self.store.complete_transcript_review(self.admin, job["job_id"], job["head_id"], generation, result)
        view = self.store.list_transcript_entries(self.admin, "session-one", customer_id="alice")["semantic_reviews"][0]
        self.assertNotIn("ABCDEFGHIJKLMNOP", json.dumps(view))
        self.assertFalse(view["proves_forwarding_or_resale"])

    def test_clear_cannot_smuggle_high_risk_or_findings(self):
        self.closed()
        generation = self.semantic()
        job = self.store.next_transcript_review(self.admin, generation)
        result = {"schema": 1, "verdict": "clear", "risk_level": "high", "summary": "contradiction", "findings": []}
        self.assert_reason("invalid_request", self.store.complete_transcript_review, self.admin, job["job_id"], job["head_id"], generation, result)

    def test_restore_helper_preserves_results_and_disables_worker_with_lease_reset(self):
        self.closed()
        generation = self.semantic()
        job = self.store.next_transcript_review(self.admin, generation)
        with self.store._transaction():
            result = self.store._stop_transcript_review_for_restore()
        self.assertEqual(result["review_leases_cleared"], 1)
        self.assertFalse(self.store.semantic_review_policy(self.admin)["enabled"])
        self.assertEqual(self.store._db.execute("SELECT lease_until FROM transcript_review_jobs WHERE job_id=?", (job["job_id"],)).fetchone()[0], 0)

    def test_send_authorization_rechecks_withdrawal_and_lease_deadline(self):
        self.closed()
        generation = self.semantic()
        job = self.store.next_transcript_review(self.admin, generation, lease_seconds=10)
        self.assertTrue(self.store.validate_transcript_review(self.admin, job["job_id"], job["head_id"], generation)["authorized"])
        self.store.consent(self.customer, self.store.policy(self.customer)["policy_hash"], False)
        self.assert_reason("review_policy_changed", self.store.validate_transcript_review, self.admin, job["job_id"], job["head_id"], generation)
        self.consent()
        self.now += 11
        self.assert_reason("review_policy_changed", self.store.validate_transcript_review, self.admin, job["job_id"], job["head_id"], generation)
        verdict = {"schema": 1, "verdict": "clear", "risk_level": "low", "summary": "fixture", "findings": []}
        self.assert_reason("review_policy_changed", self.store.complete_transcript_review, self.admin, job["job_id"], job["head_id"], generation, verdict)

    def test_snapshot_verification_reads_every_ciphertext_without_mutation(self):
        self.closed()
        before = self.store._db.total_changes
        result = self.store._verify_transcript_snapshot()
        self.assertEqual((result["runs"], result["entries"]), (1, 3))
        self.assertEqual(self.store._db.total_changes, before)
        self.assertFalse(result["plaintext_exported"])
        self.store._db.execute("UPDATE transcript_entries SET ciphertext=X'0011' WHERE sequence=2")
        self.assert_reason("content_integrity_failed", self.store._verify_transcript_snapshot)


class TranscriptMigrationTests(AuditFixture):
    def test_schema_one_upgrade_is_atomic_preserves_original_rows_and_revokes_old_consent(self):
        self.record()
        original = bytes(self.store._db.execute("SELECT ciphertext FROM events").fetchone()[0])
        key = (self.directory / "encryption.key").read_bytes()
        # Explicit schema-one fixture: original seven tables/columns are intact;
        # only the newly added extension tables and version marker are removed.
        with self.store._transaction():
            for name in transcripts.TABLES:
                self.store._db.execute("DROP TABLE " + name)
            self.store._db.execute("UPDATE metadata SET value='1' WHERE name='schema'")
        self.store.close()
        with audit.AuditStore(self.directory, clock=lambda: self.now) as reopened:
            self.assertEqual(reopened._db.execute("SELECT value FROM metadata WHERE name='schema'").fetchone()[0], "2")
            self.assertEqual(bytes(reopened._db.execute("SELECT ciphertext FROM events").fetchone()[0]), original)
            self.assertEqual((self.directory / "encryption.key").read_bytes(), key)
            customer = reopened.authenticate(self.alice["customer_token"])
            self.assertFalse(reopened.policy(customer)["consented"])
            self.assertEqual(reopened.get_event(reopened.authenticate(self.admin_token), "message-1", customer_id="alice")["text"], "A private customer message.")

    def test_failed_migration_rolls_back_all_extension_tables(self):
        with self.store._transaction():
            for name in transcripts.TABLES:
                self.store._db.execute("DROP TABLE " + name)
            self.store._db.execute("UPDATE metadata SET value='1' WHERE name='schema'")
        self.store.close()
        with mock.patch.object(transcripts, "DDL", (*transcripts.DDL[:2], "INVALID SQL")):
            self.assert_reason("state_invalid", audit.AuditStore, self.directory)
        with sqlite3.connect(self.directory / "audit.sqlite3") as database:
            self.assertEqual(database.execute("SELECT value FROM metadata WHERE name='schema'").fetchone()[0], "1")
            tables = {row[0] for row in database.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertFalse(tables & transcripts.TABLES)

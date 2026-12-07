"""Encrypted central backup/restoration of complete and incomplete transcripts."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from unittest import mock

from provisioning import audit_recovery as recovery, audit_semantic_review as review
from provisioning.audit_transcripts import TABLES
from provisioning.common import private_dir, write_private
from tests.test_audit_recovery import AuditBackupFixture, PASSWORD
from tests.test_audit_transcript_http import transcript_record, transcript_end, SOURCE_RUN
from tests.test_audit_semantic_review import answer


class TranscriptBackupTests(AuditBackupFixture):
    def seed(self, name="completed", *, complete=True, long_reply=False):
        self.store.consent(self.customer, self.store.policy(self.customer)["policy_hash"])
        run = hashlib.sha256(name.encode()).hexdigest()
        self.store.ingest(self.ingest, {**self.event, "event_id": run, "text": "客户的完整提问。"})
        self.store.begin_execution(self.ingest, run)
        rows = []
        def append(kind, **payload):
            row = transcript_record(run, len(rows) + 1, rows[-1]["entry_id"] if rows else None,
                kind, session="a-session", binding="alice-workspace", **payload)
            rows.append(row)
            # Separate commits reproduce normal streaming and batch-size limits.
            self.store.ingest_transcripts(self.ingest, {"schema": 1, "binding_id": "alice-workspace", "records": [row]})
        append("message.user", text="客户的完整提问。", admission_event_id=run)
        append("text.delta", messageId="reply", text="AI 可见回复的第一段。")
        append("tool.requested", toolId="tool-1", toolName="synthetic-tool", input={"query": "fixture"})
        append("tool.output", toolId="tool-1", stream="stdout", text="完整的合成工具输出。")
        if long_reply:
            original = json.dumps({"type": "text.delta", "source_run_id": SOURCE_RUN,
                "messageId": "long-reply", "text": "完整中文🙂" * 9000}, ensure_ascii=False, separators=(",", ":"))
            pieces = [original[i:i + 5000] for i in range(0, len(original), 5000)]
            digest = hashlib.sha256(original.encode()).hexdigest()
            group_id = hashlib.sha256((run + "\n" + str(len(rows) + 1) + "\n" + digest).encode()).hexdigest()
            for index, text in enumerate(pieces, 1):
                append("transcript.part", source_kind="text.delta", group_id=group_id,
                    part=index, parts=len(pieces), payload_sha256=digest, payload_bytes=len(original.encode()), text=text)
        if complete is not None:
            if not complete:
                append("transcript.gap", reason="process_interrupted")
            row = transcript_end(rows, binding="alice-workspace", complete=complete,
                                 reason=None if complete else "process_interrupted")
            rows.append(row)
            self.store.ingest_transcripts(self.ingest, {"schema": 1, "binding_id": "alice-workspace", "records": [row]})
        self.store.finish_execution(self.ingest, run, "completed" if complete else "unknown")
        return rows

    def configure_review(self):
        return review.configure_value(self.state, self.store, self.admin, {
            "schema": 1, "kind": review.INPUT_KIND, "endpoint": "http://127.0.0.1:17646/v1/chat/completions",
            "model": "synthetic-review", "api_key": "synthetic-review-key-not-in-backup-123456"})

    def test_full_bidirectional_tool_and_long_unicode_records_roundtrip_exactly(self):
        configured = self.configure_review()
        rows = self.seed(long_reply=True)
        result = review.dispatch_once(self.state, self.store, transport=lambda *a, **k: answer())
        self.assertEqual(result["status"], "reviewed")
        before = self.store._db.execute("SELECT result_ciphertext FROM transcript_review_jobs").fetchone()[0]
        report = self.backup()
        scope = report["content_scope"]
        self.assertEqual(scope["transcript_entries"], len(rows))
        self.assertEqual(scope["complete_runs"], 1)
        self.assertEqual(scope["reviewed_runs"], 1)
        self.assertTrue(scope["central_received_only"])
        self.assertFalse(scope["remote_pending_included"])
        for secret in ("客户的完整提问。", "AI 可见回复的第一段。", "完整的合成工具输出。", "synthetic-review-key-not-in-backup-123456"):
            self.assertNotIn(secret.encode(), self.output.read_bytes())
        restored = self.restore()
        self.assertTrue(restored["coverage_verified_against_database"])
        self.assertEqual(restored["content_scope"], scope)
        self.assertFalse(restored["semantic_review_enabled"])
        store, admin = self.opened()
        for original in rows:
            saved = store.get_transcript_entry(admin, original["entry_id"], customer_id="alice", include_content=True)
            self.assertEqual(saved["payload_json"], original["payload_json"])
            self.assertEqual(saved["payload_sha256"], original["payload_sha256"])
        self.assertEqual(store._db.execute("SELECT result_ciphertext FROM transcript_review_jobs").fetchone()[0], before)
        self.assertEqual(store.semantic_review_policy(admin), {"schema": 1, "enabled": False, "origin": None, "generation": None})
        self.assertFalse((self.destination / "semantic-review").exists())
        send = mock.Mock(side_effect=AssertionError("restore cannot send reviews"))
        self.assertEqual(review.dispatch_once(self.destination, store, transport=send)["status"], "disabled")
        send.assert_not_called()

    def test_open_and_known_incomplete_runs_remain_distinct_and_pending_is_not_included(self):
        complete = self.seed()
        incomplete = self.seed("interrupted", complete=False)
        opened = self.seed("running", complete=None)
        # A separate workspace pending journal is deliberately outside central state.
        pending = private_dir(self.root / "workspace-transcript-outbox")
        write_private(pending / "pending.enc", b"synthetic-encrypted-not-yet-transmitted")
        report = self.backup()
        scope = report["content_scope"]
        self.assertEqual((scope["complete_runs"], scope["incomplete_runs"], scope["open_runs"]), (1, 1, 1))
        self.assertEqual(scope["transcript_entries"], len(complete) + len(incomplete) + len(opened))
        self.assertFalse(scope["remote_pending_included"])
        self.restore()
        store, admin = self.opened()
        status = store.transcript_status(admin)
        self.assertEqual((status["complete_runs"], status["incomplete_runs"], status["open_runs"]), (1, 1, 1))
        self.assertFalse((self.destination / "workspace-transcript-outbox").exists())

    def test_snapshot_counts_are_not_taken_from_later_live_writes(self):
        self.seed()
        original = recovery._snapshot
        def snapshot_then_more(store, filename):
            original(store, filename)
            self.seed("after-snapshot")
        with mock.patch.object(recovery, "_snapshot", side_effect=snapshot_then_more):
            report = self.backup()
        self.assertEqual(report["content_scope"]["transcript_runs"], 1)
        self.assertEqual(self.store.transcript_status(self.admin)["runs"], 2)
        self.restore()
        store, admin = self.opened()
        self.assertEqual(store.transcript_status(admin)["runs"], 1)

    def test_authenticated_but_forged_scope_is_rejected_during_restore(self):
        self.seed()
        self.backup()
        forged = self.root / "forged.rma"
        self.edit_manifest(lambda value: value["content_scope"].update(transcript_entries=999), forged)
        # Preview authenticates the inventory but explicitly does not inspect SQLite.
        preview = recovery.inspect_backup(forged, PASSWORD)
        self.assertFalse(preview["coverage_verified_against_database"])
        self.assert_reason("invalid_archive", recovery.restore_backup, forged, self.destination, PASSWORD)
        self.assertFalse(self.destination.exists())

    def test_valid_archive_with_corrupted_transcript_ciphertext_is_not_published_as_restored(self):
        rows = self.seed()
        row = self.store._db.execute("SELECT id,ciphertext FROM transcript_entries WHERE entry_id=?", (rows[1]["entry_id"],)).fetchone()
        data = bytearray(row["ciphertext"])
        data[-1] ^= 1
        self.store._db.execute("UPDATE transcript_entries SET ciphertext=? WHERE id=?", (bytes(data), row["id"]))
        self.backup()
        self.assertIsNotNone(recovery.inspect_backup(self.output, PASSWORD)["content_scope"])
        self.assert_reason("invalid_archive", self.restore)
        self.assertFalse(self.destination.exists())
        self.assertFalse(list(self.root.glob(".red-magic-restore-*")))

    def test_legacy_schema1_archive_restores_and_migrates_without_fabricating_transcripts(self):
        self.store.close()
        database = self.state / "data/audit.sqlite3"
        connection = sqlite3.connect(database)
        try:
            with connection:
                for table in sorted(TABLES):
                    connection.execute("DROP TABLE " + table)
                connection.execute("UPDATE metadata SET value='1' WHERE name='schema'")
        finally:
            connection.close()
        originals = recovery._records(self.state)
        originals["data/audit.sqlite3"] = database
        entries, files = [], {}
        for name, filename in sorted(originals.items()):
            info, signature = recovery._hash_file(filename)
            entries.append({"path": name, **info})
            files[name] = (filename, signature)
        manifest = {"schema": 1, "format": recovery.FORMAT, "created_at": time.time(),
                    "source_state": str(self.state), "entries": entries, "excluded": recovery.EXCLUDED}
        recovery._write_encrypted(self.output, PASSWORD, manifest, files)
        self.assertIsNone(recovery.inspect_backup(self.output, PASSWORD)["content_scope"])
        receipt = self.restore()
        self.assertEqual(receipt["content_scope"]["ledger_schema"], 1)
        store, admin = self.opened()
        self.assertEqual(store._db.execute("SELECT value FROM metadata WHERE name='schema'").fetchone()[0], "2")
        self.assertEqual(store.transcript_status(admin)["entries"], 0)
        self.assertEqual(store.get_event(admin, self.event["event_id"], customer_id="alice")["text"], self.event["text"])

    def test_restore_clears_unfinished_review_lease_but_preserves_completed_results(self):
        configured = self.configure_review()
        self.seed()
        review.dispatch_once(self.state, self.store, transport=lambda *a, **k: answer())
        self.seed("pending-review")
        job = self.store.next_transcript_review(self.admin, configured["generation"])
        self.assertIsNotNone(job)
        report = self.backup()
        self.assertEqual((report["content_scope"]["reviewed_runs"], report["content_scope"]["pending_reviews"]), (1, 1))
        receipt = self.restore()
        self.assertEqual(receipt["review_leases_cleared"], 1)
        self.assertTrue(receipt["review_results_preserved"])
        store, _ = self.opened()
        pending = store._db.execute("SELECT * FROM transcript_review_jobs WHERE job_id=?", (job["job_id"],)).fetchone()
        self.assertEqual((pending["status"], pending["lease_until"], pending["error_code"]), ("retry", 0, "configuration_changed"))
        self.assertEqual(store._db.execute("SELECT COUNT(*) FROM transcript_review_jobs WHERE result_ciphertext IS NOT NULL").fetchone()[0], 1)

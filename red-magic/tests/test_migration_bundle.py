"""Real encrypted portable snapshots, target isolation and stopped recovery."""
import hashlib
import os
from pathlib import Path
from unittest import mock

from provisioning import migration_bundle as migration, project_recovery, managed_services
from provisioning.common import json_object, lock, private_dir, read_private, write_private
from provisioning.message_audit import AuditStore
from tests.test_audit_recovery import AuditBackupFixture, PASSWORD


class MigrationBundleTests(AuditBackupFixture):
    def setUp(self):
        super().setUp()
        self.output = self.root / "portable.rmm"
        self.project = private_dir(self.root / "project")
        write_private(self.project / "main.py", "print('portable project')\n")
        write_private(self.project / "run.sh", "#!/bin/sh\nprintf portable\n")
        (self.project / "run.sh").chmod(0o700)
        private_dir(self.project / "empty-folder")
        write_private(self.project / ".env", "PRIVATE_ENV_MUST_NOT_MIGRATE")
        self.options = {"audit_state_dir": self.state, "projects": [{"name": "code", "path": self.project}]}

    def create(self, **changes):
        return migration.create_bundle(self.output, PASSWORD, **{**self.options, **changes})

    def test_two_machine_directories_restore_central_data_and_project_without_old_activation(self):
        report = self.create()
        self.assertEqual(report["status"], "encrypted")
        raw = self.output.read_bytes()
        self.assertNotIn(self.event["text"].encode(), raw)
        self.assertNotIn(self.admin_token.encode(), raw)
        self.assertNotIn(b"portable project", raw)
        self.assertNotIn(b"PRIVATE_ENV_MUST_NOT_MIGRATE", raw)
        other = private_dir(self.root / "machine-b")
        transferred = other / "portable.rmm"
        write_private(transferred, raw)
        preview = migration.inspect_bundle(transferred, PASSWORD)
        destination = other / "new-installation"
        result = migration.restore_bundle(transferred, destination, PASSWORD, expected_archive=preview["archive"])
        self.assertEqual(result["status"], "restored_stopped")
        self.assertFalse(result["service_started"])
        self.assertFalse(result["model_replayed"])
        self.assertFalse(result["offsite_schedule_restored"])
        self.assertTrue(result["source_cutover_required"])
        self.assertEqual((destination / "projects/code/main.py").read_bytes(), (self.project / "main.py").read_bytes())
        self.assertTrue((destination / "projects/code/empty-folder").is_dir())
        self.assertFalse((destination / "projects/code/.env").exists())
        self.assertEqual((destination / "projects/code/run.sh").stat().st_mode & 0o777, 0o700)
        config = json_object(read_private(destination / "audit/installation.json"))
        self.assertEqual(config["state_dir"], str(destination / "audit"))
        self.assertEqual(config["status"], "restored_stopped")
        connection = json_object(read_private(destination / "audit/admin.connection.json"))
        self.assertNotEqual(connection["token"], self.admin_token)
        with AuditStore(destination / "audit/data") as store:
            admin = store.authenticate(connection["token"])
            self.assertEqual(store.get_event(admin, self.event["event_id"], customer_id="alice")["text"], self.event["text"])
            self.assertFalse(store.list_customers(admin)[0]["active"])
            self.assertFalse(store.semantic_review_policy(admin)["enabled"])
        self.assertTrue(self.store.list_customers(self.admin)[0]["active"])

    def test_automatic_backup_allows_consistent_online_central_snapshot(self):
        with lock(self.state / "service-lock"):
            result = self.create(purpose="backup")
        self.assertEqual(result["purpose"], "backup")
        self.assertTrue(result["central"]["content_scope"]["central_received_only"])
        self.assertFalse(result["global_application_transaction"])

    def test_complete_bidirectional_transcript_survives_portable_envelope(self):
        from tests.test_audit_transcript_http import transcript_record, transcript_end
        run = hashlib.sha256(b"portable-complete-conversation").hexdigest()
        self.store.ingest(self.ingest, {**self.event, "event_id": run, "text": "完整的客户输入"})
        self.store.begin_execution(self.ingest, run)
        rows = []
        for kind, payload in [("message.user", {"text": "完整的客户输入", "admission_event_id": run}),
                              ("text.delta", {"messageId": "reply", "text": "完整的 AI 回复🙂"}),
                              ("tool.output", {"toolId": "tool", "stream": "stdout", "text": "完整的工具输出"})]:
            row = transcript_record(run, len(rows) + 1, rows[-1]["entry_id"] if rows else None,
                                    kind, session="a-session", binding="alice-workspace", **payload)
            rows.append(row)
            self.store.ingest_transcripts(self.ingest, {"schema": 1, "binding_id": "alice-workspace", "records": [row]})
        end = transcript_end(rows, binding="alice-workspace", complete=True)
        rows.append(end)
        self.store.ingest_transcripts(self.ingest, {"schema": 1, "binding_id": "alice-workspace", "records": [end]})
        self.store.finish_execution(self.ingest, run, "completed")
        self.create()
        result = migration.restore_bundle(self.output, self.destination, PASSWORD)
        self.assertEqual(result["central_restore"]["content_scope"]["complete_runs"], 1)
        connection = json_object(read_private(self.destination / "audit/admin.connection.json"))
        with AuditStore(self.destination / "audit/data") as store:
            admin = store.authenticate(connection["token"])
            for row in rows:
                saved = store.get_transcript_entry(admin, row["entry_id"], customer_id="alice", include_content=True)
                self.assertEqual(saved["payload_json"], row["payload_json"])

    def test_migration_cannot_ignore_foreground_service_lock(self):
        with lock(self.state / "service-lock"):
            with self.assertRaises(migration.MigrationError):
                self.create()
        self.assertFalse(self.output.exists())

    def test_unknown_or_running_managed_service_blocks_migration(self):
        for status in ({"status": "running", "active": True, "process_id": 22}, {"status": "action_required"}):
            with self.subTest(status=status), mock.patch.object(managed_services, "status", return_value=status):
                with self.assertRaises(migration.MigrationError) as error:
                    self.create()
                self.assertIn(error.exception.reason, {"source_running", "source_unknown"})
        self.assertFalse(self.output.exists())

    def test_existing_archive_and_destination_are_preserved(self):
        self.create()
        digest = hashlib.sha256(self.output.read_bytes()).hexdigest()
        with self.assertRaises(migration.MigrationError):
            self.create()
        self.assertEqual(hashlib.sha256(self.output.read_bytes()).hexdigest(), digest)
        private_dir(self.destination)
        write_private(self.destination / "keep", "original")
        with self.assertRaises(migration.MigrationError):
            migration.restore_bundle(self.output, self.destination, PASSWORD)
        self.assertEqual((self.destination / "keep").read_text(), "original")

    def test_modified_or_wrong_password_archive_never_extracts(self):
        self.create()
        with self.assertRaises(migration.MigrationError):
            migration.restore_bundle(self.output, self.destination, "wrong private password 123456")
        self.assertFalse(self.destination.exists())
        value = bytearray(self.output.read_bytes()); value[-17] ^= 1
        write_private(self.root / "tampered.rmm", value)
        with self.assertRaises(migration.MigrationError):
            migration.restore_bundle(self.root / "tampered.rmm", self.destination, PASSWORD)
        self.assertFalse(self.destination.exists())
        self.assertFalse(list(self.root.glob(".red-magic-migration-restore-*")))

    def test_preview_hash_binds_exact_archive_and_transfer_not_inode(self):
        report = self.create()
        bad = {**report["archive"], "sha256": "0" * 64}
        with self.assertRaises(migration.MigrationError) as error:
            migration.restore_bundle(self.output, self.destination, PASSWORD, expected_archive=bad)
        self.assertEqual(error.exception.reason, "archive_changed")

    def test_project_change_after_capture_prevents_publication(self):
        real = migration._write
        def change_after_seal(*args, **kwargs):
            real(*args, **kwargs)
            write_private(self.project / "main.py", "changed during encryption")
        with mock.patch.object(migration, "_write", side_effect=change_after_seal):
            with self.assertRaises(migration.MigrationError) as error:
                self.create()
        self.assertEqual(error.exception.reason, "source_changed")
        self.assertFalse(self.output.exists())

    def test_project_symlink_and_overlapping_scopes_are_rejected(self):
        os.symlink(self.state / "data/encryption.key", self.project / "key-link")
        with self.assertRaises(migration.MigrationError):
            self.create()
        (self.project / "key-link").unlink()
        child = private_dir(self.project / "child")
        with self.assertRaises(migration.MigrationError):
            self.create(projects=[{"name": "a", "path": self.project}, {"name": "b", "path": child}])
        self.assertFalse(self.output.exists())

    def test_concurrent_destination_creation_is_not_overwritten(self):
        self.create()
        real = migration._publish
        def concurrent(source, destination):
            destination.mkdir(mode=0o700)
            write_private(destination / "other", "keep race")
            return real(source, destination)
        with mock.patch.object(migration, "_publish", side_effect=concurrent):
            with self.assertRaises(migration.MigrationError) as error:
                migration.restore_bundle(self.output, self.destination, PASSWORD)
        self.assertEqual(error.exception.reason, "output_exists")
        self.assertEqual((self.destination / "other").read_text(), "keep race")

    def test_archive_output_cannot_be_inside_selected_project(self):
        self.output = self.project / "backup.rmm"
        with self.assertRaises(migration.MigrationError):
            self.create()
        self.assertFalse(self.output.exists())

    def test_control_state_cannot_be_smuggled_into_project_payload(self):
        for source in (self.state, self.state / "data", self.root):
            with self.subTest(source=source), self.assertRaises(migration.MigrationError):
                self.create(projects=[{"name": "control", "path": source}])
        self.assertFalse(self.output.exists())

    def test_untrusted_manifest_cannot_add_arbitrary_paths_or_credential_members(self):
        self.create()
        with migration._verified(self.output, PASSWORD) as (_, _, value, _):
            import copy
            original = copy.deepcopy(value)
        for name in ["../../escape", "/tmp/escape", "workspace/secrets/anthropic.key", "central/offsite.json"]:
            bad = copy.deepcopy(original)
            bad["entries"][0]["path"] = name
            with self.subTest(path=name), self.assertRaises(migration.MigrationError):
                migration._validate_manifest(bad)


class MigrationHistoryTests(__import__("unittest").TestCase):
    from tests.test_desk_recovery import DeskRecoveryTests as _Fixture
    make_instance = _Fixture.make_instance
    seed_database = _Fixture.seed_database

    def setUp(self):
        self._Fixture.setUp(self)
        self.bundle = self.root / "history-bundle.rmm"
        self.clear = {"status": "clear", "pending": 0, "open_runs": 0, "incomplete_runs": 0,
                      "queue_snapshot_complete": True}
        patch = mock.patch.object(migration.cc_desk, "transcript_status", return_value=self.clear)
        self.transcript = patch.start(); self.addCleanup(patch.stop)
        # Original fixture deliberately seeds an invalid receipt; remove only
        # that synthetic test entry, not a live product queue.
        (self.instance / "outbox/queued.json").unlink()

    def test_history_restores_as_detached_viewer_without_workspace_credentials(self):
        report = migration.create_bundle(self.bundle, PASSWORD, desk_state_dir=self.state)
        result = migration.restore_bundle(self.bundle, self.root / "machine-b", PASSWORD, expected_archive=report["archive"])
        self.assertEqual(result["history_restore"]["status"], "restored_read_only")
        self.assertTrue(result["history_restore"]["new_workspace_binding_required"])
        self.assertTrue((self.root / "machine-b/workspace-history/index.html").is_file())
        self.assertFalse((self.root / "machine-b/instance").exists())
        for file in (self.root / "machine-b").rglob("*"):
            if file.is_file():
                self.assertNotIn(b"API_CREDENTIAL_EXCLUDED_", file.read_bytes())

    def test_pending_unknown_or_incomplete_transcripts_prevent_migration(self):
        for changes in ({"pending": 1}, {"open_runs": 1}, {"incomplete_runs": 1}, {"status": "attention"}, {"queue_snapshot_complete": False}):
            self.transcript.return_value = {**self.clear, **changes}
            with self.subTest(changes=changes), self.assertRaises(migration.MigrationError) as error:
                migration.create_bundle(self.bundle, PASSWORD, desk_state_dir=self.state)
            self.assertEqual(error.exception.reason, "pending_delivery")
            self.assertFalse(self.bundle.exists())

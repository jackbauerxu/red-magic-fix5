"""Imported encrypted archives and explicit, crash-aware backup lifecycle."""
import hashlib
import io
import json
import threading
import time
import unittest
import uuid
from pathlib import Path
from unittest import mock

from provisioning import audit_backup_files as files, audit_backup_portal as portal, audit_recovery
from provisioning.common import read_private, write_json, write_private
from tests.test_audit_recovery import AuditBackupFixture, PASSWORD


SESSION = "a" * 64


class UnreadableStream:
    def __init__(self):
        self.calls = 0

    def read(self, size):
        self.calls += 1
        raise AssertionError("this request body must not be read")


class LifecycleTests(AuditBackupFixture):
    def setUp(self):
        super().setUp()
        self.coordinator = portal.Coordinator(self.state, self.store)
        self.addCleanup(self.coordinator.close)

    def identifier(self):
        return str(uuid.uuid4())

    def assert_reason(self, reason, function, *args, **kwargs):
        with self.assertRaises(portal.BackupPortalError) as caught:
            function(*args, **kwargs)
        self.assertEqual(caught.exception.reason, reason)

    def wait(self, identifier):
        self.coordinator.worker.join(timeout=5)
        self.assertFalse(self.coordinator.worker.is_alive())
        return self.coordinator.get(self.admin, identifier, session_id=SESSION)

    def submit(self, action, parameters=None, *, identifier=None, password=None):
        identifier = identifier or self.identifier()
        self.coordinator.submit(self.admin, action, identifier, parameters=parameters,
            passphrase=password, session_id=SESSION)
        return self.wait(identifier)

    def create(self):
        job = self.submit("create", password=PASSWORD)
        self.assertEqual(job["status"], "succeeded", job)
        return job["result"]

    def lifecycle(self, action, backup, **kwargs):
        return self.submit(action, {"backup_id": backup["backup_id"], "sha256": backup["sha256"], "confirmed": True}, **kwargs)

    def external_bytes(self):
        self.backup()
        return self.output.read_bytes()

    def upload(self, payload, *, identifier=None, password=PASSWORD):
        return self.coordinator.submit_import(self.admin, identifier or self.identifier(), io.BytesIO(payload),
            size=len(payload), passphrase=password, session_id=SESSION)

    def reopen(self):
        self.coordinator.close()
        self.coordinator = portal.Coordinator(self.state, self.store)
        self.addCleanup(self.coordinator.close)

    def test_real_import_registers_ciphertext_without_source_name_or_plaintext(self):
        payload = self.external_bytes()
        job = self.upload(payload)
        self.assertEqual(job["action"], "import")
        self.assertEqual(job["status"], "succeeded", job)
        self.assertEqual(job["parameters"], {"size": len(payload)})
        backup = job["result"]
        self.assertEqual(backup["backup_id"], job["request_id"])
        target = self.coordinator.backups / backup["filename"]
        self.assertEqual(target.read_bytes(), payload)
        self.assertEqual(backup["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        snapshot = self.coordinator.snapshot(self.admin)
        self.assertEqual(snapshot["backups"][0]["storage_status"], "active")
        self.assertEqual(snapshot["archives"], [])
        self.assertEqual(snapshot["capacities"]["archives"], 128)
        persisted = self.coordinator.file.read_text()
        for secret in (PASSWORD, self.admin_token, self.user["customer_token"], SESSION, str(self.output), self.event["text"]):
            self.assertNotIn(secret, persisted)
        self.assertNotIn("storage_status", json.dumps(self.coordinator._read()["backups"]))

    def test_imported_backup_can_be_previewed_and_restored_to_stopped_copy(self):
        imported = self.upload(self.external_bytes())["result"]
        preview = self.submit("preview", {"backup_id": imported["backup_id"]}, password=PASSWORD)
        self.assertEqual(preview["status"], "succeeded", preview)
        restored = self.submit("restore", {"preview_id": preview["request_id"], "confirmed": True}, password=PASSWORD)
        self.assertEqual(restored["status"], "succeeded", restored)
        self.assertEqual(restored["result"]["status"], "restored_stopped")
        self.assertFalse(restored["result"]["service_started"])
        self.assertTrue(self.store.policy(self.customer)["consented"])

    def test_duplicate_import_does_not_read_body_or_require_password_again(self):
        payload = self.external_bytes()
        original = self.upload(payload)
        stream = UnreadableStream()
        with mock.patch.object(files, "import_backup", side_effect=AssertionError("no replay")):
            result = self.coordinator.submit_import(self.admin, original["request_id"], stream,
                size=len(payload), passphrase=None, session_id=None)
        self.assertEqual(result, original)
        self.assertEqual(stream.calls, 0)
        self.assert_reason("operation_conflict", self.coordinator.submit_import, self.admin, original["request_id"], stream,
            size=len(payload) + 1, passphrase=PASSWORD, session_id=SESSION)
        self.assertEqual(stream.calls, 0)

    def test_json_import_and_same_identifier_different_action_are_rejected(self):
        created = self.create()
        stream = UnreadableStream()
        self.assert_reason("invalid_request", self.coordinator.submit, self.admin, "import", self.identifier(),
            parameters={"size": 20}, passphrase=PASSWORD, session_id=SESSION)
        self.assert_reason("operation_conflict", self.coordinator.submit_import, self.admin, created["backup_id"], stream,
            size=20, passphrase=PASSWORD, session_id=SESSION)
        self.assertEqual(stream.calls, 0)

    def test_import_validates_authority_size_password_and_session_before_reading(self):
        stream = UnreadableStream()
        for principal in (self.customer, self.ingest, {"role": "admin"}):
            with self.assertRaises(portal.BackupPortalError):
                self.coordinator.submit_import(principal, self.identifier(), stream, size=20, passphrase=PASSWORD, session_id=SESSION)
        for size in (False, 0, -1, "20", audit_recovery.MAX_ENCRYPTED + 1):
            self.assert_reason("invalid_request", self.coordinator.submit_import, self.admin, self.identifier(), stream,
                size=size, passphrase=PASSWORD, session_id=SESSION)
        self.assert_reason("invalid_passphrase", self.coordinator.submit_import, self.admin, self.identifier(), stream,
            size=20, passphrase="short", session_id=SESSION)
        self.assert_reason("preview_required", self.coordinator.submit_import, self.admin, self.identifier(), stream,
            size=20, passphrase=PASSWORD, session_id=None)
        self.assertEqual(stream.calls, 0)
        self.assertEqual(self.coordinator._read()["jobs"], [])

    def test_wrong_password_and_truncated_import_do_not_register_backups(self):
        payload = self.external_bytes()
        wrong = self.upload(payload, password="incorrect-passphrase-123456")
        self.assertEqual((wrong["status"], wrong["reason"]), ("failed", "decryption_failed"))
        short = self.coordinator.submit_import(self.admin, self.identifier(), io.BytesIO(payload[:-1]),
            size=len(payload), passphrase=PASSWORD, session_id=SESSION)
        self.assertEqual((short["status"], short["reason"]), ("failed", "import_incomplete"))
        self.assertEqual(self.coordinator.snapshot(self.admin)["backups"], [])
        self.assertEqual(list(self.coordinator.backups.iterdir()), [])

    def test_stream_timeout_or_disconnect_has_fixed_failed_receipt_without_raw_error(self):
        class StreamFailure(Exception):
            def __init__(self, reason):
                self.reason = reason
                super().__init__("PRIVATE_NETWORK_EXCEPTION_949")
        for reason, expected in (("backup_upload_timeout", "import_timeout"),
                                 ("backup_upload_incomplete", "import_incomplete")):
            stream = mock.Mock()
            stream.read.side_effect = StreamFailure(reason)
            job = self.coordinator.submit_import(self.admin, self.identifier(), stream,
                size=100, passphrase=PASSWORD, session_id=SESSION)
            self.assertEqual((job["status"], job["reason"]), ("failed", expected))
            self.assertNotIn("PRIVATE_NETWORK_EXCEPTION", json.dumps(job))
        self.assertEqual(self.coordinator.snapshot(self.admin)["backups"], [])
        self.assertEqual(list(self.coordinator.backups.iterdir()), [])

    def test_import_uses_only_worker_and_does_not_block_original_id_queries(self):
        payload = self.external_bytes()
        entered, release = threading.Event(), threading.Event()
        caller, reader, result = [], [], []
        source = io.BytesIO(payload)
        class SlowStream:
            def read(inner, size):
                reader.append(threading.get_ident())
                entered.set()
                if not release.wait(4):
                    raise TimeoutError()
                return source.read(size)
        identifier = self.identifier()
        def upload():
            caller.append(threading.get_ident())
            result.append(self.coordinator.submit_import(self.admin, identifier, SlowStream(),
                size=len(payload), passphrase=PASSWORD, session_id=SESSION))
        handler = threading.Thread(target=upload)
        handler.start()
        try:
            self.assertTrue(entered.wait(3))
            current = self.coordinator.get(self.admin, identifier)
            self.assertEqual(current["status"], "running")
            self.assertEqual(self.coordinator.snapshot(self.admin)["active_request_id"], identifier)
            other = UnreadableStream()
            duplicate = self.coordinator.submit_import(self.admin, identifier, other,
                size=len(payload), passphrase=None, session_id=None)
            self.assertEqual(duplicate["status"], "running")
            self.assert_reason("operation_busy", self.coordinator.submit_import, self.admin, self.identifier(), other,
                size=len(payload), passphrase=PASSWORD, session_id=SESSION)
            self.assertEqual(other.calls, 0)
        finally:
            release.set()
            handler.join(5)
        self.assertFalse(handler.is_alive())
        self.assertEqual(result[0]["status"], "succeeded", result)
        self.assertTrue(all(value != caller[0] for value in reader))

    def test_import_secret_and_stream_references_are_cleared_after_worker(self):
        captured = []
        original = self.coordinator._work
        def observe(identifier, authority, secret, session, preview):
            captured.append(secret)
            return original(identifier, authority, secret, session, preview)
        with mock.patch.object(self.coordinator, "_work", side_effect=observe):
            result = self.upload(self.external_bytes())
        self.assertEqual(result["status"], "succeeded", result)
        self.assertEqual(captured, [{}])

    def test_import_publication_failure_remains_unknown_without_adoption_or_replay(self):
        payload = self.external_bytes()
        original = files.import_backup
        def published(*args, **kwargs):
            original(*args, **kwargs)
            raise files.BackupFileError("operation_result_unknown", 503, mutation_started=True)
        with mock.patch.object(files, "import_backup", side_effect=published):
            job = self.upload(payload)
        self.assertEqual(job["status"], "unknown")
        self.assertEqual(self.coordinator.snapshot(self.admin)["backups"], [])
        self.assertEqual(len(list(self.coordinator.backups.glob("*.rma"))), 1)
        unread = UnreadableStream()
        duplicate = self.coordinator.submit_import(self.admin, job["request_id"], unread,
            size=len(payload), passphrase=None, session_id=None)
        self.assertEqual(duplicate["status"], "unknown")
        self.assertEqual(unread.calls, 0)
        self.assert_reason("backup_not_found", self.coordinator.submit, self.admin, "reconcile", self.identifier(),
            parameters={"backup_id": job["request_id"], "sha256": hashlib.sha256(payload).hexdigest(), "confirmed": True})

    def test_real_archive_preview_download_unarchive_delete_lifecycle(self):
        backup = self.create()
        before = self.submit("preview", {"backup_id": backup["backup_id"]}, password=PASSWORD)
        archived = self.lifecycle("archive", backup)
        self.assertEqual(archived["status"], "succeeded", archived)
        self.assertEqual(archived["result"]["storage_status"], "archived")
        self.assertFalse((self.coordinator.backups / backup["filename"]).exists())
        self.assertTrue((self.coordinator.archives / backup["filename"]).is_file())
        self.assertFalse(self.coordinator.get(self.admin, before["request_id"], session_id=SESSION)["confirmation_available"])
        snapshot = self.coordinator.snapshot(self.admin)
        self.assertEqual(snapshot["backups"], [])
        self.assertEqual(snapshot["archives"][0]["storage_status"], "archived")
        download = self.coordinator.open_download(self.admin, backup["backup_id"])
        with download["stream"] as stream:
            self.assertEqual(hashlib.sha256(stream.read()).hexdigest(), backup["sha256"])
        preview = self.submit("preview", {"backup_id": backup["backup_id"]}, password=PASSWORD)
        self.assertEqual(preview["status"], "succeeded", preview)
        restored = self.submit("restore", {"preview_id": preview["request_id"], "confirmed": True}, password=PASSWORD)
        self.assertEqual(restored["status"], "succeeded", restored)
        active = self.lifecycle("unarchive", backup)
        self.assertEqual(active["result"]["storage_status"], "active")
        self.assertEqual(self.coordinator.snapshot(self.admin)["archives"], [])
        self.assertEqual(self.lifecycle("archive", backup)["status"], "succeeded")
        deleted = self.lifecycle("delete", backup)
        self.assertEqual(deleted["status"], "succeeded", deleted)
        self.assertEqual(deleted["result"]["storage_status"], "deleted")
        self.assertFalse(deleted["result"]["already_missing"])
        self.assertEqual(self.coordinator.snapshot(self.admin)["archives"], [])
        self.assertIn(backup["backup_id"], self.coordinator._read()["seen"])
        self.assertEqual(self.coordinator.submit(self.admin, "create", backup["backup_id"])["status"], "succeeded")
        self.assertFalse((self.coordinator.backups / backup["filename"]).exists())

    def test_lifecycle_requires_exact_confirmation_digest_and_registered_backup(self):
        backup = self.create()
        self.assert_reason("backup_archive_required", self.coordinator.submit, self.admin, "delete", self.identifier(),
            parameters={"backup_id": backup["backup_id"], "sha256": backup["sha256"], "confirmed": True})
        good = {"backup_id": backup["backup_id"], "sha256": backup["sha256"], "confirmed": True}
        for change in ({"confirmed": False}, {"confirmed": "true"}, {"sha256": "A" * 64}, {"path": "/private"}):
            self.assert_reason("invalid_request", self.coordinator.submit, self.admin, "archive", self.identifier(), parameters={**good, **change})
        self.assert_reason("backup_unavailable", self.coordinator.submit, self.admin, "archive", self.identifier(),
            parameters={**good, "sha256": "0" * 64})
        self.assert_reason("backup_not_found", self.coordinator.submit, self.admin, "archive", self.identifier(),
            parameters={**good, "backup_id": self.identifier()})
        self.assertEqual(self.coordinator.snapshot(self.admin)["backups"][0]["storage_status"], "active")

    def test_lifecycle_no_password_and_duplicate_id_does_not_repeat_move(self):
        backup = self.create()
        archived = self.lifecycle("archive", backup)
        params = archived["parameters"]
        with mock.patch.object(files, "move_backup", side_effect=AssertionError("no replay")):
            same = self.coordinator.submit(self.admin, "archive", archived["request_id"], parameters=params)
        self.assertEqual(same["status"], "succeeded")
        self.assert_reason("backup_state_conflict", self.coordinator.submit, self.admin, "archive", self.identifier(), parameters=params)
        self.assert_reason("operation_conflict", self.coordinator.submit, self.admin, "unarchive", archived["request_id"], parameters=params)

    def test_revoked_administrator_cannot_delete_after_acceptance(self):
        backup = self.create()
        self.lifecycle("archive", backup)
        identifier = self.identifier()
        with mock.patch.object(portal.threading.Thread, "start"):
            self.coordinator.submit(self.admin, "delete", identifier,
                parameters={"backup_id": backup["backup_id"], "sha256": backup["sha256"], "confirmed": True})
        worker = self.coordinator.worker
        with self.store._transaction():
            self.store._db.execute("UPDATE tokens SET active=0 WHERE token_id=?", (self.admin["token_id"],))
        with mock.patch.object(files, "delete_backup", side_effect=AssertionError("revoked actor cannot unlink")) as remove:
            worker.start()
            worker.join(3)
        self.assertFalse(worker.is_alive())
        remove.assert_not_called()
        job = self.coordinator._read()["jobs"][-1]
        self.assertEqual((job["status"], job["reason"]), ("failed", "not_authenticated"))
        self.assertTrue((self.coordinator.archives / backup["filename"]).is_file())

    def test_archive_and_explicit_delete_release_only_their_own_capacity(self):
        with mock.patch.object(portal, "MAX_BACKUPS", 1), mock.patch.object(portal, "MAX_ARCHIVES", 1):
            first = self.create()
            self.assert_reason("backup_capacity", self.coordinator.submit, self.admin, "create", self.identifier(), passphrase=PASSWORD)
            self.assertEqual(self.lifecycle("archive", first)["status"], "succeeded")
            second = self.create()
            self.assert_reason("archive_capacity", self.coordinator.submit, self.admin, "archive", self.identifier(),
                parameters={"backup_id": second["backup_id"], "sha256": second["sha256"], "confirmed": True})
            self.assert_reason("backup_capacity", self.coordinator.submit, self.admin, "unarchive", self.identifier(),
                parameters={"backup_id": first["backup_id"], "sha256": first["sha256"], "confirmed": True})
            self.assertEqual(self.lifecycle("delete", first)["status"], "succeeded")
            self.assertEqual(self.lifecycle("archive", second)["status"], "succeeded")
        self.assertIn(first["backup_id"], self.coordinator._read()["seen"])

    def test_moving_files_manually_does_not_reset_registered_capacity(self):
        backup = self.create()
        (self.coordinator.backups / backup["filename"]).rename(self.root / "manually-saved.rma")
        with mock.patch.object(portal, "MAX_BACKUPS", 1):
            self.assert_reason("backup_capacity", self.coordinator.submit, self.admin, "create", self.identifier(), passphrase=PASSWORD)
        self.assertEqual(self.coordinator.snapshot(self.admin)["backups"][0]["storage_status"], "missing")

    def test_archive_directory_orphans_count_and_are_not_adopted(self):
        backup = self.create()
        write_private(self.coordinator.archives / "unregistered.rma", b"private")
        with mock.patch.object(portal, "MAX_ARCHIVES", 1):
            self.assert_reason("archive_capacity", self.coordinator.submit, self.admin, "archive", self.identifier(),
                parameters={"backup_id": backup["backup_id"], "sha256": backup["sha256"], "confirmed": True})
        self.assertEqual(self.coordinator.snapshot(self.admin)["archives"], [])

    def test_archive_publication_failure_requires_explicit_reconcile_not_replay(self):
        backup = self.create()
        original = files.move_backup
        def moved(*args, **kwargs):
            original(*args, **kwargs)
            raise files.BackupFileError("operation_result_unknown", 503, mutation_started=True)
        with mock.patch.object(files, "move_backup", side_effect=moved):
            unknown = self.lifecycle("archive", backup)
        self.assertEqual(unknown["status"], "unknown", unknown)
        self.assertEqual(self.coordinator.snapshot(self.admin)["backups"][0]["storage_status"], "archived")
        self.assertEqual(self.coordinator.submit(self.admin, "archive", unknown["request_id"], parameters=unknown["parameters"])["status"], "unknown")
        reconciled = self.lifecycle("reconcile", backup)
        self.assertEqual(reconciled["status"], "succeeded", reconciled)
        self.assertEqual(reconciled["result"]["storage_status"], "archived")
        self.assertEqual(self.coordinator.snapshot(self.admin)["backups"], [])

    def test_ledger_failure_after_archive_recovers_unknown_then_explicit_reconcile(self):
        backup = self.create()
        original = self.coordinator._save
        def fail_terminal(record):
            if record["jobs"][-1]["action"] == "archive" and record["jobs"][-1]["status"] == "succeeded":
                raise portal.BackupPortalError("persistence_unavailable", 503)
            return original(record)
        with mock.patch.object(self.coordinator, "_save", side_effect=fail_terminal):
            unfinished = self.lifecycle("archive", backup)
        self.assertEqual(unfinished["status"], "running")
        self.assertFalse(self.coordinator.snapshot(self.admin)["writes_allowed"])
        self.reopen()
        self.assertEqual(self.coordinator.get(self.admin, unfinished["request_id"])["status"], "unknown")
        self.assertEqual(self.lifecycle("reconcile", backup)["status"], "succeeded")
        self.assertEqual(self.coordinator.snapshot(self.admin)["archives"][0]["backup_id"], backup["backup_id"])

    def test_post_unlink_failure_allows_new_confirmed_delete_of_missing_archive(self):
        backup = self.create()
        self.lifecycle("archive", backup)
        original = files.delete_backup
        def removed(*args, **kwargs):
            original(*args, **kwargs)
            raise files.BackupFileError("operation_result_unknown", 503, mutation_started=True)
        with mock.patch.object(files, "delete_backup", side_effect=removed):
            unknown = self.lifecycle("delete", backup)
        self.assertEqual(unknown["status"], "unknown", unknown)
        self.assertEqual(self.coordinator.snapshot(self.admin)["archives"][0]["storage_status"], "missing")
        again = self.lifecycle("delete", backup)
        self.assertEqual(again["status"], "succeeded", again)
        self.assertTrue(again["result"]["already_missing"])
        self.assertEqual(self.coordinator.snapshot(self.admin)["archives"], [])
        self.assertEqual(self.coordinator.submit(self.admin, "delete", unknown["request_id"], parameters=unknown["parameters"])["status"], "unknown")

    def test_delete_missing_archive_does_not_drop_registration_of_active_copy(self):
        backup = self.create()
        self.lifecycle("archive", backup)
        files.move_backup(self.state, backup["backup_id"], source="archived", expected_size=backup["size"], expected_sha256=backup["sha256"])
        result = self.lifecycle("delete", backup)
        self.assertEqual(result["status"], "failed", result)
        self.assertEqual(len(self.coordinator.snapshot(self.admin)["archives"]), 1)
        self.assertTrue((self.coordinator.backups / backup["filename"]).is_file())
        self.assertEqual(self.lifecycle("reconcile", backup)["result"]["storage_status"], "active")

    def test_reconcile_rejects_double_location_corruption_and_missing_file(self):
        backup = self.create()
        active = self.coordinator.backups / backup["filename"]
        archived = self.coordinator.archives / backup["filename"]
        original = active.read_bytes()
        write_private(archived, original)
        self.assertEqual(self.coordinator.snapshot(self.admin)["backups"][0]["storage_status"], "ambiguous")
        self.assertEqual(self.lifecycle("reconcile", backup)["status"], "failed")
        archived.unlink()
        active.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
        self.assertEqual(self.lifecycle("reconcile", backup)["status"], "failed")
        active.unlink()
        self.assertEqual(self.lifecycle("reconcile", backup)["status"], "failed")
        self.assertEqual(len(self.coordinator._read()["backups"]), 1)

    def test_snapshot_only_stats_and_does_not_persist_derived_storage_status(self):
        backup = self.create()
        original = files.storage_status
        calls = []
        def inspect(*args, **kwargs):
            calls.append(kwargs)
            return original(*args, **kwargs)
        with mock.patch.object(files, "storage_status", side_effect=inspect):
            self.coordinator.snapshot(self.admin)
        self.assertTrue(calls)
        self.assertTrue(all(not kwargs.get("verify_hash", False) for kwargs in calls))
        self.assertNotIn("storage_status", self.coordinator.file.read_text())
        self.assertEqual(backup["backup_id"], self.coordinator._read()["backups"][0]["backup_id"])

    def test_read_only_snapshot_does_not_reconcile_mismatched_files(self):
        backup = self.create()
        files.move_backup(self.state, backup["backup_id"], source="active", expected_size=backup["size"], expected_sha256=backup["sha256"])
        before = self.coordinator.file.read_bytes()
        self.assertEqual(self.coordinator.snapshot(self.admin)["backups"][0]["storage_status"], "archived")
        self.assertEqual(self.coordinator.file.read_bytes(), before)
        self.assert_reason("backup_unavailable", self.coordinator.open_download, self.admin, backup["backup_id"])
        failed = self.submit("preview", {"backup_id": backup["backup_id"]}, password=PASSWORD)
        self.assertEqual(failed["status"], "failed", failed)

    def test_schema_one_migration_preserves_original_jobs_seen_backups_and_restores(self):
        self.create()
        original = self.coordinator._read()
        legacy = {key: value for key, value in original.items() if key != "archives"}
        legacy.update(schema=1, format=portal.LEGACY_FORMAT)
        self.coordinator._save(legacy)
        self.reopen()
        current = self.coordinator._read()
        self.assertEqual(current["schema"], 2)
        self.assertEqual(current["format"], portal.FORMAT)
        self.assertEqual(current["archives"], [])
        for key in ("jobs", "seen", "backups", "restores"):
            self.assertEqual(current[key], legacy[key])
        identifier = current["backups"][0]["backup_id"]
        with mock.patch.object(audit_recovery, "create_backup", side_effect=AssertionError("no migration replay")):
            self.assertEqual(self.coordinator.submit(self.admin, "create", identifier)["status"], "succeeded")

    def test_corrupt_schema_one_is_not_partially_migrated(self):
        original = self.coordinator._read()
        legacy = {key: value for key, value in original.items() if key != "archives"}
        legacy.update(schema=1, format=portal.LEGACY_FORMAT, undocumented_secret="not allowed")
        self.coordinator._save(legacy)
        before = self.coordinator.file.read_bytes()
        self.coordinator.close()
        self.assert_reason("state_invalid", portal.Coordinator, self.state, self.store)
        self.assertEqual(self.coordinator.file.read_bytes(), before)

    def test_schema_one_pending_job_becomes_unknown_and_tombstones_stay_closed(self):
        identifier, old_identifier = self.identifier(), self.identifier()
        legacy = {key: value for key, value in self.coordinator._read().items() if key != "archives"}
        legacy.update(schema=1, format=portal.LEGACY_FORMAT)
        legacy["seen"] = [old_identifier, identifier]
        legacy["jobs"] = [{"request_id": identifier, "action": "create", "status": "queued",
            "created_at": time.time(), "started_at": None, "finished_at": None, "actor_id": self.admin["token_id"],
            "parameters": {}, "result": {}, "reason": None}]
        self.coordinator._save(legacy)
        with mock.patch.object(audit_recovery, "create_backup", side_effect=AssertionError("migration cannot replay")):
            self.reopen()
            job = self.coordinator.submit(self.admin, "create", identifier)
            self.assertEqual((job["status"], job["reason"]), ("unknown", "operation_interrupted"))
            self.assert_reason("operation_history_expired", self.coordinator.submit, self.admin, "create", old_identifier,
                passphrase=PASSWORD)
        self.assertEqual(self.coordinator._read()["seen"], [old_identifier, identifier])

    def test_new_schema_rejects_duplicate_identity_in_both_registries(self):
        backup = self.create()
        record = self.coordinator._read()
        record["archives"].append(backup)
        self.coordinator._save(record)
        self.coordinator.close()
        self.assert_reason("state_invalid", portal.Coordinator, self.state, self.store)


if __name__ == "__main__":
    unittest.main()

"""Real encrypted portal jobs, authority, confirmations and uncertain results."""
import hashlib
import json
import os
from pathlib import Path
import threading
import time
import unittest
import uuid
from unittest import mock

from provisioning import audit_backup_portal as portal, audit_recovery
from provisioning.common import private_dir, read_private, write_json, write_private
from provisioning.message_audit import AuditError, AuditStore
from tests.test_audit_recovery import AuditBackupFixture, PASSWORD


SESSION = "a" * 64
OTHER_SESSION = "b" * 64


class PortalTests(AuditBackupFixture):
    def setUp(self):
        super().setUp()
        self.coordinator = portal.Coordinator(self.state, self.store)
        self.addCleanup(self.coordinator.close)

    def identifier(self):
        return str(uuid.uuid4())

    def wait(self, identifier, session=SESSION):
        self.coordinator.worker.join(timeout=5)
        self.assertFalse(self.coordinator.worker.is_alive())
        return self.coordinator.get(self.admin, identifier, session_id=session)

    def submit(self, action, parameters=None, *, password=PASSWORD, session=SESSION, identifier=None):
        identifier = identifier or self.identifier()
        self.coordinator.submit(self.admin, action, identifier, parameters=parameters,
            passphrase=password, session_id=session)
        return self.wait(identifier, session)

    def create(self):
        result = self.submit("create")
        self.assertEqual(result["status"], "succeeded", result)
        return result["result"]

    def preview(self, backup=None):
        backup = backup or self.create()
        result = self.submit("preview", {"backup_id": backup["backup_id"]})
        self.assertEqual(result["status"], "succeeded", result)
        return result

    def assert_reason(self, reason, function, *args, **kwargs):
        with self.assertRaises(portal.BackupPortalError) as caught:
            function(*args, **kwargs)
        self.assertEqual(caught.exception.reason, reason)

    def test_snapshot_does_not_decrypt_or_invent_backups(self):
        with mock.patch.object(audit_recovery, "inspect_backup", side_effect=AssertionError("expensive work")):
            result = self.coordinator.snapshot(self.admin, session_id=SESSION)
        self.assertEqual(result["backups"], [])
        self.assertEqual(result["restores"], [])
        self.assertEqual(result["jobs"], [])
        self.assertEqual(result["capacities"]["backups"], 32)
        self.assertTrue(result["writes_allowed"])

    def test_customer_ingest_forged_and_revoked_admin_are_rejected(self):
        for principal in (self.customer, self.ingest, {"role": "admin"}, {**self.admin, "token_id": "x" * 24}):
            for operation in (lambda: self.coordinator.snapshot(principal),
                              lambda: self.coordinator.get(principal, self.identifier()),
                              lambda: self.coordinator.submit(principal, "create", self.identifier(), passphrase=PASSWORD),
                              lambda: self.coordinator.open_download(principal, self.identifier())):
                with self.assertRaises(portal.BackupPortalError):
                    operation()
        with self.store._transaction():
            self.store._db.execute("UPDATE tokens SET active=0 WHERE token_id=?", (self.admin["token_id"],))
        self.assert_reason("not_authenticated", self.coordinator.snapshot, self.admin)

    def test_invalid_actions_ids_paths_parameters_and_passwords_do_not_create_jobs(self):
        for action in (None, {}, "upload", "remove", "../../etc/passwd", "shell"):
            self.assert_reason("invalid_request", self.coordinator.submit, self.admin, action, self.identifier())
        for identifier in (None, str(uuid.uuid1()), "../private", self.identifier().upper()):
            self.assert_reason("invalid_request", self.coordinator.submit, self.admin, "create", identifier)
        for parameters in ({"path": "/private/elsewhere"}, [], {"passphrase": PASSWORD}):
            self.assert_reason("invalid_request", self.coordinator.submit, self.admin, "create", self.identifier(), parameters=parameters)
        for password in (None, "short", PASSWORD + "\n", "x" * 1025):
            self.assert_reason("invalid_passphrase", self.coordinator.submit, self.admin, "create", self.identifier(), passphrase=password)
        self.assertEqual(self.coordinator.snapshot(self.admin)["jobs"], [])

    def test_create_encrypts_and_registers_safe_metadata_without_secrets(self):
        backup = self.create()
        filename = self.state / "backups" / backup["filename"]
        self.assertEqual(filename.stat().st_mode & 0o777, 0o600)
        self.assertEqual(hashlib.sha256(filename.read_bytes()).hexdigest(), backup["sha256"])
        self.assertEqual(filename.stat().st_size, backup["size"])
        public = json.dumps(self.coordinator.snapshot(self.admin, session_id=SESSION))
        persisted = self.coordinator.file.read_text()
        for text in (public, persisted):
            for secret in (PASSWORD, self.admin_token, self.user["customer_token"], self.event["text"], SESSION, self.admin["_proof"]):
                self.assertNotIn(secret, text)
        self.assertEqual(len(self.coordinator.snapshot(self.admin)["backups"]), 1)

    def test_real_preview_is_session_and_actor_bound_and_does_not_restore(self):
        preview = self.preview()
        self.assertTrue(preview["confirmation_available"])
        self.assertGreater(preview["confirmation_expires_at"], time.time())
        self.assertNotIn("archive", preview["result"])
        self.assertNotIn("source_state", preview["result"])
        self.assertEqual(preview["result"]["destination"], str(self.state / "restores" / preview["request_id"]))
        self.assertFalse(Path(preview["result"]["destination"]).exists())
        other = self.store.authenticate(self.store.create_admin_token())
        self.assertFalse(self.coordinator.get(other, preview["request_id"], session_id=SESSION)["confirmation_available"])
        self.assertFalse(self.coordinator.get(self.admin, preview["request_id"], session_id=OTHER_SESSION)["confirmation_available"])
        self.assert_reason("preview_required", self.coordinator.submit, other, "restore", self.identifier(),
            parameters={"preview_id": preview["request_id"], "confirmed": True}, passphrase=PASSWORD, session_id=SESSION)
        self.assert_reason("preview_required", self.coordinator.submit, self.admin, "restore", self.identifier(),
            parameters={"preview_id": preview["request_id"], "confirmed": True}, passphrase=PASSWORD, session_id=OTHER_SESSION)

    def test_preview_requires_a_server_session_tag(self):
        backup = self.create()
        for session in (None, "cookie-raw", "A" * 64, "a" * 63):
            self.assert_reason("preview_required", self.coordinator.submit, self.admin, "preview", self.identifier(),
                parameters={"backup_id": backup["backup_id"]}, passphrase=PASSWORD, session_id=session)

    def test_real_restore_creates_stopped_copy_revokes_old_keys_and_preserves_live_state(self):
        preview = self.preview()
        original_config = (self.state / "installation.json").read_bytes()
        restored = self.submit("restore", {"preview_id": preview["request_id"], "confirmed": True})
        self.assertEqual(restored["status"], "succeeded", restored)
        result = restored["result"]
        self.assertEqual(result["destination"], preview["result"]["destination"])
        self.assertEqual(result["operation_id"], restored["request_id"])
        self.assertEqual(result["status"], "restored_stopped")
        self.assertFalse(result["service_started"]); self.assertFalse(result["upstream_requests_sent"])
        self.assertEqual(original_config, (self.state / "installation.json").read_bytes())
        self.store.authenticate(self.user["customer_token"])
        self.assertTrue(self.store.policy(self.customer)["consented"])
        destination = Path(result["destination"])
        self.assertEqual(json.loads((destination / "installation.json").read_text())["status"], "restored_stopped")
        with AuditStore(destination / "data") as store:
            with self.assertRaises(AuditError):
                store.authenticate(self.user["customer_token"])
            admin = store.authenticate(json.loads(read_private(destination / "admin.connection.json"))["token"])
            self.assertTrue(all(not row["active"] and not row["consented"] for row in store.list_customers(admin)))
        self.assertEqual(len(self.coordinator.snapshot(self.admin)["restores"]), 1)
        self.assertFalse(self.coordinator.get(self.admin, preview["request_id"], session_id=SESSION)["confirmation_available"])

    def test_wrong_password_preview_does_not_produce_confirmation(self):
        backup = self.create()
        result = self.submit("preview", {"backup_id": backup["backup_id"]}, password="wrong-password-123456")
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["reason"], "decryption_failed")
        self.assertFalse(result["confirmation_available"])
        self.assertEqual(list(self.coordinator.restores.iterdir()), [])

    def test_restore_password_is_reentered_and_ticket_is_consumed_even_on_failure(self):
        preview = self.preview()
        params = {"preview_id": preview["request_id"], "confirmed": True}
        result = self.submit("restore", params, password="wrong-password-123456")
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["reason"], "decryption_failed")
        self.assertFalse(Path(preview["result"]["destination"]).exists())
        self.assert_reason("preview_expired", self.coordinator.submit, self.admin, "restore", self.identifier(),
            parameters=params, passphrase=PASSWORD, session_id=SESSION)
        same = self.coordinator.submit(self.admin, "restore", result["request_id"], parameters=params)
        self.assertEqual(same["status"], "failed")

    def test_expired_preview_and_restarted_coordinator_require_new_preview(self):
        preview = self.preview()
        self.coordinator.previews[preview["request_id"]]["deadline"] = time.monotonic() - 1
        self.assertFalse(self.coordinator.get(self.admin, preview["request_id"], session_id=SESSION)["confirmation_available"])
        another = self.preview(self.coordinator.snapshot(self.admin)["backups"][0])
        self.coordinator.close()
        self.coordinator = portal.Coordinator(self.state, self.store)
        self.addCleanup(self.coordinator.close)
        self.assertFalse(self.coordinator.get(self.admin, another["request_id"], session_id=SESSION)["confirmation_available"])
        self.assert_reason("preview_expired", self.coordinator.submit, self.admin, "restore", self.identifier(),
            parameters={"preview_id": another["request_id"], "confirmed": True}, passphrase=PASSWORD, session_id=SESSION)

    def test_wall_clock_rollback_cannot_extend_confirmation_authority(self):
        preview = self.preview()
        deadline = self.coordinator.previews[preview["request_id"]]["deadline"]
        display_expiry = preview["confirmation_expires_at"]
        with mock.patch.object(portal.time, "time", return_value=display_expiry - 3600), \
                mock.patch.object(portal.time, "monotonic", return_value=deadline + 1):
            self.assertFalse(self.coordinator.get(self.admin, preview["request_id"], session_id=SESSION)["confirmation_available"])
            self.assert_reason("preview_expired", self.coordinator.submit, self.admin, "restore", self.identifier(),
                parameters={"preview_id": preview["request_id"], "confirmed": True}, passphrase=PASSWORD, session_id=SESSION)
        self.assertNotIn("deadline", self.coordinator.file.read_text())

    def test_changed_archive_after_preview_is_rejected_before_restore(self):
        backup = self.create(); preview = self.preview(backup)
        filename = self.coordinator.backups / backup["filename"]
        value = bytearray(filename.read_bytes()); value[-1] ^= 1; filename.write_bytes(value)
        result = self.submit("restore", {"preview_id": preview["request_id"], "confirmed": True})
        self.assertEqual(result["status"], "failed", result)
        self.assertEqual(result["reason"], "backup_unavailable")
        self.assertFalse(Path(preview["result"]["destination"]).exists())

    def test_duplicate_id_returns_original_without_password_or_reexecution(self):
        backup = self.create()
        with mock.patch.object(audit_recovery, "create_backup", side_effect=AssertionError("must not replay")):
            result = self.coordinator.submit(self.admin, "create", backup["backup_id"])
        self.assertEqual(result["status"], "succeeded")
        self.assert_reason("operation_conflict", self.coordinator.submit, self.admin, "preview", backup["backup_id"],
            parameters={"backup_id": backup["backup_id"]})

    def test_download_keeps_verified_fd_and_never_returns_plaintext(self):
        backup = self.create()
        result = self.coordinator.open_download(self.admin, backup["backup_id"])
        with result["stream"] as source:
            payload = source.read()
        self.assertEqual(hashlib.sha256(payload).hexdigest(), backup["sha256"])
        self.assertEqual(result["filename"], backup["filename"])
        self.assertTrue(payload.startswith(audit_recovery.MAGIC))
        self.assertNotIn(self.event["text"].encode(), payload)

    def test_download_refuses_hash_permission_hardlink_and_symlink_changes(self):
        backup = self.create(); filename = self.coordinator.backups / backup["filename"]
        original = filename.read_bytes()
        filename.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
        self.assert_reason("backup_unavailable", self.coordinator.open_download, self.admin, backup["backup_id"])
        filename.write_bytes(original); filename.chmod(0o644)
        self.assert_reason("backup_unavailable", self.coordinator.open_download, self.admin, backup["backup_id"])
        filename.chmod(0o600)
        linked = self.root / "link.rma"; os.link(filename, linked)
        self.assert_reason("backup_unavailable", self.coordinator.open_download, self.admin, backup["backup_id"])
        linked.unlink(); filename.rename(linked); filename.symlink_to(linked)
        self.assert_reason("backup_unavailable", self.coordinator.open_download, self.admin, backup["backup_id"])

    def test_unregistered_archive_cannot_be_downloaded_or_previewed(self):
        identifier = self.identifier()
        write_private(self.coordinator.backups / portal._backup_name(identifier), b"not-registered")
        self.assert_reason("backup_not_found", self.coordinator.open_download, self.admin, identifier)
        self.assert_reason("backup_not_found", self.coordinator.submit, self.admin, "preview", self.identifier(),
            parameters={"backup_id": identifier}, passphrase=PASSWORD, session_id=SESSION)

    def test_existing_cli_backups_coexist_without_automatic_adoption(self):
        self.coordinator.close()
        legacy = self.state / "backups" / "Red-Magic-CLI-Backup.rma"
        audit_recovery.create_backup(self.state, legacy, PASSWORD)
        legacy_digest = hashlib.sha256(legacy.read_bytes()).hexdigest()
        self.coordinator = portal.Coordinator(self.state, self.store)
        self.addCleanup(self.coordinator.close)
        self.assertTrue(self.coordinator.snapshot(self.admin)["writes_allowed"])
        self.assertEqual(self.coordinator.snapshot(self.admin)["backups"], [])
        backup = self.create()
        self.assertEqual([row["backup_id"] for row in self.coordinator.snapshot(self.admin)["backups"]], [backup["backup_id"]])
        self.assertEqual(hashlib.sha256(legacy.read_bytes()).hexdigest(), legacy_digest)
        with mock.patch.object(portal, "MAX_BACKUPS", 2):
            self.assert_reason("backup_capacity", self.coordinator.submit, self.admin, "create", self.identifier(), passphrase=PASSWORD)

    def test_one_worker_and_interprocess_guard_prevent_overlap(self):
        entered, release = threading.Event(), threading.Event()
        real = audit_recovery.create_backup
        def delayed(*args):
            entered.set(); self.assertTrue(release.wait(3)); return real(*args)
        with mock.patch.object(audit_recovery, "create_backup", side_effect=delayed):
            identifier = self.identifier()
            self.coordinator.submit(self.admin, "create", identifier, passphrase=PASSWORD)
            self.assertTrue(entered.wait(3))
            try:
                self.assert_reason("operation_busy", self.coordinator.submit, self.admin, "create", self.identifier(), passphrase=PASSWORD)
                self.assert_reason("backup_portal_unavailable", portal.Coordinator, self.state, self.store)
                self.assertEqual(self.coordinator.submit(self.admin, "create", identifier)["request_id"], identifier)
            finally:
                release.set()
            self.assertEqual(self.wait(identifier)["status"], "succeeded")

    def test_admin_revocation_after_acceptance_blocks_worker_side_effect(self):
        with mock.patch.object(portal.threading.Thread, "start"):
            identifier = self.identifier()
            self.coordinator.submit(self.admin, "create", identifier, passphrase=PASSWORD)
        thread = self.coordinator.worker
        with self.store._transaction():
            self.store._db.execute("UPDATE tokens SET active=0 WHERE token_id=?", (self.admin["token_id"],))
        thread.start(); thread.join(timeout=3)
        self.assertFalse(thread.is_alive())
        self.assertEqual(list(self.coordinator.backups.iterdir()), [])
        record = json.loads(read_private(self.coordinator.file))
        self.assertEqual(record["jobs"][-1]["reason"], "not_authenticated")
        self.assertEqual(record["jobs"][-1]["status"], "failed")

    def test_closed_http_store_does_not_break_inflight_worker(self):
        entered, release = threading.Event(), threading.Event()
        real = audit_recovery.create_backup
        def delayed(*args):
            entered.set(); self.assertTrue(release.wait(3)); return real(*args)
        with mock.patch.object(audit_recovery, "create_backup", side_effect=delayed):
            identifier = self.identifier()
            self.coordinator.submit(self.admin, "create", identifier, passphrase=PASSWORD)
            self.assertTrue(entered.wait(3))
            self.store.close()
            release.set(); self.coordinator.worker.join(timeout=3)
        self.assertFalse(self.coordinator.worker.is_alive())
        record = json.loads(read_private(self.coordinator.file))
        self.assertEqual(record["jobs"][-1]["status"], "succeeded")

    def test_close_keeps_guard_until_worker_finishes(self):
        entered, release = threading.Event(), threading.Event()
        real = audit_recovery.create_backup
        def delayed(*args):
            entered.set(); self.assertTrue(release.wait(4)); return real(*args)
        with mock.patch.object(audit_recovery, "create_backup", side_effect=delayed):
            identifier = self.identifier()
            self.coordinator.submit(self.admin, "create", identifier, passphrase=PASSWORD)
            self.assertTrue(entered.wait(3))
            try:
                self.assertTrue(self.coordinator.close()["worker_still_running"])
                self.assert_reason("backup_portal_unavailable", portal.Coordinator, self.state, self.store)
            finally:
                release.set(); self.coordinator.worker.join(timeout=3)
        replacement = portal.Coordinator(self.state, self.store)
        replacement.close()

    def test_crash_receipt_is_unknown_and_never_replayed_on_restart(self):
        identifier = self.identifier()
        record = self.coordinator._read()
        record["seen"].append(identifier)
        record["jobs"].append({"request_id": identifier, "action": "create", "parameters": {}, "status": "running",
            "created_at": time.time(), "started_at": time.time(), "finished_at": None, "actor_id": self.admin["token_id"],
            "result": {}, "reason": None})
        self.coordinator._save(record); self.coordinator.close()
        with mock.patch.object(audit_recovery, "create_backup", side_effect=AssertionError("no replay")):
            self.coordinator = portal.Coordinator(self.state, self.store)
            self.addCleanup(self.coordinator.close)
            job = self.coordinator.submit(self.admin, "create", identifier)
        self.assertEqual(job["status"], "unknown")
        self.assertEqual(job["reason"], "operation_interrupted")

    def test_post_publish_error_is_unknown_and_unregistered_file_is_preserved(self):
        real = audit_recovery.create_backup
        def after_publish(*args):
            real(*args)
            raise OSError("PRIVATE-ERROR-DO-NOT-RETURN")
        with mock.patch.object(audit_recovery, "create_backup", side_effect=after_publish):
            result = self.submit("create")
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(len(list(self.coordinator.backups.iterdir())), 1)
        self.assertEqual(self.coordinator.snapshot(self.admin)["backups"], [])
        self.assertNotIn("PRIVATE-ERROR", json.dumps(result))

    def test_initial_receipt_failure_never_executes_and_blocks_later_writes(self):
        with mock.patch.object(self.coordinator, "_save", side_effect=portal.BackupPortalError("persistence_unavailable", 503)), \
                mock.patch.object(audit_recovery, "create_backup") as create:
            self.assert_reason("persistence_unavailable", self.coordinator.submit, self.admin, "create", self.identifier(), passphrase=PASSWORD)
        create.assert_not_called()
        self.assertFalse(self.coordinator.snapshot(self.admin)["writes_allowed"])

    def test_final_receipt_failure_keeps_pending_and_never_replays(self):
        real_save = self.coordinator._save
        def fail_terminal(record):
            if record["jobs"] and record["jobs"][-1]["status"] == "succeeded":
                raise portal.BackupPortalError("persistence_unavailable", 503)
            return real_save(record)
        with mock.patch.object(self.coordinator, "_save", side_effect=fail_terminal):
            result = self.submit("create")
        self.assertEqual(result["status"], "running")
        self.assertFalse(self.coordinator.snapshot(self.admin)["writes_allowed"])
        self.assert_reason("persistence_unavailable", self.coordinator.submit, self.admin, "create", self.identifier(), passphrase=PASSWORD)

    def test_uncertain_terminal_write_cannot_admit_work_before_fault_flag(self):
        original_save = self.coordinator._save
        entering_fault, release = threading.Event(), threading.Event()
        def save_then_fail(record):
            original_save(record)
            if any(job["status"] == "succeeded" for job in record["jobs"]):
                raise portal.BackupPortalError("persistence_unavailable", 503)
        def delayed_flag(instance, name, value):
            if instance is self.coordinator and name == "failed" and value is True:
                entering_fault.set()
                release.wait(3)
            object.__setattr__(instance, name, value)
        identifier = self.identifier()
        try:
            with mock.patch.object(self.coordinator, "_save", side_effect=save_then_fail), \
                    mock.patch.object(portal.Coordinator, "__setattr__", delayed_flag), \
                    mock.patch.object(audit_recovery, "create_backup", wraps=audit_recovery.create_backup) as create:
                self.coordinator.submit(self.admin, "create", identifier, passphrase=PASSWORD)
                self.assertTrue(entering_fault.wait(3))
                self.assertEqual(self.coordinator.get(self.admin, identifier)["status"], "succeeded")
                self.assertFalse(self.coordinator.failed)
                self.assert_reason("operation_busy", self.coordinator.submit, self.admin, "create", self.identifier(), passphrase=PASSWORD)
                create.assert_called_once()
                release.set()
                self.coordinator.worker.join(3)
            self.assertFalse(self.coordinator.snapshot(self.admin)["writes_allowed"])
        finally:
            release.set()

    def test_pending_password_is_cleared_after_worker_finishes(self):
        secret_ref = []
        real = self.coordinator._work
        def observed(identifier, authority, secret, session_id, preview):
            secret_ref.append(secret)
            return real(identifier, authority, secret, session_id, preview)
        with mock.patch.object(self.coordinator, "_work", side_effect=observed):
            self.create()
        self.assertEqual(secret_ref, [{}])

    def test_capacities_include_crash_leftovers_and_fail_closed(self):
        with mock.patch.object(portal, "MAX_BACKUPS", 1):
            write_private(self.coordinator.backups / ".orphan.partial", b"private")
            self.assert_reason("backup_capacity", self.coordinator.submit, self.admin, "create", self.identifier(), passphrase=PASSWORD)
        (self.coordinator.backups / ".orphan.partial").unlink()
        preview = self.preview()
        with mock.patch.object(portal, "MAX_RESTORES", 1):
            private_dir(self.coordinator.restores / ".interrupted-stage")
            self.assert_reason("restore_capacity", self.coordinator.submit, self.admin, "restore", self.identifier(),
                parameters={"preview_id": preview["request_id"], "confirmed": True}, passphrase=PASSWORD, session_id=SESSION)

    def test_pruned_receipt_keeps_tombstone_and_same_id_never_reexecutes(self):
        with mock.patch.object(portal, "MAX_JOBS", 1):
            first = self.create(); self.create()
            self.assert_reason("operation_history_expired", self.coordinator.submit, self.admin, "create", first["backup_id"], passphrase=PASSWORD)
            record = self.coordinator._read()
            self.assertEqual(len(record["jobs"]), 1)
            with mock.patch.object(portal, "MAX_IDENTIFIERS", 2):
                self.assert_reason("operation_capacity", self.coordinator.submit, self.admin, "create", self.identifier(), passphrase=PASSWORD)

    def test_pruned_preview_ticket_is_removed_with_its_receipt(self):
        with mock.patch.object(portal, "MAX_JOBS", 1):
            preview = self.preview()
            self.assertEqual(len(self.coordinator.previews), 1)
            self.create()
            self.assertEqual(self.coordinator.previews, {})
            self.assert_reason("preview_expired", self.coordinator.submit, self.admin, "restore", self.identifier(),
                parameters={"preview_id": preview["request_id"], "confirmed": True}, passphrase=PASSWORD, session_id=SESSION)

    def test_installation_pointer_change_blocks_new_work(self):
        config = dict(self.config); config["toolkit_directory"] = "/new/toolkit"
        write_json(self.state / "installation.json", config)
        self.assertFalse(self.coordinator.snapshot(self.admin)["writes_allowed"])
        self.assert_reason("installation_changed", self.coordinator.submit, self.admin, "create", self.identifier(), passphrase=PASSWORD)


if __name__ == "__main__":
    unittest.main()

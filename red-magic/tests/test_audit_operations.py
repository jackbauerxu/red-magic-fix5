"""Durable browser operation identity, permissions and failure boundaries."""
import json
import threading
import time
from pathlib import Path
import tempfile
import unittest
import uuid
from unittest import mock

from provisioning import audit_operations as ops
from provisioning import managed_maintenance, managed_services, managed_readiness, update_sources
from provisioning.common import private_dir, read_private, write_json
from provisioning.message_audit import AuditError, AuditStore


class OperationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = private_dir(Path(self.temp.name) / "audit")
        self.store = AuditStore(self.state / "data", create=True)
        self.addCleanup(self.store.close)
        self.admin_token = self.store.create_admin_token()
        self.admin = self.store.authenticate(self.admin_token)
        customer = self.store.create_customer("alice", "Alice", "desk-alice")
        self.customer = self.store.authenticate(customer["customer_token"])
        self.ingest = self.store.authenticate(customer["ingest_token"])
        self.config = {"schema": 1, "kind": "red-magic-audit-installation-v1", "state_dir": str(self.state),
                       "status": "prepared", "port": 17645, "public_origin": None, "toolkit_directory": "/trusted/toolkit"}
        write_json(self.state / "installation.json", self.config)
        self.coordinator = ops.Coordinator(self.state, self.store)
        self.addCleanup(self.coordinator.close)

    def identifier(self):
        return str(uuid.uuid4())

    def schedule(self, status="enabled"):
        return {"status": status, "enabled": status == "enabled", "scheduler_active": status == "enabled",
                "last_check": None}

    def check_report(self, failed=0):
        rows = []
        for index, name in enumerate(update_sources.DEFAULT_COMPONENTS):
            rows.append({"component": name, "repository": update_sources.CATALOG[name]["repository"],
                "status": "error" if index < failed else "unchanged", "commit": "a" * 40,
                "reason": "DO_NOT_PUBLISH_RAW_REASON_OR_SECRET"})
        return {"status": "failed" if failed == len(rows) else "partial" if failed else "synced",
                "started_at": time.time(), "finished_at": time.time(), "results": rows,
                "completion_verified": True, "runtime_applied": False}

    def health(self, ready=True):
        return {"status": "ready" if ready else "not_ready", "reason": "ready" if ready else "connection_failed",
                "checked_at": time.time(), **{key: ready for key in ops.HEALTH_FLAGS},
                "provider_checked": False, "model_called": False, "public_endpoint_checked": False}

    def wait(self, identifier):
        self.coordinator.worker.join(timeout=3)
        self.assertFalse(self.coordinator.worker.is_alive())
        return self.coordinator.get(self.admin, identifier)

    def submit(self, action):
        identifier = self.identifier()
        self.coordinator.submit(self.admin, action, identifier)
        return self.wait(identifier)

    def test_initial_snapshot_has_no_invented_or_slow_status(self):
        with mock.patch.object(managed_services, "status", side_effect=AssertionError("slow")), \
                mock.patch.object(managed_maintenance, "status", side_effect=AssertionError("slow")):
            result = self.coordinator.snapshot(self.admin)
        self.assertEqual(result["observations"], {"service": None, "maintenance": None, "health": None})
        self.assertEqual(result["jobs"], [])
        self.assertFalse(result["remote_checked_on_read"])

    def test_only_verified_admin_principals_can_use_any_operation_method(self):
        for principal in (self.customer, self.ingest, {"role": "admin"}, {**self.admin, "token_id": "x" * 24}):
            for call in (lambda: self.coordinator.snapshot(principal),
                         lambda: self.coordinator.get(principal, self.identifier()),
                         lambda: self.coordinator.submit(principal, "refresh-status", self.identifier())):
                with self.subTest(principal=principal["role"]), self.assertRaises(ops.OperationsError):
                    call()
        self.assertEqual(self.coordinator.snapshot(self.admin)["jobs"], [])

    def test_action_and_request_id_allowlists_cannot_select_shell_path_or_role(self):
        for action in ("service-stop", "runtime-repair", "desk", "../../private", "echo secret", {}, None):
            with self.subTest(action=action), self.assertRaises(ops.OperationsError):
                self.coordinator.submit(self.admin, action, self.identifier())
        for identifier in (None, "request-1", "../etc/passwd", self.identifier().upper(), str(uuid.uuid1()), {}):
            with self.subTest(identifier=identifier), self.assertRaises(ops.OperationsError):
                self.coordinator.submit(self.admin, "refresh-status", identifier)
        self.assertEqual(self.coordinator.snapshot(self.admin)["jobs"], [])

    def test_admin_fork_uses_independent_noninterchangeable_principal_proofs(self):
        child, child_principal = self.store.fork_admin(self.admin)
        try:
            self.assertNotEqual(child_principal["_proof"], self.admin["_proof"])
            self.assertEqual(child_principal["token_id"], self.admin["token_id"])
            self.assertEqual(child.notification_watermark(child_principal), 0)
            with self.assertRaises(AuditError):
                child.notification_watermark(self.admin)
            with self.assertRaises(AuditError):
                self.store.notification_watermark(child_principal)
        finally:
            child.close()

    def test_admin_fork_rejects_forgery_customer_scope_and_revocation(self):
        for principal in (self.customer, self.ingest, {"role": "admin"},
                          {**self.admin, "token_id": "z" * 24}):
            with self.subTest(principal=principal["role"]), self.assertRaises(AuditError):
                self.store.fork_admin(principal)
        with self.store._transaction():
            self.store._db.execute("UPDATE tokens SET active=0 WHERE token_id=?", (self.admin["token_id"],))
        with self.assertRaises(AuditError):
            self.store.fork_admin(self.admin)

    def test_admin_fork_stays_independent_after_source_connection_closes(self):
        child, child_principal = self.store.fork_admin(self.admin)
        try:
            self.store.close()
            self.assertEqual(child.notification_watermark(child_principal), 0)
        finally:
            child.close()

    def test_admin_fork_rechecks_revocation_between_source_and_child_validation(self):
        opened = []
        def factory(*args, **kwargs):
            with self.store._transaction():
                self.store._db.execute("UPDATE tokens SET active=0 WHERE token_id=?", (self.admin["token_id"],))
            child = AuditStore(*args, **kwargs)
            opened.append(child)
            return child
        with mock.patch("provisioning.message_audit.AuditStore", side_effect=factory):
            with self.assertRaises(AuditError) as caught:
                self.store.fork_admin(self.admin)
        self.assertEqual(caught.exception.status, 401)
        self.assertEqual(len(opened), 1)
        self.assertIsNone(opened[0]._db)

    def test_duplicate_submission_after_lost_reply_does_not_repeat_operation(self):
        identifier = self.identifier()
        with mock.patch.object(managed_maintenance, "disable", return_value=self.schedule("disabled")) as disable:
            first = self.coordinator.submit(self.admin, "disable-checks", identifier)
            repeated = self.coordinator.submit(self.admin, "disable-checks", identifier)
            result = self.wait(identifier)
            again = self.coordinator.submit(self.admin, "disable-checks", identifier)
        self.assertEqual(first["request_id"], repeated["request_id"])
        self.assertEqual(again, result)
        self.assertEqual(result["status"], "succeeded")
        disable.assert_called_once_with(self.state, "audit")

    def test_same_request_id_with_different_action_is_conflict(self):
        identifier = self.identifier()
        with mock.patch.object(managed_maintenance, "disable", return_value=self.schedule("disabled")):
            self.coordinator.submit(self.admin, "disable-checks", identifier)
            self.wait(identifier)
        with self.assertRaises(ops.OperationsError) as caught:
            self.coordinator.submit(self.admin, "enable-checks", identifier)
        self.assertEqual((caught.exception.reason, caught.exception.status), ("operation_conflict", 409))

    def test_running_operation_rejects_another_without_queueing_it(self):
        entered, release = threading.Event(), threading.Event()
        def disable(*args):
            entered.set(); release.wait(3)
            return self.schedule("disabled")
        identifier = self.identifier()
        try:
            with mock.patch.object(managed_maintenance, "disable", side_effect=disable):
                self.coordinator.submit(self.admin, "disable-checks", identifier)
                self.assertTrue(entered.wait(2))
                with self.assertRaises(ops.OperationsError) as caught:
                    self.coordinator.submit(self.admin, "refresh-status", self.identifier())
                self.assertEqual(caught.exception.reason, "operation_busy")
                self.assertEqual(self.coordinator.snapshot(self.admin)["active_request_id"], identifier)
                release.set(); self.wait(identifier)
        finally:
            release.set()

    def test_refresh_status_preserves_only_safe_snapshot_fields(self):
        service = {"status": "running", "enabled": True, "active": True, "runtime_verified": True,
                   "process_id": 123, "startup": "user_login", "backend": "systemd-user", "secret": self.admin_token,
                   "foreground_command": "/private/path --password DO_NOT_ECHO"}
        maintenance = {**self.schedule(), "state_dir": "/private/data", "arbitrary": self.admin_token}
        with mock.patch.object(managed_services, "status", return_value=service), \
                mock.patch.object(managed_maintenance, "status", return_value=maintenance):
            result = self.submit("refresh-status")
        self.assertEqual(result["status"], "succeeded")
        serialized = json.dumps(self.coordinator.snapshot(self.admin))
        for secret in (self.admin_token, "DO_NOT_ECHO", "/private/data", "/private/path", "actor_id"):
            self.assertNotIn(secret, serialized)
        self.assertTrue(result["result"]["service"]["runtime_verified"])
        self.assertFalse(result["result"]["service"]["application_ready_verified"])

    def test_partial_status_does_not_claim_both_components_are_healthy(self):
        with mock.patch.object(managed_services, "status", side_effect=RuntimeError(self.admin_token)), \
                mock.patch.object(managed_maintenance, "status", return_value=self.schedule()):
            result = self.submit("refresh-status")
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["reason"], "status_incomplete")
        self.assertEqual(result["result"]["service"]["status"], "unavailable")
        self.assertNotIn(self.admin_token, json.dumps(result))

    def test_health_checks_do_not_imply_model_or_public_endpoint_acceptance(self):
        with mock.patch.object(managed_readiness, "check", return_value=self.health()) as check:
            result = self.submit("check-health")
        check.assert_called_once_with(self.state, "audit")
        self.assertEqual(result["status"], "succeeded")
        self.assertTrue(result["result"]["health"]["authenticated"])
        self.assertFalse(result["result"]["health"]["provider_checked"])
        self.assertFalse(result["result"]["health"]["model_called"])
        self.assertFalse(result["result"]["health"]["public_endpoint_checked"])

    def test_unauthenticated_or_failed_health_is_never_ready(self):
        with mock.patch.object(managed_readiness, "check", return_value=self.health(False)):
            result = self.submit("check-health")
        self.assertEqual((result["status"], result["reason"]), ("failed", "health_not_ready"))
        bad = {**self.health(), "authenticated": False}
        with mock.patch.object(managed_readiness, "check", return_value=bad):
            self.assertEqual(self.submit("check-health")["status"], "failed")

    def test_source_check_must_be_configured_and_cannot_auto_enable_schedule(self):
        with mock.patch.object(managed_maintenance, "run") as run, mock.patch.object(managed_maintenance, "configure") as configure:
            result = self.submit("check-repositories")
        self.assertEqual(result["reason"], "checks_not_configured")
        run.assert_not_called(); configure.assert_not_called()

    def test_source_check_preserves_partial_result_and_fixed_repository_names(self):
        write_json(self.state / "maintenance/policy.json", {})
        report = self.check_report(failed=1)
        report["results"][0]["source_url"] = "https://secret.example/key"
        with mock.patch.object(managed_maintenance, "run", return_value=report):
            result = self.submit("check-repositories")
        self.assertEqual(result["status"], "partial")
        rows = result["result"]["repository_check"]["results"]
        self.assertEqual(len(rows), 7)
        self.assertEqual(rows[0]["repository"], update_sources.CATALOG[rows[0]["component"]]["repository"])
        serialized = json.dumps(self.coordinator.snapshot(self.admin))
        self.assertNotIn("secret.example", serialized)
        self.assertNotIn("DO_NOT_PUBLISH", serialized)
        observed = self.coordinator.snapshot(self.admin)["observations"]["maintenance"]
        self.assertIsNone(observed["enabled"])
        self.assertEqual(observed["last_check"]["status"], "partial")

    def test_missing_repository_result_cannot_be_a_successful_check(self):
        write_json(self.state / "maintenance/policy.json", {})
        report = self.check_report(); report["results"].pop()
        with mock.patch.object(managed_maintenance, "run", return_value=report):
            result = self.submit("check-repositories")
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["result"], {})

    def test_wrong_repository_identity_cannot_be_projected_as_trusted_source(self):
        write_json(self.state / "maintenance/policy.json", {})
        report = self.check_report()
        report["results"][0]["repository"] = "attacker/unrelated"
        with mock.patch.object(managed_maintenance, "run", return_value=report):
            result = self.submit("check-repositories")
        self.assertEqual(result["status"], "unknown")
        self.assertNotIn("attacker", json.dumps(result))

    def test_enable_uses_only_fixed_installation_toolkit_and_verifiable_result(self):
        with mock.patch.object(managed_maintenance, "configure", return_value=self.schedule()) as configure:
            result = self.submit("enable-checks")
        configure.assert_called_once_with(self.state, "/trusted/toolkit", "audit")
        self.assertEqual(result["status"], "succeeded")
        self.assertFalse(result["result"]["maintenance"]["automatic_runtime_updates"])

    def test_unavailable_manager_does_not_report_enable_or_disable_success(self):
        with mock.patch.object(managed_maintenance, "configure", return_value=self.schedule("action_required")):
            self.assertEqual(self.submit("enable-checks")["status"], "failed")
        with mock.patch.object(managed_maintenance, "disable", return_value=self.schedule("action_required")):
            self.assertEqual(self.submit("disable-checks")["status"], "failed")

    def test_unexpected_failure_after_mutation_may_have_started_is_unknown(self):
        with mock.patch.object(managed_maintenance, "configure", side_effect=RuntimeError("secret in exception")):
            result = self.submit("enable-checks")
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["reason"], "operation_result_unknown")
        self.assertNotIn("secret in exception", json.dumps(result))

    def test_existing_policy_without_registered_timer_has_actual_missing_status(self):
        folder = private_dir(self.state / "maintenance")
        write_json(folder / "policy.json", {"schema": 1, "format": managed_maintenance.FORMAT,
            "role": "audit", "state_dir": str(self.state), "components": list(managed_maintenance.COMPONENTS),
            "mode": managed_maintenance.MODE, "created_at": int(time.time())})
        with mock.patch.object(managed_services, "status", return_value={"status": "not_installed"}):
            result = self.submit("refresh-status")
        self.assertEqual(result["status"], "succeeded")
        self.assertEqual(result["result"]["maintenance"]["status"], "not_installed")
        self.assertFalse(result["result"]["maintenance"]["enabled"])
        self.assertFalse(result["result"]["maintenance"]["scheduler_active"])
        disabled = self.submit("disable-checks")
        self.assertEqual(disabled["status"], "succeeded")
        self.assertEqual(disabled["result"]["maintenance"]["status"], "not_installed")
        self.assertFalse((self.state / "scheduler").exists())
        self.assertEqual(self.coordinator.snapshot(self.admin)["observations"]["maintenance"]["status"], "not_installed")

    def test_disable_cannot_report_success_while_scheduler_is_still_active(self):
        result = {"status": "disabled", "enabled": False, "scheduler_active": True}
        with mock.patch.object(managed_maintenance, "disable", return_value=result):
            self.assertEqual(self.submit("disable-checks")["status"], "failed")

    def test_changed_installation_pointer_blocks_new_submissions(self):
        write_json(self.state / "installation.json", {**self.config, "toolkit_directory": "/new/toolkit"})
        self.assertFalse(self.coordinator.snapshot(self.admin)["writes_allowed"])
        with self.assertRaises(ops.OperationsError) as caught:
            self.coordinator.submit(self.admin, "refresh-status", self.identifier())
        self.assertEqual(caught.exception.reason, "installation_changed")

    def test_revoked_admin_is_rechecked_before_worker_side_effect(self):
        entered, release = threading.Event(), threading.Event()
        original = self.coordinator._perform
        def delayed(action, principal):
            entered.set(); release.wait(3)
            return original(action, principal)
        identifier = self.identifier()
        try:
            with mock.patch.object(self.coordinator, "_perform", side_effect=delayed), \
                    mock.patch.object(managed_maintenance, "disable") as disable:
                self.coordinator.submit(self.admin, "disable-checks", identifier)
                self.assertTrue(entered.wait(2))
                with self.store._transaction():
                    self.store._db.execute("UPDATE tokens SET active=0 WHERE token_id=?", (self.admin["token_id"],))
                release.set(); self.coordinator.worker.join(3)
                disable.assert_not_called()
            with self.assertRaises(ops.OperationsError):
                self.coordinator.get(self.admin, identifier)
            replacement = self.store.authenticate(self.store.create_admin_token())
            self.assertEqual(self.coordinator.get(replacement, identifier)["reason"], "not_authenticated")
        finally:
            release.set()

    def test_closed_http_database_does_not_break_inflight_worker_receipt(self):
        entered, release = threading.Event(), threading.Event()
        def disable(*args):
            entered.set(); release.wait(3)
            return self.schedule("disabled")
        identifier = self.identifier()
        try:
            with mock.patch.object(managed_maintenance, "disable", side_effect=disable):
                self.coordinator.submit(self.admin, "disable-checks", identifier)
                self.assertTrue(entered.wait(2))
                outcome = self.coordinator.close()
                self.assertTrue(outcome["worker_still_running"])
                self.store.close()
                with AuditStore(self.state / "data") as second_store:
                    with self.assertRaises(ops.OperationsError) as caught:
                        ops.Coordinator(self.state, second_store)
                    self.assertEqual(caught.exception.reason, "coordinator_unavailable")
                release.set(); self.coordinator.worker.join(3)
            with AuditStore(self.state / "data") as reopened:
                replacement = ops.Coordinator(self.state, reopened)
                try:
                    principal = reopened.authenticate(self.admin_token)
                    self.assertEqual(replacement.get(principal, identifier)["status"], "succeeded")
                finally:
                    replacement.close()
        finally:
            release.set()

    def test_second_coordinator_cannot_reclassify_live_work_as_interrupted(self):
        with self.assertRaises(ops.OperationsError) as caught:
            ops.Coordinator(self.state, self.store)
        self.assertEqual(caught.exception.reason, "coordinator_unavailable")

    def test_interrupted_receipt_becomes_unknown_and_same_id_is_not_replayed(self):
        identifier = self.identifier()
        record = self.coordinator._read()
        record["seen"].append(identifier)
        record["jobs"].append({"request_id": identifier, "action": "enable-checks", "status": "running",
            "created_at": time.time(), "started_at": time.time(), "finished_at": None,
            "actor_id": self.admin["token_id"], "result": {}, "reason": None})
        self.coordinator._save(record); self.coordinator.close()
        replacement = ops.Coordinator(self.state, self.store)
        self.addCleanup(replacement.close)
        with mock.patch.object(managed_maintenance, "configure") as configure:
            result = replacement.submit(self.admin, "enable-checks", identifier)
        configure.assert_not_called()
        self.assertEqual((result["status"], result["reason"]), ("unknown", "operation_interrupted"))

    def test_pruned_receipt_identifier_is_not_reexecuted(self):
        identifiers = []
        with mock.patch.object(ops, "MAX_JOBS", 2), \
                mock.patch.object(managed_maintenance, "disable", return_value=self.schedule("disabled")) as disable:
            for _ in range(3):
                identifier = self.identifier(); identifiers.append(identifier)
                self.coordinator.submit(self.admin, "disable-checks", identifier)
                self.wait(identifier)
            with self.assertRaises(ops.OperationsError) as caught:
                self.coordinator.submit(self.admin, "disable-checks", identifiers[0])
            self.assertEqual(caught.exception.reason, "operation_history_expired")
            self.assertEqual(len(self.coordinator.snapshot(self.admin)["jobs"]), 2)
        self.assertEqual(disable.call_count, 3)

    def test_identifier_capacity_fails_closed_without_discarding_replay_history(self):
        with mock.patch.object(ops, "MAX_IDENTIFIERS", 1), \
                mock.patch.object(managed_maintenance, "disable", return_value=self.schedule("disabled")):
            self.submit("disable-checks")
            with self.assertRaises(ops.OperationsError) as caught:
                self.coordinator.submit(self.admin, "disable-checks", self.identifier())
            self.assertEqual(caught.exception.reason, "operation_capacity")
            self.assertEqual(len(self.coordinator._read()["seen"]), 1)

    def test_thread_start_failure_is_durable_and_does_not_auto_retry(self):
        identifier = self.identifier()
        with mock.patch.object(ops.threading.Thread, "start", side_effect=RuntimeError("cannot start")):
            result = self.coordinator.submit(self.admin, "disable-checks", identifier)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["reason"], "worker_unavailable")
        with mock.patch.object(managed_maintenance, "disable") as disable:
            self.assertEqual(self.coordinator.submit(self.admin, "disable-checks", identifier), result)
        disable.assert_not_called()

    def test_uncommitted_result_remains_unresolved_and_blocks_new_submissions(self):
        original = self.coordinator._save
        def save(record):
            if any(job["status"] == "succeeded" for job in record["jobs"]):
                raise ops.OperationsError("persistence_unavailable", 503)
            return original(record)
        identifier = self.identifier()
        with mock.patch.object(self.coordinator, "_save", side_effect=save), \
                mock.patch.object(managed_maintenance, "disable", return_value=self.schedule("disabled")):
            self.coordinator.submit(self.admin, "disable-checks", identifier)
            self.coordinator.worker.join(3)
        self.assertEqual(self.coordinator.get(self.admin, identifier)["status"], "running")
        self.assertFalse(self.coordinator.snapshot(self.admin)["writes_allowed"])
        with self.assertRaises(ops.OperationsError):
            self.coordinator.submit(self.admin, "disable-checks", self.identifier())

    def test_uncertain_initial_receipt_write_never_starts_operation(self):
        original = self.coordinator._save
        def save_then_fail(record):
            original(record)
            raise ops.OperationsError("persistence_unavailable", 503)
        identifier = self.identifier()
        with mock.patch.object(self.coordinator, "_save", side_effect=save_then_fail), \
                mock.patch.object(managed_maintenance, "disable") as disable:
            with self.assertRaises(ops.OperationsError):
                self.coordinator.submit(self.admin, "disable-checks", identifier)
        disable.assert_not_called()
        self.assertFalse(self.coordinator.snapshot(self.admin)["writes_allowed"])
        self.assertEqual(self.coordinator.get(self.admin, identifier)["status"], "queued")

    def test_uncertain_final_write_cannot_admit_a_second_operation_before_fault_flag(self):
        original_save = self.coordinator._save
        entering_fault, release = threading.Event(), threading.Event()
        def save_then_fail(record):
            original_save(record)
            if any(job["status"] == "succeeded" for job in record["jobs"]):
                raise ops.OperationsError("persistence_unavailable", 503)
        def delayed_flag(instance, name, value):
            if instance is self.coordinator and name == "failed" and value is True:
                entering_fault.set()
                release.wait(3)
            object.__setattr__(instance, name, value)
        identifier = self.identifier()
        try:
            with mock.patch.object(self.coordinator, "_save", side_effect=save_then_fail), \
                    mock.patch.object(ops.Coordinator, "__setattr__", delayed_flag), \
                    mock.patch.object(managed_maintenance, "disable", return_value=self.schedule("disabled")) as disable:
                self.coordinator.submit(self.admin, "disable-checks", identifier)
                self.assertTrue(entering_fault.wait(2))
                self.assertEqual(self.coordinator.get(self.admin, identifier)["status"], "succeeded")
                self.assertFalse(self.coordinator.failed)
                with self.assertRaises(ops.OperationsError) as caught:
                    self.coordinator.submit(self.admin, "disable-checks", self.identifier())
                self.assertEqual(caught.exception.reason, "operation_busy")
                disable.assert_called_once()
                release.set()
                self.coordinator.worker.join(3)
            self.assertFalse(self.coordinator.snapshot(self.admin)["writes_allowed"])
        finally:
            release.set()

    def test_private_records_contain_neither_tokens_nor_principal_proof(self):
        with mock.patch.object(managed_maintenance, "disable", return_value=self.schedule("disabled")):
            self.submit("disable-checks")
        raw = read_private(self.coordinator.file).decode()
        self.assertNotIn(self.admin_token, raw)
        self.assertNotIn(self.admin["_proof"], raw)
        self.assertEqual(self.coordinator.file.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.coordinator.folder.stat().st_mode & 0o777, 0o700)

    def test_wrong_database_and_symlink_state_are_rejected(self):
        other = private_dir(Path(self.temp.name) / "other")
        with self.assertRaises(ops.OperationsError):
            ops.Coordinator(other, self.store)
        link = Path(self.temp.name) / "linked"
        link.symlink_to(self.state, target_is_directory=True)
        with self.assertRaises(Exception):
            ops.Coordinator(link, self.store)
        self.assertFalse((other / "browser-operations").exists())

    def test_corrupt_receipt_never_surfaces_arbitrary_persisted_result(self):
        raw = self.coordinator._read(); raw["observations"]["health"] = {"status": "secret"}
        write_json(self.coordinator.file, raw)
        with self.assertRaises(ops.OperationsError) as caught:
            self.coordinator.snapshot(self.admin)
        self.assertEqual(caught.exception.reason, "state_invalid")

    def test_missing_request_is_distinct_from_expired_receipt(self):
        with self.assertRaises(ops.OperationsError) as caught:
            self.coordinator.get(self.admin, self.identifier())
        self.assertEqual((caught.exception.reason, caught.exception.status), ("operation_not_found", 404))

    def test_close_prevents_new_jobs_without_erasing_readable_history(self):
        self.coordinator.close()
        self.assertFalse(self.coordinator.snapshot(self.admin)["writes_allowed"])
        with self.assertRaises(ops.OperationsError) as caught:
            self.coordinator.submit(self.admin, "disable-checks", self.identifier())
        self.assertEqual(caught.exception.reason, "coordinator_closed")


if __name__ == "__main__":
    unittest.main()

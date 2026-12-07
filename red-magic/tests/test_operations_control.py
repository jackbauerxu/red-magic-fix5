"""Private receipt transactions and native maintenance actions, without host changes.

Only the OS service/scheduler transport, readiness reply and public repository
transport use explicit doubles. Target records, source manifests, persistent
release copies, locks, fsync, replay journals and native planners are real.
"""
import contextlib
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import shutil
import stat
import threading
import unittest
from unittest import mock
import uuid

import oneclick
from provisioning import common
from provisioning import managed_maintenance as maintenance
from provisioning import managed_readiness as readiness
from provisioning import managed_services as service
from provisioning import operations_control as control
from provisioning import update_schedule as schedule
from provisioning import update_sources as sources
from provisioning.common import SetupError, lock, private_dir, read_private, write_json
from tests import test_managed_services as service_fixtures
from tests import test_update_schedule as schedule_fixtures
from tests import test_update_sources as source_fixtures


def operation_id():
    return str(uuid.uuid4())


def disk_snapshot(root):
    return {str(p.relative_to(root)): (p.stat().st_mode, p.stat().st_ino,
            p.read_bytes() if p.is_file() else None) for p in root.rglob("*")}


READY = {"status": "ready", "authenticated": True, "protocol_verified": True,
         "application_ready_verified": True, "model_called": False}


class Fixture(service_fixtures.Fixture):
    def setUp(self):
        super().setUp()
        private_dir(self.toolkit / "provisioning")
        (self.toolkit / "provisioning/managed_maintenance.py").write_text("# inert test fixture\n")
        members = sorted(item for item in self.toolkit.rglob("*") if item.is_file() and item.name != "SHA256SUMS")
        (self.toolkit / "SHA256SUMS").write_text("".join(hashlib.sha256(item.read_bytes()).hexdigest()
            + "  " + item.relative_to(self.toolkit).as_posix() + "\n" for item in members))
        private_dir(self.state / "data")
        self.installation = {"schema": 1, "kind": "red-magic-audit-installation-v1",
            "state_dir": str(self.state), "status": "prepared", "port": 18081,
            "toolkit_directory": str(self.toolkit), "public_origin": "https://records.example.test",
            "version": "fixture-one"}
        write_json(self.state / "installation.json", self.installation)
        self.scheduler_units = self.root / "scheduler-units"
        self.scheduler = schedule_fixtures.Scheduler(self.scheduler_units)
        self.stack.enter_context(mock.patch.object(schedule, "_unit_directory", return_value=self.scheduler_units))
        self.stack.enter_context(mock.patch.object(schedule, "_managed_home", return_value=str(self.root / "test-home")))
        self.stack.enter_context(mock.patch.object(schedule, "_host", side_effect=lambda role: ("systemd-user", os.geteuid())))
        self.stack.enter_context(mock.patch.object(schedule, "_tool", side_effect=lambda name: "/fixture/" + name))
        self.stack.enter_context(mock.patch.object(schedule, "_python", return_value="/fixture/python3"))
        self.stack.enter_context(mock.patch.object(schedule, "_run", side_effect=self.scheduler))
        self.home = private_dir(self.root / "test-home")
        self.stack.enter_context(mock.patch.object(Path, "home", return_value=self.home))
        self.now = 100.0
        self.controller = control.Controller(self.toolkit, clock=lambda: self.now)

    def preview(self, action, *, role="audit", controller=None):
        return (controller or self.controller).preview(self.state, role, action)

    def apply(self, action, *, role="audit", **kwargs):
        return self.controller.apply(self.preview(action, role=role), operation_id(), **kwargs)

    def configure(self, **kwargs):
        return maintenance.configure(self.state, self.toolkit, "audit", **kwargs)

    def persistent(self):
        return oneclick.persist_source("client", source=self.toolkit)

    def journal(self):
        return json.loads((self.state / "operations-control/operations.json").read_text())

    def marker(self, identifier):
        return self.state / "operations-control/inflight" / (identifier + ".json")

    def expect_reason(self, reason, function):
        with self.assertRaises(control.OperationsControlError) as raised:
            function()
        self.assertEqual(raised.exception.reason, reason)

    def check_sources(self):
        def discover(component, _):
            return {"component": component, "repository": sources.CATALOG[component]["repository"],
                "channel": sources.CATALOG[component]["channel"], "ref": "main", "tag": None,
                "commit": source_fixtures.FIRST, "checked_at": "2026-11-22T00:00:00+00:00",
                "runtime_applied": False, "publisher_signature_verified": False}

        def download(target, repository, commit):
            raw = source_fixtures.tar_bytes(repository, commit)
            target.write_bytes(raw)
            target.chmod(0o600)
            return len(raw), hashlib.sha256(raw).hexdigest()

        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(sources, "_discover", side_effect=discover))
        stack.enter_context(mock.patch.object(sources, "_download_archive", side_effect=download))
        return stack


class ReadonlyAndBindingTests(Fixture):
    def test_preview_and_empty_history_create_nothing(self):
        before = disk_snapshot(self.root)
        preview = self.preview("update-enable")
        self.assertEqual(preview.summary["action_label"], control.LABELS["update-enable"])
        self.assertEqual(self.controller.history(self.state, "audit")["operations"], [])
        self.expect_reason("operation_not_found", lambda: self.controller.lookup(self.state, "audit", operation_id()))
        missing = self.root / "not-installed"
        self.assertEqual(self.controller.history(missing, "desk")["operations"], [])
        self.assertEqual(disk_snapshot(self.root), before)
        self.assertFalse(self.scheduler.calls)
        self.assertFalse((self.home / ".local").exists())

    def test_all_six_previews_are_readonly_and_fixed(self):
        self.install()
        self.configure()
        before = disk_snapshot(self.root)
        for action in control.ACTIONS:
            self.assertEqual(self.preview(action).summary["action"], action)
        for action in ("service-install", "reboot", "/bin/sh", None, ["service-stop"]):
            self.expect_reason("invalid_request", lambda: self.preview(action))
        self.assertEqual(disk_snapshot(self.root), before)

    def test_sealed_confirmation_expiry_and_summary_copy(self):
        self.install()
        preview = self.preview("service-stop")
        preview.summary["action"] = "service-disable"
        self.assertEqual(preview.summary["action"], "service-stop")
        forged = control.Preview(preview._payload.replace(b"service-stop", b"service-start"), preview._signature)
        self.expect_reason("confirmation_expired", lambda: self.controller.apply(forged, operation_id()))
        other = control.Controller(self.toolkit)
        self.expect_reason("confirmation_expired", lambda: other.apply(preview, operation_id()))
        self.now += control.PREVIEW_TTL
        self.expect_reason("confirmation_expired", lambda: self.controller.apply(preview, operation_id()))
        self.assertFalse((self.state / "operations-control").exists())

    def test_source_change_blocks_old_process_before_any_journal(self):
        preview = self.preview("update-enable")
        (self.toolkit / "oneclick.py").write_text("# upgraded bytes\n")
        resolver = mock.Mock()
        self.expect_reason("source_changed", lambda: self.controller.apply(preview, operation_id(), toolkit_resolver=resolver))
        resolver.assert_not_called()
        self.assertFalse((self.state / "operations-control").exists())

    def test_installation_and_service_plan_changes_invalidate_preview(self):
        self.install()
        preview = self.preview("service-stop")
        write_json(self.state / "installation.json", {**self.installation, "version": "fixture-two"})
        self.expect_reason("installation_changed", lambda: self.controller.apply(preview, operation_id()))
        write_json(self.state / "installation.json", self.installation)
        preview = self.preview("service-stop")
        record = self.record()
        record["desired_running"] = not record["desired_running"]
        write_json(self.state / "services/audit/service.json", record)
        self.expect_reason("installation_changed", lambda: self.controller.apply(preview, operation_id()))
        self.assertFalse((self.state / "operations-control").exists())

    def test_policy_and_schedule_changes_invalidate_preview(self):
        self.configure()
        preview = self.preview("update-disable")
        policy_file = self.state / "maintenance/policy.json"
        policy = json.loads(policy_file.read_text())
        write_json(policy_file, {**policy, "created_at": policy["created_at"] + 1})
        self.expect_reason("installation_changed", lambda: self.controller.apply(preview, operation_id()))
        preview = self.preview("update-disable")
        maintenance.configure(self.state, self.toolkit, "audit", hour=8, minute=15)
        self.expect_reason("installation_changed", lambda: self.controller.apply(preview, operation_id()))
        self.assertFalse((self.state / "operations-control").exists())

    def test_target_directory_replacement_is_not_adopted(self):
        preview = self.preview("update-enable")
        saved = self.root / "former-state"
        self.state.rename(saved)
        shutil.copytree(saved, self.state)
        self.expect_reason("installation_changed", lambda: self.controller.apply(preview, operation_id()))
        self.assertFalse((self.state / "operations-control").exists())

    def test_private_metadata_and_links_are_required(self):
        file = self.state / "installation.json"
        file.chmod(0o644)
        with self.assertRaises(SetupError):
            self.preview("update-enable")
        file.chmod(0o600)
        extra = self.root / "hard-link"
        os.link(file, extra)
        with self.assertRaises(SetupError):
            self.preview("update-enable")
        extra.unlink()
        file.rename(extra)
        file.symlink_to(extra)
        with self.assertRaises(SetupError):
            self.preview("update-enable")
        self.assertFalse((self.state / "operations-control").exists())

    def test_history_survives_upgrade_but_not_center_or_data_replacement(self):
        self.install()
        receipt = self.apply("service-stop")
        scope = self.controller.scope_token(self.state, "audit")
        before = (self.state / "operations-control/operations.json").read_bytes()
        write_json(self.state / "installation.json", {**self.installation, "version": "upgraded"})
        (self.toolkit / "gateway.py").write_text("# different release\n")
        self.expect_reason("source_changed", self.controller.check_source)
        newer = control.Controller(self.toolkit)
        self.assertEqual(newer.scope_token(self.state, "audit"), scope)
        self.assertEqual(newer.lookup(self.state, "audit", receipt["operation_id"])["state"], "succeeded")
        self.assertEqual((self.state / "operations-control/operations.json").read_bytes(), before)
        write_json(self.state / "installation.json", {**self.installation, "public_origin": "https://other.example.test"})
        self.assertNotEqual(newer.scope_token(self.state, "audit"), scope)
        self.expect_reason("state_invalid", lambda: newer.history(self.state, "audit"))
        write_json(self.state / "installation.json", self.installation)
        (self.state / "data").rename(self.root / "original-data")
        private_dir(self.state / "data")
        self.assertNotEqual(newer.scope_token(self.state, "audit"), scope)
        self.expect_reason("state_invalid", lambda: newer.history(self.state, "audit"))

    def test_desk_customer_center_and_secret_rotation_are_bound(self):
        instance = private_dir(self.state / "instance")
        private_dir(instance / "secrets")
        metadata = {"schema": 1, "format": "red-magic-desk-instance-v1", "customer_id": "alice",
                    "binding_id": "alice-dev", "build_complete": True}
        connection = {"customer_id": "alice", "binding_id": "alice-dev", "audit_url": "https://audit.example.test",
                      "token": "SECRET-COLLECTION-CREDENTIAL"}
        write_json(instance / "instance.json", metadata)
        write_json(instance / "secrets/audit.json", connection)
        scope = self.controller.scope_token(self.state, "desk")
        preview = self.preview("update-enable", role="desk")
        self.assertEqual(preview.summary["customer_id"], "alice")
        self.assertNotIn("SECRET", json.dumps(preview.summary))
        write_json(instance / "secrets/audit.json", {**connection, "token": "SECRET-ROTATED"})
        self.assertEqual(self.controller.scope_token(self.state, "desk"), scope)
        self.expect_reason("installation_changed", lambda: self.controller.apply(preview, operation_id()))
        preview = self.preview("update-enable", role="desk")
        write_json(instance / "secrets/audit.json", {**connection, "audit_url": "https://other.example.test"})
        self.assertNotEqual(self.controller.scope_token(self.state, "desk"), scope)
        self.expect_reason("installation_changed", lambda: self.controller.apply(preview, operation_id()))
        self.assertFalse((self.state / "operations-control").exists())


class NativeActionTests(Fixture):
    def test_stop_start_and_disable_use_native_manager_and_safe_receipts(self):
        self.install()
        stopped = self.apply("service-stop")
        self.assertEqual(stopped["state"], "succeeded")
        self.assertFalse(stopped["result"]["service"]["active"])
        self.assertTrue(stopped["result"]["service"]["enabled"])
        with mock.patch.object(readiness, "check", return_value={**READY, "private": "DO-NOT-RETURN"}) as health:
            started = self.apply("service-start")
        health.assert_called_once_with(self.state, "audit")
        self.assertEqual(started["state"], "succeeded")
        self.assertTrue(started["result"]["service"]["active"])
        self.assertFalse(started["result"]["health"]["model_called"])
        disabled = self.apply("service-disable")
        self.assertEqual(disabled["state"], "succeeded")
        self.assertFalse(disabled["result"]["service"]["enabled"])
        text = json.dumps(self.controller.history(self.state, "audit"))
        self.assertNotIn("DO-NOT-RETURN", text)
        self.assertNotIn("command", text)
        self.assertNotIn("toolkit_directory", text)
        for file in (self.state / "operations-control").rglob("*"):
            self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o700 if file.is_dir() else 0o600)

    def test_running_process_without_ready_application_is_partial(self):
        self.install()
        service.stop(self.state, "audit")
        with mock.patch.object(readiness, "check", return_value={"status": "not_ready"}):
            receipt = self.apply("service-start")
        self.assertEqual(receipt["state"], "partial")
        self.assertTrue(receipt["result"]["service"]["active"])
        self.assertFalse(receipt["result"]["health"]["application_ready_verified"])

    def test_service_success_then_target_changes_skips_auth_probe(self):
        self.install()
        service.stop(self.state, "audit")
        original = service.start

        def start(*args, **kwargs):
            result = original(*args, **kwargs)
            write_json(self.state / "installation.json", {**self.installation, "version": "changed-during-start"})
            return result

        with mock.patch.object(service, "start", side_effect=start), mock.patch.object(readiness, "check") as health:
            receipt = self.apply("service-start")
        health.assert_not_called()
        self.assertEqual(receipt["state"], "partial")
        self.assertTrue(receipt["result"]["service"]["runtime_verified"])

    def test_native_service_lock_rechecks_after_target_change(self):
        self.install()
        self.manager.calls.clear()
        original_lock = service.lock

        @contextlib.contextmanager
        def changed_lock(folder):
            with original_lock(folder):
                write_json(self.state / "installation.json", {**self.installation, "version": "raced"})
                yield

        with mock.patch.object(service, "lock", side_effect=changed_lock):
            result = self.apply("service-stop")
        self.assertEqual(result["state"], "unknown")
        self.assertEqual(result["reason"], "installation_changed")
        self.assertFalse(any("stop" in call for call in self.manager.calls))

    def test_auth_rechecked_inside_native_lock_before_external_action(self):
        self.install()
        self.manager.calls.clear()
        calls = []

        def guard():
            calls.append(1)
            if len(calls) == 3:
                raise SetupError("SECRET-EXCEPTION-MUST-NOT-ESCAPE")

        receipt = self.apply("service-stop", guard=guard)
        self.assertEqual(receipt["state"], "unknown")
        self.assertFalse(any("stop" in call for call in self.manager.calls))
        self.assertNotIn("SECRET", json.dumps(receipt))

    def test_first_update_enable_persists_only_after_apply_and_preserves_existing_time(self):
        resolver = mock.Mock(side_effect=self.persistent)
        preview = self.preview("update-enable")
        self.controller.history(self.state, "audit")
        resolver.assert_not_called()
        receipt = self.controller.apply(preview, operation_id(), toolkit_resolver=resolver)
        resolver.assert_called_once_with()
        self.assertEqual(receipt["state"], "succeeded", receipt)
        self.assertEqual(receipt["result"]["maintenance"]["status"], "enabled")
        self.assertEqual((receipt["result"]["maintenance"]["hour"], receipt["result"]["maintenance"]["minute"]), (3, 30))
        record = json.loads((self.state / "scheduler/schedule.json").read_text())
        toolkit = Path(record["active"]["toolkit_directory"])
        self.assertTrue(toolkit.is_relative_to(self.home / ".local/share/claude-gateway-kit/releases"))
        self.assertNotEqual(toolkit, self.toolkit)
        self.assertEqual((record["active"]["hour"], record["active"]["minute"]), (3, 30))
        maintenance.configure(self.state, toolkit, "audit", hour=6, minute=12)
        second = self.apply("update-enable", toolkit_resolver=self.persistent)
        self.assertEqual(second["state"], "succeeded", second)
        restored = self.controller.lookup(self.state, "audit", second["operation_id"])
        self.assertEqual((restored["result"]["maintenance"]["hour"], restored["result"]["maintenance"]["minute"]), (6, 12))
        record = json.loads((self.state / "scheduler/schedule.json").read_text())
        self.assertEqual((record["active"]["hour"], record["active"]["minute"]), (6, 12))
        self.assertFalse((self.state / "maintenance/last-check.json").exists())

    def test_temporary_or_failed_persist_resolver_never_registers_schedule(self):
        receipt = self.apply("update-enable", toolkit_resolver=lambda: str(self.toolkit))
        self.assertEqual(receipt["state"], "unknown")
        self.assertEqual(receipt["reason"], "toolkit_unavailable")
        self.assertFalse((self.state / "scheduler").exists())
        second = self.apply("update-enable", toolkit_resolver=mock.Mock(side_effect=OSError("SECRET-DOWNLOAD-ERROR")))
        self.assertEqual(second["state"], "unknown")
        self.assertNotIn("SECRET", json.dumps(second))
        self.assertFalse((self.state / "maintenance").exists())

    def test_source_change_during_persist_does_not_install_timer(self):
        def resolver():
            target = self.persistent()
            (self.toolkit / "gateway.py").write_text("# upgraded while copying\n")
            return target

        receipt = self.apply("update-enable", toolkit_resolver=resolver)
        self.assertEqual(receipt["state"], "unknown")
        self.assertEqual(receipt["reason"], "source_changed")
        self.assertFalse((self.state / "scheduler").exists())

    def test_no_scheduler_manager_is_partial_not_enabled(self):
        self.scheduler.available = False
        receipt = self.apply("update-enable", toolkit_resolver=self.persistent)
        self.assertEqual(receipt["state"], "partial")
        self.assertFalse(receipt["result"]["maintenance"]["scheduler_active"])
        self.assertTrue((self.state / "maintenance/policy.json").exists())

    def test_scheduler_disable_guard_rechecks_under_its_own_lock(self):
        self.configure()
        self.scheduler.calls.clear()
        original_lock = schedule.lock

        @contextlib.contextmanager
        def changed_lock(folder):
            with original_lock(folder):
                write_json(self.state / "installation.json", {**self.installation, "version": "raced"})
                yield

        with mock.patch.object(schedule, "lock", side_effect=changed_lock):
            receipt = self.apply("update-disable")
        self.assertEqual(receipt["state"], "unknown")
        self.assertFalse(any("disable" in call for call in self.scheduler.calls))

    def test_checked_seventeen_repositories_are_inert_and_fully_reported(self):
        self.configure()
        with self.check_sources():
            receipt = self.apply("update-check")
        self.assertEqual(receipt["state"], "succeeded", receipt)
        report = receipt["result"]["repository_check"]
        self.assertEqual(len(report["results"]), 17)
        self.assertFalse(report["runtime_applied"])
        self.assertTrue(report["completion_verified"])
        self.assertEqual(len(list((self.state / "maintenance/sources").rglob("source.tar.gz"))), 17)
        self.assertFalse(list((self.state / "maintenance/sources").rglob("README.md")))
        self.assertEqual(self.controller.lookup(self.state, "audit", receipt["operation_id"])["state"], "succeeded")

    def test_source_check_errors_preserve_partial_native_report(self):
        self.configure()
        with self.check_sources(), mock.patch.object(sources, "_download_archive", side_effect=SetupError("SECRET-REMOTE-OUTPUT")):
            receipt = self.apply("update-check")
        self.assertEqual(receipt["state"], "failed")
        self.assertEqual(len(receipt["result"]["repository_check"]["results"]), 17)
        self.assertNotIn("SECRET", json.dumps(receipt))


class DurableReceiptTests(Fixture):
    def setUp(self):
        super().setUp()
        self.install()
        self.manager.calls.clear()

    def test_duplicate_identifier_never_replays_and_changed_action_is_rejected(self):
        identifier = operation_id()
        preview = self.preview("service-stop")
        first = self.controller.apply(preview, identifier)
        calls = len(self.manager.calls)
        again = self.controller.apply(preview, identifier)
        self.assertEqual(first, again)
        self.assertEqual(len(self.manager.calls), calls)
        self.expect_reason("confirmation_expired", lambda: self.controller.apply(preview, operation_id()))
        self.expect_reason("operation_conflict", lambda: self.controller.apply(self.preview("service-disable"), identifier))
        self.assertEqual(len(self.manager.calls), calls)

    def test_current_authorization_is_checked_before_duplicate_lookup(self):
        identifier, preview = operation_id(), self.preview("service-stop")
        self.controller.apply(preview, identifier)
        with self.assertRaises(SetupError):
            self.controller.apply(preview, identifier, guard=mock.Mock(side_effect=SetupError("session expired")))

    def test_cross_process_lock_refuses_new_action_and_live_read_keeps_running(self):
        entered, release = threading.Event(), threading.Event()
        actor = service.stop

        def blocked(*args, **kwargs):
            entered.set()
            if not release.wait(5):
                raise RuntimeError("fixture timeout")
            return actor(*args, **kwargs)

        identifier, preview = operation_id(), self.preview("service-stop")
        outcomes = []
        other = control.Controller(self.toolkit)
        with mock.patch.object(service, "stop", side_effect=blocked):
            worker = threading.Thread(target=lambda: outcomes.append(self.controller.apply(preview, identifier)))
            worker.start()
            self.assertTrue(entered.wait(3))
            try:
                self.assertEqual(other.lookup(self.state, "audit", identifier)["state"], "running")
                self.expect_reason("operation_busy", lambda: other.apply(other.preview(self.state, "audit", "service-disable"), operation_id()))
                self.assertEqual(len(self.journal()["identifiers"]), 1)
            finally:
                release.set()
                worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(outcomes[0]["state"], "succeeded")

    def test_persisted_running_and_marker_are_readonly_unknown_after_restart(self):
        identifier = operation_id()
        preview = self.preview("service-stop")
        with mock.patch.object(service, "stop", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.controller.apply(preview, identifier)
        before = disk_snapshot(self.state)
        fresh = control.Controller(self.toolkit)
        self.assertEqual(fresh.lookup(self.state, "audit", identifier)["state"], "unknown")
        self.assertEqual(fresh.history(self.state, "audit")["unresolved_count"], 1)
        self.assertEqual(disk_snapshot(self.state), before)
        self.assertFalse(any("stop" in call for call in self.manager.calls))
        with mock.patch.object(service, "stop") as actor:
            self.assertEqual(self.controller.apply(preview, identifier)["state"], "unknown")
        actor.assert_not_called()

    def test_external_action_never_starts_before_durable_marker(self):
        identifier = operation_id()
        native = service.stop

        def checked(*args, **kwargs):
            data = self.journal()
            self.assertTrue(data["operations"][-1]["execution_started"])
            marker = json.loads(read_private(self.marker(identifier)))
            self.assertEqual(marker["operation_id"], identifier)
            self.assertEqual(stat.S_IMODE(self.marker(identifier).stat().st_mode), 0o600)
            return native(*args, **kwargs)

        with mock.patch.object(service, "stop", side_effect=checked):
            receipt = self.controller.apply(self.preview("service-stop"), identifier)
        self.assertEqual(receipt["state"], "succeeded")
        self.assertFalse(self.marker(identifier).exists())

    def test_final_replace_visible_fsync_fails_unknown_rewrite_fails_restart_unknown(self):
        identifier, preview = operation_id(), self.preview("service-stop")
        original = control.write_json
        real_fsync = os.fsync
        poisoned = False

        def failed_directory_sync(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError("SECRET-FSYNC-ERROR")
            return real_fsync(fd)

        def unreliable(file, document):
            nonlocal poisoned
            if Path(file).name == "operations.json":
                row = document["operations"][-1]
                if row["state"] == "succeeded":
                    poisoned = True
                    # Real common.write_private replaces the file before its
                    # directory fsync raises. Recovery write fails separately.
                    with mock.patch.object(common.os, "fsync", side_effect=failed_directory_sync):
                        return original(file, document)
                if poisoned:
                    raise OSError("SECRET-UNKNOWN-REWRITE-ERROR")
            return original(file, document)

        with mock.patch.object(control, "write_json", side_effect=unreliable):
            receipt = self.controller.apply(preview, identifier)
        self.assertEqual(receipt["state"], "unknown")
        self.assertEqual(self.journal()["operations"][-1]["state"], "succeeded")
        self.assertTrue(self.marker(identifier).exists())
        fresh = control.Controller(self.toolkit)
        recovered = fresh.lookup(self.state, "audit", identifier)
        self.assertEqual(recovered["state"], "unknown")
        self.assertNotIn("SECRET", json.dumps(recovered))
        calls = len(self.manager.calls)
        self.assertEqual(self.controller.apply(preview, identifier)["state"], "unknown")
        self.assertEqual(len(self.manager.calls), calls)
        self.expect_reason("persistence_unavailable", lambda: self.controller.apply(self.preview("service-disable"), operation_id()))

    def test_marker_directory_sync_failure_stops_before_external_action(self):
        identifier = operation_id()
        sync = control._sync_folder

        def fail(folder):
            if Path(folder) == self.state / "operations-control":
                raise OSError("fixture parent fsync failure")
            return sync(folder)

        with mock.patch.object(control, "_sync_folder", side_effect=fail):
            receipt = self.controller.apply(self.preview("service-stop"), identifier)
        self.assertEqual(receipt["state"], "unknown")
        self.assertFalse(receipt["execution_started"])
        self.assertFalse(any("stop" in call for call in self.manager.calls))
        self.assertEqual(control.Controller(self.toolkit).lookup(self.state, "audit", identifier)["state"], "unknown")

    def test_marker_removal_failure_is_queryable_unknown(self):
        identifier = operation_id()
        with mock.patch.object(control, "_clear_inflight", side_effect=OSError("fixture unlink failure")):
            receipt = self.controller.apply(self.preview("service-stop"), identifier)
        self.assertEqual(receipt["state"], "unknown")
        self.assertTrue(self.marker(identifier).exists())
        self.assertEqual(control.Controller(self.toolkit).lookup(self.state, "audit", identifier)["state"], "unknown")

    def test_marker_deleted_after_durable_final_but_cleanup_sync_fails(self):
        identifier = operation_id()
        sync, writer = control._sync_folder, control.write_json
        cleanup_failed = False

        def failed_sync(folder):
            nonlocal cleanup_failed
            if Path(folder).name == "inflight":
                cleanup_failed = True
                raise OSError("fixture cleanup fsync failure")
            return sync(folder)

        def failed_recovery(file, document):
            if cleanup_failed:
                raise OSError("fixture recovery persistence failure")
            return writer(file, document)

        with mock.patch.object(control, "_sync_folder", side_effect=failed_sync), \
                mock.patch.object(control, "write_json", side_effect=failed_recovery):
            receipt = self.controller.apply(self.preview("service-stop"), identifier)
        self.assertEqual(receipt["state"], "unknown")
        self.assertFalse(self.marker(identifier).exists())
        # The definitive receipt had already been durably saved before unlink.
        # A new observer can resolve that cleanup-only uncertainty by this ID.
        self.assertEqual(control.Controller(self.toolkit).lookup(self.state, "audit", identifier)["state"], "succeeded")

    @unittest.skipUnless(hasattr(os, "fork"), "Linux cross-process file locking")
    def test_killed_process_leaves_unknown_and_never_replays(self):
        identifier = operation_id()
        context = multiprocessing.get_context("fork")
        reader, writer = context.Pipe(duplex=False)
        release = context.Event()

        def child():
            try:
                current = control.Controller(self.toolkit)

                def blocked(*args, **kwargs):
                    writer.send("accepted")
                    release.wait(30)
                    raise RuntimeError("fixture released unexpectedly")

                with mock.patch.object(service, "stop", side_effect=blocked):
                    current.apply(current.preview(self.state, "audit", "service-stop"), identifier)
            finally:
                writer.close()

        process = context.Process(target=child)
        process.start()
        writer.close()
        try:
            self.assertTrue(reader.poll(5))
            self.assertEqual(reader.recv(), "accepted")
            self.assertEqual(self.controller.lookup(self.state, "audit", identifier)["state"], "running")
            self.expect_reason("operation_busy", lambda: self.apply("service-disable"))
            process.terminate()
            process.join(5)
            self.assertFalse(process.is_alive())
            fresh = control.Controller(self.toolkit)
            before = disk_snapshot(self.state)
            self.assertEqual(fresh.lookup(self.state, "audit", identifier)["state"], "unknown")
            self.assertEqual(disk_snapshot(self.state), before)
            self.assertFalse(any("stop" in call for call in self.manager.calls))
        finally:
            if process.is_alive():
                process.terminate()
                process.join(5)
            reader.close()

    def test_target_swap_after_actor_does_not_write_replacement_tree(self):
        native = service.stop
        snapshots = []
        original_state = self.root / "moved-original-state"

        def swap(*args, **kwargs):
            result = native(*args, **kwargs)
            self.state.rename(original_state)
            shutil.copytree(original_state, self.state)
            snapshots.append(disk_snapshot(self.state))
            return result

        with mock.patch.object(service, "stop", side_effect=swap):
            receipt = self.apply("service-stop")
        self.assertEqual(receipt["state"], "unknown")
        self.assertEqual(disk_snapshot(self.state), snapshots[0])
        self.assertEqual(json.loads((original_state / "operations-control/operations.json").read_text())["operations"][-1]["state"], "running")
        self.assertEqual(len(list((original_state / "operations-control/inflight").glob("*.json"))), 1)

    def test_transient_marker_read_is_retried_without_writing(self):
        receipt = self.apply("service-stop")
        before = disk_snapshot(self.state)
        markers = control._markers
        calls = []

        def raced(*args):
            calls.append(1)
            if len(calls) == 1:
                raise FileNotFoundError("fixture marker removed during read")
            return markers(*args)

        with mock.patch.object(control, "_markers", side_effect=raced):
            result = self.controller.lookup(self.state, "audit", receipt["operation_id"])
        self.assertEqual(result["state"], "succeeded")
        self.assertGreaterEqual(len(calls), 2)
        self.assertEqual(disk_snapshot(self.state), before)

    def test_uncertain_rewrite_merges_other_controller_ids_instead_of_overwriting(self):
        first_id, other_id = operation_id(), operation_id()
        original_write = control.write_json
        original_uncertain = self.controller._uncertain
        other = control.Controller(self.toolkit)
        failure_once = [True]

        def write(file, document):
            if (Path(file).name == "operations.json" and document["operations"][-1]["operation_id"] == first_id
                    and document["operations"][-1]["state"] == "succeeded" and failure_once[0]):
                failure_once[0] = False
                raise OSError("fixture final write failure")
            return original_write(file, document)

        def interleave(state, row, journal):
            receipt = other.apply(other.preview(self.state, "audit", "service-disable"), other_id)
            self.assertEqual(receipt["state"], "succeeded")
            return original_uncertain(state, row, journal)

        with mock.patch.object(control, "write_json", side_effect=write), \
                mock.patch.object(self.controller, "_uncertain", side_effect=interleave):
            result = self.controller.apply(self.preview("service-stop"), first_id)
        self.assertEqual(result["state"], "unknown")
        self.assertEqual(set(self.journal()["identifiers"]), {first_id, other_id})
        self.assertEqual(other.lookup(self.state, "audit", other_id)["state"], "succeeded")
        self.assertEqual(other.lookup(self.state, "audit", first_id)["state"], "unknown")

    def test_history_is_bounded_but_evicted_ids_still_deduplicate(self):
        saved = []
        for _ in range(control.MAX_DETAILS + 2):
            preview, identifier = self.preview("service-stop"), operation_id()
            saved.append((preview, identifier))
            self.controller.apply(preview, identifier)
        history = self.controller.history(self.state, "audit")
        self.assertEqual(len(history["operations"]), control.MAX_DETAILS)
        self.assertEqual(history["identifiers_retained"], control.MAX_DETAILS + 2)
        calls = len(self.manager.calls)
        self.expect_reason("operation_history_expired", lambda: self.controller.apply(*saved[0]))
        self.assertEqual(len(self.manager.calls), calls)
        with mock.patch.object(control, "MAX_IDENTIFIERS", len(saved)):
            self.expect_reason("operation_capacity", lambda: self.apply("service-disable"))
        self.assertEqual(len(self.journal()["identifiers"]), len(saved))

    def test_ledger_and_marker_link_or_permission_corruption_never_replays(self):
        receipt = self.apply("service-stop")
        journal = self.state / "operations-control/operations.json"
        journal.chmod(0o644)
        with self.assertRaises(SetupError):
            self.controller.history(self.state, "audit")
        journal.chmod(0o600)
        saved = self.root / "saved-journal"
        journal.rename(saved)
        journal.symlink_to(saved)
        with self.assertRaises(SetupError):
            self.controller.lookup(self.state, "audit", receipt["operation_id"])
        self.assertTrue(self.state.is_dir())


if __name__ == "__main__":
    unittest.main()

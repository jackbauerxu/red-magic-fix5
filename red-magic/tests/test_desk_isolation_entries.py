"""Real account registry at workspace boundaries; no model or host service.

The workspace fixture patches only archive extraction and the OS home lookup.
All account records, private files and instance locks are real temporary files.
"""
from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import unittest
from unittest import mock

import oneclick
from integrations import cc_desk
from provisioning import desk_cli, desk_isolation, desk_runtime, managed_services
from provisioning.common import ActionRequired, SetupError, write_json
from tests import test_cc_desk as desk_fixture
from tests import test_managed_services as service_fixture


REAL_SERVICE_GUARD = managed_services._desk_binding_guard


class WorkspaceBindingTests(unittest.TestCase):
    def setUp(self):
        self.fixture = desk_fixture.DeskPreparedTests("runTest")
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.state = self.fixture.state
        self.root = self.fixture.root
        self.registry = self.root / "account-home/.config/red-magic/desk-owner/binding.json"

    def test_second_customer_refused_before_network_or_new_state(self):
        incoming = {**self.fixture.value, "customer_id": "bob", "binding_id": "bob-workspace"}
        write_json(self.fixture.connection, incoming)
        target = self.root / "second-instance"
        with mock.patch.object(cc_desk, "_archive") as download, self.assertRaises(cc_desk.DeskError):
            cc_desk.prepare(target, connection_file=self.fixture.connection, api_key_file=self.fixture.key)
        download.assert_not_called()
        self.assertFalse(target.exists())
        self.assertEqual(json.loads(self.registry.read_text())["customer_id"], "alice")

    def test_same_customer_other_environment_can_be_prepared(self):
        write_json(self.fixture.connection, {**self.fixture.value, "binding_id": "alice-another-workspace"})
        before = self.registry.read_bytes()
        target = self.root / "same-customer-instance"
        result = cc_desk.prepare(target, connection_file=self.fixture.connection, api_key_file=self.fixture.key)
        self.assertEqual(result["binding_id"], "alice-another-workspace")
        self.assertEqual(self.registry.read_bytes(), before)

    def test_origin_change_during_refresh_never_changes_saved_credentials(self):
        saved = self.state / "secrets/audit.json"
        before = saved.read_bytes()
        write_json(self.fixture.connection, {**self.fixture.value, "audit_url": "https://another.example.com"})
        with self.assertRaises(cc_desk.DeskError):
            cc_desk.refresh_credentials(self.state, connection_file=self.fixture.connection)
        self.assertEqual(saved.read_bytes(), before)

    def test_changed_customer_blocks_build_and_start_before_runtime_probe(self):
        instance = json.loads((self.state / "instance.json").read_text())
        instance["customer_id"] = "bob"
        write_json(self.state / "instance.json", instance)
        audit = json.loads((self.state / "secrets/audit.json").read_text())
        audit["customer_id"] = "bob"
        write_json(self.state / "secrets/audit.json", audit)
        for operation in (cc_desk.build, cc_desk.start):
            with self.subTest(operation=operation.__name__), \
                    mock.patch.object(cc_desk, "_runtime") as runtime, \
                    self.assertRaises(cc_desk.DeskError):
                operation(self.state)
            runtime.assert_not_called()

    def test_legacy_instance_is_bound_only_after_source_is_verified(self):
        # Only a fixture reset: the product has no reset/reassignment action.
        self.registry.unlink()
        (self.state / "source/placeholder.py").write_text("# changed\n")
        with self.assertRaises(cc_desk.DeskError):
            cc_desk.assert_isolation(self.state)
        self.assertFalse(self.registry.exists())

    def test_mismatched_record_and_ingest_binding_refused(self):
        audit = json.loads((self.state / "secrets/audit.json").read_text())
        audit["binding_id"] = "other-environment"
        write_json(self.state / "secrets/audit.json", audit)
        with self.assertRaises(cc_desk.DeskError):
            cc_desk.assert_isolation(self.state)

    def test_missing_instance_guard_does_not_create_state(self):
        target = self.root / "missing-instance"
        with self.assertRaises(cc_desk.DeskError):
            cc_desk.assert_isolation(target)
        self.assertFalse(target.exists())

    def test_isolation_check_is_read_only_and_does_not_prepare_runtime(self):
        args = oneclick.parser().parse_args(["desk", "--action", "isolation-check", "--state-dir", str(self.root)])
        before = self.registry.read_bytes()
        with mock.patch.object(desk_runtime, "ensure_runtime") as runtime, contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(desk_cli.run(args, object()), 0)
        runtime.assert_not_called()
        self.assertEqual(self.registry.read_bytes(), before)
        self.assertIn('"status": "bound"', out.getvalue())
        self.assertNotIn(self.fixture.value["ingest_token"], out.getvalue())

    def test_missing_isolation_check_never_creates_installation(self):
        missing = self.root / "not-installed"
        args = oneclick.parser().parse_args(["desk", "--action", "isolation-check", "--state-dir", str(missing)])
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(ActionRequired):
            desk_cli.run(args, object())
        self.assertFalse(missing.exists())

    def test_existing_binding_check_runs_under_instance_lock(self):
        from provisioning.common import lock
        original = desk_isolation.assert_instance
        seen = []
        def checked(instance):
            with self.assertRaises(SetupError):
                with lock(instance):
                    pass
            seen.append(instance)
            return original(instance)
        with mock.patch.object(desk_isolation, "assert_instance", side_effect=checked):
            cc_desk.assert_isolation(self.state)
        self.assertEqual(seen, [self.state])


class ServiceBindingTests(unittest.TestCase):
    def setUp(self):
        self.workspace = desk_fixture.DeskPreparedTests("runTest")
        self.addCleanup(self.workspace.doCleanups)
        self.workspace.setUp()
        self.service = service_fixture.Fixture("runTest")
        self.addCleanup(self.service.doCleanups)
        self.service.setUp()
        self.service.state = self.workspace.root
        patcher = mock.patch.object(managed_services, "_desk_binding_guard", wraps=REAL_SERVICE_GUARD)
        patcher.start(); self.addCleanup(patcher.stop)

    def test_install_guard_precedes_all_manager_activation(self):
        with mock.patch.object(desk_isolation, "check_instance", side_effect=desk_isolation.IsolationError("different_customer")), \
                self.assertRaises(cc_desk.DeskError):
            self.service.install("desk")
        self.assertEqual(self.service.manager.calls, [])
        self.assertFalse((self.service.state / "services/desk/service.json").exists())

    def test_start_refuses_conflict_but_status_stop_disable_remain_available(self):
        self.service.install("desk")
        managed_services.stop(self.service.state, "desk")
        self.service.manager.calls.clear()
        with mock.patch.object(desk_isolation, "check_instance", side_effect=desk_isolation.IsolationError("different_customer")):
            with self.assertRaises(cc_desk.DeskError):
                managed_services.start(self.service.state, "desk")
            self.assertEqual(self.service.manager.calls, [])
            self.assertEqual(managed_services.status(self.service.state, "desk")["status"], "stopped")
            self.assertEqual(managed_services.stop(self.service.state, "desk")["status"], "stopped")
            self.assertEqual(managed_services.disable(self.service.state, "desk")["status"], "disabled")


if __name__ == "__main__":
    unittest.main()

"""Actual instance flock behavior around service binding guards.

The service manager is a process-state fixture, while the instance lock,
account registry, credentials and inspection paths use real private files.
No system service or model process is launched by these tests.
"""
import json
import unittest

from provisioning import managed_services
from provisioning.common import SetupError, lock, write_json
from tests import test_desk_isolation_entries as entries


class RunningDeskBindingTests(unittest.TestCase):
    def setUp(self):
        self.fixture = entries.ServiceBindingTests("runTest")
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.service = self.fixture.service
        self.instance = self.fixture.workspace.state
        self.registry = self.fixture.workspace.root / "account-home/.config/red-magic/desk-owner/binding.json"
        self.service.install("desk")
        self.service.manager.calls.clear()

    def test_bound_running_start_is_idempotent_while_native_process_holds_instance_lock(self):
        before = self.registry.read_bytes(), self.registry.stat().st_mtime_ns
        # cc_desk.start retains this lock throughout its native subprocess.
        with lock(self.instance):
            result = managed_services.start(self.service.state, "desk")
        self.assertEqual(result["status"], "running")
        self.assertEqual((self.registry.read_bytes(), self.registry.stat().st_mtime_ns), before)

    def test_bound_running_install_is_idempotent_while_native_process_holds_instance_lock(self):
        before = self.registry.read_bytes(), self.registry.stat().st_mtime_ns
        with lock(self.instance):
            result = self.service.install("desk")
        self.assertEqual(result["status"], "running")
        self.assertEqual((self.registry.read_bytes(), self.registry.stat().st_mtime_ns), before)

    def test_unbound_legacy_running_instance_is_not_adopted_while_lock_is_held(self):
        # Fixture-only removal; the product has no account-binding reset action.
        self.registry.unlink()
        for name, operation in (("start", lambda: managed_services.start(self.service.state, "desk")),
                                ("install", lambda: self.service.install("desk"))):
            with self.subTest(name=name), lock(self.instance), self.assertRaises(SetupError):
                operation()
            self.assertFalse(self.registry.exists())
            self.assertEqual(self.service.manager.calls, [])

    def test_unbound_running_instance_can_be_stopped_without_adopting_registry(self):
        self.registry.unlink()
        with lock(self.instance):
            result = managed_services.stop(self.service.state, "desk")
        self.assertEqual(result["status"], "stopped")
        self.assertFalse(self.registry.exists())

    def test_conflicting_customer_is_rejected_even_while_running_instance_holds_lock(self):
        for file in (self.instance / "instance.json", self.instance / "secrets/audit.json"):
            data = json.loads(file.read_text())
            data["customer_id"] = "bob"
            write_json(file, data)
        before = self.registry.read_bytes()
        for name, operation in (("start", lambda: managed_services.start(self.service.state, "desk")),
                                ("install", lambda: self.service.install("desk"))):
            with self.subTest(name=name), lock(self.instance), self.assertRaises(SetupError):
                operation()
            self.assertEqual(self.service.manager.calls, [])
            self.assertEqual(self.registry.read_bytes(), before)

    def test_corrupt_registry_cannot_be_reported_as_running_binding(self):
        self.registry.write_bytes(b'{"schema":1,"schema":2}')
        with lock(self.instance), self.assertRaises(SetupError):
            managed_services.start(self.service.state, "desk")
        self.assertEqual(self.service.manager.calls, [])
        with lock(self.instance):
            result = managed_services.stop(self.service.state, "desk")
        self.assertEqual(result["status"], "stopped")


if __name__ == "__main__":
    unittest.main()

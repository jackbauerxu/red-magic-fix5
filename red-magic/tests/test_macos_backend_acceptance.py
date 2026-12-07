"""Acceptance coordinator boundaries; the manager and readiness are fixtures."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import unittest
from unittest import mock

from provisioning import managed_services as service, managed_readiness
from tests.test_managed_services import Fixture
from tests.test_managed_launchd import Launchctl


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("mac_backend_acceptance_tested", ROOT / "packaging/validate_macos_backend.py")
validator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(validator)


class NativeBoundaryTests(unittest.TestCase):
    def test_linux_reports_target_required_without_touching_instance(self):
        with mock.patch.object(validator.platform, "system", return_value="Linux"), \
                mock.patch.object(service, "status") as status:
            result = validator.run_acceptance("/absent/instance", "/absent/toolkit", "audit", exercise_lifecycle=True)
        self.assertEqual(result["status"], "target_required")
        self.assertFalse(result["lifecycle_verified"])
        status.assert_not_called()

    def test_root_and_mixed_identity_never_mutate_service(self):
        with mock.patch.object(validator.platform, "system", return_value="Darwin"), \
                mock.patch.object(validator.os, "geteuid", return_value=0), \
                mock.patch.object(service, "install") as install:
            result = validator.run_acceptance("/absent", "/absent", "desk", exercise_lifecycle=True)
        self.assertEqual(result["status"], "target_required")
        install.assert_not_called()


class AcceptanceCoordinatorTests(Fixture):
    def setUp(self):
        super().setUp()
        self.backend = "launchd-user"
        self.manager = Launchctl()
        self.stack.enter_context(mock.patch.object(service, "_run", side_effect=self.manager))
        self.stack.enter_context(mock.patch.object(service.time, "sleep", side_effect=self.manager.sleep))
        self.stack.enter_context(mock.patch.object(validator.platform, "system", return_value="Darwin"))
        self.ready = self.stack.enter_context(mock.patch.object(managed_readiness, "check", return_value={
            "application_ready_verified": True, "model_called": False, "status": "ready"}))
        for name in validator.INPUTS:
            target = self.toolkit / name
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
        names = sorted(str(p.relative_to(self.toolkit)) for p in self.toolkit.rglob("*") if p.is_file() and p.name != "SHA256SUMS")
        (self.toolkit / "SHA256SUMS").write_text("".join(hashlib.sha256((self.toolkit / name).read_bytes()).hexdigest() + "  " + name + "\n" for name in names))
        self.install()

    def run_check(self, exercise=False):
        return validator.run_acceptance(self.state, self.toolkit, "audit", exercise_lifecycle=exercise)

    def test_default_read_only_does_not_claim_lifecycle_acceptance(self):
        self.manager.calls.clear()
        result = self.run_check()
        self.assertEqual(result["status"], "observed")
        self.assertFalse(result["lifecycle_verified"])
        self.assertTrue(result["application_ready_verified"])
        self.assertFalse(result["configured_background_workers_may_run"])
        self.assertTrue(all(call[1] in {"print", "print-disabled"} for call in self.manager.calls))

    def test_explicit_lifecycle_restores_running_state_and_binds_exact_source(self):
        result = self.run_check(exercise=True)
        self.assertEqual(result["status"], "passed")
        self.assertTrue(result["lifecycle_verified"])
        self.assertTrue(result["original_service_state_restored"])
        self.assertTrue(result["configured_background_workers_may_run"])
        self.assertFalse(result["production_signature_verified"])
        self.assertFalse(result["external_service_acceptance_completed"])
        self.assertFalse(result["model_task_submitted_by_validator"])
        self.assertEqual(set(result["source_sha256"]), set(validator.INPUTS))
        self.assertTrue(service.status(self.state, "audit")["active"])
        names = [check["name"] for check in result["checks"]]
        self.assertIn("manual_start_preserves_disabled_login", names)
        self.assertIn("restore_original_service_state", names)

    def test_explicit_lifecycle_restores_disabled_state(self):
        service.disable(self.state, "audit")
        result = self.run_check(exercise=True)
        self.assertEqual(result["status"], "passed")
        actual = service.status(self.state, "audit")
        self.assertFalse(actual["enabled"])
        self.assertFalse(actual["active"])

    def test_failed_readiness_is_retained_and_original_service_is_restored(self):
        self.ready.return_value = {"application_ready_verified": False, "status": "not_ready"}
        result = self.run_check(exercise=True)
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["lifecycle_verified"])
        self.assertTrue(result["original_service_state_restored"])
        self.assertTrue(service.status(self.state, "audit")["active"])

    def test_unregistered_instance_is_target_required_without_preparation(self):
        self.manager.calls.clear()
        absent = self.root / "not-installed"
        result = validator.run_acceptance(absent, self.toolkit, "audit", exercise_lifecycle=True)
        self.assertEqual(result["status"], "target_required")
        self.assertFalse(absent.exists())
        self.assertEqual(self.manager.calls, [])

    def test_incomplete_registration_blocks_mutating_acceptance(self):
        record = self.record()
        record["pending"] = record["active"]
        service._save(self.state, "audit", record)
        self.manager.calls.clear()
        result = self.run_check(exercise=True)
        self.assertEqual(result["status"], "target_required")
        self.assertFalse(result["lifecycle_verified"])
        self.assertTrue(all(call[1] in {"print", "print-disabled"} for call in self.manager.calls))

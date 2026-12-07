"""Actual audit service lifecycle owns the automatic backup scheduler."""
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

from provisioning import audit_service, offsite_backup
from provisioning.message_audit import AuditStore


class AuditOffsiteWorkerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.state = Path(self.temporary.name)
        self.store = AuditStore(self.state / "data", create=True)
        self.addCleanup(self.store.close)
        self.server = audit_service.AuditHTTPServer(self.store, port=0, installation_dir=self.state)
        self.addCleanup(self.server.server_close)

    def test_unconfigured_real_worker_creates_no_backup_state_and_stops(self):
        before = sorted(str(p.relative_to(self.state)) for p in self.state.rglob("*"))
        self.server.start_offsite_backup()
        worker = self.server.offsite_backup
        deadline = time.monotonic() + 3
        while worker.status()["last_attempt"].get("status") == "not_started" and time.monotonic() < deadline:
            time.sleep(.01)
        self.assertEqual(worker.status()["last_attempt"]["status"], "disabled")
        self.server.start_offsite_backup()
        self.assertIs(self.server.offsite_backup, worker)
        self.assertEqual(sorted(str(p.relative_to(self.state)) for p in self.state.rglob("*")), before)
        self.server.server_close()
        self.assertFalse(worker.status()["running"])

    def test_non_admin_cannot_read_backup_target_status(self):
        with self.assertRaises(audit_service.AuditHTTPError) as caught:
            self.server.offsite_status({"role": "customer"})
        self.assertEqual(caught.exception.status, 403)

    def test_failed_worker_start_remains_visible_without_crashing_ingress(self):
        with mock.patch.object(offsite_backup.OffsiteWorker, "start", side_effect=RuntimeError("private failure")):
            self.server.start_offsite_backup()
        value = self.server.offsite_status({"role": "admin"})
        self.assertEqual(value["worker_error"], "offsite_worker_unavailable")
        self.assertNotIn("private failure", str(value))

    def test_shutdown_attempts_worker_close_even_if_it_reports_pending(self):
        worker = mock.Mock()
        worker.close.return_value = {"stopped": False}
        self.server.offsite_backup = worker
        self.server.server_close()
        worker.close.assert_called_once_with()
        self.assertEqual(self.server.offsite_error, "offsite_worker_shutdown_pending")


if __name__ == "__main__":
    unittest.main()

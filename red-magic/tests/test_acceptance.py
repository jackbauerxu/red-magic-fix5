"""Truthful acceptance labels, scope binding and real local recovery evidence.

Auth fixtures in this file are synthetic. Marker files are test-created and
the records must therefore remain user_attested, never live inference proof.
"""
import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from provisioning import acceptance
from provisioning.common import ActionRequired, SetupError, private_dir, read_private, write_json


class AcceptanceFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.project = private_dir(self.root / "project")
        (self.project / "main.py").write_text("print('test source')\n")
        self.state = self.root / "acceptance"
        self.personal = self.root / "personal"

    def installation(self):
        return {"status": "passed", "evidence_type": "automated", "scope": "synthetic_test_auth_status",
                "model_request_sent": False, "version": "2.1.311", "official_login_observed": True}

    def begin(self):
        with mock.patch.object(acceptance, "_installation", return_value=self.installation()):
            return acceptance.begin(self.project, self.state, personal_state=self.personal)

    def create_task_file(self, value):
        file = self.project / value["challenge"]["filename"]
        file.write_text(value["challenge"]["nonce"] + "\n")
        return file

    def task(self):
        value = self.begin()
        self.create_task_file(value)
        return acceptance.attest_task(self.project, self.state, confirmed=True)


class AcceptanceTruthTests(AcceptanceFixture):
    def test_no_installation_stays_pending_without_prompt_or_model_request(self):
        value = acceptance.begin(self.project, self.state, personal_state=self.personal)
        self.assertEqual(value["result"], "pending")
        self.assertEqual(value["steps"]["installation"]["status"], "not_run")
        for key in ("model_task", "reconnection", "file_recovery"):
            self.assertEqual(value["steps"][key]["evidence_type"], "not_run")
        self.assertFalse(value["automated_production_acceptance"])
        self.assertFalse(value["actual_model_provider_verified"])
        self.assertFalse((self.project / value["challenge"]["filename"]).exists())

    def test_installation_check_is_not_task_acceptance(self):
        value = self.begin()
        self.assertEqual(value["steps"]["installation"]["status"], "passed")
        self.assertEqual(value["steps"]["model_task"]["status"], "not_run")
        self.assertEqual(value["result"], "pending")

    def test_task_needs_both_explicit_attestation_and_exact_evidence(self):
        value = self.begin()
        with self.assertRaises(ActionRequired):
            acceptance.attest_task(self.project, self.state, confirmed=True)
        self.create_task_file(value)
        with self.assertRaises(ActionRequired):
            acceptance.attest_task(self.project, self.state)
        result = acceptance.attest_task(self.project, self.state, confirmed=True)
        self.assertEqual(result["steps"]["model_task"]["evidence_type"], "user_attested")
        self.assertFalse(result["steps"]["model_task"]["provider_response_automatically_verified"])
        self.assertEqual(result["result"], "pending")

    def test_an_uninstalled_marker_file_cannot_pass_task(self):
        value = acceptance.begin(self.project, self.state, personal_state=self.personal)
        self.create_task_file(value)
        with self.assertRaises(ActionRequired):
            acceptance.attest_task(self.project, self.state, confirmed=True)

    def test_symlink_task_evidence_is_rejected(self):
        value = self.begin()
        outside = self.root / "marker"
        outside.write_text(value["challenge"]["nonce"])
        (self.project / value["challenge"]["filename"]).symlink_to(outside)
        with self.assertRaises(SetupError):
            acceptance.attest_task(self.project, self.state, confirmed=True)

    def test_wrong_task_content_is_not_accepted(self):
        value = self.begin()
        (self.project / value["challenge"]["filename"]).write_text("a different task")
        with self.assertRaises(ActionRequired):
            acceptance.attest_task(self.project, self.state, confirmed=True)

    def test_reconnection_requires_prior_task_and_human_confirmation(self):
        self.begin()
        with self.assertRaises(ActionRequired):
            acceptance.attest_reconnection(self.project, self.state, confirmed=True)
        self.task()
        with self.assertRaises(ActionRequired):
            acceptance.attest_reconnection(self.project, self.state)
        with mock.patch.object(acceptance, "_installation", return_value=self.installation()):
            result = acceptance.attest_reconnection(self.project, self.state, confirmed=True, kind="ssh-tmux")
        self.assertEqual(result["steps"]["reconnection"]["evidence_type"], "user_attested")
        self.assertEqual(result["steps"]["reconnection"]["kind"], "ssh-tmux")
        self.assertFalse(result["remote_ssh_reconnection_automatically_verified"])

    def test_reconnection_rechecks_local_auth_and_preserves_pending_failure(self):
        self.task()
        with mock.patch.object(acceptance, "_installation", return_value={"status": "failed", "evidence_type": "automated"}):
            with self.assertRaises(ActionRequired):
                acceptance.attest_reconnection(self.project, self.state, confirmed=True)
        value = acceptance.status(self.state)
        self.assertEqual(value["steps"]["installation"]["status"], "failed")
        self.assertEqual(value["steps"]["reconnection"]["status"], "not_run")

    def test_new_task_attestation_invalidates_old_reconnect(self):
        self.task()
        with mock.patch.object(acceptance, "_installation", return_value=self.installation()):
            acceptance.attest_reconnection(self.project, self.state, confirmed=True)
        value = acceptance.attest_task(self.project, self.state, confirmed=True)
        self.assertEqual(value["steps"]["reconnection"]["status"], "not_run")

    def test_project_binding_cannot_be_switched(self):
        self.begin()
        other = private_dir(self.root / "other-project")
        with self.assertRaises(ActionRequired):
            acceptance.begin(other, self.state, personal_state=self.personal)

    def test_project_inode_replacement_invalidates_old_report(self):
        self.begin()
        self.project.rename(self.root / "old-project")
        self.project.mkdir(mode=0o700)
        with self.assertRaises(ActionRequired):
            acceptance.status(self.state)

    def test_hostname_change_prevents_treating_local_report_as_vps_acceptance(self):
        self.begin()
        with mock.patch.object(acceptance.socket, "gethostname", return_value="different-vps"):
            with self.assertRaises(ActionRequired):
                acceptance.status(self.state)

    def test_record_cannot_promote_user_attestation_to_automatic_proof(self):
        self.task()
        value = json.loads(read_private(self.state / "acceptance.json"))
        value["steps"]["model_task"]["evidence_type"] = "automated"
        write_json(self.state / "acceptance.json", value)
        with self.assertRaises(SetupError):
            acceptance.status(self.state)

    def test_read_status_does_not_create_an_acceptance(self):
        self.assertEqual(acceptance.status(self.state)["result"], "not_started")
        self.assertFalse(self.state.exists())

    def test_read_status_keeps_original_evidence_timestamp(self):
        started = self.begin()
        with mock.patch.object(acceptance.project_recovery, "_now", return_value="2099-01-01T00:00:00+00:00"):
            result = acceptance.status(self.state)
        self.assertEqual(result["updated_at"], started["updated_at"])

    def test_existing_record_with_missing_machine_marker_does_not_recreate_it(self):
        self.begin()
        marker = self.state / "machine-id"
        marker.unlink()
        before = (self.state / "acceptance.json").read_bytes()
        with self.assertRaises(ActionRequired):
            acceptance.status(self.state)
        self.assertFalse(marker.exists())
        self.assertEqual((self.state / "acceptance.json").read_bytes(), before)

    def test_resuming_record_with_missing_machine_marker_does_not_adopt_it(self):
        self.begin()
        marker = self.state / "machine-id"
        marker.unlink()
        before = (self.state / "acceptance.json").read_bytes()
        with self.assertRaises(ActionRequired):
            self.begin()
        self.assertFalse(marker.exists())
        self.assertEqual((self.state / "acceptance.json").read_bytes(), before)

    def test_continue_uses_recorded_project_not_later_personal_selection(self):
        value = self.begin()
        self.create_task_file(value)
        parser = argparse.ArgumentParser()
        acceptance.add_parser(parser.add_subparsers(dest="role"))
        args = parser.parse_args(["acceptance", "--action", "record-task", "--state-dir", str(self.state),
                                  "--attest-task", "--no-prompt"])
        with mock.patch.object(acceptance.project_recovery, "select_project") as select, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(acceptance.run(args, SimpleNamespace()), 0)
        select.assert_not_called()

    def test_state_inside_project_is_rejected_without_creating_it(self):
        target = self.project / "acceptance-state"
        with self.assertRaises(SetupError):
            acceptance.begin(self.project, target, personal_state=self.personal)
        self.assertFalse(target.exists())

    def test_noninteractive_record_does_not_skip_confirmation(self):
        self.task()
        parser = argparse.ArgumentParser()
        acceptance.add_parser(parser.add_subparsers(dest="role"))
        args = parser.parse_args(["acceptance", "--action", "record-task", "--project", str(self.project),
                                  "--state-dir", str(self.state), "--no-prompt"])
        with self.assertRaises(ActionRequired):
            acceptance.run(args, SimpleNamespace())

    @unittest.skipUnless(shutil.which("gpg"), "local GnuPG not installed")
    def test_complete_record_retains_human_labels_and_real_recovery_scope(self):
        self.task()
        with mock.patch.object(acceptance, "_installation", return_value=self.installation()):
            acceptance.attest_reconnection(self.project, self.state, confirmed=True)
        result = acceptance.record_drill(self.project, self.state, self.root / "recovery",
                                          "disposable-acceptance-passphrase-123456")
        self.assertEqual(result["result"], "user_acceptance_recorded")
        self.assertFalse(result["automated_production_acceptance"])
        self.assertFalse(result["actual_model_provider_verified"])
        self.assertEqual(result["steps"]["model_task"]["evidence_type"], "user_attested")
        self.assertEqual(result["steps"]["reconnection"]["evidence_type"], "user_attested")
        self.assertEqual(result["steps"]["file_recovery"]["evidence_type"], "automated")
        self.assertFalse(result["steps"]["file_recovery"]["whole_machine_restore"])
        restored = Path(result["steps"]["file_recovery"]["restored_directory"])
        self.assertEqual((restored / "main.py").read_bytes(), (self.project / "main.py").read_bytes())
        self.assertEqual(result["steps"]["file_recovery"]["excluded_count"], 1)


if __name__ == "__main__":
    unittest.main()

"""Native-client wizard contracts and recovery, without downloads or model calls."""
import contextlib
import io
import json
from pathlib import Path
import shlex
import tempfile
import unittest
from unittest import mock

import oneclick
from integrations import cc_gateway
from provisioning import claude_setup, update_runtime
from provisioning.common import ActionRequired, Journal, SetupError, write_json, write_private


class NativeFixture(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.state = self.root / "installer"
        self.registry = self.root / "profiles"
        self.bin_dir = self.root / "bin"
        self.args = oneclick.parser().parse_args([
            "native-client", "--no-prompt", "--skip-network",
            "--profile-state-dir", str(self.registry), "--bin-dir", str(self.bin_dir),
        ])
        self.connection = {"schema": 1, "kind": "claude-gateway-connection", "name": "alice",
                           "url": "https://api.example.test", "model": "anthropic/claude-example",
                           "key": "private-native-test-key"}
        self.ready = {"status": "application_ready", "binary": str(self.root / "managed-claude"),
                      "version": "2.1.99", "managed_installation": True}
        self.installed = {"status": "installed", "launcher": str(self.bin_dir / "ccg"),
                          "launch_command": [str(self.bin_dir / "ccg"), "--ccg-profile", "alice"],
                          "default_profile": "alice"}
        self.verified = {"status": "ready", "gateway_authenticated": True, "model_available": True,
                         "inference_tested": False}
        self.out = io.StringIO()
        self.addCleanup(self.out.close)
        redirect = contextlib.redirect_stdout(self.out)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)

    def journal(self):
        plan = oneclick.native_plan(self.args, self.connection, self.state)
        journal = Journal(self.state, "native-client", "alice", plan)
        journal.data["toolkit_directory"] = str(self.root / "persistent-release")
        journal.save()
        return journal

    def workflow(self, journal, *, application=None, status=None):
        with mock.patch.object(claude_setup, "ensure_application", return_value=application or self.ready) as ensure, \
             mock.patch.object(cc_gateway, "install", return_value=self.installed) as install, \
             mock.patch.object(cc_gateway, "status", return_value=status or self.verified) as verify, \
             mock.patch.object(oneclick.cage, "bind") as cage_bind, \
             mock.patch.object(oneclick.cage, "install") as cage_install:
            result = oneclick.apply_native_client(journal, self.connection, self.args)
        cage_bind.assert_not_called()
        cage_install.assert_not_called()
        return result, ensure, install, verify


class NativePlanTests(NativeFixture):
    def test_native_client_accepts_loopback_bundle_but_cage_does_not(self):
        target = self.root / "alice.connection.json"
        document = dict(self.connection, url="http://127.0.0.1:3430")
        write_json(target, document)
        self.args.connection = target
        self.assertEqual(oneclick.load_connection(self.args)["url"], document["url"])
        self.args.role = "client"
        with self.assertRaises(ActionRequired):
            oneclick.load_connection(self.args)

    def test_public_http_connection_rejected(self):
        target = self.root / "alice.connection.json"
        write_json(target, dict(self.connection, url="http://api.example.test"))
        self.args.connection = target
        with self.assertRaises(oneclick.configure_client.ClientError):
            oneclick.load_connection(self.args)

    def test_plan_contains_no_key_and_resume_preserves_privacy(self):
        self.args.privacy = "strict"
        journal = self.journal()
        self.args.privacy = None
        self.assertEqual(oneclick.native_plan(self.args, self.connection, self.state)["privacy"], "strict")
        self.assertNotIn(self.connection["key"], journal.file.read_text())
        self.assertFalse(journal.plan["network"])

    def test_resume_refuses_rebinding_identity_endpoint_model_or_paths(self):
        self.journal()
        for field, changed in (("name", "bob"), ("url", "https://other.example.test"),
                               ("model", "anthropic/claude-other")):
            with self.subTest(field=field), self.assertRaises(SetupError):
                oneclick.native_plan(self.args, dict(self.connection, **{field: changed}), self.state)
        self.args.profile_state_dir = str(self.root / "different")
        with self.assertRaises(SetupError):
            oneclick.native_plan(self.args, self.connection, self.state)

    def test_retry_does_not_silently_change_requested_version(self):
        self.args.claude_version = "2.1.99"
        self.journal()
        self.args.claude_version = "2.1.100"
        with self.assertRaises(SetupError):
            oneclick.native_plan(self.args, self.connection, self.state)

    def test_official_executable_symlink_path_is_preserved(self):
        target = self.root / "version-2.1.99"
        target.write_text("test only")
        alias = self.root / "claude"
        alias.symlink_to(target)
        self.args.claude_bin = str(alias)
        journal = self.journal()
        self.assertEqual(journal.plan["requested_binary"], str(alias))
        alias.unlink()
        alias.symlink_to(self.root / "version-2.1.100")
        self.assertEqual(oneclick.native_plan(self.args, self.connection, self.state)["requested_binary"], str(alias))

    def test_overlapping_profile_and_installer_state_refused(self):
        for folder in (self.state, self.state / "profile", self.root):
            self.args.profile_state_dir = str(folder)
            with self.subTest(folder=str(folder)), self.assertRaises(SetupError):
                oneclick.native_plan(self.args, self.connection, self.state)

    def test_corrupt_saved_policy_refused(self):
        journal = self.journal()
        original = dict(journal.plan)
        for field, invalid in (("network", "false"), ("privacy", "fake"),
                               ("route_release_sha", "main"), ("claude_version", "stable"),
                               ("requested_binary", "./claude"), ("schema", True)):
            journal.data["plan"] = dict(original, **{field: invalid})
            journal.save()
            with self.subTest(field=field), self.assertRaises(SetupError):
                oneclick.native_plan(self.args, self.connection, self.state)

    def test_key_rotation_keeps_plan_identity(self):
        journal = self.journal()
        changed = dict(self.connection, key="replacement-private-test-key")
        self.assertEqual(oneclick.native_plan(self.args, changed, self.state), journal.plan)


class NativeWorkflowTests(NativeFixture):
    def test_rerun_reuses_verified_periodic_update_instead_of_old_install_pin(self):
        journal = self.journal()
        newer = dict(self.ready, binary=str(self.root / "new-verified-claude"), version="2.1.100")
        with mock.patch.object(update_runtime, "resolve_native_application", return_value=newer) as resolve:
            result, ensure, install, _ = self.workflow(journal)
        ensure.assert_not_called()
        self.assertEqual(install.call_args.args[5], newer["binary"])
        self.assertEqual(result["claude"]["version"], "2.1.100")
        resolve.assert_called_once_with(journal.directory / "updates/runtime", self.registry, "alice")

    def test_corrupt_update_receipt_never_falls_back_to_old_binary(self):
        journal = self.journal()
        with mock.patch.object(update_runtime, "resolve_native_application", side_effect=SetupError("invalid receipt")), \
             mock.patch.object(claude_setup, "ensure_application") as ensure, \
             mock.patch.object(cc_gateway, "install") as install, self.assertRaises(SetupError):
            oneclick.apply_native_client(journal, self.connection, self.args)
        ensure.assert_not_called()
        install.assert_not_called()
        self.assertEqual(journal.data["status"], "failed")

    def test_native_workflow_uses_persistent_source_and_real_probe_contract(self):
        journal = self.journal()
        result, ensure, install, verify = self.workflow(journal)
        self.assertEqual(journal.data["status"], "complete")
        self.assertEqual(shlex.split(result["start_command"]), self.installed["launch_command"])
        self.assertFalse(result["inference_tested"])
        self.assertEqual(install.call_args.kwargs["toolkit_directory"], journal.data["toolkit_directory"])
        self.assertTrue(install.call_args.kwargs["managed_cli"])
        self.assertEqual(install.call_args.kwargs["privacy"], "minimal")
        self.assertEqual(install.call_args.args[3], self.connection["key"])
        verify.assert_called_once_with(self.registry, "alice", probe=True)
        self.assertTrue(ensure.call_args.kwargs["install_missing"])
        self.assertNotIn(self.connection["key"], journal.file.read_text() + self.out.getvalue())

    def test_external_cli_is_not_marked_as_managed(self):
        journal = self.journal()
        _, _, install, _ = self.workflow(journal, application=dict(self.ready, managed_installation=False))
        self.assertFalse(install.call_args.kwargs["managed_cli"])

    def test_unready_application_never_installs_launcher(self):
        journal = self.journal()
        with mock.patch.object(claude_setup, "ensure_application", return_value={
                "status": "action_required", "reason": "gpg_required"}), \
             mock.patch.object(cc_gateway, "install") as install, self.assertRaises(ActionRequired):
            oneclick.apply_native_client(journal, self.connection, self.args)
        install.assert_not_called()
        self.assertEqual(journal.data["status"], "action_required")

    def test_application_reason_cannot_echo_arbitrary_secret(self):
        journal = self.journal()
        with self.assertRaises(ActionRequired) as error:
            self.workflow(journal, application={"status": "action_required", "reason": "SECRET: my-key"})
        self.assertNotIn("SECRET", str(error.exception) + journal.file.read_text())

    def test_invalid_authentication_cannot_mark_install_complete(self):
        journal = self.journal()
        for changed in ({"gateway_authenticated": False}, {"model_available": False}, {"status": "configured"}):
            with self.subTest(changed=changed), self.assertRaises(ActionRequired):
                self.workflow(journal, status=dict(self.verified, **changed))
            self.assertEqual(journal.data["status"], "action_required")
            self.assertNotIn("summary", journal.data)

    def test_completed_workflow_is_rechecked_and_keeps_profile_selection_explicit(self):
        journal = self.journal()
        self.workflow(journal)
        _, ensure, install, verify = self.workflow(journal)
        ensure.assert_called_once()
        verify.assert_called_once()
        self.assertFalse(install.call_args.kwargs["make_default"])
        self.args.make_default = True
        _, _, install, _ = self.workflow(journal)
        self.assertTrue(install.call_args.kwargs["make_default"])

    def test_rule_failure_keeps_launcher_but_does_not_claim_completion(self):
        journal = self.journal()
        journal.plan["network"] = True
        journal.save()
        with mock.patch.object(oneclick.route_prepare, "prepare", side_effect=ActionRequired("rules unavailable")), \
             self.assertRaises(ActionRequired):
            self.workflow(journal)
        self.assertEqual(journal.data["status"], "action_required")
        self.assertEqual(journal.data["stages"]["ccg 实际鉴权与模型检查"], "verified")

    def test_cage_old_plan_leaves_existing_privacy_to_adapter(self):
        args = oneclick.parser().parse_args(["client", "--no-prompt", "--skip-network",
            "--cage-config", str(self.root / "cage-profile/config.json"),
            "--binding-state-dir", str(self.root / "cage-bindings")])
        plan = oneclick.client_plan(args, self.connection, self.state)
        self.assertEqual(plan.pop("privacy"), "minimal")
        journal = Journal(self.state, "client", "alice", plan)
        recovered = oneclick.client_plan(args, self.connection, self.state)
        self.assertNotIn("privacy", recovered)
        with mock.patch.object(oneclick.cage_setup, "ensure_application", return_value={
                "status": "application_ready", "binary": "/fake/cage"}), \
             mock.patch.object(oneclick, "prepare_client_profile", return_value={}), \
             mock.patch.object(oneclick.cage, "bind", return_value={}), \
             mock.patch.object(oneclick.cage, "install", return_value={}) as install, \
             mock.patch.object(oneclick.cage, "run", return_value=0):
            oneclick.apply_client(journal, self.connection, {}, None, None, args)
        self.assertIsNone(install.call_args.kwargs["privacy"])


if __name__ == "__main__":
    unittest.main()

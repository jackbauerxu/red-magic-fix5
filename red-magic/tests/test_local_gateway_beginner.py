"""Beginner orchestration with real journals and mocked VM/provider boundaries.

These tests exercise first deployment, explicit repair, cancellation and resume
without starting a VM, contacting providers, or changing DNS. The four-step
input widget is mocked at its API boundary; its own tests cover input handling.
"""
import copy
import unittest
from unittest import mock

import oneclick
from provisioning import local_gateway, setup_checks, setup_wizard
from provisioning.common import ActionRequired, InputCancelled, SetupError, write_private
from tests.test_local_gateway import API_KEY, CF_TOKEN, LocalGatewayFixture


NEW_API_KEY = "sk-ant-api03-" + "replacement-private-key-" * 4
OLD_DRAFT_KEY = "sk-ant-api03-" + "old-private-draft-key-" * 4
OLD_DRAFT_CF = "private-old-draft-cloudflare-token"


def ready_report():
    return {
        "schema": 1, "status": "ready",
        "checks": [
            {"field": "cloudflare", "check": "token", "status": "passed", "code": "token_active", "verification": "read_only"},
            {"field": "domain", "check": "zone", "status": "passed", "code": "zone_active", "verification": "read_only",
             "zone_id": "a" * 32, "account_id": "b" * 32},
            {"field": "domain", "check": "dns", "status": "passed", "code": "dns_available", "verification": "read_only"},
            {"field": "anthropic", "check": "models", "status": "passed", "code": "models_listed", "verification": "read_only",
             "model_ids": ["claude-example"], "models_complete": True},
        ],
        "write_permissions_verified": False, "inference_verified": False, "billing_verified": False,
    }


def failed_report(index, code, status="needs_input"):
    result = ready_report()
    result["status"] = status
    item = result["checks"][index]
    for key in ("zone_id", "account_id", "model_ids", "models_complete"):
        item.pop(key, None)
    item.update(status=status, code=code, verification="incomplete")
    return result


class BeginnerGatewayTests(LocalGatewayFixture):
    def setUp(self):
        super().setUp()
        self.stack.enter_context(mock.patch.object(local_gateway.sys.stdin, "isatty", return_value=True))
        self.wizard_prepare = self.stack.enter_context(mock.patch.object(
            setup_wizard, "prepare", side_effect=self.collect_four_inputs))
        self.wizard_repair = self.stack.enter_context(mock.patch.object(
            setup_wizard, "repair", side_effect=AssertionError("unexpected input repair")))
        self.repair_credentials = self.stack.enter_context(mock.patch.object(
            setup_wizard, "repair_credentials", side_effect=AssertionError("unexpected existing-task key repair")))
        self.restore = self.stack.enter_context(mock.patch.object(setup_wizard, "restore", wraps=setup_wizard.restore))
        self.reports = [ready_report()]
        self.request_objects = []
        self.request_copies = []
        self.readonly = self.stack.enter_context(mock.patch.object(
            setup_checks, "check_credentials", side_effect=self.readonly_check))
        self.ask = self.stack.enter_context(mock.patch.object(
            oneclick, "ask", side_effect=lambda prompt, default=None, **kwargs: default or "1"))
        actual_credentials = local_gateway.credentials
        self.private_objects = []

        def capture_private(*args, **kwargs):
            value = actual_credentials(*args, **kwargs)
            self.private_objects.append(value)
            return value

        self.private = self.stack.enter_context(mock.patch.object(
            local_gateway, "credentials", side_effect=capture_private))

    def interactive_args(self, *, missing_inputs=False):
        args = self.arguments()
        args.no_prompt = False
        if missing_inputs:
            for field in ("domain", "user", "proxy_file", "anthropic_api_key_file",
                          "cloudflare_api_token_file", "tunnel_token_file"):
                setattr(args, field, None)
        return args

    def collect_four_inputs(self, args, state, installer):
        self.assertEqual(state, self.state)
        self.assertIs(installer, oneclick)
        updated = copy.copy(args)
        self.events.append("wizard_domain")
        updated.domain = updated.domain or "api.example.com"
        self.events.append("wizard_cloudflare")
        updated.cloudflare = "api"
        updated.cloudflare_api_token_file = self.cf_file
        self.events.append("wizard_anthropic")
        updated.anthropic_api_key_file = self.api_file
        self.events.append("wizard_proxy")
        updated.proxy_file = self.proxy_file
        return updated

    def readonly_check(self, binding, request):
        self.events.append("readonly_checks")
        self.request_objects.append(request)
        self.request_copies.append(copy.deepcopy(request))
        answer = self.reports.pop(0) if len(self.reports) > 1 else self.reports[0]
        if isinstance(answer, BaseException):
            raise answer
        return copy.deepcopy(answer)

    def completed_workspace_journal(self):
        journal = self.seed_journal()
        journal.data["client_was_completed"] = True
        journal.save()
        write_private(self.state / "cage/config.json", "{}\n")
        write_private(self.state / "secrets/cage-vault-password", "Saved-private-vault-password-123!")
        return journal

    def write_draft(self, *, mode="api", domain="api.example.com", proxy_raw=None):
        draft = setup_wizard._load(self.state, create=True)
        draft.update(domain=domain, cloudflare=mode)
        draft["complete"] = {step: True for step in setup_wizard.STEPS}
        setup_wizard._save(self.state, draft)
        folder = self.state / "setup/secrets"
        write_private(folder / "anthropic-api-key", OLD_DRAFT_KEY)
        write_private(folder / ("cloudflare-api-token" if mode == "api" else "tunnel-token"), OLD_DRAFT_CF)
        write_private(folder / "proxy-nodes.yaml", proxy_raw if proxy_raw is not None else self.proxy_file.read_bytes())
        return folder

    def assert_clean_private_buffers(self):
        self.assertTrue(self.private_objects)
        self.assertTrue(all(value == {} for value in self.private_objects))
        self.assertTrue(all(value == {} for value in self.request_objects))
        self.assert_no_secrets_in_public_state()
        public = self.output.getvalue() + (self.state / "installer.json").read_text()
        for private in (NEW_API_KEY, OLD_DRAFT_KEY, OLD_DRAFT_CF):
            self.assertNotIn(private, public)

    def test_first_interactive_install_collects_four_inputs_before_vm_then_checks_before_deploy(self):
        args = self.interactive_args(missing_inputs=True)
        self.assertEqual(local_gateway.run(args, oneclick), 0)
        self.wizard_prepare.assert_called_once()
        order = ("wizard_domain", "wizard_cloudflare", "wizard_anthropic", "wizard_proxy",
                 "prepare_vm", "preflight", "readonly_checks", "deploy_guest", "guest_check", "host_check")
        positions = [self.events.index(event) for event in order]
        self.assertEqual(positions, sorted(positions))
        self.assertEqual(self.readonly.call_count, 1)
        self.assertEqual(self.request_copies[0]["domain"], "api.example.com")
        self.assertEqual(self.sent_credentials, [{"anthropic_api": API_KEY, "cloudflare_api": CF_TOKEN}])
        self.assertEqual(self.saved()["status"], "complete")
        self.assertEqual(self.saved()["setup_validation"]["status"], "ready")
        self.assert_clean_private_buffers()

    def test_failed_anthropic_check_repairs_only_that_step_then_rechecks_before_deploy(self):
        new_file = self.secret("replacement-api-key", NEW_API_KEY)
        self.reports = [failed_report(3, "authentication_rejected"), ready_report()]
        self.ask.side_effect = ["1"]

        def repair(args, state, installer, **kwargs):
            self.events.append("repair_api_key")
            updated = copy.copy(args)
            updated.anthropic_api_key_file = new_file
            return updated

        self.wizard_repair.side_effect = repair
        self.assertEqual(local_gateway.run(self.interactive_args(), oneclick), 0)
        self.assertEqual(self.wizard_repair.call_args.kwargs, {"step": 3, "allow_existing_empty": True})
        self.assertEqual(self.readonly.call_count, 2)
        self.assertEqual([r["anthropic_api"] for r in self.request_copies], [API_KEY, NEW_API_KEY])
        self.assertEqual([r["cloudflare_api"] for r in self.request_copies], [CF_TOKEN, CF_TOKEN])
        self.assertEqual(self.sent_credentials, [{"anthropic_api": NEW_API_KEY, "cloudflare_api": CF_TOKEN}])
        check_positions = [i for i, value in enumerate(self.events) if value == "readonly_checks"]
        self.assertLess(check_positions[0], self.events.index("repair_api_key"))
        self.assertLess(self.events.index("repair_api_key"), check_positions[1])
        self.assertLess(check_positions[1], self.events.index("deploy_guest"))
        self.assertEqual(self.saved()["plan"]["domain"], "api.example.com")
        self.assertEqual(self.saved()["plan"]["cloudflare"], "api")
        self.assert_clean_private_buffers()

    def test_dns_permission_failure_targets_cloudflare_credentials_not_domain(self):
        self.reports = [failed_report(2, "permission_denied"), ready_report()]
        self.ask.side_effect = ["1"]
        self.wizard_repair.side_effect = lambda args, state, installer, **kwargs: copy.copy(args)
        self.assertEqual(local_gateway.run(self.interactive_args(), oneclick), 0)
        self.assertEqual(self.wizard_repair.call_args.kwargs["step"], 2)
        self.assertEqual(self.readonly.call_count, 2)
        self.assertEqual(self.deploy.call_count, 1)
        self.assert_clean_private_buffers()

    def test_expired_token_and_save_exit_never_deploy_and_clear_credentials(self):
        self.reports = [failed_report(0, "token_inactive")]
        self.ask.side_effect = ["0"]
        with self.assertRaises(InputCancelled):
            local_gateway.run(self.interactive_args(), oneclick)
        self.deploy.assert_not_called()
        self.wizard_repair.assert_not_called()
        self.read_connection.assert_not_called()
        self.models.assert_not_called()
        self.assertNotEqual(self.saved()["status"], "complete")
        self.assert_clean_private_buffers()

    def test_cancel_during_single_field_repair_preserves_plan_and_clears_keys(self):
        self.reports = [failed_report(3, "authentication_rejected")]
        self.ask.side_effect = ["1"]
        self.wizard_repair.side_effect = InputCancelled("cancelled input")
        with self.assertRaises(InputCancelled):
            local_gateway.run(self.interactive_args(), oneclick)
        self.deploy.assert_not_called()
        self.assertEqual(self.readonly.call_count, 1)
        self.assertEqual(self.saved()["plan"]["domain"], "api.example.com")
        self.assert_clean_private_buffers()

    def test_existing_prepared_failed_action_required_and_complete_skip_empty_dns_check(self):
        self.completed_workspace_journal()
        args = self.interactive_args(missing_inputs=True)
        for state in ("prepared", "failed", "action_required", "complete"):
            with self.subTest(state=state):
                self.guest_state = {"status": state, "credentials_ready": True}
                self.assertEqual(local_gateway.run(args, oneclick), 0)
                self.assertEqual(self.sent_credentials[-1], {})
                self.assertFalse(self.prepare.call_args.kwargs["create_environment"])
        self.readonly.assert_not_called()
        self.wizard_prepare.assert_not_called()
        self.wizard_repair.assert_not_called()
        self.repair_credentials.assert_not_called()
        self.credentials.assert_not_called()
        self.restore.assert_not_called()

    def test_ready_guest_never_restores_or_retransmits_old_draft_credentials(self):
        self.completed_workspace_journal()
        self.write_draft(mode="token", domain="stale.example.net", proxy_raw=b"\xffinvalid-old-proxy")
        self.guest_state = {"status": "failed", "credentials_ready": True}
        self.api_file.unlink()
        self.cf_file.unlink()
        self.assertEqual(local_gateway.run(self.interactive_args(missing_inputs=True), oneclick), 0)
        self.restore.assert_not_called()
        self.credentials.assert_not_called()
        self.readonly.assert_not_called()
        self.assertEqual(self.sent_credentials, [{}])
        plan = self.saved()["plan"]
        self.assertEqual((plan["domain"], plan["cloudflare"]), ("api.example.com", "api"))
        arguments = self.deploy.call_args.kwargs["server_args"]
        self.assertEqual(arguments[arguments.index("--cloudflare") + 1], "api")
        self.assert_clean_private_buffers()

    def test_ready_workspace_missing_guest_keys_restores_only_matching_key_fields(self):
        self.completed_workspace_journal()
        self.write_draft(proxy_raw=b"\xffdo-not-import-old-nodes")
        self.guest_state = {"status": "prepared", "credentials_ready": False}
        self.assertEqual(local_gateway.run(self.interactive_args(missing_inputs=True), oneclick), 0)
        self.assertEqual(self.restore.call_count, 1)
        self.assertEqual(self.restore.call_args.kwargs["fields"],
                         {"anthropic_api_key_file", "cloudflare_api_token_file"})
        self.assertIsNone(self.prepare.call_args.kwargs["proxy"])
        self.assertEqual(self.sent_credentials, [{"anthropic_api": OLD_DRAFT_KEY, "cloudflare_api": OLD_DRAFT_CF}])
        self.readonly.assert_not_called()
        self.assert_clean_private_buffers()

    def test_incomplete_workspace_restores_proxy_without_replaying_guest_owned_keys(self):
        self.seed_journal()
        self.write_draft()
        self.guest_state = {"status": "prepared", "credentials_ready": True}
        self.assertEqual(local_gateway.run(self.interactive_args(missing_inputs=True), oneclick), 0)
        self.assertEqual(self.restore.call_count, 1)
        self.assertEqual(self.restore.call_args.kwargs["fields"], {"proxy_file"})
        self.assertIsNotNone(self.prepare.call_args.kwargs["proxy"])
        self.assertEqual(self.sent_credentials, [{}])
        self.credentials.assert_not_called()
        self.readonly.assert_not_called()
        self.assert_clean_private_buffers()

    def test_explicit_changed_domain_or_mode_rejected_before_vm_or_draft_restore(self):
        self.seed_journal()
        original = (self.state / "installer.json").read_bytes()
        for field, value in (("domain", "changed.example.net"), ("cloudflare", "token")):
            args = self.interactive_args()
            setattr(args, field, value)
            with self.subTest(field=field), self.assertRaises(SetupError):
                local_gateway.run(args, oneclick)
            self.assertEqual((self.state / "installer.json").read_bytes(), original)
        self.application.assert_not_called()
        self.wizard_prepare.assert_not_called()
        self.restore.assert_not_called()
        self.readonly.assert_not_called()
        self.deploy.assert_not_called()

    def test_failed_existing_job_can_replace_one_key_without_changing_plan_or_other_key(self):
        journal = self.completed_workspace_journal()
        original_plan = copy.deepcopy(journal.plan)
        self.guest_state = {"status": "failed", "credentials_ready": True}
        new_file = self.secret("explicit-replacement-api", NEW_API_KEY)
        self.ask.side_effect = ["3", "1"]

        def repair(args, state, installer, *, step):
            self.assertEqual(step, 3)
            updated = copy.copy(args)
            updated.anthropic_api_key_file = new_file
            return updated

        self.repair_credentials.side_effect = repair
        self.assertEqual(local_gateway.run(self.interactive_args(missing_inputs=True), oneclick), 0)
        self.repair_credentials.assert_called_once()
        self.readonly.assert_not_called()
        self.restore.assert_not_called()
        self.assertEqual(self.sent_credentials, [{"anthropic_api": NEW_API_KEY}])
        self.assertEqual(self.saved()["plan"], original_plan)
        self.assert_clean_private_buffers()

    def test_guest_appearing_after_successful_checks_stops_before_deploy(self):
        original = self.readonly_check

        def raced(binding, request):
            result = original(binding, request)
            self.guest_state = {"status": "prepared", "credentials_ready": True}
            return result

        self.readonly.side_effect = raced
        with self.assertRaises(ActionRequired):
            local_gateway.run(self.interactive_args(), oneclick)
        self.deploy.assert_not_called()
        self.read_connection.assert_not_called()
        self.assert_clean_private_buffers()

    def test_guest_appearing_before_repair_does_not_open_repair_or_change_plan(self):
        self.reports = [failed_report(2, "dns_occupied")]

        def choose(*args, **kwargs):
            self.guest_state = {"status": "running", "credentials_ready": True}
            return "1"

        self.ask.side_effect = choose
        with self.assertRaises(ActionRequired):
            local_gateway.run(self.interactive_args(), oneclick)
        self.wizard_repair.assert_not_called()
        self.deploy.assert_not_called()
        self.assertEqual(self.saved()["plan"]["domain"], "api.example.com")
        self.assert_clean_private_buffers()

    def test_guest_appearing_during_edit_prevents_committing_new_domain(self):
        self.reports = [failed_report(2, "dns_occupied")]
        self.ask.side_effect = ["1"]

        def raced(args, state, installer, **kwargs):
            updated = copy.copy(args)
            updated.domain = "replacement.example.com"
            self.guest_state = {"status": "prepared", "credentials_ready": True}
            return updated

        self.wizard_repair.side_effect = raced
        with self.assertRaises(ActionRequired):
            local_gateway.run(self.interactive_args(), oneclick)
        self.wizard_repair.assert_called_once()
        self.deploy.assert_not_called()
        self.assertEqual(self.saved()["plan"]["domain"], "api.example.com")
        self.assertEqual(self.readonly.call_count, 1)
        self.assert_clean_private_buffers()

    def test_expired_cage_gate_during_readonly_checks_stops_without_deploy_or_host_fallback(self):
        self.reports = [ActionRequired("guest network permission expired")]
        with self.assertRaises(ActionRequired):
            local_gateway.run(self.interactive_args(), oneclick)
        self.deploy.assert_not_called()
        self.models.assert_not_called()
        self.read_connection.assert_not_called()
        self.assert_clean_private_buffers()

    def test_updated_host_toolkit_preserves_original_guest_source_for_failed_and_complete_resume(self):
        self.assertEqual(local_gateway.run(self.interactive_args(), oneclick), 0)
        original_plan = copy.deepcopy(self.saved()["plan"])
        new_toolkit = self.root / "updated-host-source"
        new_toolkit.mkdir(mode=0o700)
        write_private(new_toolkit / "oneclick.py", "# Updated offline host toolkit fixture.\n")
        self.persist.return_value = str(new_toolkit)
        self.readonly.reset_mock()
        for status in ("failed", "complete"):
            with self.subTest(status=status):
                self.guest_state = {"status": status, "credentials_ready": True}
                self.assertEqual(local_gateway.run(self.interactive_args(missing_inputs=True), oneclick), 0)
                self.assertEqual(self.deploy.call_args.kwargs["source"], self.toolkit)
                saved = self.saved()
                self.assertEqual(saved["plan"], original_plan)
                self.assertEqual(saved["toolkit_directory"], str(new_toolkit))
                self.assertEqual(saved["deployment_toolkit_directory"], str(self.toolkit))
                self.assertEqual(saved["summary"]["toolkit_directory"], str(new_toolkit))
                self.assertEqual(saved["summary"]["deployment_toolkit_directory"], str(self.toolkit))
                entry = (self.state / "Red-Magic-Local.command").read_text()
                self.assertIn(str(new_toolkit / "oneclick.py"), entry)
                self.assertNotIn(str(self.toolkit / "oneclick.py"), entry)
        self.readonly.assert_not_called()

    def test_legacy_toolkit_only_journal_migrates_before_host_toolkit_replacement(self):
        journal = self.completed_workspace_journal()
        original_plan = copy.deepcopy(journal.plan)
        journal.data["toolkit_directory"] = str(self.toolkit)
        self.assertNotIn("deployment_toolkit_directory", journal.data)
        journal.save()
        new_toolkit = self.root / "new-maintenance-source"
        new_toolkit.mkdir(mode=0o700)
        write_private(new_toolkit / "oneclick.py", "# New maintenance version, not the deployed guest version.\n")
        self.persist.return_value = str(new_toolkit)
        self.guest_state = {"status": "failed", "credentials_ready": True}
        self.assertEqual(local_gateway.run(self.interactive_args(missing_inputs=True), oneclick), 0)
        self.assertEqual(self.deploy.call_args.kwargs["source"], self.toolkit)
        saved = self.saved()
        self.assertEqual(saved["plan"], original_plan)
        self.assertEqual(saved["toolkit_directory"], str(new_toolkit))
        self.assertEqual(saved["deployment_toolkit_directory"], str(self.toolkit))
        self.assertEqual(saved["summary"]["deployment_toolkit_directory"], str(self.toolkit))
        self.assertIn(str(new_toolkit / "oneclick.py"), (self.state / "Red-Magic-Local.command").read_text())
        self.readonly.assert_not_called()

    def test_absent_guest_can_adopt_updated_source_without_changing_saved_plan(self):
        journal = self.completed_workspace_journal()
        original_plan = copy.deepcopy(journal.plan)
        journal.data["toolkit_directory"] = str(self.toolkit)
        journal.data["deployment_toolkit_directory"] = str(self.toolkit)
        journal.save()
        new_toolkit = self.root / "new-first-deployment-source"
        new_toolkit.mkdir(mode=0o700)
        write_private(new_toolkit / "oneclick.py", "# New source allowed before any guest task exists.\n")
        self.persist.return_value = str(new_toolkit)
        self.guest_state = {"status": "absent"}
        self.assertEqual(local_gateway.run(self.interactive_args(), oneclick), 0)
        self.assertEqual(self.deploy.call_args.kwargs["source"], new_toolkit)
        saved = self.saved()
        self.assertEqual(saved["plan"], original_plan)
        self.assertEqual(saved["toolkit_directory"], str(new_toolkit))
        self.assertEqual(saved["deployment_toolkit_directory"], str(new_toolkit))
        self.assertEqual(saved["summary"]["deployment_toolkit_directory"], str(new_toolkit))
        self.assertIn(str(new_toolkit / "oneclick.py"), (self.state / "Red-Magic-Local.command").read_text())
        self.readonly.assert_called_once()


if __name__ == "__main__":
    unittest.main()

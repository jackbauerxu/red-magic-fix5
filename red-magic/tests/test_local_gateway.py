"""Dedicated local VM gateway contracts with real private host state.

Cage, guest services, persistent source installation, and network requests are
replaced at their boundaries. No subprocess, VM, Docker, or cloud mutation runs.
"""
import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import oneclick
from clients import configure_client
from provisioning import cage_gateway, cage_gateway_web, cage_setup, local_gateway
from provisioning.common import (ActionRequired, Journal, SetupError, json_object,
                                 read_private, write_json, write_private)


API_KEY = "sk-ant-api03-" + "private-test-upstream-" * 4
CF_TOKEN = "private-test-cloudflare-token"
TUNNEL_TOKEN = "private-test-tunnel-token"
USER_KEY = "private-test-gateway-user-key"
MODEL = "anthropic/claude-example"


class LocalGatewayFixture(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state = self.root / "installation"
        self.toolkit = self.root / "source"
        self.toolkit.mkdir(mode=0o700)
        (self.toolkit / "oneclick.py").write_text("# Offline source fixture; never executed.\n")
        self.binary = self.root / "cage-stub"
        self.binary.write_text("#!/bin/sh\nexit 99\n")
        self.binary.chmod(0o700)
        self.api_file = self.secret("api-key", API_KEY)
        self.cf_file = self.secret("cloudflare-token", CF_TOKEN)
        self.proxy_file = self.secret("nodes.yaml", "proxies: [{name: Office, type: socks5, server: 192.0.2.1, port: 443}]\n")
        self.events = []
        self.sent_credentials = []
        self.credential_objects = []
        self.guest_state = {"status": "absent"}
        self.connection = {"schema": 1, "kind": "claude-gateway-connection", "name": "alice",
                           "url": "https://api.example.com", "model": MODEL, "key": USER_KEY}
        self.output = io.StringIO()
        self.addCleanup(self.output.close)
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.stack = stack
        stack.enter_context(contextlib.redirect_stdout(self.output))
        stack.enter_context(contextlib.redirect_stderr(self.output))
        # Replace only this module's root check, preserving real ownership
        # checks in common.py when the suite itself runs under another UID.
        stack.enter_context(mock.patch.object(local_gateway, "os", SimpleNamespace(geteuid=lambda: 1000)))
        stack.enter_context(mock.patch.object(local_gateway.platform, "system", return_value="Linux"))
        stack.enter_context(mock.patch.object(cage_setup, "platform_key", return_value="linux-amd64"))
        stack.enter_context(mock.patch("subprocess.run", side_effect=AssertionError("external commands forbidden")))
        stack.enter_context(mock.patch("subprocess.Popen", side_effect=AssertionError("external processes forbidden")))
        self.persist = stack.enter_context(mock.patch.object(oneclick, "persist_source", return_value=str(self.toolkit)))
        self.application = stack.enter_context(mock.patch.object(cage_setup, "ensure_application",
            return_value={"status": "application_ready", "binary": str(self.binary)}))
        self.prepare = stack.enter_context(mock.patch.object(cage_setup, "prepare_profile", side_effect=self.prepare_guest))
        self.preflight = stack.enter_context(mock.patch.object(cage_gateway, "preflight", side_effect=self.preflight_guest))
        self.status = stack.enter_context(mock.patch.object(cage_gateway, "status", side_effect=self.guest_status))
        self.deploy = stack.enter_context(mock.patch.object(cage_gateway, "deploy", side_effect=self.deploy_guest))
        self.check = stack.enter_context(mock.patch.object(cage_gateway, "check", side_effect=self.check_guest))
        self.read_connection = stack.enter_context(mock.patch.object(cage_gateway, "read_connection", side_effect=self.connection_from_guest))
        self.models = stack.enter_context(mock.patch.object(configure_client, "probe_models", side_effect=self.probe_models))
        self.choose = stack.enter_context(mock.patch.object(oneclick, "choose_model", wraps=oneclick.choose_model))
        self.load_connection = stack.enter_context(mock.patch.object(oneclick, "load_connection",
            side_effect=AssertionError("local installation must not load a pre-existing connection")))
        actual_credential = oneclick.credential
        def get_credential(file, label, **kwargs):
            self.events.append("credential")
            return actual_credential(file, label, **kwargs)
        self.credentials = stack.enter_context(mock.patch.object(oneclick, "credential", side_effect=get_credential))

    def secret(self, name, value):
        target = self.root / name
        write_private(target, value)
        return target

    def arguments(self, *extra):
        return oneclick.parser().parse_args([
            "local-server", "--state-dir", str(self.state), "--domain", "api.example.com",
            "--user", "alice", "--no-prompt", "--updates", "off", "--skip-network",
            "--proxy-file", str(self.proxy_file), "--anthropic-api-key-file", str(self.api_file),
            "--cloudflare-api-token-file", str(self.cf_file), *extra])

    def prepare_guest(self, binary, config, **kwargs):
        self.events.append("prepare_vm")
        write_private(Path(config), "{}\n")
        return {"status": "ready", "binary": binary, "config": config, "gateway_configured": False}

    def preflight_guest(self, binding):
        self.events.append("preflight")
        return {"status": "preflight_ready", "architecture": "amd64", "sudo_verified": True}

    def guest_status(self, binding, installation_id):
        self.events.append("guest_status")
        result = copy.deepcopy(self.guest_state)
        if result["status"] != "absent":
            result.setdefault("installation_id", installation_id)
            result.setdefault("server_args", local_gateway.server_arguments(self.saved()["plan"], self.arguments()))
        return result

    def deploy_guest(self, binding, **kwargs):
        self.events.append("deploy_guest")
        self.sent_credentials.append(copy.deepcopy(kwargs["credentials"]))
        self.credential_objects.append(kwargs["credentials"])
        self.guest_state = {"status": "complete", "installation_id": kwargs["installation_id"],
                            "server_args": kwargs["server_args"]}
        return copy.deepcopy(self.guest_state)

    def check_guest(self, binding, installation_id):
        self.events.append("guest_check")
        return {"status": "checked", "current_service_verified": True, "inference_tested": False}

    def connection_from_guest(self, binding, installation_id):
        self.events.append("read_connection")
        return copy.deepcopy(self.connection)

    def probe_models(self, url, key):
        self.events.append("host_check")
        self.assertEqual((url, key), ("https://api.example.com", USER_KEY))
        self.assertNotEqual(self.saved()["status"], "complete")
        return [MODEL]

    def saved(self):
        return json_object(read_private(self.state / "installer.json"))

    def seed_journal(self, args=None):
        plan = local_gateway.make_plan(args or self.arguments(), self.state, oneclick)
        journal = Journal(self.state, "local-server", str(self.state), plan)
        journal.data["cage_binary"] = str(self.binary)
        # Real installations persist their host release before creating or
        # observing any guest task; keep existing-task fixtures realistic.
        journal.data["toolkit_directory"] = str(self.toolkit)
        journal.save()
        return journal

    def assert_no_secrets_in_public_state(self):
        combined = self.output.getvalue()
        for filename in ("installer.json", "Red-Magic-Local.command"):
            target = self.state / filename
            if target.exists():
                combined += target.read_text()
        vault = self.state / "secrets/cage-vault-password"
        values = [API_KEY, CF_TOKEN, TUNNEL_TOKEN, USER_KEY]
        if vault.exists():
            values.append(vault.read_text())
        for value in values:
            self.assertNotIn(value, combined)


class InstallationFlowTests(LocalGatewayFixture):
    def test_first_install_provisions_guest_before_any_host_authentication(self):
        result = local_gateway.run(self.arguments(), oneclick)
        self.assertEqual(result, 0)
        self.load_connection.assert_not_called()
        self.choose.assert_called_once()
        for earlier, later in (("prepare_vm", "preflight"), ("preflight", "credential"),
                               ("credential", "deploy_guest"), ("deploy_guest", "guest_check"),
                               ("guest_check", "read_connection"), ("read_connection", "host_check")):
            self.assertLess(self.events.index(earlier), self.events.index(later))
        self.assertEqual(self.sent_credentials, [{"anthropic_api": API_KEY, "cloudflare_api": CF_TOKEN}])
        self.assertEqual(self.credential_objects, [{}])
        self.assertEqual(self.prepare.call_args.kwargs["guest_system"], "ubuntu-22.04")
        self.assertTrue(self.prepare.call_args.kwargs["create_environment"])
        state = self.saved()
        self.assertEqual(state["status"], "complete")
        self.assertEqual(state["summary"]["hosting"], "local_cage_guest")
        self.assertEqual(state["summary"]["local_port"], 18443)
        self.assertEqual(state["summary"]["tunnel_protocol"], "http2")
        self.assertFalse(state["summary"]["inference_tested"])
        exported = Path(state["summary"]["connection_file"])
        self.assertEqual(json.loads(exported.read_text()), self.connection)
        self.assertEqual(stat.S_IMODE(exported.stat().st_mode), 0o600)
        self.assert_no_secrets_in_public_state()

    def test_oneclick_dispatch_uses_local_role_without_prior_connection(self):
        old_umask = os.umask(0o077)
        self.addCleanup(os.umask, old_umask)
        args = ["local-server", "--state-dir", str(self.state), "--domain", "api.example.com",
                "--user", "alice", "--no-prompt", "--updates", "off", "--skip-network",
                "--proxy-file", str(self.proxy_file), "--anthropic-api-key-file", str(self.api_file),
                "--cloudflare-api-token-file", str(self.cf_file)]
        self.assertEqual(oneclick.main(args), 0)
        self.load_connection.assert_not_called()
        self.assertEqual(self.saved()["role"], "local-server")

    def test_guest_deploy_failure_preserves_progress_and_clears_transmitted_credentials(self):
        def pending(binding, **kwargs):
            self.credential_objects.append(kwargs["credentials"])
            raise ActionRequired("guest installation still pending")
        self.deploy.side_effect = pending
        with self.assertRaises(ActionRequired):
            local_gateway.run(self.arguments(), oneclick)
        self.assertEqual(self.credential_objects, [{}])
        self.assertEqual(self.saved()["status"], "action_required")
        self.check.assert_not_called()
        self.read_connection.assert_not_called()
        self.choose.assert_not_called()
        self.assert_no_secrets_in_public_state()

    def test_guest_health_failure_prevents_connection_export_and_completion(self):
        self.check.side_effect = ActionRequired("guest gateway is not ready")
        with self.assertRaises(ActionRequired):
            local_gateway.run(self.arguments(), oneclick)
        self.assertEqual(self.saved()["status"], "action_required")
        self.read_connection.assert_not_called()
        self.choose.assert_not_called()
        self.assertFalse((self.state / "clients").exists())

    def test_host_authentication_failure_keeps_private_export_as_pending(self):
        self.models.side_effect = configure_client.ClientError("host could not reach authorized gateway")
        with self.assertRaises(configure_client.ClientError):
            local_gateway.run(self.arguments(), oneclick)
        stored = self.saved()
        self.assertEqual(stored["status"], "failed")
        self.assertNotIn("summary", stored)
        pending = Path(stored["connection_exported_pending_host_check"])
        self.assertEqual(stat.S_IMODE(pending.stat().st_mode), 0o600)
        self.assertEqual(json.loads(pending.read_text())["key"], USER_KEY)
        self.assert_no_secrets_in_public_state()

    def test_invalid_guest_connection_identity_is_never_authenticated_from_host(self):
        for field, value in (("name", "bob"), ("url", "https://attacker.example.com")):
            with self.subTest(field=field):
                self.connection[field] = value
                with self.assertRaises(SetupError):
                    local_gateway.run(self.arguments(), oneclick)
                self.choose.assert_not_called()
                self.models.assert_not_called()
                self.assertNotEqual(self.saved()["status"], "complete")
                self.assertFalse((self.state / "clients").exists())
                self.assert_no_secrets_in_public_state()
                self.connection[field] = "alice" if field == "name" else "https://api.example.com"

    def test_unauthorized_model_prevents_completion_after_real_model_selection(self):
        self.models.return_value = ["anthropic/a-different-model"]
        self.models.side_effect = None
        with self.assertRaises(SetupError):
            local_gateway.run(self.arguments(), oneclick)
        self.assertNotEqual(self.saved()["status"], "complete")
        self.assertIn("connection_exported_pending_host_check", self.saved())

    def test_running_guest_is_observed_without_requesting_keys_again(self):
        self.seed_journal()
        self.guest_state = {"status": "running"}
        self.api_file.unlink()
        self.cf_file.unlink()
        self.deploy.side_effect = ActionRequired("original guest job is still running")
        with self.assertRaises(ActionRequired):
            local_gateway.run(self.arguments(), oneclick)
        self.credentials.assert_not_called()
        self.assertEqual(self.deploy.call_args.kwargs["credentials"], {})
        self.choose.assert_not_called()

    def test_completed_guest_resume_does_not_prompt_keys_or_create_second_vm(self):
        self.assertEqual(local_gateway.run(self.arguments(), oneclick), 0)
        initial_id = self.saved()["plan"]["installation_id"]
        self.credentials.reset_mock()
        self.api_file.unlink()
        self.cf_file.unlink()
        self.assertEqual(local_gateway.run(self.arguments(), oneclick), 0)
        self.credentials.assert_not_called()
        self.assertEqual(self.sent_credentials[-1], {})
        self.assertFalse(self.prepare.call_args.kwargs["create_environment"])
        self.assertEqual(self.saved()["plan"]["installation_id"], initial_id)
        self.assert_no_secrets_in_public_state()

    def test_management_resume_preserves_initial_stale_rules_selection(self):
        self.assertEqual(local_gateway.run(self.arguments("--allow-stale-rules"), oneclick), 0)
        self.assertIn("--allow-stale-rules", self.deploy.call_args.kwargs["server_args"])
        self.assertEqual(local_gateway.run(self.arguments(), oneclick), 0)
        self.assertIn("--allow-stale-rules", self.deploy.call_args.kwargs["server_args"])

    def test_unknown_guest_outcome_never_collects_replacement_credentials(self):
        self.seed_journal()
        self.guest_state = {"status": "unknown"}
        self.deploy.side_effect = ActionRequired("original result is unknown")
        with self.assertRaises(ActionRequired):
            local_gateway.run(self.arguments(), oneclick)
        self.credentials.assert_not_called()
        self.read_connection.assert_not_called()
        self.choose.assert_not_called()

    def test_guest_task_identity_or_arguments_drift_is_rejected_before_credentials(self):
        self.seed_journal()
        for mismatch in ({"installation_id": "b" * 32}, {"server_args": ["--user", "bob"]}):
            self.guest_state = {"status": "running", **mismatch}
            with self.subTest(mismatch=mismatch), self.assertRaises(SetupError):
                local_gateway.run(self.arguments(), oneclick)
            self.credentials.assert_not_called()
            self.deploy.assert_not_called()
            self.choose.assert_not_called()

    def test_failed_guest_with_saved_credentials_resumes_without_host_key_files(self):
        self.seed_journal()
        self.guest_state = {"status": "failed", "credentials_ready": True}
        args = self.arguments()
        args.anthropic_api_key_file = None
        args.cloudflare_api_token_file = None
        args.tunnel_token_file = None
        self.api_file.unlink()
        self.cf_file.unlink()
        self.assertEqual(local_gateway.run(args, oneclick), 0)
        self.credentials.assert_not_called()
        self.assertEqual(self.sent_credentials, [{}])
        self.assertEqual(self.saved()["status"], "complete")


class ProfileAndPlanTests(LocalGatewayFixture):
    def test_plan_uses_only_its_owned_dedicated_profile(self):
        plan = local_gateway.make_plan(self.arguments(), self.state, oneclick)
        self.assertEqual(plan["config"], str(self.state / "cage/config.json"))
        self.assertEqual(plan["vault_username"], "rm_" + plan["installation_id"][:24])
        self.assertTrue(plan["new_profile"])
        for config in (str(self.root / "developer/config.json"), str(self.state / "other/config.json")):
            with self.subTest(config=config), self.assertRaises(SetupError):
                local_gateway.validate_plan({**plan, "config": config}, self.state)

    def test_orphan_profile_without_journal_is_preserved_and_rejected(self):
        original = self.state / "cage/config.json"
        write_private(original, '{"preserve":"original-vm"}')
        with self.assertRaises(SetupError):
            local_gateway.run(self.arguments(), oneclick)
        self.assertEqual(original.read_text(), '{"preserve":"original-vm"}')
        self.persist.assert_not_called()
        self.application.assert_not_called()
        self.prepare.assert_not_called()

    def test_profile_symlink_to_other_empty_directory_is_rejected_before_install(self):
        self.state.mkdir(mode=0o700)
        foreign = self.root / "foreign-profile"
        foreign.mkdir(mode=0o700)
        (self.state / "cage").symlink_to(foreign, target_is_directory=True)
        with self.assertRaises(SetupError):
            local_gateway.make_plan(self.arguments(), self.state, oneclick)
        self.assertEqual(list(foreign.iterdir()), [])
        self.application.assert_not_called()

    def test_existing_client_journal_cannot_become_gateway_owner(self):
        write_json(self.state / "installer.json", {"schema": 1, "role": "client", "identity": "alice", "plan": {}})
        before = (self.state / "installer.json").read_bytes()
        with self.assertRaises(SetupError):
            local_gateway.make_plan(self.arguments(), self.state, oneclick)
        self.assertEqual((self.state / "installer.json").read_bytes(), before)
        self.application.assert_not_called()

    def test_saved_profile_substitution_is_rejected_before_any_vm_action(self):
        journal = self.seed_journal()
        journal.plan["config"] = str(self.root / "developer/config.json")
        journal.save()
        before = journal.file.read_bytes()
        with self.assertRaises(SetupError):
            local_gateway.run(self.arguments(), oneclick)
        self.assertEqual(journal.file.read_bytes(), before)
        self.persist.assert_not_called()
        self.prepare.assert_not_called()

    def test_changed_parameters_are_rejected_without_rewriting_plan(self):
        journal = self.seed_journal()
        before = journal.file.read_bytes()
        for field, value in (("user", "bob"), ("domain", "other.example.com"), ("rpm", 31),
                             ("monthly_cost", "21.00"), ("updates", "check"), ("update_hour", 4)):
            args = self.arguments()
            setattr(args, field, value)
            with self.subTest(field=field), self.assertRaises(SetupError):
                local_gateway.make_plan(args, self.state, oneclick)
            self.assertEqual(journal.file.read_bytes(), before)

    def test_normalized_equivalent_domain_and_cost_can_resume_same_command(self):
        args = self.arguments("--domain", "API.Example.COM", "--monthly-cost", "20")
        journal = self.seed_journal(args)
        self.assertEqual(journal.plan["domain"], "api.example.com")
        self.assertEqual(journal.plan["monthly_cost"], "20.00")
        before = journal.file.read_bytes()
        self.assertEqual(local_gateway.make_plan(args, self.state, oneclick), journal.plan)
        self.assertEqual(journal.file.read_bytes(), before)

    def test_guest_arguments_lock_tcp_transport_and_cage_safe_port(self):
        args = self.arguments()
        plan = local_gateway.make_plan(args, self.state, oneclick)
        values = local_gateway.server_arguments(plan, args)
        self.assertEqual(values[values.index("--tunnel-protocol") + 1], "http2")
        self.assertEqual(values[values.index("--local-port") + 1], "18443")
        self.assertIn("--skip-network", values)
        self.assertNotIn(API_KEY, values)
        self.assertNotIn(CF_TOKEN, values)
        self.assertNotIn("--cage-config", values)


class CredentialsAndManagementTests(LocalGatewayFixture):
    def test_tunnel_token_mode_collects_only_the_matching_cloudflare_credential(self):
        token_file = self.secret("tunnel-token", TUNNEL_TOKEN)
        args = self.arguments("--tunnel-token-file", str(token_file))
        plan = local_gateway.make_plan(args, self.state, oneclick)
        self.assertEqual(plan["cloudflare"], "token")
        value = local_gateway.credentials(args, plan, oneclick)
        self.assertEqual(value, {"anthropic_api": API_KEY, "tunnel_token": TUNNEL_TOKEN})
        self.assertEqual([call.args[0] for call in self.credentials.call_args_list], [self.api_file, token_file])
        self.assert_no_secrets_in_public_state()

    def test_subscription_oauth_is_not_forwarded_as_an_api_account(self):
        write_private(self.api_file, "sk-ant-oat01-private-subscription-token")
        with self.assertRaises(SetupError):
            local_gateway.run(self.arguments(), oneclick)
        self.assertEqual(self.credentials.call_count, 1)
        self.deploy.assert_not_called()
        self.models.assert_not_called()
        self.assertNotIn("sk-ant-oat01-private-subscription-token", self.output.getvalue())

    def test_empty_status_and_web_are_read_only_and_do_not_create_state(self):
        for action in ("status", "web"):
            with self.subTest(action=action), self.assertRaises(ActionRequired):
                local_gateway.run(self.arguments("--action", action), oneclick)
            self.assertFalse(self.state.exists())
        self.persist.assert_not_called()
        self.application.assert_not_called()
        self.status.assert_not_called()
        self.credentials.assert_not_called()

    def test_status_rechecks_completed_guest_without_rewriting_host_journal(self):
        journal = self.seed_journal()
        before = journal.file.read_bytes()
        self.guest_state = {"status": "complete", "inference_tested": False}
        self.assertEqual(local_gateway.run(self.arguments("--action", "status"), oneclick), 0)
        self.check.assert_called_once()
        self.prepare.assert_not_called()
        self.deploy.assert_not_called()
        self.credentials.assert_not_called()
        self.assertEqual(journal.file.read_bytes(), before)
        self.assert_no_secrets_in_public_state()

    def test_web_rejects_unfinished_guest_and_never_starts_server(self):
        self.seed_journal()
        self.guest_state = {"status": "running"}
        with mock.patch.object(cage_gateway_web, "run") as web, self.assertRaises(ActionRequired):
            local_gateway.run(self.arguments("--action", "web", "--open-browser"), oneclick)
        web.assert_not_called()
        self.deploy.assert_not_called()

    def test_web_uses_the_original_profile_and_installation_identity(self):
        journal = self.seed_journal()
        self.guest_state = {"status": "complete"}
        with mock.patch.object(cage_gateway_web, "run", return_value=0) as web:
            self.assertEqual(local_gateway.run(self.arguments("--action", "web", "--open-browser"), oneclick), 0)
        binding, identity = web.call_args.args
        self.assertEqual(binding["config"], journal.plan["config"])
        self.assertEqual(identity, journal.plan["installation_id"])
        self.assertTrue(web.call_args.kwargs["open_browser"])
        self.credentials.assert_not_called()

    def test_management_entry_is_private_quoted_and_contains_no_credentials(self):
        journal = self.seed_journal()
        toolkit = self.root / "source with spaces;literal"
        entry = Path(local_gateway.install_entry(journal, toolkit))
        text = entry.read_text()
        command = next(line for line in text.splitlines() if line.startswith("exec "))
        words = shlex.split(command)
        self.assertIn(str(toolkit / "oneclick.py"), words)
        self.assertEqual(words[words.index("--state-dir") + 1], str(self.state))
        self.assertEqual(words[-1], "$@")
        self.assertEqual(stat.S_IMODE(entry.stat().st_mode), 0o700)
        self.assertEqual(journal.data["entry_sha256"], hashlib.sha256(entry.read_bytes()).hexdigest())
        self.assert_no_secrets_in_public_state()

    def test_tampered_management_entry_is_preserved_and_not_overwritten(self):
        journal = self.seed_journal()
        entry = Path(local_gateway.install_entry(journal, self.toolkit))
        before = journal.file.read_bytes()
        entry.write_text("#!/bin/sh\nprintf tampered\n")
        with self.assertRaises(SetupError):
            local_gateway.run(self.arguments(), oneclick)
        self.assertEqual(entry.read_text(), "#!/bin/sh\nprintf tampered\n")
        self.assertEqual(self.saved()["entry_sha256"], json.loads(before)["entry_sha256"])
        self.application.assert_not_called()
        self.credentials.assert_not_called()


if __name__ == "__main__":
    unittest.main()

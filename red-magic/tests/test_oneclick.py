"""Installer recovery tests using real private files and native-state doubles.

No Docker, Cloudflare mutation, package installation, or model request occurs.
"""
import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

import gateway
import multiuser
import oneclick
from provisioning import common, upstream_account
import test_multiuser as fixtures


def plan(root, **changes):
    value = {"schema": 1, "root": str(root), "mode": "private", "domain": "",
             "origin": "new", "user_kind": "new", "existing_account": None,
             "existing_models": None, "cloudflare": "none", "zone_id": None,
             "user": "alice", "daily_tokens": 200000, "monthly_cost": "20.00",
             "max_concurrency": 2, "rpm": 30, "network": False,
             "proxy_group": "PROXY", "route_release_sha": None, "model": None,
             "installation_id": "a" * 32}
    value.update(changes)
    return value


class Files(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.output = io.StringIO()
        self.addCleanup(self.output.close)
        stream = contextlib.redirect_stdout(self.output)
        stream.__enter__()
        self.addCleanup(stream.__exit__, None, None, None)

    def journal(self, **changes):
        self.g = gateway.Gateway(self.base / "deployment")
        return common.Journal(self.base / "installer", "server", str(self.g.root),
                              plan(self.g.root, **changes))


class CommonTests(Files):
    def test_private_files_reject_shared_permissions_and_hardlinks(self):
        target = self.base / "secret"
        common.write_private(target, "test-secret")
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
        target.chmod(0o640)
        with self.assertRaises(common.SetupError):
            common.read_private(target)
        target.chmod(0o600)
        os.link(target, self.base / "alias")
        with self.assertRaises(common.SetupError):
            common.read_private(target)

    def test_links_and_fifo_fail_before_open(self):
        target = self.base / "secret"
        common.write_private(target, "test-secret")
        alias = self.base / "alias"
        alias.symlink_to(target)
        with self.assertRaises(common.SetupError):
            common.read_private(alias)
        fifo = self.base / "pipe"
        os.mkfifo(fifo, 0o600)
        with self.assertRaises(common.SetupError):
            common.read_private(fifo)

    def test_json_duplicate_keys_and_nonfinite_values_rejected(self):
        for raw in (b'{"x":1,"x":2}', b'{"x":NaN}', b'[]'):
            with self.subTest(raw=raw), self.assertRaises(common.SetupError):
                common.json_object(raw)

    def test_failed_stage_keeps_code_but_no_credential(self):
        journal = self.journal()
        with self.assertRaises(RuntimeError):
            journal.stage("account", lambda: (_ for _ in ()).throw(RuntimeError("SECRET_SENTINEL")))
        stored = common.json_object(common.read_private(journal.file))
        self.assertEqual(stored["status"], "failed")
        self.assertEqual(stored["error_type"], "RuntimeError")
        self.assertNotIn("SECRET_SENTINEL", journal.file.read_text())
        self.assertNotIn("SECRET_SENTINEL", self.output.getvalue())

    def test_completed_stage_is_rechecked_and_action_required_is_recorded(self):
        journal = self.journal()
        action = mock.Mock(return_value=1)
        journal.stage("verify", action)
        journal.stage("verify", action)
        self.assertEqual(action.call_count, 2)
        with self.assertRaises(common.ActionRequired):
            journal.stage("public", lambda: (_ for _ in ()).throw(common.ActionRequired("pending")))
        self.assertEqual(journal.data["status"], "action_required")

    def test_lock_released_after_failure(self):
        with self.assertRaises(RuntimeError):
            with common.lock(self.base / "locked"):
                with self.assertRaises(common.SetupError):
                    with common.lock(self.base / "locked"):
                        pass
                raise RuntimeError()
        with common.lock(self.base / "locked"):
            pass

    def test_source_persists_and_tampering_refuses_replacement(self):
        source = common.private_dir(self.base / "source")
        names = ("oneclick.py", "gateway.py", "install.sh", "bootstrap.sh")
        for name in names:
            (source / name).write_text("# fixture " + name)
        (source / "SHA256SUMS").write_text("".join(
            hashlib.sha256((source / name).read_bytes()).hexdigest() + "  " + name + "\n"
            for name in names))
        target = self.base / "persistent" / "version"
        oneclick.persist_source("client", source, target)
        self.assertEqual(oneclick.persist_source("client", source, target), str(target))
        (target / "gateway.py").write_text("# tampered")
        with self.assertRaises(common.SetupError):
            oneclick.persist_source("client", source, target)
        self.assertEqual((target / "gateway.py").read_text(), "# tampered")


class BootstrapTests(Files):
    def test_initial_publish_is_already_strict_and_resume_preserves_secret(self):
        journal = self.journal()
        with mock.patch.object(gateway.os, "chown"):
            oneclick.bootstrap_gateway(self.g, journal.plan, journal)
        self.assertTrue(multiuser.enabled(self.g.root))
        self.assertEqual((self.g.root / ".gateway-kit").read_text(), multiuser.MULTI_MARKER)
        before = (self.g.root / "secrets/magpie_web_key").read_bytes()
        with mock.patch.object(gateway.Gateway, "initialize") as initialize:
            oneclick.bootstrap_gateway(self.g, journal.plan, journal)
        initialize.assert_not_called()
        self.assertEqual(before, (self.g.root / "secrets/magpie_web_key").read_bytes())

    def test_faults_between_staging_writes_resume_without_partial_publish(self):
        for point in ("initialized", "policy", "marker"):
            with self.subTest(point=point):
                root = self.base / point
                g = gateway.Gateway(root / "deployment")
                journal = common.Journal(root / "installer", "server", str(g.root), plan(g.root))
                initialize = gateway.Gateway.initialize
                write = gateway.write_json
                atomic = gateway.atomic_write
                def broken_init(instance, *args, **kwargs):
                    initialize(instance, *args, **kwargs)
                    if point == "initialized":
                        raise RuntimeError("interrupted after marker")
                def broken_write(target, value):
                    write(target, value)
                    if point == "policy" and Path(target).name == multiuser.POLICY_NAME:
                        raise RuntimeError("interrupted after policy")
                def broken_atomic(target, value, *args, **kwargs):
                    atomic(target, value, *args, **kwargs)
                    if point == "marker" and value == multiuser.MULTI_MARKER:
                        raise RuntimeError("interrupted after strict marker")
                with mock.patch.object(gateway.os, "chown"), \
                     mock.patch.object(gateway.Gateway, "initialize", broken_init), \
                     mock.patch.object(gateway, "write_json", broken_write), \
                     mock.patch.object(gateway, "atomic_write", broken_atomic):
                    with self.assertRaises(RuntimeError):
                        oneclick.bootstrap_gateway(g, journal.plan, journal)
                self.assertFalse(g.root.exists())
                with mock.patch.object(gateway.os, "chown"):
                    oneclick.bootstrap_gateway(g, journal.plan, journal)
                self.assertTrue(multiuser.enabled(g.root))
                self.assertTrue((g.root / "installer-owner.json").is_file())

    def test_foreign_stage_is_not_deleted(self):
        journal = self.journal()
        stage = common.private_dir(journal.directory / "gateway-stage")
        (stage / "important").write_text("keep")
        with self.assertRaises(common.SetupError):
            oneclick.bootstrap_gateway(self.g, journal.plan, journal)
        self.assertEqual((stage / "important").read_text(), "keep")

    def test_missing_original_deployment_does_not_create_new_accounts(self):
        journal = self.journal(origin="existing")
        with self.assertRaises(common.SetupError):
            oneclick.bootstrap_gateway(self.g, journal.plan, journal)
        self.assertFalse(self.g.root.exists())

    def test_foreign_live_root_is_not_adopted(self):
        journal = self.journal()
        with mock.patch.object(gateway.os, "chown"):
            oneclick.bootstrap_gateway(self.g, journal.plan, journal)
        common.write_json(self.g.root / "installer-owner.json", {"installation_id": "b" * 32, "root": str(self.g.root)})
        with self.assertRaises(common.SetupError):
            oneclick.bootstrap_gateway(self.g, journal.plan, journal)

    def test_installation_code_and_deployment_cannot_overlap(self):
        for root in ("/opt/claude-gateway-kit", "/opt/claude-gateway-kit/releases/data"):
            with self.subTest(root=root), self.assertRaises(common.SetupError):
                oneclick.validate_plan(plan(Path(root)))

    def test_cloudflare_completed_token_resumes_without_creating_resource(self):
        journal = self.journal(mode="tunnel", domain="api.example.com", cloudflare="api")
        common.write_private(journal.directory / "connector.token", "test-connector\n")
        with mock.patch.object(oneclick.cloudflare, "read_status", return_value={
                "tunnel_stage": "created", "config_stage": "applied", "dns_stage": "created"}), \
             mock.patch.object(oneclick.cloudflare, "provision") as provision:
            self.assertEqual(oneclick.ensure_cloudflare(self.g, journal.plan, journal, oneclick.Credentials()), "test-connector")
        provision.assert_not_called()

    def test_incomplete_cloudflare_receipt_never_uses_saved_token(self):
        journal = self.journal(mode="tunnel", domain="api.example.com", cloudflare="api")
        common.write_private(journal.directory / "connector.token", "test-connector\n")
        with mock.patch.object(oneclick.cloudflare, "read_status", return_value={"tunnel_stage": "created"}):
            with self.assertRaises(common.SetupError):
                oneclick.ensure_cloudflare(self.g, journal.plan, journal, oneclick.Credentials())


class CredentialTests(Files):
    def test_prepared_account_prompts_original_key_again(self):
        journal = self.journal()
        receipt = self.g.root / "secrets/upstream-provisioning/alice.json"
        common.write_json(receipt, {"status": "prepared"})
        args = oneclick.parser().parse_args(["server"])
        key = "sk-ant-api03-" + "a" * 90
        with mock.patch.object(oneclick, "credential", return_value=key) as prompt:
            result = oneclick.collect_credentials(journal.plan, args, self.g, journal.directory)
        prompt.assert_called_once()
        self.assertEqual(result.anthropic_api, key)
        self.assertNotIn(key, repr(result))

    def test_submitted_account_does_not_prompt_or_repeat_submission(self):
        journal = self.journal()
        common.write_json(self.g.root / "secrets/upstream-provisioning/alice.json", {"status": "submitted"})
        args = oneclick.parser().parse_args(["server", "--no-prompt"])
        with mock.patch.object(oneclick, "credential") as prompt:
            result = oneclick.collect_credentials(journal.plan, args, self.g, journal.directory)
        prompt.assert_not_called()
        self.assertIsNone(result.anthropic_api)

    def test_missing_credential_maps_to_action_required(self):
        journal = self.journal()
        with mock.patch.object(upstream_account, "ensure_anthropic", side_effect=upstream_account.MissingCredential("missing")):
            with self.assertRaises(common.ActionRequired):
                oneclick.account_scope(self.g, journal.plan, oneclick.Credentials())


class UserRecoveryTests(fixtures.ManagerFixture):
    def setUp(self):
        super().setUp()
        self.plan = plan(self.root)
        self.journal = common.Journal(self.root.parent / "installer", "server", str(self.root), self.plan)
        self.scope = {"account": "anthropic/alice@example.com", "models": "anthropic/*"}
        self.output = io.StringIO()
        self.addCleanup(self.output.close)
        stream = contextlib.redirect_stdout(self.output)
        stream.__enter__()
        self.addCleanup(stream.__exit__, None, None, None)

    def ensure(self):
        return oneclick.ensure_user(self.g, self.plan, self.scope, self.journal)

    def test_completed_user_keeps_native_id_usage_and_limits(self):
        record = self.ensure()
        self.g.usage[record["key_id"]] = 12345
        before = copy.deepcopy(self.g.keys)
        self.g.events.clear()
        again = self.ensure()
        self.assertEqual(again["key_id"], record["key_id"])
        self.assertEqual(self.g.keys, before)
        self.assertEqual(self.g.usage[record["key_id"]], 12345)
        self.assertEqual(self.native_events(), [])

    def test_completed_disabled_user_is_never_reactivated(self):
        self.ensure()
        self.manager.disable("alice")
        self.g.events.clear()
        with self.assertRaises(common.SetupError):
            self.ensure()
        self.assertEqual(self.native_events(), [])
        self.assertEqual(self.manager.record("alice")["status"], "disabled")

    def test_deleted_record_is_not_recreated_after_success(self):
        self.ensure()
        (self.root / "users/alice.json").unlink()
        with self.assertRaises(common.SetupError):
            self.ensure()
        self.assertEqual(len(self.g.keys), 1)

    def test_changed_limit_is_not_reset_to_installer_default(self):
        self.ensure()
        record = self.manager.record("alice")
        record["daily_tokens"] += 1
        self.manager.save(record)
        with self.assertRaises(common.SetupError):
            self.ensure()
        self.assertEqual(self.manager.record("alice")["daily_tokens"], 200001)

    def test_lost_create_response_adopts_exact_owned_key_once(self):
        def fail_after_add(args):
            if args[1] == "add":
                raise RuntimeError("lost response")
        self.g.after = fail_after_add
        with self.assertRaises(RuntimeError):
            self.ensure()
        self.assertEqual(len(self.g.keys), 1)
        key_id = next(iter(self.g.keys))
        self.g.usage[key_id] = 21
        self.g.after = None
        record = self.ensure()
        self.assertEqual(record["key_id"], key_id)
        self.assertEqual(self.g.usage[key_id], 21)
        self.assertEqual(sum(event[1] == "add" for event in self.native_events()), 1)

    def test_unknown_create_outcome_never_blindly_posts_second_key(self):
        def fail_before_add(args):
            if args[1] == "add":
                raise RuntimeError("not submitted")
        self.g.before = fail_before_add
        with self.assertRaises(RuntimeError):
            self.ensure()
        self.g.before = None
        with self.assertRaises(common.ActionRequired):
            self.ensure()
        self.assertEqual(self.g.keys, {})

    def test_private_connection_bundle_has_only_gateway_key_and_actual_model(self):
        record = self.ensure()
        body = json.dumps({"data": [{"id": "anthropic/claude-test"}, {"id": "other/unowned"}]}).encode()
        with mock.patch.object(gateway, "http_request", return_value=(200, body, {})) as request:
            result = oneclick.connection_bundle(self.g, self.plan, self.journal)
        request.assert_called_once()
        self.assertFalse(result["cage_client_ready"])
        self.assertEqual(result["model"], "anthropic/claude-test")
        value = common.json_object(common.read_private(result["connection_file"]))
        self.assertEqual(set(value), {"schema", "kind", "name", "url", "model", "key"})
        self.assertEqual(value["key"], record["token"])
        args = oneclick.parser().parse_args(["client", "--connection", result["connection_file"]])
        with self.assertRaises(common.ActionRequired):
            oneclick.load_connection(args)

    def test_empty_models_never_yield_successful_connection_bundle(self):
        self.ensure()
        with mock.patch.object(gateway, "http_request", return_value=(200, b'{"data":[]}', {})):
            with self.assertRaises(common.ActionRequired):
                oneclick.connection_bundle(self.g, self.plan, self.journal)
        self.assertFalse((self.journal.directory / "clients").exists())

    def test_short_model_uses_only_actual_bound_provider(self):
        self.ensure()
        self.plan["model"] = "claude-test"
        body = b'{"data":[{"id":"anthropic/claude-test"},{"id":"other/claude-test"}]}'
        with mock.patch.object(gateway, "http_request", return_value=(200, body, {})):
            result = oneclick.connection_bundle(self.g, self.plan, self.journal)
        self.assertEqual(result["model"], "anthropic/claude-test")

    def test_existing_scope_change_is_not_adopted(self):
        record = self.ensure()
        self.plan.update(user_kind="existing", existing_account=record["resolved_account"],
                         existing_models=["anthropic/previous-model"])
        with self.assertRaises(common.SetupError):
            oneclick.account_scope(self.g, self.plan, oneclick.Credentials())


class WorkflowTests(Files):
    def test_public_health_failure_keeps_partial_journal_without_connection_or_success(self):
        journal = self.journal(mode="tunnel", domain="api.example.com", cloudflare="api")
        g = mock.Mock(root=self.g.root)
        g.lock.return_value = contextlib.nullcontext()
        g.doctor.side_effect = [None, gateway.DeployError("DNS pending")]
        with mock.patch.object(oneclick, "ensure_cloudflare"), \
             mock.patch.object(oneclick, "bootstrap_gateway"), \
             mock.patch.object(oneclick, "account_scope"), \
             mock.patch.object(oneclick, "ensure_user"), \
             mock.patch.object(oneclick, "connection_bundle") as bundle:
            with self.assertRaises(gateway.DeployError):
                oneclick.apply_server(g, journal, oneclick.Credentials())
        bundle.assert_not_called()
        self.assertEqual(journal.data["status"], "failed")
        self.assertEqual(journal.data["current_stage"], "公网 HTTPS 与用户连通检查")
        self.assertNotIn("summary", journal.data)

    def test_existing_personal_mode_is_not_silently_migrated(self):
        journal = self.journal()
        with mock.patch.object(gateway.os, "chown"):
            self.g.initialize("private")
        args = oneclick.parser().parse_args(["server", "--no-prompt"])
        with self.assertRaises(common.ActionRequired):
            oneclick.initial_plan(args, self.g)
        self.assertFalse(multiuser.enabled(self.g.root))

    def test_resume_changed_binding_input_is_rejected(self):
        journal = self.journal()
        args = oneclick.parser().parse_args(["server", "--user", "bob"])
        with self.assertRaises(common.SetupError):
            oneclick.check_repeated_arguments(journal.plan, args)


if __name__ == "__main__":
    unittest.main()

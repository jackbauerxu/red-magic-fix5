"""Offline compatibility evidence and gates; no real upstream code is run.

The source archives, private journals and candidate drift checks are real.
Native/runtime adapters and namespace execution use explicit test doubles;
these tests are not native sandbox or provider acceptance evidence.
"""
import argparse
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import updates
from provisioning import compatibility_cli, managed_maintenance, startup_updates
from provisioning import tenant_boundary, toolkit_release, update_runtime, update_sources
from provisioning import upstream_compatibility as compat
from provisioning.common import SetupError, json_object, private_dir, read_private, write_json
from tests.test_update_sources import Fixture as SourceFixture, tar_bytes
from tests.test_updates import UpdateFixture
from tests.test_claude_setup import Fixture as NativeFixture, VERSION as CLI_VERSION
from provisioning import claude_setup


class SourceCompatibilityTests(SourceFixture):
    def setUp(self):
        super().setUp()
        self.compat = self.root / "compatibility"

    def test_every_repository_has_a_shipped_contract_and_no_unbounded_version_claim(self):
        table = compat.contracts()
        self.assertEqual(tuple(table), tuple(update_sources.CATALOG))
        self.assertEqual(len(table), 17)
        self.assertTrue(all(value["runtime_validation_required"] for value in table.values()))
        self.assertEqual(table["claude_code"]["version_constraint"], ">=2.1.0,<2.2.0")
        self.assertEqual(table["python"]["kind"], "system_package")

    def test_check_missing_cache_is_complete_but_never_latest(self):
        value = compat.check(self.compat, self.state)
        self.assertEqual(len(value["results"]), 17)
        self.assertEqual(value["status"], "blocked")
        self.assertFalse(value["all_runtimes_latest"])
        self.assertFalse(self.state.exists())

    def test_status_missing_does_not_create_state(self):
        self.assertEqual(compat.status(self.compat)["status"], "not_configured")
        self.assertFalse(self.compat.exists())

    def test_unknown_candidate_never_executes_or_extracts(self):
        self.sync()
        with mock.patch.object(compat.subprocess, "Popen") as execute:
            value = compat.check(self.compat, self.state, components=["cc_gateway"])
            checked = compat.validate(self.compat)
        self.assertEqual(value["results"][0]["status"], "needs_adapter")
        self.assertEqual(checked["results"][0]["status"], "needs_adapter")
        self.assertFalse(checked["runtime_applied"])
        execute.assert_not_called()
        self.assertFalse(any(item.is_dir() and item.name == "checkout" for item in self.root.rglob("*")))

    def test_reviewed_source_receipt_never_claims_runtime_validation(self):
        commit = compat.contracts()["cc_gateway"]["reviewed_commits"][0]
        self.sync(commit)
        result = compat.check(self.compat, self.state, components=["cc_gateway"])
        self.assertEqual(result["results"][0]["status"], "supported_source")
        value = compat.validate(self.compat)["results"][0]
        self.assertEqual(value["status"], "source_verified")
        self.assertFalse(value["runtime_validation_passed"])
        self.assertFalse(value["publisher_signature_verified"])
        self.assertFalse(value["validation"]["archive_extracted"])

    def test_desk_legacy_migration_meets_exact_reviewed_digest_without_weakening_gate(self):
        table = compat.contracts()
        commit = table["cc_desk"]["reviewed_commits"][0]
        canonical = tar_bytes(update_sources.CATALOG["cc_desk"]["repository"], commit, canonical=True)
        table["cc_desk"]["reviewed_archive_sha256"] = hashlib.sha256(canonical).hexdigest()
        old = self.legacy_desk(commit)
        old_digest = hashlib.sha256(old.read_bytes()).hexdigest()
        with mock.patch.object(compat, "contracts", return_value=table), mock.patch.object(compat.subprocess, "Popen") as execute:
            before = compat.check(self.compat, self.state, components=["cc_desk"])
            self.assertEqual(before["results"][0]["reason"], "reviewed_archive_digest_mismatch")
            self.sync(commit, components=["cc_desk"])
            stale = compat.status(self.compat)["results"][0]
            self.assertEqual(stale["status"], "blocked")
            self.assertIsNone(stale["validation"])
            checked = compat.check(self.compat, self.state, components=["cc_desk"])
            self.assertEqual(checked["results"][0]["status"], "supported_source")
            verified = compat.validate(self.compat)["results"][0]
            self.assertEqual(verified["status"], "source_verified")
            self.assertEqual(verified["candidate"]["archive_sha256"], table["cc_desk"]["reviewed_archive_sha256"])
            self.assertFalse(verified["runtime_validation_passed"])
            self.assertFalse(verified["publisher_signature_verified"])
            table["cc_desk"]["reviewed_archive_sha256"] = "0" * 64
            rejected = compat.check(self.compat, self.state, components=["cc_desk"])["results"][0]
            self.assertEqual(rejected["reason"], "reviewed_archive_digest_mismatch")
        self.assertEqual(hashlib.sha256(old.read_bytes()).hexdigest(), old_digest)
        execute.assert_not_called()

    def test_new_head_invalidates_old_validation_instead_of_substituting_candidate(self):
        commit = compat.contracts()["cc_gateway"]["reviewed_commits"][0]
        self.sync(commit)
        compat.check(self.compat, self.state, components=["cc_gateway"])
        compat.validate(self.compat)
        self.sync("2" * 40)
        result = compat.status(self.compat)["results"][0]
        self.assertEqual(result["candidate"]["commit"], commit)
        self.assertEqual(result["status"], "blocked")
        self.assertIsNone(result["validation"])

    def test_archive_corruption_and_contract_drift_revoke_receipt(self):
        self.sync()
        compat.check(self.compat, self.state, components=["cc_gateway"])
        with mock.patch.object(compat, "contract_identity", return_value="0" * 64):
            self.assertEqual(compat.status(self.compat)["results"][0]["reason"], "adapter_contract_changed_recheck")
        archive = update_sources.snapshot(self.state, "cc_gateway")["source_archive"]
        Path(archive).write_bytes(b"corrupt")
        self.assertEqual(compat.status(self.compat)["results"][0]["status"], "blocked")

    def test_report_cannot_claim_static_source_is_runtime_success(self):
        self.sync()
        compat.check(self.compat, self.state, components=["cc_gateway"])
        target = self.compat / "last-check.json"
        value = json_object(read_private(target))
        value["results"][0]["runtime_validation_passed"] = True
        write_json(target, value)
        with self.assertRaises(compat.CompatibilityError):
            compat.status(self.compat)

    def test_local_report_cannot_promote_unknown_source_to_supported(self):
        self.sync()
        compat.check(self.compat, self.state, components=["cc_gateway"])
        target = self.compat / "last-check.json"
        value = json_object(read_private(target))
        value["results"][0]["status"] = "supported_source"
        value["results"][0]["contract"]["reviewed_commits"] = ["1" * 40]
        write_json(target, value)
        self.assertEqual(compat.status(self.compat)["results"][0]["status"], "needs_adapter")

    def test_source_and_report_state_overlap_is_rejected(self):
        with self.assertRaisesRegex(compat.CompatibilityError, "overlap"):
            compat.check(self.compat, self.compat / "sources")

    def test_snapshot_rejects_an_old_generation_when_new_current_exists(self):
        self.sync()
        self.sync("2" * 40)
        with self.assertRaisesRegex(update_sources.SourceUpdateError, "no_longer_current"):
            update_sources.snapshot(self.state, "cc_gateway", commit="1" * 40)

    def test_snapshot_does_not_create_missing_state(self):
        with self.assertRaises(SetupError):
            update_sources.snapshot(self.state, "cc_gateway")
        self.assertFalse(self.state.exists())

    def test_auto_calls_real_existing_update_coordinator_with_owned_policy(self):
        with mock.patch.object(compat, "check", return_value={}) as check, \
                mock.patch.object(compat, "validate", return_value={"status": "checked"}), \
                mock.patch.object(updates, "load_policy") as policy, \
                mock.patch.object(updates, "run_updates", return_value={"components": []}) as runtime:
            result = compat.run_auto(self.compat, self.state, target=self.root / "updates")
        self.assertFalse(result["source_only"])
        self.assertTrue(check.call_args.kwargs["synchronize"])
        policy.assert_called_once()
        runtime.assert_called_once_with(self.root / "updates", action="run")


class RuntimeCompatibilityTests(UpdateFixture):
    def call(self, apply=True):
        return compat.coordinate_runtime(self.state, updates.load_policy(self.state), apply=apply)

    def test_unknown_native_minor_has_no_download_or_execution_fallback(self):
        self.configure()
        with mock.patch.object(update_runtime, "update_native", return_value={"status": "available", "candidate": "2.2.0"}) as adapter, \
                mock.patch.object(compat, "isolation_status") as sandbox:
            row = self.call()[0]
        self.assertEqual(row["status"], "needs_adapter")
        self.assertFalse(row["runtime_applied"])
        self.assertFalse(adapter.call_args.kwargs["apply"])
        self.assertEqual(adapter.call_count, 1)
        sandbox.assert_not_called()

    def test_missing_namespace_blocks_native_apply_before_download(self):
        self.configure()
        with mock.patch.object(update_runtime, "update_native", return_value={"status": "available", "candidate": "2.1.321"}) as adapter, \
                mock.patch.object(compat, "isolation_status", return_value={"status": "blocked", "reason": "sandbox_unavailable"}):
            row = self.call()[0]
        self.assertEqual(row["status"], "blocked")
        self.assertFalse(row["mutation_started"])
        self.assertFalse(row["pending_transaction"])
        self.assertEqual(adapter.call_count, 1)

    def test_native_candidate_is_pinned_and_real_adapter_receives_mandatory_probe(self):
        self.configure()
        with mock.patch.object(update_runtime, "update_native", side_effect=[
                {"status": "available", "candidate": "2.1.321"}, {"status": "updated", "version": "2.1.321"}]) as adapter, \
                mock.patch.object(compat, "isolation_status", return_value={"status": "validated"}):
            row = self.call()[0]
        self.assertTrue(row["runtime_applied"])
        self.assertTrue(row["runtime_validation_passed"])
        self.assertEqual(adapter.call_args.kwargs["expected_version"], "2.1.321")
        self.assertIs(adapter.call_args.kwargs["isolated_probe"], compat.probe_native)
        saved = json_object(read_private(self.state / "compatibility-runtime/last-run.json"))
        self.assertEqual(saved["results"][0], row)
        self.assertFalse(saved["all_runtimes_latest"])

    def test_failed_health_rollback_remains_incomplete_in_real_update_orchestration(self):
        self.configure()
        with self.source(), mock.patch.object(update_runtime, "update_native", side_effect=[
                {"status": "available", "candidate": "2.1.321"}, {"status": "rolled_back", "automatic_retry_held": True}]), \
                mock.patch.object(compat, "isolation_status", return_value={"status": "validated"}), \
                mock.patch.object(toolkit_release, "maintain", return_value={"status": "not_configured"}):
            result = updates.run_updates(self.state)
        row = next(row for row in result["components"] if row["component"] == "native_claude")
        self.assertEqual(row["status"], "rolled_back")
        self.assertFalse(row["runtime_applied"])
        self.assertFalse(row["runtime_validation_passed"])
        self.assertEqual(result["status"], "partial")

    def test_route_release_is_fixed_across_discovery_and_activation(self):
        self.configure(network=True)
        sha = "a" * 40
        with self.runtime(), mock.patch.object(update_runtime, "update_routes", side_effect=[
                {"status": "available", "candidate": sha}, {"status": "updated", "release_sha": sha}]) as adapter:
            row = self.call()[1]
        self.assertTrue(row["runtime_applied"])
        self.assertEqual(adapter.call_args.kwargs["release_sha"], sha)
        self.assertTrue(adapter.call_args.kwargs["apply"])
        self.assertFalse(row["client_applied"])
        self.assertFalse(row["upstream_code_executed"])

    def test_policy_change_is_rejected_before_any_adapter(self):
        self.configure()
        policy = updates.load_policy(self.state)
        with self.runtime() as adapter, self.assertRaisesRegex(compat.CompatibilityError, "policy_changed"):
            compat.coordinate_runtime(self.state, {**policy, "identity": "other"}, apply=True)
        adapter.assert_not_called()

    def test_unknown_images_remain_unchanged_without_a_fictitious_source_attestation(self):
        policy = {"target": {"gateway_root": str(self.root / "gateway")}}
        with mock.patch.object(update_runtime, "update_images", return_value={"status": "available", "candidate": {"magpie": "x@sha256:" + "a" * 64}}) as adapter:
            result = compat._images_runtime(self.state, policy, True)
        self.assertEqual(result["status"], "needs_adapter")
        self.assertFalse(result["source_commit_is_binary_attestation"])
        self.assertFalse(result["runtime_applied"])
        self.assertEqual(adapter.call_count, 1)

    def test_exact_no_mutation_refusal_may_update_signed_toolkit(self):
        safe = {"status": "needs_adapter", "runtime_applied": False, "mutation_started": False,
                "pending_transaction": False, "recovery_required": False}
        self.assertTrue(updates._toolkit_phase_safe([{"status": "synced"}, safe]))
        for changed in ({"status": "failed"}, {"status": "rolled_back"}, {"status": "deferred"},
                        {"mutation_started": True}, {"pending_transaction": True}, {"recovery_required": True},
                        {"runtime_applied": True}):
            with self.subTest(changed=changed):
                self.assertFalse(updates._toolkit_phase_safe([{"status": "synced"}, {**safe, **changed}]))
        self.assertFalse(updates._toolkit_phase_safe([{"status": "failed"}, safe]))
        self.assertFalse(updates._toolkit_phase_safe([{"status": "needs_adapter", "runtime_applied": False}]))

    def test_signed_toolkit_adapter_update_not_deadlocked_by_safe_runtime_refusal(self):
        self.configure()
        with self.source(), mock.patch.object(update_runtime, "update_native", return_value={"status": "available", "candidate": "2.2.0"}), \
                mock.patch.object(toolkit_release, "maintain", return_value={"status": "updated"}) as signed:
            result = updates.run_updates(self.state)
        signed.assert_called_once_with(self.state, apply=True)
        self.assertEqual(result["components"][1]["status"], "needs_adapter")
        self.assertFalse(result["components"][1]["runtime_applied"])

    def test_pending_recovery_block_does_not_allow_toolkit_switch(self):
        self.configure()
        with self.source(), mock.patch.object(update_runtime, "update_native", return_value={"status": "deferred", "reason": "interrupted_update_needs_recovery"}), \
                mock.patch.object(compat, "isolation_status", return_value={"status": "blocked", "reason": "sandbox_unavailable"}), \
                mock.patch.object(toolkit_release, "maintain", return_value={"status": "available"}) as signed:
            result = updates.run_updates(self.state)
        signed.assert_called_once_with(self.state, apply=False)
        self.assertEqual(result["components"][-1]["status"], "deferred")


# The isolated probe is a Linux design: bubblewrap user/pid/net/mount
# namespaces plus seccomp, verified against /proc/self/ns. Hosts without
# /proc namespace links (macOS, Windows) cannot run it at all; there the probe
# must fail closed, which test_host_without_namespace_links_fails_closed proves.
LINUX_NAMESPACES = os.path.isdir("/proc/self/ns")
LINUX_ONLY = "Linux-only bwrap/seccomp namespace probe: this host has no /proc/self/ns, so the probe is unavailable by design"


class IsolatedProbeTests(unittest.TestCase):
    def test_host_without_namespace_links_fails_closed_without_spawning(self):
        real_readlink = os.readlink
        def readlink(name, *args, **kwargs):
            if str(name).startswith("/proc/self/ns/"):
                raise FileNotFoundError(name)
            return real_readlink(name, *args, **kwargs)
        with mock.patch.object(tenant_boundary, "_tools", return_value=(Path("/usr/bin/bwrap"), Path("/usr/bin/python3"))), \
                mock.patch.object(compat.os, "readlink", side_effect=readlink if LINUX_NAMESPACES else real_readlink), \
                mock.patch.object(tenant_boundary, "_filter_fd") as seccomp, \
                mock.patch.object(compat.subprocess, "Popen") as spawn:
            value = compat.isolation_status()
        self.assertEqual(value, {"status": "blocked", "reason": "sandbox_unavailable", "isolation_verified": False,
                                 "candidate_executed": False, "host_fallback_used": False})
        seccomp.assert_not_called()
        spawn.assert_not_called()

    def test_missing_tool_never_executes_host_candidate(self):
        with mock.patch.object(tenant_boundary, "_tools", side_effect=tenant_boundary.BoundaryError("namespace_unavailable")), \
                mock.patch.object(compat.subprocess, "Popen") as spawn:
            value = compat.isolation_status()
        self.assertEqual(value["status"], "blocked")
        self.assertFalse(value["host_fallback_used"])
        spawn.assert_not_called()

    def test_sandbox_script_is_trusted_python_and_only_fixed_version_command(self):
        script = compat._sandbox_script("/candidate/claude", "2.1.321", ["/private/control"])
        compile(script, "isolated-probe", "exec")
        self.assertIn("[binary,'--version']", script)
        self.assertIn("stdin=subprocess.DEVNULL", script)
        self.assertNotIn("shell=True", script)

    @unittest.skipUnless(LINUX_NAMESPACES, LINUX_ONLY)
    def test_actual_namespace_proof_is_mandatory_not_process_exit_code(self):
        with mock.patch.object(tenant_boundary, "_tools", return_value=(Path("/usr/bin/bwrap"), Path("/usr/bin/python3"))), \
                mock.patch.object(tenant_boundary, "_filter_fd", return_value=contextlib.nullcontext(99)), \
                mock.patch.object(tenant_boundary, "_base_command", return_value=["/usr/bin/bwrap", "--clearenv"]), \
                mock.patch.object(compat.subprocess, "Popen") as spawn:
            def process(argv, **kwargs):
                kwargs["stdout"].write(json.dumps({"proof": {}, "code": 0}).encode())
                return mock.Mock(returncode=0)
            spawn.side_effect = process
            result = compat.isolation_status()
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["reason"], "sandbox_proof_invalid")
        argv = spawn.call_args.args[0]
        split = argv.index("--")
        self.assertEqual(argv[split - 2:split], ["--remount-ro", "/"])
        self.assertEqual(spawn.call_args.kwargs["env"], {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
        self.assertTrue(spawn.call_args.kwargs["close_fds"])

    @unittest.skipUnless(LINUX_NAMESPACES, LINUX_ONLY)
    def test_interruption_terminates_the_probe_group_even_when_parent_stays_alive(self):
        process = mock.Mock(pid=123456, returncode=None)
        process.wait.side_effect = [KeyboardInterrupt(), 0]
        process.poll.return_value = None
        with mock.patch.object(tenant_boundary, "_tools", return_value=(Path("/usr/bin/bwrap"), Path("/usr/bin/python3"))), \
                mock.patch.object(tenant_boundary, "_filter_fd", return_value=contextlib.nullcontext(99)), \
                mock.patch.object(tenant_boundary, "_base_command", return_value=["/usr/bin/bwrap"]), \
                mock.patch.object(compat.subprocess, "Popen", return_value=process), \
                mock.patch.object(compat.os, "killpg") as kill, self.assertRaises(KeyboardInterrupt):
            compat._isolated()
        kill.assert_called_once_with(123456, compat.signal.SIGKILL)
        self.assertEqual(process.wait.call_count, 2)


class SignedProbeHookTests(NativeFixture):
    def test_every_managed_candidate_probe_uses_explicit_isolation_hook(self):
        def isolated(binary, directory, expected=None):
            self.assertEqual(Path(binary).read_bytes(), self.artifact)
            return {"binary": str(binary), "resolved_binary": str(binary), "version": expected}
        with mock.patch.object(claude_setup, "_probe", side_effect=AssertionError("host probe forbidden")) as host:
            hook = mock.Mock(side_effect=isolated)
            first = self.ensure(version=CLI_VERSION, isolated_probe=hook)
            second = self.ensure(version=CLI_VERSION, isolated_probe=hook)
        self.assertEqual(first["binary"], second["binary"])
        self.assertTrue(first["manifest_signature_verified"])
        self.assertEqual(hook.call_count, 2)
        host.assert_not_called()

    def test_isolation_failure_retains_pin_but_never_publishes_candidate(self):
        with mock.patch.object(claude_setup, "_probe") as host, self.assertRaisesRegex(claude_setup.ClaudeSetupError, "sandbox_unavailable"):
            self.ensure(version=CLI_VERSION, isolated_probe=mock.Mock(side_effect=claude_setup.ClaudeSetupError("sandbox_unavailable")))
        host.assert_not_called()
        self.assertTrue((self.state / "selection.json").exists())
        self.assertFalse(list(self.state.glob("versions/*/claude")))


class InstallationBoundCliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.state = private_dir(self.root / "audit")
        write_json(self.state / "installation.json", {"schema": 1, "kind": "red-magic-audit-installation-v1",
            "state_dir": str(self.state), "status": "prepared"})
        parser = argparse.ArgumentParser()
        compatibility_cli.add_parser(parser.add_subparsers(dest="command", required=True))
        self.parser = parser
        # The startup cache is deliberately bound to the OS account home, never
        # to HOME/XDG. Keep the real default_state() code, but give it a private
        # synthetic account home so these CLI tests never stat or create
        # anything under the real user's ~/.config.
        self.account = private_dir(self.root / "account")
        self.use_account(self.account)

    def use_account(self, home=None, *, missing=False):
        def getpwuid(uid):
            if missing:
                raise KeyError(uid)
            return argparse.Namespace(pw_dir=str(home))
        patcher = mock.patch.object(startup_updates, "pwd", argparse.Namespace(getpwuid=getpwuid))
        patcher.start()
        self.addCleanup(patcher.stop)

    def arguments(self, *extra):
        return self.parser.parse_args(["compatibility", "--state-dir", str(self.state), "--scope", "audit", *extra])

    def test_cli_uses_os_account_home_not_environment_home(self):
        with mock.patch.dict(os.environ, {"HOME": str(self.root / "unrelated"), "XDG_CONFIG_HOME": str(self.root / "unrelated")}):
            state, source, target = compatibility_cli._context(self.arguments("--action", "status"))
        self.assertEqual(source, self.account / ".config/red-magic/startup-updates/sources")
        self.assertFalse((self.root / "unrelated").exists())

    def test_unusable_os_account_home_fails_closed_with_exit_10(self):
        cases = [("account_unknown", {"missing": True})]
        if os.geteuid() != 0:
            # A home whose parent cannot be searched gives a real EACCES from
            # lstat, like a sandbox that denies the account's ~/.config.
            locked = private_dir(self.root / "locked")
            locked.chmod(0)
            self.addCleanup(locked.chmod, 0o700)
            cases.append(("account_home_unreadable", {"home": locked / "home"}))
        for name, options in cases:
            with self.subTest(name):
                self.use_account(**options)
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = compatibility_cli.run(self.arguments("--action", "status"))
                self.assertEqual(code, 10)
                result = json.loads(output.getvalue())
                self.assertEqual(result["status"], "blocked")
                self.assertFalse(result["runtime_applied"])
                self.assertFalse((self.state / "compatibility").exists())
                with self.assertRaises(SetupError):
                    startup_updates.default_state()
        self.assertFalse((self.account / ".config").exists())

    def test_managed_audit_status_is_source_only_and_read_only(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = compatibility_cli.run(self.arguments("--action", "status"))
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(output.getvalue())["source_only"])
        self.assertFalse((self.state / "compatibility").exists())

    def test_status_successfully_reads_blocked_evidence_without_claiming_validation_success(self):
        with contextlib.redirect_stdout(io.StringIO()), mock.patch.object(compat, "status", return_value={
                "status": "blocked", "runtime_applied": False}):
            self.assertEqual(compatibility_cli.run(self.arguments("--action", "status")), 0)
        with contextlib.redirect_stdout(io.StringIO()), mock.patch.object(compat, "validate", return_value={
                "status": "needs_adapter", "runtime_applied": False}):
            self.assertEqual(compatibility_cli.run(self.arguments("--action", "validate")), 10)

    def test_managed_role_cannot_adopt_unrelated_runtime_policy_or_source_cache(self):
        for extra in (("--updates-state-dir", str(self.root / "unrelated")),
                      ("--source-state-dir", str(self.root / "unrelated"))):
            with self.subTest(extra=extra), self.assertRaises(compat.CompatibilityError):
                compatibility_cli._context(self.arguments(*extra))

    def test_check_uses_default_seventeen_source_cache_with_installation_report(self):
        default = self.root / "startup"
        with mock.patch.object(startup_updates, "default_state", return_value=default):
            state, source, target = compatibility_cli._context(self.arguments("--action", "check"))
        self.assertEqual(state, self.state / "compatibility")
        self.assertEqual(source, default / "sources")
        self.assertEqual(target, {"role": "audit", "state_dir": str(self.state)})

    def test_private_transport_configuration_initializes_default_cache_owner_and_redacts_proxy(self):
        from provisioning.common import write_private
        default = self.root / "startup"
        private = self.root / "transport-input.json"
        write_private(private, json.dumps({"proxy_url": "http://relay.invalid:4123"}))
        output = io.StringIO()
        with mock.patch.object(startup_updates, "default_state", return_value=default), contextlib.redirect_stdout(output):
            code = compatibility_cli.run(self.arguments("--action", "transport-configure", "--transport-file", str(private)))
        self.assertEqual(code, 0)
        self.assertNotIn("relay.invalid", output.getvalue())
        self.assertEqual(json.loads(output.getvalue())["mode"], "http_connect_proxy")
        self.assertTrue((default / "owner.json").is_file())
        self.assertTrue((default / "sources/owner.json").is_file())
        # The next startup owner check must accept this directory rather than
        # treating the newly created cache as somebody else's existing state.
        startup_updates._owner(default)
        with mock.patch.object(startup_updates, "default_state", return_value=default), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(compatibility_cli.run(self.arguments("--action", "transport-direct")), 0)

    def test_transport_private_input_only_used_for_configuration_and_strict_shape(self):
        from provisioning.common import write_private
        private = self.root / "transport-input.json"
        for data, extra in (({"proxy_url": "http://relay.invalid:4123", "token": "SHOULD_NOT_ECHO"}, ()),
                            ({"proxy_url": "http://user:SHOULD_NOT_ECHO@relay.invalid:4123"}, ()),
                            ({"proxy_url": "http://relay.invalid:4123"}, ("--component", "cc_desk"))):
            write_private(private, json.dumps(data))
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                result = compatibility_cli.run(self.arguments("--action", "transport-configure", "--transport-file", str(private), *extra))
            self.assertEqual(result, 10)
            self.assertNotIn("SHOULD_NOT_ECHO", output.getvalue())
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(compatibility_cli.run(self.arguments("--action", "status", "--transport-file", str(private))), 10)

    def test_runtime_modes_require_explicit_choice_and_preserve_bound_identity(self):
        from provisioning import managed_runtime_updates
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(compatibility_cli.run(self.arguments("--action", "runtime-configure")), 10)
            self.assertEqual(compatibility_cli.run(self.arguments("--action", "runtime-configure", "--mode", "off")), 0)
        identity = managed_runtime_updates.policy(self.state, 'audit')['identity']
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(compatibility_cli.run(self.arguments("--action", "runtime-status")), 0)
        result = json.loads(output.getvalue())
        self.assertEqual(result['policy']['mode'], 'off')
        self.assertFalse(result['all_runtimes_latest'])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(compatibility_cli.run(self.arguments("--action", "runtime-configure", "--mode", "check")), 0)
        self.assertEqual(managed_runtime_updates.policy(self.state, 'audit')['identity'], identity)

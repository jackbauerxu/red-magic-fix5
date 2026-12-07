"""Update orchestration, durable failure reporting and installer integration.

All schedulers, remote sources and runtime mutations are replaced by explicit
test doubles. Private policies and journals are real temporary files.
"""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import oneclick
import updates
from provisioning import update_runtime, update_schedule, update_sources
from provisioning import toolkit_release
from provisioning import upstream_compatibility
from provisioning.common import ActionRequired, Journal, SetupError, json_object, lock, read_private, write_json


class UpdateFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.state = self.root / "installer/updates"
        self.profiles = self.root / "profiles"
        self.toolkit = self.root / "persistent kit"
        self.toolkit.mkdir(mode=0o700)
        (self.toolkit / "updates.py").write_text("# fixture only\n")
        self.target = {"profile_name": "alice", "profile_state": str(self.profiles)}
        self.enabled = {"status": "enabled", "scheduler_active": True, "enabled": True}
        self.install = mock.patch.object(update_schedule, "install", return_value=self.enabled).start()
        self.disable = mock.patch.object(update_schedule, "disable", return_value={"status": "disabled"}).start()
        self.addCleanup(mock.patch.stopall)

    def configure(self, **changes):
        values = dict(role="native-client", identity="alice", target=self.target,
                      toolkit_directory=self.toolkit, network=False)
        values.update(changes)
        return updates.configure(self.state, **values)

    def runtime(self, value=None):
        return mock.patch.object(update_runtime, "update_native", return_value=value or {"status": "unchanged"})

    def source(self, value=None):
        return mock.patch.object(update_sources, "sync_sources", return_value=value or {
            "status": "synced", "results": [{"component": "magpie", "status": "updated", "runtime_applied": False}]})


class PolicyTests(UpdateFixture):
    def test_new_policy_covers_all_integrated_sources_and_enables_real_schedule_contract(self):
        result = self.configure()
        policy = updates.load_policy(self.state)
        self.assertEqual(policy["components"], list(update_sources.ALL_COMPONENTS))
        self.assertEqual(policy["mode"], "auto")
        self.assertEqual((policy["hour"], policy["minute"]), (3, 30))
        self.assertEqual(result["status"], "enabled")
        self.assertFalse(result["source_sync_verified"])
        self.assertFalse(result["runtime_update_verified"])
        self.install.assert_called_once_with(self.state, self.toolkit, "native-client", hour=3, minute=30)

    def test_repeated_setup_preserves_explicit_mode_and_time(self):
        self.configure(mode="check", hour=5, minute=12)
        self.configure()
        policy = updates.load_policy(self.state)
        self.assertEqual((policy["mode"], policy["hour"], policy["minute"]), ("check", 5, 12))

    def test_reconfiguration_expands_old_default_seven_but_preserves_explicit_legacy_scopes(self):
        self.configure(mode="check", hour=5, minute=12)
        for previous, expected in ((update_sources.DEFAULT_COMPONENTS, update_sources.ALL_COMPONENTS),
                                   (update_sources.LEGACY_COMPONENTS, update_sources.LEGACY_COMPONENTS),
                                   (update_sources.PRE_CHANNEL_COMPONENTS, update_sources.PRE_CHANNEL_COMPONENTS),
                                   (update_sources.PRE_DESK_COMPONENTS, update_sources.PRE_DESK_COMPONENTS)):
            policy = updates.load_policy(self.state)
            write_json(self.state / "policy.json", {**policy, "components": list(previous)})
            self.configure()
            after = updates.load_policy(self.state)
            self.assertEqual(after["components"], list(expected))
            self.assertEqual((after["mode"], after["hour"], after["minute"]), ("check", 5, 12))

    def test_changed_profile_identity_or_directory_is_not_adopted(self):
        self.configure()
        before = (self.state / "policy.json").read_bytes()
        for values in ({"identity": "bob", "target": {"profile_name": "bob", "profile_state": str(self.profiles)}},
                       {"target": {"profile_name": "alice", "profile_state": str(self.root / "different")}}):
            with self.subTest(values=values), self.assertRaises(updates.UpdateError):
                self.configure(**values)
        self.assertEqual((self.state / "policy.json").read_bytes(), before)

    def test_private_policy_rejects_unknown_secret_fields_and_bad_time(self):
        self.configure()
        policy = updates.load_policy(self.state)
        for changed in ({"api_token": "DO_NOT_ACCEPT"}, {"hour": True}, {"minute": 60}, {"components": ["magpie"]}):
            write_json(self.state / "policy.json", {**policy, **changed})
            with self.subTest(changed=changed), self.assertRaises(updates.UpdateError):
                updates.load_policy(self.state)

    def test_data_and_update_state_must_not_overlap(self):
        for folder in (self.state, self.state / "profile", self.state.parent):
            with self.subTest(folder=folder), self.assertRaises(updates.UpdateError):
                self.configure(target={"profile_name": "alice", "profile_state": str(folder)})
        self.install.assert_not_called()

    def test_scheduler_missing_or_inactive_is_not_success(self):
        for result in ({"status": "action_required", "reason": "user_bus_missing"},
                       {"status": "enabled", "scheduler_active": False}):
            self.install.return_value = result
            self.assertEqual(self.configure()["status"], "action_required")

    def test_off_disables_owned_timer_and_never_installs_it(self):
        result = self.configure(mode="off")
        self.assertEqual(result["status"], "disabled")
        self.disable.assert_called_once_with(self.state)
        self.install.assert_not_called()

    def test_disable_failure_is_not_reported_as_disabled(self):
        self.configure()
        self.disable.return_value = {"status": "action_required", "scheduler_active": True}
        result = updates.reconfigure(self.state, mode="off")
        self.assertEqual(result["status"], "action_required")
        self.assertEqual(updates.load_policy(self.state)["mode"], "off")
        # Even if a queued task fires, its saved off policy prevents updates.
        with self.source() as sync, self.runtime() as runtime:
            self.assertEqual(updates.run_updates(self.state)["status"], "disabled")
        sync.assert_not_called()
        runtime.assert_not_called()


class ExecutionTests(UpdateFixture):
    def test_signed_toolkit_phase_runs_outside_policy_lock_and_under_coordinator(self):
        self.configure()
        def maintain(state, *, apply):
            self.assertTrue(apply)
            with lock(self.state):
                pass
            with self.assertRaises(SetupError):
                updates.run_updates(self.state)
            return {'status': 'updated', 'version': '4.5.1'}
        with self.source(), self.runtime(), mock.patch.object(toolkit_release, 'maintain', side_effect=maintain):
            result = updates.run_updates(self.state)
        self.assertEqual(result['components'][-1]['component'], 'toolkit_release')
        self.assertEqual(result['components'][-1]['status'], 'updated')
        self.assertEqual(len(list((self.state / 'history').glob('*.json'))), 1)

    def test_failed_runtime_allows_only_toolkit_check(self):
        self.configure()
        with self.source(), self.runtime({'status': 'rolled_back'}), \
             mock.patch.object(toolkit_release, 'maintain', return_value={'status': 'available'}) as signed:
            result = updates.run_updates(self.state)
        signed.assert_called_once_with(self.state, apply=False)
        self.assertEqual(result['components'][-1]['status'], 'deferred')
        self.assertEqual(result['status'], 'partial')

    def test_check_policy_never_applies_a_signed_toolkit(self):
        self.configure(mode='check')
        with mock.patch.object(update_sources, 'discover', return_value={'commit': 'a' * 40}), self.runtime(), \
             mock.patch.object(toolkit_release, 'maintain', return_value={'status': 'available'}) as signed:
            updates.run_updates(self.state)
        signed.assert_called_once_with(self.state, apply=False)

    def test_source_only_sync_never_checks_or_switches_toolkit(self):
        self.configure()
        with self.source(), mock.patch.object(toolkit_release, 'maintain') as signed:
            updates.run_updates(self.state, action='sync')
        signed.assert_not_called()

    def test_unconfigured_optional_release_does_not_hide_failed_components(self):
        self.assertEqual(updates._overall([{'status': 'failed'}, {'status': 'not_configured'}]), 'failed')

    def test_sync_downloads_sources_without_applying_runtime(self):
        self.configure()
        with self.source() as sync, self.runtime() as runtime:
            result = updates.run_updates(self.state, action="sync")
        sync.assert_called_once_with(self.state / "sources", list(update_sources.ALL_COMPONENTS))
        runtime.assert_not_called()
        self.assertTrue(result["source_only"])
        self.assertFalse(result["upstream_code_merged"])
        self.assertFalse(result["components"][0]["results"][0]["runtime_applied"])

    def test_check_mode_does_not_download_or_activate_candidates(self):
        self.configure(mode="check")
        with mock.patch.object(update_sources, "discover", return_value={"commit": "a" * 40}) as discover, \
             self.source() as sync, self.runtime({"status": "available"}) as runtime:
            result = updates.run_updates(self.state)
        self.assertEqual(discover.call_count, len(update_sources.ALL_COMPONENTS))
        sync.assert_not_called()
        self.assertFalse(runtime.call_args.kwargs["apply"])
        self.assertTrue(result["check_only"])

    def test_auto_applies_runtime_to_exact_configured_profile(self):
        self.configure()
        with self.source(), mock.patch.object(update_runtime, "update_native", side_effect=[
                {"status": "available", "candidate": "2.1.100"}, {"status": "updated", "version": "2.1.100"}]) as runtime, \
                mock.patch.object(upstream_compatibility, "isolation_status", return_value={"status": "validated"}):
            result = updates.run_updates(self.state)
        self.assertEqual(runtime.call_count, 2)
        self.assertFalse(runtime.call_args_list[0].kwargs["apply"])
        runtime.assert_called_with(self.state / "runtime", str(self.profiles), "alice",
            toolkit_directory=str(self.toolkit), apply=True, expected_version="2.1.100",
            isolated_probe=upstream_compatibility.probe_native)
        self.assertEqual(result["status"], "completed")
        self.assertFalse(result["inference_tested"])
        self.assertEqual(json_object(read_private(self.state / "last-run.json")), result)

    def test_partial_repository_failure_cannot_mean_all_up_to_date(self):
        self.configure()
        with self.source({"status": "partial", "results": [{"status": "error", "component": "claude_cage"}]}), self.runtime():
            result = updates.run_updates(self.state)
        self.assertEqual(result["status"], "partial")

    def test_runtime_rollback_is_reported_as_incomplete_update(self):
        self.configure()
        with self.source(), self.runtime({"status": "rolled_back", "data_restored": False}):
            result = updates.run_updates(self.state)
        self.assertEqual(result["status"], "partial")

    def test_busy_runtime_is_deferred_without_hiding_source_success(self):
        self.configure()
        with self.source(), self.runtime({"status": "deferred", "reason": "active_connections"}):
            result = updates.run_updates(self.state)
        self.assertEqual(result["status"], "deferred")
        self.assertEqual(result["components"][0]["status"], "synced")

    def test_exception_details_are_never_saved_or_returned(self):
        self.configure()
        with self.source(), mock.patch.object(update_runtime, "update_native", side_effect=RuntimeError("SECRET_SENTINEL")):
            result = updates.run_updates(self.state)
        self.assertEqual(result["status"], "partial")
        all_logs = "".join(p.read_text() for p in self.state.rglob("*.json"))
        self.assertNotIn("SECRET_SENTINEL", all_logs + json.dumps(result))

    def test_interrupted_run_does_not_leave_old_success_as_current(self):
        self.configure()
        with self.source(), self.runtime():
            updates.run_updates(self.state)
        with mock.patch.object(update_sources, "sync_sources", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            updates.run_updates(self.state)
        last = json_object(read_private(self.state / "last-run.json"))
        self.assertEqual(last["status"], "running")
        self.assertIsNone(last["finished_utc"])

    def test_simultaneous_run_is_refused_before_network_or_runtime(self):
        self.configure()
        with lock(self.state), self.source() as sync, self.runtime() as runtime, self.assertRaises(SetupError):
            updates.run_updates(self.state)
        sync.assert_not_called()
        runtime.assert_not_called()

    def test_explicit_apply_works_with_schedule_off(self):
        self.configure(mode="off")
        with self.source(), mock.patch.object(update_runtime, "update_native", side_effect=[
                {"status": "available", "candidate": "2.1.100"}, {"status": "updated", "version": "2.1.100"}]) as runtime, \
                mock.patch.object(upstream_compatibility, "isolation_status", return_value={"status": "validated"}):
            result = updates.run_updates(self.state, action="apply")
        self.assertTrue(runtime.call_args.kwargs["apply"])
        self.assertEqual(result["mode"], "off")
        self.assertEqual(result["action"], "apply")

    def test_history_retains_bounded_private_reports(self):
        self.configure()
        with self.source(), self.runtime(), mock.patch.object(updates, "HISTORY_LIMIT", 3):
            for _ in range(5):
                updates.run_updates(self.state)
        self.assertEqual(len(list((self.state / "history").glob("*.json"))), 3)
        self.assertEqual((self.state / "last-run.json").stat().st_mode & 0o077, 0)

    def test_status_does_not_infer_success_from_enabled_timer(self):
        self.configure()
        with mock.patch.object(update_schedule, "status", return_value=self.enabled), \
             self.source() as sync, self.runtime() as runtime:
            result = updates.status(self.state)
        self.assertIsNone(result["last_run"])
        self.assertEqual(result["sources"]["status"], "not_synced")
        sync.assert_not_called()
        runtime.assert_not_called()


class InstallerTests(UpdateFixture):
    def journal(self, completed=True):
        plan = {"schema": 1, "user": "alice", "profile_state": str(self.profiles),
                "network": False, "proxy_group": "PROXY"}
        journal = Journal(self.state.parent, "native-client", "alice", plan)
        journal.data["toolkit_directory"] = str(self.toolkit)
        if completed:
            journal.complete({"client_mode": "native", "start_command": "ccg"})
        else:
            journal.save()
        return journal

    def test_old_install_enables_updates_without_signup_or_cli_reinstallation(self):
        journal = self.journal()
        with mock.patch.object(oneclick, "persist_source", return_value=str(self.toolkit)), \
             mock.patch.object(oneclick, "apply_native_client") as install, \
             mock.patch.object(oneclick, "collect_credentials") as credentials:
            result = updates.initialize_from_installer(self.state, journal.directory)
        self.assertEqual(result["status"], "enabled")
        install.assert_not_called()
        credentials.assert_not_called()
        saved = json_object(read_private(journal.file))
        self.assertEqual(saved["plan"], journal.plan)
        self.assertEqual(saved["summary"]["updates"]["state_dir"], str(self.state))

    def test_unfinished_install_cannot_silently_enable_runtime_updates(self):
        journal = self.journal(completed=False)
        with self.assertRaises(updates.UpdateError):
            updates.initialize_from_installer(self.state, journal.directory)
        self.install.assert_not_called()

    def test_adopting_new_maintenance_preserves_current_mode_time_and_network_settings(self):
        journal = self.journal()
        self.configure(mode="off", hour=5, minute=17, network=True, proxy_group="MY-PROXY")
        with mock.patch.object(oneclick, "persist_source", return_value=str(self.toolkit)):
            result = updates.initialize_from_installer(self.state, journal.directory,
                expected_installation={"role": "native-client", "identity": "alice", "target": self.target})
        policy = updates.load_policy(self.state)
        self.assertEqual(result["status"], "disabled")
        self.assertEqual((policy["mode"], policy["hour"], policy["minute"], policy["network"], policy["proxy_group"]),
                         ("off", 5, 17, True, "MY-PROXY"))

    def test_adopting_maintenance_rejects_changed_identity_or_newer_installed_program(self):
        journal = self.journal()
        self.configure()
        with mock.patch.object(oneclick, "persist_source") as persist:
            with self.assertRaises(updates.UpdateError):
                updates.initialize_from_installer(self.state, journal.directory,
                    expected_installation={"role": "native-client", "identity": "bob", "target": self.target})
            policy = updates.load_policy(self.state)
            policy["kit_version"] = "99.0.0"
            write_json(self.state / "policy.json", policy)
            with self.assertRaises(updates.UpdateError):
                updates.initialize_from_installer(self.state, journal.directory)
        persist.assert_not_called()

    def test_policy_changed_during_maintenance_adoption_is_not_overwritten(self):
        journal = self.journal()
        self.configure(mode="check")
        before = read_private(journal.file)
        def persist(role):
            policy = updates.load_policy(self.state)
            policy["mode"] = "off"
            write_json(self.state / "policy.json", policy)
            return str(self.toolkit)
        with mock.patch.object(oneclick, "persist_source", side_effect=persist), self.assertRaises(updates.UpdateError):
            updates.initialize_from_installer(self.state, journal.directory)
        self.assertEqual(updates.load_policy(self.state)["mode"], "off")
        self.assertEqual(read_private(journal.file), before)

    def test_oneclick_missing_scheduler_is_recorded_as_action_required(self):
        journal = self.journal()
        args = oneclick.parser().parse_args(["native-client"])
        self.install.return_value = {"status": "action_required", "reason": "user_bus_missing"}
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(ActionRequired):
            oneclick.finalize_updates(journal, args, {"client_mode": "native"})
        self.assertEqual(journal.data["status"], "action_required")
        self.assertEqual(journal.data["summary"]["updates"]["status"], "action_required")

    def test_oneclick_explicit_off_is_success_without_enabling_timer(self):
        journal = self.journal()
        args = oneclick.parser().parse_args(["native-client", "--updates", "off"])
        with contextlib.redirect_stdout(io.StringIO()):
            result = oneclick.finalize_updates(journal, args, {"client_mode": "native"})
        self.assertEqual(result["updates"]["status"], "disabled")
        self.assertEqual(journal.data["status"], "complete")
        self.install.assert_not_called()

    def test_installer_reuses_new_verified_route_generation(self):
        journal = self.journal()
        active = {"release_sha": "b" * 40, "output": "/verified/current", "client_applied": False, "cage_applied": False}
        with mock.patch.object(update_runtime, "current_routes", return_value=active), \
             mock.patch.object(oneclick.route_prepare, "prepare") as initial:
            self.assertEqual(oneclick.active_or_initial_routes(journal), active)
        initial.assert_not_called()

    def test_updated_route_receipt_cannot_bypass_staleness_policy(self):
        journal = self.journal()
        active = {"release_sha": "b" * 40, "output": "/verified/current", "stale": True,
                  "client_applied": False, "cage_applied": False}
        with mock.patch.object(update_runtime, "current_routes", return_value=active), \
             mock.patch.object(oneclick.route_prepare, "prepare") as initial:
            with self.assertRaises(SetupError):
                oneclick.active_or_initial_routes(journal)
            self.assertEqual(oneclick.active_or_initial_routes(journal, allow_stale=True), active)
        initial.assert_not_called()


if __name__ == "__main__":
    unittest.main()

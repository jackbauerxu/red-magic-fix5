"""Read-only console discovery, truthful health, and credential boundaries."""
import contextlib
import datetime as dt
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import updates
from provisioning import easy_state, update_schedule
from provisioning.common import Journal, SetupError, lock as installation_lock, write_json


class StateFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.home = self.root / "home"
        self.home.mkdir(mode=0o700)
        self.root_mode = mock.patch.object(easy_state, "_is_root", return_value=False).start()
        self.system = mock.patch.object(easy_state.platform, "system", return_value="Linux").start()
        self.addCleanup(mock.patch.stopall)

    def journal(self, name="alice", *, role="native-client", state=None, complete=True):
        if role == "server":
            self.root_mode.return_value = True
            target = self.root / "gateway"
            state = state or Path(str(target) + ".installer")
            plan = {"schema": 1, "user": name, "root": str(target), "mode": "tunnel", "domain": "api.example.com"}
            identity = str(target)
        else:
            directory = "claude-gateway-native-installer" if role == "native-client" else "claude-gateway-installer"
            state = state or self.home / ".config" / directory / name
            plan = {"schema": 1, "user": name, "url": "https://api.example.com",
                    "model": "provider/claude", "privacy": "minimal"}
            identity = name
            if role == "native-client":
                plan.update(profile_state=str(self.home / "profiles"), bin_dir=str(self.home / "bin"), claude_version=None)
            else:
                plan.update(binding_state=str(self.home / "bindings"), config=str(self.home / name / "config.json"), new_profile=True)
        plan.update(network=True, proxy_group="PROXY", route_release_sha=None)
        journal = Journal(state, role, identity, plan)
        journal.data["toolkit_directory"] = str(self.root / "toolkit")
        if complete:
            journal.complete({"secret_should_not_be_returned": "DO_NOT_DISCLOSE"})
        else:
            journal.save()
        return journal

    def record(self, **kwargs):
        return easy_state.read_installation(self.journal(**kwargs).directory)

    def policy(self, record, mode="auto"):
        directory = Path(record["updates_state_dir"])
        write_json(directory / "policy.json", {"fixture": True})
        return {"role": record["role"], "identity": record["identity"], "target": record["target"],
                "mode": mode, "hour": 3, "minute": 30}

    def native_status(self, **changes):
        return {"status": "ready", "name": "alice", "state_dir": str(self.home / "profiles"),
                "endpoint": "https://api.example.com", "model": "provider/claude-current", "privacy": "strict",
                "managed_cli": True, "is_default": True, "identity_rewriting": False,
                "network_isolation_enforced": False, "gateway_authenticated": True,
                "model_available": True, **changes}

    def install_native_profile(self):
        binary = self.home / "claude"
        binary.write_text("#!/bin/sh\nexit 0\n")
        binary.chmod(0o700)
        with mock.patch.object(easy_state.cc_gateway, "_require_user"), \
             mock.patch.object(easy_state.cc_gateway, "_probe", return_value=1):
            easy_state.cc_gateway.install(self.home / "profiles", "alice", "https://current.example.com",
                "PRIVATE_KEY_DO_NOT_DISCLOSE", "provider/claude-current", binary,
                bin_dir=self.home / "bin", privacy="strict", make_default=True)

    def assert_check_contract(self, value):
        self.assertIn(value["scope"], {"installation", "gateway", "workbench", "local_configuration"})
        self.assertIsNotNone(dt.datetime.fromisoformat(value["checked_at"]).tzinfo)
        self.assertRegex(value["reason"], r"\A[a-z0-9_]+\Z")
        self.assertTrue(value["message"])
        self.assertTrue(value["next_step"])
        self.assertIs(value["inference_tested"], False)


class DiscoveryTests(StateFixture):
    def test_empty_machine_creates_no_state(self):
        before = list(self.home.rglob("*"))
        self.assertEqual(easy_state.discover(home=self.home), {"installations": [], "issues": []})
        self.assertEqual(list(self.home.rglob("*")), before)

    def test_only_known_roots_are_scanned_and_profiles_kept_separate(self):
        self.journal("alice")
        self.journal("bob", role="client")
        self.journal("hidden", state=self.home / "unrelated" / "hidden")
        result = easy_state.discover(home=self.home)
        self.assertEqual({r["name"] for r in result["installations"]}, {"alice", "bob"})
        self.assertFalse(result["issues"])

    def test_explicit_installation_is_supported_without_scanning_default_roots(self):
        journal = self.journal(state=self.home / "custom installer")
        result = easy_state.discover(home=self.home, explicit=journal.directory)
        self.assertEqual(len(result["installations"]), 1)
        self.assertEqual(result["installations"][0]["state_dir"], str(journal.directory))

    def test_public_record_never_inherits_keys_or_saved_command_text(self):
        journal = self.journal()
        journal.plan["key"] = "DO_NOT_DISCLOSE"
        journal.data["summary"]["start_command"] = "sh -c 'DO_NOT_DISCLOSE'"
        journal.data["stages"]["DO_NOT_DISCLOSE"] = "verified"
        journal.data["current_stage"] = "DO_NOT_DISCLOSE"
        journal.save()
        record = easy_state.read_installation(journal.directory)
        self.assertNotIn("DO_NOT_DISCLOSE", json.dumps(record))
        self.assertEqual(record["current_stage"], "其他安装步骤")

    def test_wide_permissions_link_and_hardlink_are_rejected(self):
        journal = self.journal()
        alias = self.home / "alias"
        alias.symlink_to(journal.directory, target_is_directory=True)
        with self.assertRaises(SetupError):
            easy_state.read_installation(alias)
        journal.file.chmod(0o644)
        with self.assertRaises(SetupError):
            easy_state.read_installation(journal.directory)
        journal.file.chmod(0o600)
        (self.home / "hardlink").hardlink_to(journal.file)
        with self.assertRaises(SetupError):
            easy_state.read_installation(journal.directory)

    def test_unsafe_identity_paths_and_terminal_controls_are_rejected(self):
        journal = self.journal()
        baseline = dict(journal.data)
        for field, value in (("identity", "bob"), ("toolkit_directory", "relative/path"),
                             ("current_stage", "\x1b[2J")):
            journal.data = {**baseline, field: value}
            journal.save()
            with self.subTest(field=field), self.assertRaises(SetupError):
                easy_state.read_installation(journal.directory)

    def test_bad_neighbor_does_not_hide_other_installations(self):
        good = self.journal("alice")
        bad = self.journal("bob")
        bad.file.write_text('{"schema":1,"schema":2}')
        result = easy_state.discover(home=self.home)
        self.assertEqual([r["state_dir"] for r in result["installations"]], [str(good.directory)])
        self.assertEqual(result["issues"][0]["code"], "installation_state_invalid")

    def test_role_permission_and_server_directory_identity_are_enforced(self):
        journal = self.journal(role="server")
        self.root_mode.return_value = False
        with self.assertRaises(easy_state.EasyStateError):
            easy_state.read_installation(journal.directory)
        self.root_mode.return_value = True
        new_path = self.root / "wrong-installer"
        journal.directory.rename(new_path)
        with self.assertRaises(easy_state.EasyStateError):
            easy_state.read_installation(new_path)


class InstallationGuidanceTests(StateFixture):
    def summary(self, journal):
        with mock.patch.object(easy_state, "_current_config", return_value=None), \
             mock.patch.object(easy_state, "_updates", return_value={}):
            return easy_state.summary(easy_state.read_installation(journal.directory))

    def test_failed_stage_suggests_specific_checks_without_claiming_a_diagnosis(self):
        journal = self.journal(complete=False)
        journal.data.update(status="action_required", current_stage="ccg 实际鉴权与模型检查",
                            error_type="PRIVATE_SENTINEL", error_message="PRIVATE_SENTINEL")
        journal.save()
        before = journal.file.read_bytes()
        result = self.summary(journal)
        advice = result["installation_guidance"]
        self.assertEqual(advice["basis"], "last_recorded_stage")
        self.assertIs(advice["cause_verified"], False)
        self.assertEqual(advice["stage"], "Red Magic 本机鉴权与模型检查")
        self.assertIn("模型授权", advice["next_step"])
        self.assertIn("不代表已确认", advice["message"])
        self.assertNotIn("PRIVATE_SENTINEL", json.dumps(result))
        self.assertEqual(journal.file.read_bytes(), before)

    def test_running_record_first_protects_a_potentially_active_installation(self):
        journal = self.journal(complete=False)
        journal.data.update(status="running", current_stage="官方 Claude Code 本机程序")
        journal.save()
        advice = self.summary(journal)["installation_guidance"]
        self.assertTrue(advice["next_step"].startswith("先确认另一终端"))
        self.assertIn("不要删除锁文件", advice["next_step"])
        self.assertIs(advice["cause_verified"], False)

    def test_completed_record_has_no_stale_failure_suggestion(self):
        journal = self.journal()
        journal.data["current_stage"] = "ccg 实际鉴权与模型检查"
        journal.data["error_message"] = "PRIVATE_SENTINEL"
        journal.save()
        result = self.summary(journal)
        self.assertIsNone(result["installation_guidance"])
        self.assertNotIn("PRIVATE_SENTINEL", json.dumps(result))

    def test_unknown_stage_and_untrusted_fields_never_enter_guidance(self):
        journal = self.journal(complete=False)
        journal.data.update(status="failed", current_stage="PRIVATE_SENTINEL",
                            next_step="PRIVATE_SENTINEL")
        journal.save()
        result = self.summary(journal)
        advice = result["installation_guidance"]
        self.assertIsNone(advice["stage"])
        self.assertIn("继续同一安装", advice["next_step"])
        self.assertNotIn("PRIVATE_SENTINEL", json.dumps(result))
        self.assertIsNone(easy_state.installation_guidance({"status": "PRIVATE_SENTINEL"}))
        self.assertIsNone(easy_state.installation_guidance({"status": ["failed"]}))
        self.assertIsNone(easy_state.installation_guidance(None))


class InstallerGuardTests(StateFixture):
    def test_expected_source_survives_refresh_without_entering_persisted_records(self):
        journal = self.journal()
        record = easy_state.read_installation(journal.directory)
        expected = record["toolkit_directory"]
        guarded = {**record, "_expected_toolkit_directory": expected}
        before = journal.file.read_bytes()
        first = easy_state._fresh(guarded)
        second = easy_state._fresh(first)
        for current in (first, second):
            self.assertEqual(current["toolkit_directory"], expected)
            self.assertEqual(current["_expected_toolkit_directory"], expected)
            self.assertEqual(current["state_dir"], str(journal.directory))
        self.assertIsNot(first, guarded)
        self.assertNotIn("_expected_toolkit_directory", record)
        self.assertNotIn("_expected_toolkit_directory", easy_state.read_installation(journal.directory))
        self.assertEqual(journal.file.read_bytes(), before)

    def test_pointer_is_rechecked_inside_lock_before_guarded_body_can_run(self):
        journal = self.journal()
        record = easy_state.read_installation(journal.directory)
        guarded = {**record, "_expected_toolkit_directory": record["toolkit_directory"]}

        @contextlib.contextmanager
        def switched_lock(directory):
            with installation_lock(directory):
                journal.data["toolkit_directory"] = str(self.root / "new-toolkit")
                journal.save()
                yield

        real_fresh = easy_state._fresh

        def checked_while_locked(selected):
            with self.assertRaises(SetupError):
                with installation_lock(journal.directory):
                    self.fail("installer lock was not held while checking the pointer")
            return real_fresh(selected)

        with mock.patch.object(easy_state, "lock", side_effect=switched_lock), \
                mock.patch.object(easy_state, "_fresh", side_effect=checked_while_locked), \
                self.assertRaises(easy_state.EasyStateError) as raised:
            with easy_state.installer_guard(guarded):
                self.fail("a stale program reached the guarded write body")
        self.assertEqual(raised.exception.reason, "restart_required")
        self.assertIn("重启", str(raised.exception))
        self.assertNotIn("new-toolkit", str(raised.exception))
        self.assertEqual(easy_state._fresh(record)["toolkit_directory"], str(self.root / "new-toolkit"))

    def test_guard_holds_lock_during_body_and_reports_competing_writer_as_busy(self):
        record = self.record()
        guarded = {**record, "_expected_toolkit_directory": record["toolkit_directory"]}
        with easy_state.installer_guard(guarded) as current:
            self.assertEqual(current["toolkit_directory"], guarded["_expected_toolkit_directory"])
            self.assertEqual(current["_expected_toolkit_directory"], guarded["_expected_toolkit_directory"])
            with self.assertRaises(SetupError):
                with installation_lock(record["state_dir"]):
                    self.fail("a second installer writer acquired the held lock")
        with installation_lock(record["state_dir"]):
            with self.assertRaises(easy_state.EasyStateError) as raised:
                with easy_state.installer_guard(guarded):
                    self.fail("a competing writer entered the guarded body")
        self.assertEqual(raised.exception.reason, "operation_busy")
        self.assertIn("稍后重试", str(raised.exception))
        self.assertNotIn("_expected_toolkit_directory", record)

    def test_ordinary_cli_record_keeps_its_existing_locking_behavior(self):
        record = self.record()
        with mock.patch.object(easy_state, "lock") as acquire, mock.patch.object(easy_state, "_fresh") as refresh:
            with easy_state.installer_guard(record) as current:
                self.assertIs(current, record)
        acquire.assert_not_called()
        refresh.assert_not_called()


class SummaryTests(StateFixture):
    def test_completed_installation_is_not_current_health(self):
        record = self.record()
        with mock.patch.object(easy_state.cc_gateway, "status") as check:
            value = easy_state.summary(record)
        self.assertEqual(value["installation_status"], "complete")
        self.assertEqual(value["runtime_status"], "unchecked")
        self.assertEqual(value["updates"]["status"], "not_configured")
        check.assert_not_called()
        self.assertFalse(Path(record["updates_state_dir"]).exists())
        self.assertIn("历史", value["plan_label"])
        self.assertIsNone(value["current_config"])

    def test_current_profile_is_read_locally_without_network_or_rewriting_history(self):
        journal = self.journal()
        record = easy_state.read_installation(journal.directory)
        self.install_native_profile()
        before = {item: item.read_bytes() for item in self.home.rglob("*") if item.is_file()}
        with mock.patch.object(easy_state.cc_gateway, "_require_user"), \
             mock.patch.object(easy_state.cc_gateway, "_probe") as probe:
            value = easy_state.summary(record)
        probe.assert_not_called()
        config = value["current_config"]
        self.assertEqual(value["runtime_status"], "unchecked")
        self.assertEqual(config["status"], "configured")
        self.assertEqual(config["scope"], "local_configuration")
        self.assertEqual(config["endpoint"], "https://current.example.com")
        self.assertEqual(config["model"], "provider/claude-current")
        self.assertEqual(config["privacy"], "strict")
        self.assertIsNone(config["gateway_authenticated"])
        self.assertIsNone(config["model_available"])
        self.assert_check_contract(config)
        self.assertNotIn("PRIVATE_KEY_DO_NOT_DISCLOSE", json.dumps(value))
        self.assertEqual(before, {item: item.read_bytes() for item in self.home.rglob("*") if item.is_file()})
        self.assertEqual(record["plan"]["model"], "provider/claude")

    def test_unsafe_current_profile_is_not_substituted_with_historical_model(self):
        record = self.record()
        self.install_native_profile()
        profile = next((self.home / "profiles" / "profiles" / "alice" / "generations").glob("*/profile.json"))
        profile.chmod(0o644)
        with mock.patch.object(easy_state.cc_gateway, "_require_user"), \
             mock.patch.object(easy_state.cc_gateway, "_probe") as probe:
            value = easy_state.summary(record)
        probe.assert_not_called()
        self.assertEqual(value["runtime_status"], "unchecked")
        self.assertEqual(value["current_config"]["reason"], "configuration_access_invalid")
        self.assertNotIn("model", value["current_config"])
        self.assertNotIn("PRIVATE_KEY_DO_NOT_DISCLOSE", json.dumps(value))

    def test_real_scheduler_activation_is_required(self):
        record = self.record()
        policy = self.policy(record)
        with mock.patch.object(updates, "load_policy", return_value=policy), \
             mock.patch.object(update_schedule, "status", return_value={"status": "enabled", "scheduler_active": False}):
            value = easy_state.summary(record)["updates"]
        self.assertFalse(value["scheduler_active"])
        self.assertEqual(value["status"], "action_required")

    def test_last_running_report_is_not_the_previous_success(self):
        record = self.record()
        policy = self.policy(record)
        write_json(Path(record["updates_state_dir"]) / "last-run.json", {
            "status": "running", "role": record["role"], "started_utc": "2026-11-14T00:00:00+00:00",
            "finished_utc": None, "components": [], "key": "DO_NOT_DISCLOSE"})
        with mock.patch.object(updates, "load_policy", return_value=policy), \
             mock.patch.object(update_schedule, "status", return_value={"status": "enabled", "scheduler_active": True}):
            value = easy_state.summary(record)
        self.assertEqual(value["updates"]["last_status"], "running")
        self.assertIsNone(value["updates"]["last_finished_utc"])
        self.assertNotIn("DO_NOT_DISCLOSE", json.dumps(value))

    def test_update_target_mismatch_is_blocked_before_querying_scheduler(self):
        record = self.record()
        policy = self.policy(record)
        policy["identity"] = "bob"
        with mock.patch.object(updates, "load_policy", return_value=policy), \
             mock.patch.object(update_schedule, "status") as schedule:
            value = easy_state.summary(record)
        self.assertEqual(value["updates"]["status"], "error")
        schedule.assert_not_called()

    def test_paused_policy_does_not_claim_scheduler_was_disabled(self):
        record = self.record()
        policy = self.policy(record, mode="off")
        with mock.patch.object(updates, "load_policy", return_value=policy), \
             mock.patch.object(update_schedule, "status", return_value={"status": "action_required", "scheduler_active": True}):
            value = easy_state.summary(record)["updates"]
        self.assertEqual(value["mode"], "off")
        self.assertEqual(value["status"], "action_required")

    def test_mutated_selected_identity_is_not_adopted(self):
        journal = self.journal()
        record = easy_state.read_installation(journal.directory)
        journal.data["identity"] = "bob"
        journal.plan["user"] = "bob"
        journal.save()
        with self.assertRaises(easy_state.EasyStateError):
            easy_state.summary(record)


class ConnectionTests(StateFixture):
    def test_only_update_schedule_pending_allows_real_probe_without_completing_install(self):
        journal = self.journal()
        journal.data.update(status="action_required", current_stage="定期仓库与组件更新任务",
            stages={"保存可维护的完整安装程序": "verified", "官方 Claude Code 本机程序": "verified",
                    "ccg 独立用户启动器": "verified", "ccg 实际鉴权与模型检查": "verified",
                    "定期仓库与组件更新任务": "action_required"},
            summary={"user": "alice", "endpoint": journal.plan["url"], "model": journal.plan["model"],
                     "client_mode": "native", "profile_state": journal.plan["profile_state"], "inference_tested": False})
        journal.save()
        before = journal.file.read_bytes()
        record = easy_state.read_installation(journal.directory)
        self.assertTrue(record["runtime_prepared"])
        with mock.patch.object(easy_state.cc_gateway, "status", return_value=self.native_status()) as check:
            result = easy_state.check_connection(record)
        check.assert_called_once()
        self.assertEqual(result["status"], "ready")
        report = easy_state.summary(record)
        self.assertEqual(report["runtime_status"], "unchecked")
        self.assertEqual(report["installation_status"], "action_required")
        self.assertEqual(journal.file.read_bytes(), before)

    def test_earlier_failure_or_mismatched_summary_still_blocks_probe(self):
        journal = self.journal()
        saved = {"user": "alice", "endpoint": journal.plan["url"], "model": journal.plan["model"],
                 "client_mode": "native", "profile_state": journal.plan["profile_state"], "inference_tested": False}
        cases = [
            ("官方 Claude Code 本机程序", {"官方 Claude Code 本机程序": "failed"}, saved),
            ("定期仓库与组件更新任务", {"官方 Claude Code 本机程序": "failed", "ccg 实际鉴权与模型检查": "verified",
                                     "定期仓库与组件更新任务": "failed"}, saved),
            ("定期仓库与组件更新任务", {"ccg 实际鉴权与模型检查": "verified", "定期仓库与组件更新任务": "failed"},
             {**saved, "profile_state": str(self.home / "other-profile")}),
        ]
        for stage, stages, saved_summary in cases:
            with self.subTest(stage=stage, stages=stages):
                journal.data.update(status="failed", current_stage=stage, stages=stages, summary=saved_summary)
                journal.save()
                record = easy_state.read_installation(journal.directory)
                self.assertFalse(record["runtime_prepared"])
                with mock.patch.object(easy_state.cc_gateway, "status") as check:
                    result = easy_state.check_connection(record)
                check.assert_not_called()
                self.assertEqual(result["status"], "action_required")

    def test_unfinished_installation_never_probes(self):
        record = self.record(complete=False)
        with mock.patch.object(easy_state.cc_gateway, "status") as status:
            value = easy_state.check_connection(record)
        status.assert_not_called()
        self.assertEqual(value["status"], "action_required")
        self.assertFalse(value["inference_tested"])

    def test_native_requires_authentication_and_model_readback(self):
        record = self.record()
        with mock.patch.object(easy_state.cc_gateway, "status", return_value=self.native_status()) as check:
            value = easy_state.check_connection(record)
        check.assert_called_once_with(record["plan"]["profile_state"], "alice", probe=True)
        self.assertEqual(value["status"], "ready")
        self.assert_check_contract(value)
        self.assertEqual(value["model"], "provider/claude-current")
        self.assertEqual(value["privacy"], "strict")
        with mock.patch.object(easy_state.cc_gateway, "status", return_value={"status": "ready"}):
            self.assertEqual(easy_state.check_connection(record)["status"], "failed")

    def test_remote_error_and_output_cannot_leak_into_console(self):
        record = self.record()

        def failed(*args, **kwargs):
            print("DO_NOT_DISCLOSE")
            raise RuntimeError("DO_NOT_DISCLOSE")

        output = io.StringIO()
        with contextlib.redirect_stdout(output), mock.patch.object(easy_state.cc_gateway, "status", side_effect=failed):
            value = easy_state.check_connection(record)
        self.assertNotIn("DO_NOT_DISCLOSE", output.getvalue() + json.dumps(value))
        self.assertEqual(value["reason"], "connection_check_failed")
        self.assert_check_contract(value)

    def test_actual_native_profile_drives_live_metadata_not_saved_plan(self):
        record = self.record()
        self.install_native_profile()
        with mock.patch.object(easy_state.cc_gateway, "_require_user"), \
             mock.patch.object(easy_state.cc_gateway, "_probe", return_value=1) as probe:
            value = easy_state.check_connection(record)
        probe.assert_called_once_with("https://current.example.com", "PRIVATE_KEY_DO_NOT_DISCLOSE", "provider/claude-current")
        self.assertEqual(value["status"], "ready")
        self.assertEqual(value["endpoint"], "https://current.example.com")
        self.assertEqual(value["model"], "provider/claude-current")
        self.assertEqual(value["privacy"], "strict")
        self.assertNotIn("PRIVATE_KEY_DO_NOT_DISCLOSE", json.dumps(value))
        self.assert_check_contract(value)

    def test_public_native_result_whitelists_fields_and_rejects_wrong_profile(self):
        record = self.record()
        checked = self.native_status(key="DO_NOT_DISCLOSE", prompt="DO_NOT_DISCLOSE",
            privacy_configuration={"untrusted": "DO_NOT_DISCLOSE"}, launch_command=["DO_NOT_DISCLOSE"])
        with mock.patch.object(easy_state.cc_gateway, "status", return_value=checked):
            value = easy_state.check_connection(record)
        self.assertEqual(value["status"], "ready")
        self.assertNotIn("DO_NOT_DISCLOSE", json.dumps(value))
        for changes in ({"name": "bob"}, {"state_dir": str(self.home / "other")},
                        {"model": "bad\nDO_NOT_DISCLOSE"}, {"privacy": "DO_NOT_DISCLOSE"}):
            with self.subTest(changes=changes), mock.patch.object(easy_state.cc_gateway, "status", return_value={**checked, **changes}):
                rejected = easy_state.check_connection(record)
            self.assertEqual(rejected["reason"], "connection_not_verified")
            self.assertNotIn("DO_NOT_DISCLOSE", json.dumps(rejected))

    def test_authentication_codes_are_classified_without_copying_remote_messages(self):
        record = self.record()
        for code in (401, 403):
            error = easy_state.configure_client.ClientError(f"网关拒绝认证（HTTP {code}）；请检查设备密钥和访问策略。")
            with self.subTest(code=code), mock.patch.object(easy_state.cc_gateway, "status", side_effect=error):
                value = easy_state.check_connection(record)
            self.assertEqual(value["reason"], "authentication_rejected")
            self.assertEqual(value["http_status"], code)
            self.assertIs(value["gateway_authenticated"], False)
            self.assertIsNone(value["model_available"])
            self.assert_check_contract(value)

    def test_unknown_errors_and_similar_text_cannot_impersonate_supported_diagnostics(self):
        record = self.record()
        known = "网关拒绝认证（HTTP 401）；请检查设备密钥和访问策略。"
        for error in (RuntimeError(known), easy_state.configure_client.ClientError(known + "DO_NOT_DISCLOSE"),
                      easy_state.cc_gateway.CCGatewayError("TLS DNS 401 DO_NOT_DISCLOSE")):
            with self.subTest(type=type(error)), mock.patch.object(easy_state.cc_gateway, "status", side_effect=error):
                value = easy_state.check_connection(record)
            self.assertEqual(value["reason"], "connection_check_failed")
            self.assertNotIn("DO_NOT_DISCLOSE", json.dumps(value))
            self.assertNotIn("http_status", value)

    def test_network_failures_do_not_claim_to_distinguish_dns_and_tls(self):
        record = self.record()
        error = easy_state.configure_client.ClientError("无法连接网关；请检查域名、证书、隧道和网络。")
        with mock.patch.object(easy_state.cc_gateway, "status", side_effect=error):
            value = easy_state.check_connection(record)
        self.assertEqual(value["reason"], "gateway_unreachable")
        self.assertIn("无法区分", value["message"])
        self.assertIn("TLS", value["message"])
        self.assertIsNone(value["gateway_authenticated"])
        self.assert_check_contract(value)

    def test_model_unavailable_and_profile_unavailable_have_distinct_next_steps(self):
        record = self.record()
        cases = [
            ("此 Key 的真实授权模型列表不包含所选模型，配置未启用。", "model_not_authorized"),
            ("该 ccg profile 不存在或已停用。", "profile_unavailable"),
        ]
        for message, reason in cases:
            with self.subTest(reason=reason), mock.patch.object(easy_state.cc_gateway, "status",
                    side_effect=easy_state.cc_gateway.CCGatewayError(message)):
                value = easy_state.check_connection(record)
            self.assertEqual(value["reason"], reason)
            self.assert_check_contract(value)
            if reason == "model_not_authorized":
                self.assertIs(value["gateway_authenticated"], True)
                self.assertIs(value["model_available"], False)
            else:
                self.assertIn("不存在或已停用", value["message"])
                self.assertIsNone(value["gateway_authenticated"])

    def test_damaged_or_nonprivate_installer_is_classified_before_any_probe(self):
        journal = self.journal()
        record = easy_state.read_installation(journal.directory)
        journal.file.chmod(0o644)
        with mock.patch.object(easy_state.cc_gateway, "status") as probe:
            unsafe = easy_state.check_connection(record)
        probe.assert_not_called()
        self.assertEqual(unsafe["reason"], "configuration_access_invalid")
        self.assertEqual(unsafe["scope"], "installation")
        self.assert_check_contract(unsafe)
        journal.file.chmod(0o600)
        journal.file.write_text('{"schema":1,"schema":2,"secret":"DO_NOT_DISCLOSE"}')
        with mock.patch.object(easy_state.cc_gateway, "status") as probe:
            damaged = easy_state.check_connection(record)
        probe.assert_not_called()
        self.assertEqual(damaged["reason"], "configuration_invalid")
        self.assertNotIn("DO_NOT_DISCLOSE", json.dumps(damaged))
        self.assert_check_contract(damaged)

    def test_server_checks_local_and_external_without_starting_services(self):
        record = self.record(role="server")
        gateway = mock.Mock()
        gateway.c = {"mode": "tunnel", "domain": "api.example.com"}
        with mock.patch.object(easy_state.core, "Gateway", return_value=gateway):
            value = easy_state.check_connection(record)
        self.assertEqual(gateway.doctor.call_args_list, [mock.call(user="alice"), mock.call(external=True, user="alice")])
        gateway.up.assert_not_called()
        self.assertEqual(value["status"], "ready")
        self.assert_check_contract(value)

    def test_known_server_auth_and_connectivity_errors_are_classified(self):
        record = self.record(role="server")
        gateway = mock.Mock()
        gateway.c = {"mode": "tunnel", "domain": "api.example.com"}
        cases = [
            ("合法设备未拿到非空模型列表（HTTP 403）。检查上游登录和模型范围。", "authentication_rejected"),
            ("HTTP 连接失败：检查域名、证书、Tunnel 路由及服务器连通性。", "gateway_unreachable"),
            ("Cloudflare Tunnel 未就绪；检查 token、出站连接及服务器时间。", "tunnel_not_ready"),
            ("该用户不是 active 状态。", "user_inactive"),
        ]
        for message, reason in cases:
            gateway.doctor.side_effect = easy_state.core.DeployError(message)
            with self.subTest(reason=reason), mock.patch.object(easy_state.core, "Gateway", return_value=gateway):
                value = easy_state.check_connection(record)
            self.assertEqual(value["reason"], reason)
            self.assertEqual(value["scope"], "gateway")
            self.assert_check_contract(value)

    def test_changed_gateway_mode_is_not_reported_ready(self):
        record = self.record(role="server")
        gateway = mock.Mock()
        gateway.c = {"mode": "private", "domain": ""}
        with mock.patch.object(easy_state.core, "Gateway", return_value=gateway):
            value = easy_state.check_connection(record)
        gateway.doctor.assert_not_called()
        self.assertEqual(value["status"], "failed")

    def test_cage_workbench_ready_does_not_claim_gateway_authentication(self):
        record = self.record(role="client")
        binding = {"config": record["plan"]["config"]}
        with mock.patch.object(easy_state.cage, "get_binding", return_value=binding), \
             mock.patch.object(easy_state.cage, "status", return_value={"usable": True, "installed": True}):
            value = easy_state.check_connection(record)
        self.assertEqual(value["status"], "configured")
        self.assertEqual(value["scope"], "workbench")
        self.assertIsNone(value["gateway_authenticated"])
        self.assert_check_contract(value)

    def test_unready_workbench_retains_narrow_scope_and_next_step(self):
        record = self.record(role="client")
        with mock.patch.object(easy_state.cage, "get_binding", return_value={"config": record["plan"]["config"]}), \
             mock.patch.object(easy_state.cage, "status", return_value={"usable": False}):
            value = easy_state.check_connection(record)
        self.assertEqual(value["reason"], "cage_not_ready")
        self.assertEqual(value["scope"], "workbench")
        self.assertIsNone(value["gateway_authenticated"])
        self.assert_check_contract(value)

    def test_changed_cage_binding_is_rejected_before_guest_command(self):
        record = self.record(role="client")
        with mock.patch.object(easy_state.cage, "get_binding", return_value={"config": str(self.home / "other.json")}), \
             mock.patch.object(easy_state.cage, "status") as check:
            value = easy_state.check_connection(record)
        check.assert_not_called()
        self.assertEqual(value["status"], "failed")

    def test_old_cage_launcher_needing_upgrade_is_not_reported_ready(self):
        record = self.record(role="client")
        with mock.patch.object(easy_state.cage, "get_binding", return_value={"config": record["plan"]["config"]}), \
             mock.patch.object(easy_state.cage, "status", return_value={
                 "usable": True, "installed": True, "launcher_upgrade_required": True}):
            value = easy_state.check_connection(record)
        self.assertEqual(value["status"], "action_required")
        self.assertEqual(value["reason"], "cage_launcher_upgrade_required")


if __name__ == "__main__":
    unittest.main()

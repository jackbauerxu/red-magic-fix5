"""Entry contracts through 4.23: bound scope, honest acceptance and launchers.

Private temporary state and the existing synthetic desk diagnostic fixture are
used here. The launcher tests execute Bash/Python as an ordinary OS user. None
of these tests sends a model request, installs dependencies or reboots a host.
"""
import contextlib
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

import easy
import oneclick
from provisioning import desk_acceptance, desk_acceptance_cli, desk_cli
from provisioning import operations_cli, operations_hub, personal_client
from provisioning import project_recovery, user_dependencies
from provisioning.common import ActionRequired, SetupError, read_private, write_private
from tests import test_desk_acceptance as desk_fixture
from tests import test_oneclick_launcher as launcher_fixture


class EntryFixture(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="red-magic-418-entries-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state = self.root / "entry-state"
        self.desk = self.root / "selected desk"
        self.audit = self.root / "selected-audit"
        self.output = io.StringIO()
        self.error = io.StringIO()
        self.addCleanup(self.output.close)
        self.addCleanup(self.error.close)
        self.installer = mock.Mock()
        self.installer.main.return_value = 0
        mask = os.umask(0o077)
        os.umask(mask)
        self.addCleanup(os.umask, mask)

    def invoke(self, module, args):
        with contextlib.redirect_stdout(self.output), contextlib.redirect_stderr(self.error):
            return module.run(args, self.installer)

    def main(self, argv):
        with contextlib.redirect_stdout(self.output), contextlib.redirect_stderr(self.error):
            return oneclick.main(argv)

    def contents(self):
        return {str(item.relative_to(self.root)): (stat.S_IMODE(item.stat().st_mode), item.read_bytes())
                for item in self.root.rglob("*") if item.is_file()}


class OperationsEntryTests(EntryFixture):
    def args(self, action, *options, interactive=False):
        return oneclick.parser().parse_args(["operations", "--state-dir", str(self.state),
            "--action", action, *([] if interactive else ["--no-prompt"]), *options])

    def configure(self, *options):
        self.assertEqual(self.invoke(operations_cli, self.args("configure", *options)), 0)
        self.output.seek(0); self.output.truncate()
        return json.loads(read_private(self.state / "selection.json"))

    def test_unconfigured_status_never_prompts_serves_or_creates_state(self):
        with mock.patch.object(operations_hub, "run") as serve, \
                mock.patch.object(operations_hub, "snapshot") as snapshot:
            self.assertEqual(self.invoke(operations_cli, self.args("status")), 0)
        result = json.loads(self.output.getvalue())
        self.assertEqual(result["status"], "not_configured")
        self.assertFalse(result["configuration_modified"])
        self.assertEqual(list(self.root.iterdir()), [])
        self.installer.ask.assert_not_called(); serve.assert_not_called(); snapshot.assert_not_called()

    def test_explicit_status_uses_real_read_only_snapshot_without_saving_selection(self):
        with mock.patch.object(operations_hub, "run") as serve, \
                mock.patch.object(desk_acceptance.desk_doctor, "check") as doctor:
            self.assertEqual(self.invoke(operations_cli, self.args("status", "--desk-state-dir", str(self.desk))), 0)
        result = json.loads(self.output.getvalue())
        cards = {item["id"]: item for item in result["cards"]}
        self.assertEqual(cards["desk"]["status"], "not_prepared")
        self.assertEqual(cards["desk_acceptance"]["result"], "not_started")
        self.assertFalse(result["configuration_modified"])
        self.assertFalse(result["network_probe_performed"])
        self.assertEqual(list(self.root.iterdir()), [])
        self.installer.ask.assert_not_called(); serve.assert_not_called(); doctor.assert_not_called()

    def test_configure_without_selection_or_prompt_never_creates_configuration(self):
        with mock.patch.object(operations_hub, "run") as serve, \
                mock.patch.object(easy, "choose") as choose, self.assertRaises(ActionRequired):
            self.invoke(operations_cli, self.args("configure"))
        serve.assert_not_called(); choose.assert_not_called()
        self.installer.ask.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_first_serve_uses_private_default_selection_without_creating_installations(self):
        with mock.patch.object(desk_cli, "DEFAULT_STATE", str(self.desk)), \
                mock.patch("provisioning.audit_cli.DEFAULT_STATE", str(self.audit)), \
                mock.patch.object(operations_hub, "run", return_value=23) as serve, \
                mock.patch.object(easy, "choose") as choose:
            self.assertEqual(self.invoke(operations_cli, self.args("serve")), 23)
        selected = {"desk_state": str(self.desk), "audit_state": str(self.audit),
                    "desk_acceptance_state": str(self.desk / "acceptance")}
        saved = json.loads(read_private(self.state / "selection.json"))
        self.assertEqual(saved["targets"], selected)
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((self.state / "selection.json").stat().st_mode), 0o600)
        self.assertEqual(serve.call_count, 1)
        options = serve.call_args.kwargs
        self.assertEqual({name: options[name] for name in selected}, selected)
        self.assertEqual(options["workflow_state"], self.state / "workflows")
        self.assertTrue(callable(options["selection_writer"]))
        self.assertIsNone(options["selection_guard"]())
        self.assertFalse(self.desk.exists()); self.assertFalse(self.audit.exists())
        self.assertFalse((self.state / "workflows").exists())
        self.installer.persist_source.assert_not_called()
        self.installer.ask.assert_not_called(); choose.assert_not_called()

    def test_explicit_selection_is_private_and_does_not_create_target_installations(self):
        with mock.patch.object(operations_hub, "run") as serve, \
                mock.patch.object(operations_hub, "snapshot") as snapshot:
            saved = self.configure("--desk-state-dir", str(self.desk), "--audit-state-dir", str(self.audit))
        self.assertEqual(saved["targets"], {"desk_state": str(self.desk), "audit_state": str(self.audit),
                         "desk_acceptance_state": str(self.desk / "acceptance")})
        self.assertEqual(stat.S_IMODE((self.state / "selection.json").stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o700)
        self.assertFalse(self.desk.exists()); self.assertFalse(self.audit.exists())
        serve.assert_not_called(); snapshot.assert_not_called(); self.installer.ask.assert_not_called()

    def test_new_explicit_selection_replaces_old_targets_instead_of_merging_customers(self):
        self.configure("--audit-state-dir", str(self.audit))
        saved = self.configure("--desk-state-dir", str(self.desk))
        self.assertEqual(saved["targets"], {"desk_state": str(self.desk),
                         "desk_acceptance_state": str(self.desk / "acceptance")})
        self.assertNotIn(str(self.audit), (self.state / "selection.json").read_text())

    def test_status_override_does_not_read_or_replace_saved_selection(self):
        self.configure("--audit-state-dir", str(self.audit))
        before = self.contents()
        with mock.patch.object(operations_cli, "_saved", side_effect=AssertionError("old scope must not be loaded")), \
                mock.patch.object(operations_hub, "snapshot", return_value={"status": "fixture"}) as snapshot:
            self.assertEqual(self.invoke(operations_cli, self.args("status", "--desk-state-dir", str(self.desk))), 0)
        snapshot.assert_called_once_with(desk_state=str(self.desk), desk_acceptance_state=str(self.desk / "acceptance"))
        self.assertEqual(before, self.contents())

    def test_saved_selection_routes_hub_arguments_and_preserves_hub_exit_status(self):
        custom = self.root / "selected acceptance"
        self.configure("--desk-state-dir", str(self.desk), "--desk-acceptance-state-dir", str(custom))
        with mock.patch.object(operations_hub, "run", return_value=23) as serve:
            code = self.invoke(operations_cli, self.args("serve", "--port", "17999", "--open-browser"))
        self.assertEqual(code, 23)
        resolver = serve.call_args.kwargs["toolkit_resolver"]
        guard = serve.call_args.kwargs["selection_guard"]
        writer = serve.call_args.kwargs["selection_writer"]
        serve.assert_called_once_with(desk_state=str(self.desk), desk_acceptance_state=str(custom),
                                      port=17999, open_browser=True, toolkit_resolver=resolver, selection_guard=guard,
                                      selection_writer=writer, workflow_state=self.state / "workflows")
        self.assertIsNone(guard())
        self.installer.persist_source.assert_not_called()
        self.assertEqual(resolver(), self.installer.persist_source.return_value)
        self.installer.persist_source.assert_called_once_with("client")
        self.installer.ask.assert_not_called()
        self.assertFalse(self.desk.exists()); self.assertFalse(custom.exists())
        self.assertTrue(callable(writer))
        replacement_guard = writer({"audit_state": str(self.audit)})
        self.assertEqual(json.loads(read_private(self.state / "selection.json"))["targets"], {"audit_state": str(self.audit)})
        self.assertIsNone(replacement_guard())
        with self.assertRaises(ActionRequired):
            guard()
        self.assertFalse(self.audit.exists()); self.assertFalse(self.desk.exists()); self.assertFalse(custom.exists())

    def test_configure_interactively_reselects_scope_and_accepts_one_quoted_path(self):
        self.configure("--audit-state-dir", str(self.audit))
        self.installer.ask.return_value = '"' + str(self.desk) + '"'
        with mock.patch.object(operations_cli.sys.stdin, "isatty", return_value=True), \
                mock.patch.object(easy, "choose", return_value="1"):
            self.assertEqual(self.invoke(operations_cli, self.args("configure", interactive=True)), 0)
        saved = json.loads(read_private(self.state / "selection.json"))
        self.assertEqual(saved["targets"], {"desk_state": str(self.desk),
                         "desk_acceptance_state": str(self.desk / "acceptance")})
        self.assertEqual(self.installer.ask.call_count, 1)
        self.assertFalse(self.desk.exists())

    def test_cancel_reconfiguration_keeps_original_private_selection(self):
        self.configure("--audit-state-dir", str(self.audit))
        before = self.contents()
        with mock.patch.object(operations_cli.sys.stdin, "isatty", return_value=True), \
                mock.patch.object(easy, "choose", return_value="0"), mock.patch.object(operations_hub, "run") as serve:
            self.assertEqual(self.invoke(operations_cli, self.args("configure", interactive=True)), 0)
        self.assertEqual(before, self.contents())
        serve.assert_not_called(); self.installer.ask.assert_not_called()

    def test_invalid_selection_and_inapplicable_options_fail_before_write_or_serve(self):
        cases = [("configure", "--desk-acceptance-state-dir", str(self.desk)),
                 ("configure", "--audit-state-dir", str(self.audit), "--port", "80"),
                 ("status", "--audit-state-dir", str(self.audit), "--open-browser"),
                 ("configure", "--audit-state-dir", str(self.audit) + "\x1b[2J")]
        for action, *options in cases:
            with self.subTest(options=options), mock.patch.object(operations_hub, "run") as serve, \
                    self.assertRaises(SetupError):
                self.invoke(operations_cli, self.args(action, *options))
            serve.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_unprotected_saved_selection_is_rejected_without_fallback_or_repair(self):
        self.configure("--audit-state-dir", str(self.audit))
        target = self.state / "selection.json"
        target.chmod(0o644)
        before = self.contents()
        with mock.patch.object(operations_hub, "run") as serve, self.assertRaises(SetupError):
            self.invoke(operations_cli, self.args("serve"))
        self.assertEqual(before, self.contents())
        serve.assert_not_called(); self.installer.ask.assert_not_called()


class DeskAcceptanceEntryTests(EntryFixture):
    def setUp(self):
        super().setUp()
        self.workspace = desk_fixture.DeskAcceptanceTests("runTest")
        self.addCleanup(self.workspace.doCleanups)
        self.workspace.setUp()
        self.desk = self.workspace.desk
        self.state = self.workspace.state

    def args(self, action, *options, interactive=False):
        return oneclick.parser().parse_args(["desk-acceptance", "--desk-state-dir", str(self.desk),
            "--action", action, *([] if interactive else ["--no-prompt"]), *options])

    def test_status_default_scope_is_read_only_and_does_not_probe(self):
        before = self.workspace.contents(self.workspace.root)
        self.assertEqual(self.invoke(desk_acceptance_cli, self.args("status", "--json")), 0)
        self.assertEqual(json.loads(self.output.getvalue())["result"], "not_started")
        self.assertFalse(self.state.exists())
        self.assertEqual(before, self.workspace.contents(self.workspace.root))
        self.workspace.doctor.assert_not_called(); self.installer.ask.assert_not_called()

    def test_begin_prints_real_round_challenge_without_writing_task_file(self):
        project_before = self.workspace.contents(self.workspace.project)
        self.assertEqual(self.invoke(desk_acceptance_cli, self.args("begin", "--project", str(self.workspace.project))), 0)
        record = self.workspace.read()
        self.assertEqual(record["result"], "pending")
        self.assertEqual(record["steps"]["installation"]["status"], "passed")
        self.assertIn(record["challenge"]["filename"], self.output.getvalue())
        self.assertIn(record["challenge"]["nonce"], self.output.getvalue())
        self.assertEqual(project_before, self.workspace.contents(self.workspace.project))
        self.assertFalse((self.workspace.project / record["challenge"]["filename"]).exists())
        self.assertFalse(record["model_request_sent"])
        for name in ("model_task", "reconnection", "file_recovery", "reboot"):
            self.assertEqual(record["steps"][name]["status"], "not_run")

    def test_blocked_begin_is_incomplete_exit_and_never_invites_model_task(self):
        self.workspace.doctor.return_value = {**self.workspace.ready, "status": "blocked", "audit_ingress_ready": False}
        code = self.main(["desk-acceptance", "--desk-state-dir", str(self.desk), "--action", "begin",
                          "--project", str(self.workspace.project), "--no-prompt"])
        self.assertEqual(code, 10)
        record = self.workspace.read()
        self.assertEqual(record["result"], "pending")
        self.assertEqual(record["steps"]["installation"]["status"], "failed")
        self.assertNotIn(record["challenge"]["filename"], self.output.getvalue())
        self.assertNotIn(record["challenge"]["nonce"], self.output.getvalue())
        self.assertNotIn("请把下面任务交给", self.output.getvalue())
        self.assertFalse((self.workspace.project / record["challenge"]["filename"]).exists())

    def test_inapplicable_arguments_are_rejected_before_any_core_operation(self):
        cases = [("status", "--project", str(self.workspace.project)), ("begin", "--confirm"),
                 ("record-task", "--passphrase-file", "/unused/private"),
                 ("prepare-reboot", "--recovery-state-dir", "/unused/recovery"),
                 ("drill", "--json"), ("menu", "--project", str(self.workspace.project)),
                 ("record-reconnect", "--project", str(self.workspace.project))]
        before = self.workspace.contents(self.workspace.root)
        with contextlib.ExitStack() as stack:
            calls = [stack.enter_context(mock.patch.object(desk_acceptance, name)) for name in
                     ("status", "begin", "preflight", "record_task", "record_reconnect", "recovery_drill", "prepare_reboot", "record_reboot")]
            for action, *options in cases:
                with self.subTest(action=action, options=options), self.assertRaises(SetupError):
                    self.invoke(desk_acceptance_cli, self.args(action, *options))
            for operation in calls:
                operation.assert_not_called()
        self.assertEqual(before, self.workspace.contents(self.workspace.root))
        self.installer.ask.assert_not_called()

    def test_running_workspace_stops_recovery_before_dependency_or_password(self):
        self.workspace.reconnect()
        before = self.workspace.contents(self.workspace.root)
        with mock.patch.object(user_dependencies, "ensure_tool") as dependency, \
                mock.patch.object(project_recovery, "ask_password") as password, \
                mock.patch.object(desk_acceptance, "recovery_drill") as drill, self.assertRaises(SetupError):
            self.invoke(desk_acceptance_cli, self.args("drill", "--passphrase-file", "/unused/private"))
        dependency.assert_not_called(); password.assert_not_called(); drill.assert_not_called()
        self.assertEqual(before, self.workspace.contents(self.workspace.root))

    def test_noninteractive_recovery_without_private_phrase_does_not_install_dependency(self):
        self.workspace.begin()
        self.workspace.service.return_value = self.workspace.stopped
        with mock.patch.object(user_dependencies, "ensure_tool") as dependency, \
                mock.patch.object(project_recovery, "ask_password") as password, self.assertRaises(ActionRequired):
            self.invoke(desk_acceptance_cli, self.args("drill"))
        dependency.assert_not_called(); password.assert_not_called()

    def test_recovery_orders_preflight_before_dependency_password_and_scoped_drill(self):
        # A custom acceptance directory must also control the default recovery
        # sibling; deriving it from a global or the desk default mixes rounds.
        self.state = self.root / "custom acceptance"
        self.workspace.state = self.state
        self.workspace.reconnect()
        self.workspace.service.return_value = self.workspace.stopped
        secret = "DISPOSABLE_ENTRY_TEST_PASSPHRASE"
        phrase_file = self.root / "private-password"
        write_private(phrase_file, secret + "\n")
        for override in (None, self.root / "custom recovery"):
            with self.subTest(override=override):
                events = []
                original = desk_acceptance.preflight
                def preflight(*args, **kwargs):
                    events.append("preflight")
                    return original(*args, **kwargs)
                def password(*args, **kwargs):
                    events.append("password")
                    return secret
                def drill(*args, **kwargs):
                    events.append("drill")
                    return self.workspace.read()
                options = ["--state-dir", str(self.state), "--passphrase-file", str(phrase_file)]
                if override is not None:
                    options += ["--recovery-state-dir", str(override)]
                with mock.patch.object(desk_acceptance, "preflight", side_effect=preflight) as check, \
                        mock.patch.object(user_dependencies, "ensure_tool", side_effect=lambda *a, **k: events.append("gpg")) as dependency, \
                        mock.patch.object(project_recovery, "ask_password", side_effect=password) as prompt, \
                        mock.patch.object(desk_acceptance, "recovery_drill", side_effect=drill) as recovery:
                    args = self.args("drill", *options)
                    self.assertEqual(self.invoke(desk_acceptance_cli, args), 0)
                self.assertEqual(events, ["preflight", "gpg", "password", "drill"])
                check.assert_called_once_with(self.desk, self.state, require_stopped=True)
                dependency.assert_called_once_with("gpg", no_prompt=True)
                prompt.assert_called_once_with(args, confirm=True)
                expected = override if override is not None else self.root / "custom acceptance-project-recovery"
                recovery.assert_called_once_with(self.desk, self.state, expected, secret)
                self.assertFalse(expected.exists())
        self.assertNotIn(secret, self.output.getvalue() + self.error.getvalue())

    def test_cancelled_attestations_do_not_call_recorders_or_modify_ledger(self):
        self.workspace.begin()
        before = self.workspace.contents(self.workspace.root)
        for action, name in (("record-task", "record_task"), ("record-reconnect", "record_reconnect"), ("record-reboot", "record_reboot")):
            with self.subTest(action=action), mock.patch.object(desk_acceptance_cli.sys.stdin, "isatty", return_value=True), \
                    mock.patch.object(easy, "choose", return_value="0"), mock.patch.object(desk_acceptance, name) as record:
                self.assertEqual(self.invoke(desk_acceptance_cli, self.args(action, interactive=True)), 0)
            record.assert_not_called()
        self.assertEqual(before, self.workspace.contents(self.workspace.root))

    def test_noninteractive_attestation_without_confirm_cannot_record_pass(self):
        self.workspace.begin()
        with mock.patch.object(desk_acceptance, "record_task") as record, \
                mock.patch.object(easy, "choose") as choose, self.assertRaises(ActionRequired):
            self.invoke(desk_acceptance_cli, self.args("record-task"))
        record.assert_not_called(); choose.assert_not_called()
        self.assertEqual(self.workspace.read()["steps"]["model_task"]["status"], "not_run")

    def test_explicit_attestations_route_confirmed_flag_after_scope_check(self):
        self.workspace.begin()
        for action, name in (("record-task", "record_task"), ("record-reconnect", "record_reconnect"), ("record-reboot", "record_reboot")):
            with self.subTest(action=action):
                events = []
                def checked(*args, **kwargs):
                    events.append("preflight")
                    return self.workspace.read()
                def recorded(*args, **kwargs):
                    events.append("record")
                    return self.workspace.read()
                with mock.patch.object(desk_acceptance, "preflight", side_effect=checked) as check, \
                        mock.patch.object(desk_acceptance, name, side_effect=recorded) as record, mock.patch.object(easy, "choose") as choose:
                    self.assertEqual(self.invoke(desk_acceptance_cli, self.args(action, "--confirm")), 0)
                self.assertEqual(events, ["preflight", "record"])
                check.assert_called_once_with(self.desk, self.state)
                record.assert_called_once_with(self.desk, self.state, confirmed=True)
                choose.assert_not_called()

    def test_changed_scope_fails_before_asking_for_attestation(self):
        self.workspace.begin()
        self.workspace.change_record(version="changed-fixture-version")
        with mock.patch.object(desk_acceptance_cli.sys.stdin, "isatty", return_value=True), \
                mock.patch.object(easy, "choose") as choose, mock.patch.object(desk_acceptance, "record_task") as record, \
                self.assertRaises(SetupError):
            self.invoke(desk_acceptance_cli, self.args("record-task", interactive=True))
        choose.assert_not_called(); record.assert_not_called()

    def test_custom_state_drives_menu_recursion_without_returning_to_default_scope(self):
        custom = self.root / "my acceptance"
        with mock.patch.object(desk_acceptance_cli.sys.stdin, "isatty", return_value=True), \
                mock.patch.object(easy, "choose", side_effect=["2", "7", "0"]):
            self.assertEqual(self.invoke(desk_acceptance_cli, self.args("menu", "--state-dir", str(custom), interactive=True)), 0)
        self.assertEqual(self.installer.main.call_args_list, [mock.call([
            "desk-acceptance", "--desk-state-dir", str(self.desk), "--state-dir", str(custom), "--action", action])
            for action in ("record-task", "status")])
        self.assertFalse(custom.exists()); self.assertFalse(self.state.exists())


class RoutingAndUserBoundaryTests(EntryFixture):
    def test_oneclick_dispatches_new_roles_with_original_parser_values_and_exit_code(self):
        for role, module in (("operations", operations_cli), ("desk-acceptance", desk_acceptance_cli)):
            with self.subTest(role=role), mock.patch.object(module, "run", return_value=23) as run, \
                    mock.patch.object(oneclick, "persist_source") as persist:
                self.assertEqual(self.main([role, "--state-dir", str(self.state), "--action", "status", "--no-prompt"]), 23)
            args, installer = run.call_args.args
            self.assertEqual((args.role, args.action, args.state_dir, args.no_prompt), (role, "status", str(self.state), True))
            self.assertIs(installer, oneclick)
            persist.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_ordinary_user_boundary_refuses_root_and_unsupported_systems_before_core(self):
        cases = [(operations_cli, "operations", "Linux", 0), (operations_cli, "operations", "Windows", 1000),
                 (operations_cli, "operations", "Darwin", 0),
                 (desk_acceptance_cli, "desk-acceptance", "Linux", 0),
                 (desk_acceptance_cli, "desk-acceptance", "Darwin", 0),
                 (desk_acceptance_cli, "desk-acceptance", "Windows", 1000)]
        for module, role, system, uid in cases:
            with self.subTest(role=role, system=system, uid=uid), \
                    mock.patch.object(module.platform, "system", return_value=system), \
                    mock.patch.object(module.os, "geteuid", return_value=uid), \
                    mock.patch.object(operations_hub, "snapshot") as hub, mock.patch.object(desk_acceptance, "status") as status:
                args = oneclick.parser().parse_args([role, "--action", "status", "--state-dir", str(self.state)])
                with self.assertRaises(ActionRequired):
                    self.invoke(module, args)
                hub.assert_not_called(); status.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_mac_ordinary_user_acceptance_status_routes_read_only_without_preparing_runtime(self):
        value = {"result": "not_started", "steps": {}}
        args = oneclick.parser().parse_args(["desk-acceptance", "--action", "status", "--json",
            "--desk-state-dir", str(self.desk), "--state-dir", str(self.state), "--no-prompt"])
        with mock.patch.object(desk_acceptance_cli.platform, "system", return_value="Darwin"), \
                mock.patch.object(desk_acceptance_cli.os, "geteuid", return_value=1000), \
                mock.patch.object(desk_acceptance, "status", return_value=value) as status, \
                mock.patch.object(user_dependencies, "ensure_tool") as dependencies:
            self.assertEqual(self.invoke(desk_acceptance_cli, args), 0)
        status.assert_called_once_with(self.desk, self.state)
        self.assertEqual(json.loads(self.output.getvalue()), value)
        dependencies.assert_not_called(); self.installer.ask.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_easy_home_routes_browser_center_without_implicitly_selecting_customer(self):
        with mock.patch.object(easy.os, "geteuid", return_value=1000), \
                mock.patch.object(easy, "choose", return_value="w"), mock.patch.object(oneclick, "main", return_value=23) as main:
            self.assertEqual(easy.install_new(), 23)
        main.assert_called_once_with(["operations", "--open-browser"])

    def test_easy_settings_routes_browser_center_without_installing_personal_entry(self):
        with mock.patch.object(personal_client, "read_installation", return_value=None), \
                mock.patch.object(easy, "choose", return_value="9"), mock.patch.object(oneclick, "main", return_value=23) as main, \
                contextlib.redirect_stdout(self.output):
            self.assertEqual(easy.personal_settings(), 23)
        main.assert_called_once_with(["operations", "--open-browser"])

    def test_desk_manage_routes_new_choices_with_the_selected_original_workspace(self):
        args = oneclick.parser().parse_args(["desk", "--state-dir", str(self.desk), "--action", "manage"])
        with mock.patch.object(desk_cli.sys.stdin, "isatty", return_value=True), \
                mock.patch.object(easy, "choose", side_effect=["w", "a", "0"]):
            self.assertEqual(self.invoke(desk_cli, args), 0)
        self.assertEqual(self.installer.main.call_args_list, [
            mock.call(["operations", "--desk-state-dir", str(self.desk), "--open-browser"]),
            mock.call(["desk-acceptance", "--desk-state-dir", str(self.desk)])])
        self.assertFalse(self.desk.exists())


class NewRoleLauncherTests(unittest.TestCase):
    ROLES = ("operations", "desk-acceptance", "migration", "offsite", "message-server-config",
             "compatibility", "production-acceptance")

    def setUp(self):
        # Compose the existing fixture; inheriting it would re-run unrelated
        # packaging tests and disguise the number of new entry tests.
        self.fixture = launcher_fixture.LauncherTests("runTest")
        self.fixture.setUp()
        self.addCleanup(self.fixture.tearDown)

    def test_real_ordinary_launchers_preserve_all_role_arguments_exit_and_cleanup_on_linux_and_mac(self):
        fixture = self.fixture
        fixture.build()
        options = ["--state-dir", "/private/space and ' quote $(false)", "--action", "status", "--no-prompt", "", "中文"]
        for system in ("Linux", "Darwin"):
            env = dict(fixture.fake_runtime(system), CGK_TEST_EXIT="23")
            for script in (fixture.source / "bootstrap.sh", fixture.source / "install.sh", fixture.output):
                for role in self.ROLES:
                    selectors = (role, "--" + role) if script.name == "install.sh" else ("--" + role,)
                    for selector in selectors:
                        with self.subTest(system=system, script=script.name, role=role, selector=selector):
                            result = fixture.run_script(script, selector, *options, env=env)
                            self.assertEqual(result.returncode, 23, result.stderr)
                            record = json.loads(fixture.log.read_text())
                            self.assertEqual(record["args"], [role, *options])
                            self.assertNotEqual(record["uid"], 0)
                            self.assertNotIn("UNEXPECTED_DEPENDENCY_CALL", result.stderr)
                            if script == fixture.output:
                                self.assertEqual(record["temporary_mode"], 0o700)
                                self.assertFalse(Path(record["root"]).parent.exists())
        self.assertTrue(all(not Path(name).exists() for name in fixture.allocated.read_text().splitlines()))

    def test_conflicting_new_roles_are_rejected_before_unpacking_or_starting_application(self):
        fixture = self.fixture
        fixture.build()
        env = fixture.fake_runtime()
        pairs = [(first, second) for role in self.ROLES[1:]
                 for first, second in (("--operations", "--" + role), ("--" + role, "--operations"))]
        for script in (fixture.source / "bootstrap.sh", fixture.source / "install.sh", fixture.output):
            for first, second in pairs:
                with self.subTest(script=script.name, first=first):
                    result = fixture.run_script(script, first, second, env=env)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("只能在开头选择一次", result.stderr)
                    self.assertNotIn("UNEXPECTED_DEPENDENCY_CALL", result.stderr)
                    self.assertFalse(fixture.log.exists()); self.assertFalse(fixture.allocated.exists())

    def test_managed_acceptance_mac_launchers_preserve_arguments_exit_and_private_cleanup(self):
        fixture = self.fixture
        fixture.build()
        env = dict(fixture.fake_runtime("Darwin"), CGK_TEST_EXIT="23")
        options = ["--action", "status", "--state-dir", "/private/space and ' quote $(false)", "--no-prompt", "中文"]
        for script in (fixture.source / "bootstrap.sh", fixture.output):
            with self.subTest(script=script.name):
                result = fixture.run_script(script, "--desk-acceptance", *options, env=env)
                self.assertEqual(result.returncode, 23, result.stderr)
                record = json.loads(fixture.log.read_text())
                self.assertEqual(record["args"], ["desk-acceptance", *options])
                self.assertNotEqual(record["uid"], 0)
                self.assertNotIn("UNEXPECTED_DEPENDENCY_CALL", result.stderr)
                if script == fixture.output:
                    self.assertEqual(record["temporary_mode"], 0o700)
                    self.assertFalse(Path(record["root"]).parent.exists())
                    self.assertTrue(fixture.allocated.exists())
                    self.assertTrue(all(not Path(name).exists() for name in fixture.allocated.read_text().splitlines()))
                else:
                    self.assertFalse(fixture.allocated.exists())

    def test_browser_center_role_remains_supported_on_mac(self):
        fixture = self.fixture
        fixture.build()
        env = fixture.fake_runtime("Darwin")
        for script in (fixture.source / "bootstrap.sh", fixture.output):
            with self.subTest(script=script.name):
                result = fixture.run_script(script, "--operations", "--action", "status", env=env)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(fixture.log.read_text())["args"], ["operations", "--action", "status"])
                self.assertNotIn("UNEXPECTED_DEPENDENCY_CALL", result.stderr)

    def test_new_role_help_works_without_payload_or_application(self):
        fixture = self.fixture
        fixture.build()
        fixture.output.write_bytes(fixture.output.read_bytes().split(b"\n__CGK_PAYLOAD__\n", 1)[0] + b"\n")
        (fixture.source / "oneclick.py").unlink()
        env = fixture.fake_runtime()
        for script in (fixture.source / "bootstrap.sh", fixture.source / "install.sh", fixture.output):
            for role in ("--" + role for role in self.ROLES):
                with self.subTest(script=script.name, role=role):
                    result = fixture.run_script(script, role, "--help", env=env)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("运行与验收中心", result.stdout)
                    self.assertIn("受管工作区五步验收", result.stdout)
                    self.assertNotIn("UNEXPECTED_DEPENDENCY_CALL", result.stderr)
                    self.assertFalse(fixture.log.exists()); self.assertFalse(fixture.allocated.exists())


if __name__ == "__main__":
    unittest.main()

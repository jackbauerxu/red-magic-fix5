"""Personal installer contracts with a local fake CLI, never real sign-in.

The fixture executes real subprocesses and launcher quoting, while all official
CLI status, interactive login and version responses are synthetic. No network,
user credential files, actual official install or model invocation are used.
"""
import argparse
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from provisioning import claude_setup, personal_client as personal
from provisioning.common import (ActionRequired, InputCancelled, SetupError, json_object,
                                 private_dir, read_private, write_json, write_private)


class PersonalFixture(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.state = self.root / "personal"
        self.cli = self.root / "official-fixture"
        self.scenario = self.root / "fixture-scenario.json"
        self.calls_file = self.root / "fixture-calls.jsonl"
        self.toolkit = private_dir(self.root / "saved ' toolkit $HOME")
        write_private(self.toolkit / "oneclick.py", "import json,sys\nprint(json.dumps(sys.argv[1:]))\n")
        self.installer = SimpleNamespace(
            persist_source=mock.Mock(return_value=str(self.toolkit)),
            source_manifest=self.source_manifest,
            ask=mock.Mock(return_value=str(self.root)),
        )
        self.configure()
        self.cli.write_text(self.fixture_script())
        self.cli.chmod(0o700)
        # The container's immutable runtime belongs to a mapped service UID,
        # unlike a normal system/user install. Use our owned executable adapter
        # when testing the production launcher's interpreter ownership guard.
        self.python = self.root / "python-fixture"
        write_private(self.python, "#!/bin/sh\nexec " + shlex.quote(sys.executable) + " \"$@\"\n")
        self.python.chmod(0o700)
        self.patches = [mock.patch.object(personal, "_normal_user"),
                        mock.patch.object(claude_setup, "_normal_user"),
                        mock.patch.object(claude_setup, "_discover", return_value=self.cli),
                        mock.patch.object(personal.sys, "executable", str(self.python)),
                        mock.patch.object(personal.sys.stdin, "isatty", return_value=True)]
        self.output = io.StringIO()
        self.redirect = contextlib.redirect_stdout(self.output)
        self.redirect.__enter__()
        self.addCleanup(self.redirect.__exit__, None, None, None)
        self.patches.append(mock.patch.object(self.output, "isatty", return_value=True))
        for patcher in self.patches:
            patcher.start()
            self.addCleanup(patcher.stop)

    def source_manifest(self, directory):
        value = read_private(Path(directory) / "oneclick.py")
        return hashlib.sha256(value).hexdigest()[:16], ["oneclick.py"]

    def configure(self, **kwargs):
        value = {"version": "2.1.311", "loggedIn": True, "authMethod": "claude.ai",
                 "subscriptionType": "max", "login_code": 0, "login_marks_ready": True}
        value.update(kwargs)
        write_json(self.scenario, value)

    def fixture_script(self):
        return f'''#!{sys.executable}
import json, os, pathlib, sys
scenario = pathlib.Path({str(self.scenario)!r})
calls = pathlib.Path({str(self.calls_file)!r})
value = json.loads(scenario.read_text())
args = sys.argv[1:]
if args == ["--version"]:
    print(value["version"] + " (Claude Code)")
    raise SystemExit(0)
with calls.open("a") as stream:
    stream.write(json.dumps({{"argv": args, "environment": dict(os.environ), "cwd": os.getcwd()}}) + "\\n")
if args[:2] != ["--setting-sources", "user"]:
    raise SystemExit(91)
action = args[2:]
if action[:1] == ["--settings"]:
    if len(action) != 2:
        raise SystemExit(93)
    settings = json.loads(action[1])
    if settings != {{"enabledPlugins": {{"telegram@claude-plugins-official": False, "discord@claude-plugins-official": False}}}}:
        raise SystemExit(94)
    action = []
if action == ["auth", "status"]:
    if "raw_status" in value:
        print(value["raw_status"])
        raise SystemExit(value.get("status_code", 0))
    status = {{"loggedIn": value["loggedIn"], "authMethod": value["authMethod"],
               "subscriptionType": value.get("subscriptionType"),
               "configDirectory": os.environ["CLAUDE_CONFIG_DIR"],
               "email": "PRIVATE-EMAIL@example.test", "orgId": "PRIVATE-ORG", "token": "PRIVATE-TOKEN"}}
    status.update(value.get("status_override", {{}}))
    for key in value.get("status_remove", []):
        status.pop(key, None)
    print(json.dumps(status))
    raise SystemExit(value.get("status_code", 0 if value["loggedIn"] else 1))
if action == ["auth", "login"]:
    if value["login_marks_ready"]:
        value["loggedIn"], value["authMethod"] = True, "claude.ai"
        scenario.write_text(json.dumps(value))
    raise SystemExit(value["login_code"])
if action == []:
    raise SystemExit(value.get("session_code", 0))
raise SystemExit(92)
'''

    def args(self, action="install", *extra):
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="role", required=True)
        personal.add_parser(sub)
        return parser.parse_args(["personal", "--state-dir", str(self.state), "--action", action,
                                  "--simple", *extra])

    def run_action(self, action="install", *extra):
        return personal.run(self.args(action, *extra), self.installer)

    def calls(self):
        if not self.calls_file.exists():
            return []
        return [json.loads(line) for line in self.calls_file.read_text().splitlines()]

    def actions(self):
        return [([] if call["argv"][2:3] == ["--settings"] else call["argv"][2:]) for call in self.calls()]

    def journal(self):
        return json_object(read_private(self.state / "installer.json"))


class PersonalInstallTests(PersonalFixture):
    def test_fresh_personal_install_requires_no_gateway_or_api_inputs(self):
        self.configure(loggedIn=False, authMethod="none")
        self.assertEqual(self.run_action(), 0)
        self.assertEqual(self.actions(), [["auth", "status"], ["auth", "login"], ["auth", "status"]])
        self.installer.persist_source.assert_called_once_with("client")
        journal = self.journal()
        self.assertEqual(journal["role"], "personal")
        self.assertEqual(journal["status"], "complete")
        self.assertFalse(journal["summary"]["inference_tested"])
        self.assertFalse(journal["summary"]["remote_entitlement_checked"])
        self.assertTrue((self.state / personal.LAUNCHER_NAME).stat().st_mode & 0o100)
        for name in ("cage", "updates", "profiles", "gateway", "connection.json"):
            self.assertFalse((self.state / name).exists())
        serialized = json.dumps(journal) + self.output.getvalue()
        for private in ("PRIVATE-EMAIL", "PRIVATE-ORG", "PRIVATE-TOKEN"):
            self.assertNotIn(private, serialized)

    def test_existing_personal_login_is_rechecked_without_relogin(self):
        self.run_action()
        self.run_action()
        self.assertEqual(self.actions(), [["auth", "status"], ["auth", "status"]])
        self.assertEqual(personal.read_installation(self.state)["status"], "complete")

    def test_no_prompt_prepares_launcher_but_does_not_login_or_claim_ready(self):
        self.configure(loggedIn=False, authMethod="none")
        with self.assertRaises(ActionRequired):
            self.run_action("install", "--no-prompt")
        self.assertEqual(self.actions(), [["auth", "status"]])
        self.assertTrue((self.state / personal.LAUNCHER_NAME).is_file())
        self.assertEqual(self.journal()["status"], "action_required")
        self.assertNotIn("summary", self.journal())

    def test_nonterminal_login_never_reads_codes_or_switches_to_api_key(self):
        self.configure(loggedIn=False, authMethod="none")
        with mock.patch.object(personal.sys.stdin, "isatty", return_value=False), self.assertRaises(ActionRequired):
            self.run_action()
        self.assertEqual(self.actions(), [["auth", "status"]])
        self.installer.ask.assert_not_called()

    def test_zero_login_exit_requires_verified_post_login_status(self):
        self.configure(loggedIn=False, authMethod="none", login_marks_ready=False)
        with self.assertRaisesRegex(ActionRequired, "尚未验证到登录成功"):
            self.run_action()
        self.assertEqual(self.actions(), [["auth", "status"], ["auth", "login"], ["auth", "status"]])
        self.assertEqual(self.journal()["status"], "action_required")
        self.assertNotIn("summary", self.journal())

    def test_official_login_cancel_is_preserved_and_retry_resumes(self):
        self.configure(loggedIn=False, authMethod="none", login_code=130, login_marks_ready=False)
        with self.assertRaises(InputCancelled):
            self.run_action()
        self.assertEqual(self.journal()["status"], "action_required")
        before = (self.state / "application/selection.json").read_bytes()
        self.configure(loggedIn=False, authMethod="none")
        self.run_action()
        self.assertEqual((self.state / "application/selection.json").read_bytes(), before)
        self.assertEqual(self.journal()["status"], "complete")

    def test_explicit_login_recovers_from_an_accidental_console_method(self):
        self.run_action()
        self.configure(authMethod="api_key")
        with self.assertRaises(ActionRequired):
            self.run_action("status")
        self.assertNotIn("summary", self.journal())
        self.run_action("login")
        self.assertEqual(self.actions()[-2:], [["auth", "login"], ["auth", "status"]])

    def test_older_cli_pauses_without_replacing_or_logging_in(self):
        self.configure(version="2.1.267")
        original = self.cli.read_bytes()
        with self.assertRaisesRegex(ActionRequired, "2.1.268"):
            self.run_action()
        self.assertEqual(self.cli.read_bytes(), original)
        self.assertEqual(self.calls(), [])
        self.assertFalse((self.state / personal.LAUNCHER_NAME).exists())

    def test_source_is_saved_before_preparing_application(self):
        def ensure(*args, **kwargs):
            self.installer.persist_source.assert_called_once_with("client")
            raise claude_setup.ClaudeSetupError("fixture unavailable")
        with mock.patch.object(claude_setup, "ensure_application", side_effect=ensure), self.assertRaises(ActionRequired):
            self.run_action()
        self.assertEqual(self.journal()["status"], "action_required")
        self.assertEqual(self.calls(), [])


class PersonalAuthBoundaryTests(PersonalFixture):
    def test_invalid_status_contracts_fail_closed_without_login_or_session(self):
        invalid = [
            {"status_override": {"loggedIn": "true"}},
            {"status_remove": ["configDirectory"]},
            {"status_override": {"configDirectory": str(self.root / "gateway")}},
            {"status_code": 1},
            {"status_override": {"authMethod": "api_key"}},
            {"status_override": {"authMethod": "oauth_token"}},
            {"status_override": {"authMethod": "api_key_helper"}},
            {"status_override": {"authMethod": "third_party"}},
            {"status_override": {"authMethod": []}},
            {"raw_status": "PRIVATE-TOKEN not json"},
            {"raw_status": '{"loggedIn":true,"loggedIn":false}'},
        ]
        for scenario in invalid:
            self.configure(**scenario)
            with self.subTest(scenario=scenario), self.assertRaises(ActionRequired):
                self.run_action()
            self.assertEqual(self.journal()["status"], "action_required")
            self.assertNotIn("summary", self.journal())
        self.assertTrue(all(action == ["auth", "status"] for action in self.actions()))
        self.assertNotIn("PRIVATE-TOKEN", self.output.getvalue() + json.dumps(self.journal()))

    def test_unknown_subscription_metadata_is_not_echoed_or_required(self):
        for value in ("PRIVATE-TOKEN", ["unexpected"], {"nested": "PRIVATE-TOKEN"}, None):
            self.configure(subscriptionType=value)
            self.run_action()
            self.assertIsNone(self.journal()["summary"]["authentication"]["subscriptionType"])
        self.assertNotIn("PRIVATE-TOKEN", self.output.getvalue() + json.dumps(self.journal()))

    def test_child_environment_excludes_api_gateway_federation_and_provider_switches(self):
        original = dict(os.environ)
        contamination = {
            "ANTHROPIC_API_KEY": "private-api", "ANTHROPIC_BASE_URL": "https://private-gateway.test",
            "ANTHROPIC_AUTH_TOKEN": "private-auth", "ANTHROPIC_CONFIG_DIR": str(self.root / "old-profiles"),
            "ANTHROPIC_PROFILE": "company", "CLAUDE_CONFIG_DIR": str(self.root / "old-claude"),
            "CLAUDE_CODE_OAUTH_TOKEN": "private-oauth", "CLAUDE_CODE_USE_BEDROCK": "1",
            "CLAUDE_CODE_USE_VERTEX": "1", "CLAUDE_CODE_USE_FOUNDRY": "1",
            "CLAUDE_CODE_USE_ANTHROPIC_AWS": "1", "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD": "1",
            "CLAUDE_CODE_USE_MANTLE": "1", "CAGE_CLAUDE_ACCOUNT": "shared",
            "AWS_BEARER_TOKEN_BEDROCK": "private-cloud", "GOOGLE_APPLICATION_CREDENTIALS": "private-path",
            "NODE_OPTIONS": "--require=/untrusted", "BASH_ENV": "/untrusted", "PYTHONPATH": "/untrusted",
            "HTTPS_PROXY": "http://127.0.0.1:7890", "LC_MESSAGES": "C", "TERM": "xterm",
        }
        with mock.patch.dict(os.environ, contamination):
            self.run_action()
            self.assertEqual(os.environ["ANTHROPIC_API_KEY"], "private-api")
        self.assertEqual(dict(os.environ), original)
        env = self.calls()[0]["environment"]
        for key in contamination:
            if key not in {"CLAUDE_CONFIG_DIR", "ANTHROPIC_CONFIG_DIR", "HTTPS_PROXY", "LC_MESSAGES", "TERM"}:
                self.assertNotIn(key, env)
        self.assertEqual(env["CLAUDE_CONFIG_DIR"], str(self.state / "claude-config"))
        self.assertEqual(env["ANTHROPIC_CONFIG_DIR"], str(self.state / "anthropic-profiles"))
        self.assertEqual(env["HTTPS_PROXY"], contamination["HTTPS_PROXY"])

    def test_existing_gateway_and_global_claude_state_are_not_rewritten(self):
        old_home = private_dir(self.root / "user-home")
        files = {
            old_home / ".claude/settings.json": b'{"env":{"ANTHROPIC_BASE_URL":"https://old.test"}}',
            old_home / ".claude/.credentials.json": b"DO-NOT-READ-EXISTING-CREDENTIALS",
            old_home / ".claude.json": b"DO-NOT-CHANGE-EXISTING-GLOBAL-STATE",
            old_home / ".config/anthropic/active_config": b"default",
            old_home / ".config/anthropic/configs/default": b"DO-NOT-READ-FEDERATION-CREDENTIALS",
            old_home / ".config/red-magic/gateway/connection.json": b"DO-NOT-READ-GATEWAY-KEY",
        }
        for file, content in files.items():
            write_private(file, content)
        with mock.patch.dict(os.environ, {"HOME": str(old_home)}):
            self.run_action()
        for file, original in files.items():
            self.assertEqual(file.read_bytes(), original)
        self.assertNotIn("DO-NOT-", self.output.getvalue() + (self.state / "installer.json").read_text())

    def test_project_api_settings_do_not_get_loaded_by_personal_session(self):
        project = private_dir(self.root / "project")
        original = '{"env":{"ANTHROPIC_API_KEY":"PRIVATE-PROJECT-KEY"}}'
        write_private(project / ".claude/settings.json", original)
        self.run_action()
        self.run_action("start", "--project", str(project))
        session = self.calls()[-1]
        self.assertEqual(session["argv"][:3], ["--setting-sources", "user", "--settings"])
        self.assertEqual(json.loads(session["argv"][3]), {"enabledPlugins": {
            "telegram@claude-plugins-official": False, "discord@claude-plugins-official": False}})
        self.assertEqual(session["cwd"], str(project))
        self.assertEqual((project / ".claude/settings.json").read_text(), original)

    def test_personal_settings_route_conflict_pauses_without_echoing_values(self):
        self.run_action()
        for value in ({"env": {"ANTHROPIC_BASE_URL": "https://PRIVATE-TOKEN.test"}},
                      {"apiKeyHelper": "echo PRIVATE-TOKEN"},
                      {"env": {"CLAUDE_CODE_USE_BEDROCK": "1"}},
                      {"forceLoginMethod": "console"}):
            settings = self.state / "claude-config/settings.json"
            write_json(settings, value)
            before = settings.read_bytes()
            count = len(self.calls())
            with self.subTest(value=value), self.assertRaises(ActionRequired):
                self.run_action("start", "--project", str(self.root))
            self.assertEqual(len(self.calls()), count)
            self.assertEqual(settings.read_bytes(), before)
        self.assertNotIn("PRIVATE-TOKEN", self.output.getvalue() + json.dumps(self.journal()))

    def test_private_federation_profile_is_not_opened_or_adopted(self):
        self.run_action()
        profile = self.state / "anthropic-profiles/active_config"
        write_private(profile, "DO-NOT-READ-PROFILE")
        with self.assertRaises(ActionRequired):
            self.run_action("status")
        self.assertNotIn("DO-NOT-READ-PROFILE", self.output.getvalue() + json.dumps(self.journal()))


class PersonalFastFlowTests(PersonalFixture):
    def test_first_use_prepares_logs_in_selects_and_opens_in_one_invocation(self):
        project = private_dir(self.root / "first project")
        self.installer.ask.return_value = str(project)
        self.configure(loggedIn=False, authMethod="none")
        self.assertEqual(self.run_action("use"), 0)
        self.assertEqual(self.actions(), [["auth", "status"], ["auth", "login"], ["auth", "status"], []])
        self.installer.ask.assert_called_once()
        self.assertEqual(self.calls()[-1]["cwd"], str(project))
        record = personal.read_installation(self.state)
        self.assertEqual(record["last_project"], str(project))
        self.assertTrue(record["project_available"])
        self.assertFalse(self.journal()["summary"]["inference_tested"])
        self.assertFalse(self.journal()["last_session"]["inference_verified"])
        for call in self.calls():
            self.assertNotIn("-p", call["argv"])
            self.assertNotIn("--print", call["argv"])

    def test_personal_parser_defaults_to_shortest_use_path(self):
        parser = argparse.ArgumentParser()
        personal.add_parser(parser.add_subparsers(dest="role", required=True))
        self.assertEqual(parser.parse_args(["personal"]).action, "use")

    def test_later_use_rechecks_login_without_reasking_for_project_or_reinstalling_cli(self):
        project = private_dir(self.root / "remembered")
        self.run_action("use", "--project", str(project))
        selection = (self.state / "application/selection.json").read_bytes()
        self.installer.ask.reset_mock()
        with mock.patch.object(claude_setup, "ensure_application", wraps=claude_setup.ensure_application) as ensure:
            self.assertEqual(self.run_action("use"), 0)
        self.assertEqual(self.actions()[-2:], [["auth", "status"], []])
        self.installer.ask.assert_not_called()
        self.assertFalse(ensure.call_args.kwargs["install_missing"])
        self.assertEqual((self.state / "application/selection.json").read_bytes(), selection)
        self.assertEqual(self.calls()[-1]["cwd"], str(project))

    def test_explicit_choose_project_updates_the_next_fast_launch(self):
        first = private_dir(self.root / "first")
        second = private_dir(self.root / "second")
        self.run_action("use", "--project", str(first))
        self.installer.ask.return_value = str(second)
        self.run_action("choose-project")
        self.installer.ask.assert_called_once()
        self.installer.ask.reset_mock()
        self.run_action("use")
        self.installer.ask.assert_not_called()
        self.assertEqual(self.calls()[-1]["cwd"], str(second))
        self.assertEqual(self.journal()["last_project"], str(second))

    def test_deleted_project_prompts_for_replacement_and_never_uses_cwd(self):
        first = private_dir(self.root / "deleted")
        second = private_dir(self.root / "replacement")
        self.run_action("use", "--project", str(first))
        first.rmdir()
        self.assertFalse(personal.read_installation(self.state)["project_available"])
        self.installer.ask.return_value = str(second)
        self.run_action("use")
        self.installer.ask.assert_called_once()
        self.assertEqual(self.calls()[-1]["cwd"], str(second))

    def test_deleted_project_noninteractive_does_not_choose_or_launch(self):
        project = private_dir(self.root / "deleted")
        self.run_action("use", "--project", str(project))
        project.rmdir()
        count = len(self.calls())
        with mock.patch.object(personal.sys.stdin, "isatty", return_value=False), self.assertRaises(ActionRequired):
            self.run_action("use")
        self.assertEqual(self.actions()[count:], [["auth", "status"]])
        self.installer.ask.assert_not_called()

    def test_first_project_cancel_keeps_finished_auth_and_resumes_without_login(self):
        self.configure(loggedIn=False, authMethod="none")
        self.installer.ask.return_value = "q"
        with self.assertRaises(InputCancelled):
            self.run_action("use")
        self.assertEqual(self.journal()["status"], "complete")
        self.assertNotIn("last_project", self.journal())
        self.assertNotIn([], self.actions())
        project = private_dir(self.root / "chosen later")
        self.run_action("use", "--project", str(project))
        self.assertEqual(self.actions()[-2:], [["auth", "status"], []])

    def test_first_prompt_offers_specific_project_and_explicitly_creates_only_that_default(self):
        home = private_dir(self.root / "user-home")
        self.installer.ask.side_effect = lambda prompt, default, **kwargs: default
        with mock.patch.dict(os.environ, {"HOME": str(home)}):
            self.run_action("use")
        project = home / "Projects/Red-Magic"
        self.assertTrue(project.is_dir())
        self.assertIn("回车创建", self.installer.ask.call_args.args[0])
        self.assertEqual(self.installer.ask.call_args.args[1], str(project))
        self.assertEqual(self.calls()[-1]["cwd"], str(project))
        self.assertNotEqual(self.calls()[-1]["cwd"], str(Path.cwd()))

    def test_explicit_missing_project_is_not_created(self):
        missing = self.root / "not authorized to create"
        with self.assertRaises(ActionRequired):
            self.run_action("use", "--project", str(missing))
        self.assertFalse(missing.exists())
        self.assertNotIn([], self.actions())

    def test_root_home_foreign_and_symlink_projects_are_rejected(self):
        project = private_dir(self.root / "real")
        linked = self.root / "linked"
        linked.symlink_to(project, target_is_directory=True)
        for value in (str(Path.home()), "/", str(linked)):
            with self.subTest(value=value), self.assertRaises(SetupError):
                personal._project_path(value)
        with mock.patch.object(personal.os, "geteuid", return_value=os.geteuid() + 1), self.assertRaises(ActionRequired):
            personal._project_path(str(project))

    def test_replaced_project_symlink_is_not_implicitly_followed(self):
        original = private_dir(self.root / "original")
        other = private_dir(self.root / "other")
        self.run_action("use", "--project", str(original))
        original.rmdir()
        original.symlink_to(other, target_is_directory=True)
        self.installer.ask.return_value = "q"
        before = len(self.calls())
        with self.assertRaises(InputCancelled):
            self.run_action("use")
        self.assertEqual(self.actions()[before:], [["auth", "status"]])

    def test_use_updates_persisted_toolkit_but_preserves_cli_selection_and_login(self):
        project = private_dir(self.root / "project")
        self.run_action("use", "--project", str(project))
        selection = (self.state / "application/selection.json").read_bytes()
        next_toolkit = private_dir(self.root / "next toolkit")
        write_private(next_toolkit / "oneclick.py", "import json,sys\nprint(json.dumps(sys.argv[1:]))\n# next\n")
        self.installer.persist_source.return_value = str(next_toolkit)
        self.run_action("use")
        self.assertEqual(self.journal()["toolkit_directory"], str(next_toolkit))
        self.assertIn(str(next_toolkit / "oneclick.py"), (self.state / personal.LAUNCHER_NAME).read_text())
        self.assertEqual((self.state / "application/selection.json").read_bytes(), selection)
        self.assertEqual(self.actions()[-2:], [["auth", "status"], []])

    def test_use_upgrades_owned_legacy_launcher_without_overwriting_changes(self):
        self.run_action()
        target = self.state / personal.LAUNCHER_NAME
        legacy = target.read_text().replace("--action use", "--action start")
        write_private(target, legacy)
        target.chmod(0o700)
        data = self.journal()
        data["launcher_sha256"] = hashlib.sha256(legacy.encode()).hexdigest()
        write_json(self.state / "installer.json", data)
        self.run_action("use", "--project", str(self.root))
        self.assertIn("--action use", target.read_text())
        write_private(target, "unexpected change\n")
        self.installer.persist_source.reset_mock()
        with self.assertRaises(SetupError):
            self.run_action("use")
        self.installer.persist_source.assert_not_called()
        self.assertEqual(target.read_text(), "unexpected change\n")

    def test_use_does_not_downgrade_toolkit(self):
        self.installer.VERSION = "4.10.0"
        self.run_action("use", "--project", str(self.root))
        self.installer.VERSION = "4.9.0"
        with self.assertRaisesRegex(ActionRequired, "较新的"):
            self.run_action("use")
        self.assertEqual(self.journal()["toolkit_version"], "4.10.0")

    def test_no_prompt_use_never_starts_a_model_session(self):
        with self.assertRaises(ActionRequired):
            self.run_action("use", "--no-prompt", "--project", str(self.root))
        self.assertEqual(self.actions(), [["auth", "status"]])
        self.installer.ask.assert_not_called()

    def test_session_nonzero_is_returned_and_never_reported_as_task_acceptance(self):
        self.configure(session_code=17)
        self.assertEqual(self.run_action("use", "--project", str(self.root)), 17)
        outcome = self.journal()["last_session"]
        self.assertEqual(outcome["status"], "failed")
        self.assertEqual(outcome["exit_code"], 17)
        self.assertFalse(outcome["inference_verified"])
        self.assertFalse(self.journal()["summary"]["inference_tested"])

    def test_installation_lock_is_released_for_the_interactive_project_session(self):
        original = personal._interactive
        def run(argv, plan, cwd):
            if "--settings" in argv:
                with personal.lock(self.state):
                    pass
            return original(argv, plan, cwd)
        with mock.patch.object(personal, "_interactive", side_effect=run):
            self.assertEqual(self.run_action("use", "--project", str(self.root)), 0)

    def test_project_metadata_rejects_nonstring_record(self):
        self.run_action()
        data = self.journal()
        data["last_project"] = {"secret": "PRIVATE-PROJECT-TOKEN"}
        write_json(self.state / "installer.json", data)
        with self.assertRaises(SetupError):
            personal.read_installation(self.state)
        self.assertNotIn("PRIVATE-PROJECT-TOKEN", self.output.getvalue())


class PersonalStateAndLauncherTests(PersonalFixture):
    def test_status_on_missing_install_does_not_create_state_or_download(self):
        self.assertIsNone(personal.read_installation(self.state))
        with self.assertRaises(ActionRequired):
            self.run_action("status")
        self.assertFalse(self.state.exists())
        self.installer.persist_source.assert_not_called()
        self.assertEqual(self.calls(), [])

    def test_existing_other_role_is_not_taken_over(self):
        write_json(self.state / "installer.json", {"schema": 1, "role": "local-server",
                   "identity": str(self.state), "stages": {}, "plan": {}, "status": "complete"})
        before = (self.state / "installer.json").read_bytes()
        with self.assertRaises(SetupError):
            self.run_action()
        self.assertEqual((self.state / "installer.json").read_bytes(), before)
        self.installer.persist_source.assert_not_called()

    def test_existing_unknown_state_and_symlink_are_rejected(self):
        write_private(self.state / "keep.txt", "keep")
        with self.assertRaises(SetupError):
            self.run_action()
        self.assertEqual((self.state / "keep.txt").read_text(), "keep")
        other = self.root / "state-link"
        other.symlink_to(self.state, target_is_directory=True)
        with self.assertRaises(SetupError):
            personal.run(self.args("install", "--state-dir", str(other)), self.installer)
        self.installer.persist_source.assert_not_called()

    def test_resume_does_not_change_the_selected_binary(self):
        self.run_action()
        with self.assertRaises(SetupError):
            self.run_action("install", "--claude-bin", str(self.root / "different"))
        self.assertEqual(self.journal()["plan"]["requested_binary"], None)

    def test_launcher_uses_persistent_quoted_paths_and_rejects_python_env_injection(self):
        self.run_action()
        target = self.state / personal.LAUNCHER_NAME
        process = subprocess.run([str(target), "--project", str(self.root / "my project")],
                                 capture_output=True, text=True, check=False,
                                 env={**os.environ, "PYTHONPATH": "/untrusted", "PYTHONHOME": "/nonexistent"})
        self.assertEqual(process.returncode, 0, process.stderr)
        args = json.loads(process.stdout)
        self.assertEqual(args[:6], ["personal", "--action", "use", "--state-dir", str(self.state), "--simple"])
        self.assertEqual(args[-2:], ["--project", str(self.root / "my project")])
        self.assertNotIn(str(Path.cwd()), target.read_text())

    def test_changed_launcher_is_not_overwritten_or_executed(self):
        self.run_action()
        launcher = self.state / personal.LAUNCHER_NAME
        write_private(launcher, "do not overwrite me\n")
        with self.assertRaises(SetupError):
            self.run_action()
        self.assertEqual(launcher.read_text(), "do not overwrite me\n")
        with self.assertRaises(SetupError):
            self.run_action("start", "--project", str(self.root))

    def test_changed_source_pointer_or_source_hash_is_refused(self):
        self.run_action()
        source = self.toolkit / "oneclick.py"
        write_private(source, "raise RuntimeError('changed')\n")
        with self.assertRaises(SetupError):
            self.run_action("start", "--project", str(self.root))
        data = self.journal()
        data["toolkit_directory"] = str(self.root / "missing-toolkit")
        write_json(self.state / "installer.json", data)
        with self.assertRaises(SetupError):
            self.run_action("status")

    def test_no_prompt_start_cannot_open_model_session(self):
        self.run_action()
        with self.assertRaises(ActionRequired):
            self.run_action("start", "--no-prompt", "--project", str(self.root))
        self.assertNotIn([], self.actions())

    def test_project_cancel_leaves_installed_files_and_does_not_start_session(self):
        self.run_action()
        self.installer.ask.return_value = "q"
        with self.assertRaises(InputCancelled):
            self.run_action("start")
        self.assertTrue((self.state / personal.LAUNCHER_NAME).is_file())
        self.assertNotIn([], self.actions())
        self.assertEqual(personal.read_installation(self.state)["status"], "complete")
        self.installer.ask.return_value = "0"
        with self.assertRaises(InputCancelled):
            self.run_action("start")
        self.assertEqual(personal.read_installation(self.state)["status"], "complete")

    def test_dragged_project_accepts_quoted_or_escaped_spaces_without_shell(self):
        project = private_dir(self.root / "a project $HOME")
        self.run_action()
        for typed in (str(project), "'" + str(project) + "'", str(project).replace(" ", "\\ ")):
            self.installer.ask.return_value = typed
            self.run_action("start")
            self.assertEqual(self.calls()[-1]["cwd"], str(project))

    def test_only_explicit_start_opens_blank_interactive_cli(self):
        self.run_action()
        self.run_action("status")
        self.assertNotIn([], self.actions())
        self.run_action("start", "--project", str(self.root))
        self.assertEqual(self.actions()[-1], [])
        for call in self.calls():
            self.assertNotIn("-p", call["argv"])
            self.assertNotIn("--print", call["argv"])
            self.assertNotIn("--console", call["argv"])
            self.assertNotIn("setup-token", call["argv"])


if __name__ == "__main__":
    unittest.main()

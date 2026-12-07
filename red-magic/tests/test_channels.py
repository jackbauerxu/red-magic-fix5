"""Synthetic-only channel integration; no real bot, login or model is used."""
import argparse
import contextlib
import getpass
import io
import json
import os
from pathlib import Path
import pty
import select
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock
import urllib.error
import warnings

from provisioning import channels
from provisioning.common import ActionRequired, InputCancelled, SetupError, write_json, write_private

REAL_DEPENDENCIES = channels._dependencies


TOKEN = "123456789:" + "FAKE_PRIVATE_TOKEN_" * 3
DISCORD_TOKEN = "FAKE_DISCORD_PRIVATE_TOKEN_" * 3


class Terminal(io.StringIO):
    def isatty(self):
        return True


class ChannelFixture(unittest.TestCase):
    def setUp(self):
        previous_umask = os.umask(0o077)
        self.addCleanup(os.umask, previous_umask)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.home = self.root / "home"
        self.home.mkdir(mode=0o700)
        self.state = self.home / "personal"
        self.state.mkdir(mode=0o700)
        self.toolkit = self.home / "toolkit"
        self.toolkit.mkdir(mode=0o700)
        (self.toolkit / "oneclick.py").write_text("# synthetic, never executed\n")
        self.bun = self.home / "bun"
        self.bun.write_text("# synthetic, never executed\n")
        self.bun.chmod(0o700)
        self.python = self.home / "python"
        self.python.write_text("# fixture interpreter; launchers are never executed\n")
        self.python.chmod(0o700)
        self.patch(channels.sys, "executable", str(self.python))
        self.plan = {"schema": 1, "config_directory": str(self.state / "claude-config"),
                     "anthropic_directory": str(self.state / "anthropic-profiles"),
                     "application_directory": str(self.state / "application"),
                     "requested_binary": None, "claude_version": None}
        for name in ("config_directory", "anthropic_directory", "application_directory"):
            Path(self.plan[name]).mkdir(mode=0o700)
        self.context = {"state": self.state, "plan": self.plan, "application": {"binary": str(self.bun), "version": "2.1.268"},
                        "toolkit": self.toolkit, "manifest": "f" * 16}
        self.token_file = self.home / "token"
        write_private(self.token_file, TOKEN + "\n")
        self.output = Terminal()
        redirect = contextlib.redirect_stdout(self.output)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)
        self.patch(channels.Path, "home", return_value=self.home)
        self.patch(channels.sys, "stdin", Terminal())
        self.patch(channels.personal_client, "_normal_user")
        self.context_mock = self.patch(channels, "_context", return_value=self.context)
        self.cleanup = self.patch(channels.pre_use_cleanup, "ensure_before_use", return_value={"status": "not_applicable"})
        self.identity = self.patch(channels, "_telegram_identity", return_value={"bot_id": "123456789", "bot_username": "fixture_bot"})
        self.dependencies = self.patch(channels, "_dependencies", side_effect=self.deps)
        self.launch = self.patch(channels, "_launch", return_value=0)
        self.installer = types.SimpleNamespace(main=mock.Mock(return_value=0))
        self.args = argparse.Namespace(action="setup", provider="telegram", state_dir=str(self.state), project=str(self.root),
            token_file=str(self.token_file), owner_id="42", no_prompt=False, simple=True, pre_use_cleanup="auto")

    def patch(self, target, name, *args, **kwargs):
        patcher = mock.patch.object(target, name, *args, **kwargs)
        mocked = patcher.start()
        self.addCleanup(patcher.stop)
        return mocked

    def deps(self, context, provider, *, install):
        return ({"status": "runtime_ready", "binary": str(self.bun), "version": "1.3.14"},
                {"status": "plugin_ready", "provider": provider, "plugin_id": provider + "@claude-plugins-official",
                 "reviewed_commit": "a" * 40, "enabled": False, "verified": True},
                channels._child_environment(context, self.bun))

    def run_action(self, action, **kwargs):
        args = argparse.Namespace(**{**vars(self.args), "action": action, **kwargs})
        if action != "setup":
            args.token_file = args.owner_id = None
        return channels.run(args, self.installer)

    def config(self):
        return channels._read_config(self.state, self.args.provider)


class SetupTests(ChannelFixture):
    def test_setup_is_local_configuration_and_never_starts_or_sends(self):
        self.assertEqual(self.run_action("setup"), 0)
        self.launch.assert_not_called()
        self.assertEqual(self.config()["lifecycle"], "configured")
        self.assertEqual(self.config()["owner_id"], "42")
        self.assertTrue(self.config()["enabled"])
        self.assertFalse(self.config()["message_delivery_tested"])
        directory, state = channels._paths(self.state, "telegram")
        self.assertEqual(json.loads((state / "access.json").read_text()), channels._access("42"))
        self.assertEqual(channels._load_token(self.state, "telegram"), TOKEN)
        for item in (directory / "config.json", state / ".env", state / "access.json"):
            self.assertEqual(stat.S_IMODE(item.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(state.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((directory / channels.LAUNCHER).stat().st_mode), 0o700)
        self.assertNotIn(TOKEN, self.output.getvalue())
        self.assertNotIn(TOKEN, json.dumps(self.config()))
        self.assertIn("BotFather", self.output.getvalue())
        self.assertIn("personal", self.installer.main.call_args.args[0])
        self.dependencies.assert_called_once_with(self.context, "telegram", install=True)

    def test_discord_writes_only_our_state_and_does_not_run_legacy_skills(self):
        self.args.provider = "discord"
        write_private(self.token_file, DISCORD_TOKEN)
        legacy = self.home / ".claude/channels/discord"
        legacy.mkdir(parents=True)
        (legacy / "sentinel").write_text("keep")
        self.run_action("setup")
        self.identity.assert_not_called()
        self.assertEqual(channels._load_token(self.state, "discord"), DISCORD_TOKEN)
        self.assertEqual(list(item.name for item in legacy.iterdir()), ["sentinel"])
        self.assertNotIn("/discord:configure", self.output.getvalue())
        self.assertIn("Message Content Intent", self.output.getvalue())

    def test_no_prompt_with_file_and_explicit_owner_configures_without_terminal_input(self):
        with mock.patch.object(channels.sys, "stdin", io.StringIO()), mock.patch("builtins.input") as prompt:
            self.run_action("setup", no_prompt=True)
        prompt.assert_not_called()
        self.launch.assert_not_called()
        self.assertIn("--no-prompt", self.installer.main.call_args.args[0])

    def test_hidden_token_input_refuses_getpass_echo_fallback(self):
        def no_tty(_):
            warnings.warn("will echo", getpass.GetPassWarning)
            raise AssertionError("must stop before echoed read")
        with mock.patch.object(channels.getpass, "getpass", side_effect=no_tty), self.assertRaises(ActionRequired):
            self.run_action("setup", token_file=None)
        self.launch.assert_not_called()
        self.assertIsNone(channels._read_config(self.state, "telegram", missing=True))

    def test_invalid_token_owner_and_public_or_linked_file_are_refused(self):
        for token in ("bad", TOKEN + "\nINJECT=1", TOKEN + "\x1b[31m"):
            write_private(self.token_file, token)
            with self.subTest(token=token), self.assertRaises(SetupError):
                self.run_action("setup")
        write_private(self.token_file, TOKEN)
        self.token_file.chmod(0o644)
        with self.assertRaises(SetupError):
            self.run_action("setup")
        self.token_file.chmod(0o600)
        link = self.home / "linked-token"
        link.symlink_to(self.token_file)
        with self.assertRaises(SetupError):
            self.run_action("setup", token_file=str(link))
        for owner in ("0", "-1", "42\n77", "@name", True):
            with self.subTest(owner=owner), self.assertRaises(SetupError):
                self.run_action("setup", owner_id=owner)
        self.launch.assert_not_called()

    def test_failed_personal_install_does_not_continue(self):
        self.installer.main.return_value = 10
        with self.assertRaises(ActionRequired):
            self.run_action("setup")
        self.context_mock.assert_not_called()
        self.identity.assert_not_called()

    def test_random_binding_reads_updates_and_requires_owner_confirmation(self):
        code = "/status RM-" + "b" * 20
        update = {"message": {"text": code, "date": 12345, "from": {"id": 77, "is_bot": False},
                              "entities": [{"type": "bot_command", "offset": 0, "length": 7}],
                              "chat": {"id": 77, "type": "private"}}}
        with mock.patch.object(channels.secrets, "token_hex", return_value="b" * 20), \
             mock.patch.object(channels.time, "time", return_value=12345), \
             mock.patch.object(channels, "_telegram", return_value=[update]) as api, \
             mock.patch("builtins.input", side_effect=["", ""]):
            self.run_action("setup", owner_id=None)
        self.assertEqual(self.config()["owner_id"], "77")
        api.assert_called_once_with(TOKEN, "getUpdates", {"limit": 100, "timeout": 15})
        self.launch.assert_not_called()

    def test_cancel_binding_does_not_leave_a_token_or_config(self):
        with mock.patch("builtins.input", return_value="q"), self.assertRaises(InputCancelled):
            self.run_action("setup", owner_id=None)
        directory, state = channels._paths(self.state, "telegram")
        self.assertFalse((state / ".env").exists())
        self.assertFalse((directory / "config.json").exists())

    def test_partial_setup_is_disabled_and_can_resume(self):
        real_write = channels.write_private
        failed = False
        def failing(target, content):
            nonlocal failed
            if Path(target).name == ".env" and not failed:
                failed = True
                raise OSError("fixture write failure")
            return real_write(target, content)
        with mock.patch.object(channels, "write_private", side_effect=failing), self.assertRaises(OSError):
            self.run_action("setup")
        self.assertEqual(self.config()["lifecycle"], "preparing")
        self.assertFalse(self.config()["enabled"])
        self.assertEqual(channels.read_status(self.state)["status"], "incomplete")
        with self.assertRaises(ActionRequired):
            self.run_action("start")
        self.run_action("setup")
        self.assertEqual(self.config()["lifecycle"], "configured")

    def test_empty_own_directories_retry_but_foreign_data_is_not_adopted(self):
        directory, state = channels._paths(self.state, "telegram")
        state.mkdir(parents=True, mode=0o700)
        write_private(directory / ".installer.lock", "")
        self.run_action("setup")
        self.assertTrue(self.config()["enabled"])
        other, other_state = channels._paths(self.state, "discord")
        other_state.mkdir(parents=True, mode=0o700)
        (other_state / "foreign").write_text("keep")
        with self.assertRaises(SetupError):
            self.run_action("setup", provider="discord")
        self.assertEqual((other_state / "foreign").read_text(), "keep")

    def test_repair_can_reuse_verified_token_when_access_file_was_changed(self):
        self.run_action("setup")
        _, state = channels._paths(self.state, "telegram")
        write_json(state / "access.json", {**channels._access("42"), "allowFrom": ["42", "99"]})
        with mock.patch.object(channels.getpass, "getpass", return_value=""):
            self.run_action("setup", token_file=None, owner_id=None)
        self.assertEqual(json.loads((state / "access.json").read_text()), channels._access("42"))

    def test_initial_config_write_failure_leaves_empty_own_directory_retryable(self):
        original = channels.write_json
        def failing(target, value):
            if Path(target).name == "config.json":
                raise OSError("fixture")
            return original(target, value)
        with mock.patch.object(channels, "write_json", side_effect=failing), self.assertRaises(OSError):
            self.run_action("setup")
        self.assertIsNone(channels._read_config(self.state, "telegram", missing=True))
        self.run_action("setup")
        self.assertTrue(self.config()["enabled"])

    def test_bun_and_plugin_interfaces_preserve_expected_context(self):
        from provisioning import bun_setup, channels_plugins
        runtime, plugin, _ = self.deps(self.context, "telegram", install=False)
        with mock.patch.object(bun_setup, "ensure_runtime", return_value=runtime) as bun, \
             mock.patch.object(channels_plugins, "ensure_plugin", return_value=plugin) as official:
            _, result, env = REAL_DEPENDENCIES(self.context, "telegram", install=False)
        self.assertEqual(result["plugin_id"], "telegram@claude-plugins-official")
        self.assertFalse(bun.call_args.kwargs["install_missing"])
        self.assertEqual(bun.call_args.args[0], self.state / "channels/runtime")
        self.assertEqual(official.call_args.args, (self.context["application"], self.plan, "telegram"))
        self.assertFalse(official.call_args.kwargs["install_missing"])
        self.assertEqual(official.call_args.kwargs["env"], env)

    def test_token_rotation_holds_old_and_new_identity_until_commit(self):
        self.run_action("setup")
        new_token = "987654321:" + "FAKE_REPLACEMENT_TOKEN_" * 3
        write_private(self.token_file, new_token)
        observed, outcome = [], []
        old_attempt_reached_lock_or_launch = threading.Event()
        rotation_committed = threading.Event()
        worker = None

        def old_launch(*unused):
            # This branch reproduces the defect if the old lock is absent:
            # the old session holds its original lock but reads the new .env.
            old_attempt_reached_lock_or_launch.set()
            if not rotation_committed.wait(3):
                raise AssertionError("rotation did not finish")
            observed.append(channels._load_token(self.state, "telegram"))
            return 0

        def old_start():
            try:
                self.run_action("start")
                outcome.append("started")
            except ActionRequired:
                outcome.append("blocked")
                old_attempt_reached_lock_or_launch.set()
            except BaseException as error:
                outcome.append(type(error).__name__)
                old_attempt_reached_lock_or_launch.set()

        def dependencies(context, provider, *, install):
            nonlocal worker
            if install:
                worker = threading.Thread(target=old_start)
                worker.start()
                if not old_attempt_reached_lock_or_launch.wait(3):
                    raise AssertionError("old start did not reach its identity check")
            return self.deps(context, provider, install=install)

        self.dependencies.side_effect = dependencies
        self.launch.side_effect = old_launch
        try:
            self.run_action("setup")
        finally:
            rotation_committed.set()
            if worker is not None:
                worker.join(3)
                self.assertFalse(worker.is_alive())
        self.assertEqual(outcome, ["blocked"])
        self.assertEqual(observed, [])
        self.launch.assert_not_called()
        self.assertEqual(channels._load_token(self.state, "telegram"), new_token)
        self.assertEqual(self.config()["token_sha256"], channels._token_digest(new_token))
        # Same-token recovery must acquire its identity once, not lock itself.
        self.dependencies.side_effect = self.deps
        self.assertEqual(self.run_action("setup"), 0)


class StartupTests(ChannelFixture):
    def test_only_explicit_start_uses_official_channel_with_scoped_environment(self):
        self.run_action("setup")
        self.dependencies.reset_mock()
        self.assertEqual(self.run_action("start"), 0)
        self.dependencies.assert_called_once_with(self.context, "telegram", install=False)
        argv, env, project = self.launch.call_args.args
        self.assertEqual(project, self.root)
        self.assertEqual(argv[-2:], ["--channels", "plugin:telegram@claude-plugins-official"])
        self.assertEqual(argv[1:3], ["--setting-sources", "user"])
        settings = json.loads(argv[4])
        self.assertEqual(settings["enabledPlugins"], {"telegram@claude-plugins-official": True, "discord@claude-plugins-official": False})
        self.assertEqual(env["TELEGRAM_STATE_DIR"], str(self.state / "channels/telegram/state"))
        self.assertEqual(env["DISCORD_STATE_DIR"], str(self.state / "channels/discord/state"))
        self.assertEqual(env["TELEGRAM_ACCESS_MODE"], "static")
        self.assertEqual(env["DISCORD_ACCESS_MODE"], "static")
        self.assertEqual(env["CLAUDE_CONFIG_DIR"], self.plan["config_directory"])
        self.assertEqual(env["CLAUDE_CODE_PLUGIN_CACHE_DIR"], str(Path(self.plan["config_directory"]) / "plugins"))
        self.assertTrue(env["PATH"].startswith(str(self.bun.parent) + os.pathsep))
        self.assertNotIn(TOKEN, repr(argv))
        self.assertFalse(any("dangerously" in str(value) or str(value) in {"-p", "--print"} for value in argv))

    def test_missing_disabled_and_nonterminal_start_never_installs_or_launches(self):
        with self.assertRaises(ActionRequired):
            self.run_action("start")
        self.dependencies.assert_not_called()
        self.run_action("setup")
        self.dependencies.reset_mock()
        with self.assertRaises(ActionRequired):
            self.run_action("start", no_prompt=True)
        self.run_action("disable")
        with self.assertRaises(ActionRequired):
            self.run_action("start")
        self.dependencies.assert_not_called()
        self.launch.assert_not_called()

    def test_changed_token_access_launcher_and_plugin_revision_stop_before_session(self):
        self.run_action("setup")
        directory, state = channels._paths(self.state, "telegram")
        original = (state / "access.json").read_bytes()
        for access in ({**channels._access("42"), "allowFrom": ["42", "99"]},
                       {**channels._access("42"), "dmPolicy": "pairing"},
                       {**channels._access("42"), "groups": {"-1": {}}}):
            write_json(state / "access.json", access)
            with self.subTest(access=access), self.assertRaises(ActionRequired):
                self.run_action("start")
        write_private(state / "access.json", original)
        write_private(state / ".env", "TELEGRAM_BOT_TOKEN=" + TOKEN + "changed\n")
        with self.assertRaises(ActionRequired):
            self.run_action("start")
        write_private(state / ".env", "TELEGRAM_BOT_TOKEN=" + TOKEN + "\n")
        def changed_revision(*args, **kwargs):
            runtime, plugin, env = self.deps(*args, **kwargs)
            plugin["reviewed_commit"] = "b" * 40
            return runtime, plugin, env
        self.dependencies.side_effect = changed_revision
        with self.assertRaises(ActionRequired):
            self.run_action("start")
        write_private(directory / channels.LAUNCHER, "changed")
        with self.assertRaises(ActionRequired):
            self.run_action("start")
        self.launch.assert_not_called()

    def test_session_lock_prevents_concurrent_binding_or_start_for_same_token(self):
        self.run_action("setup")
        with channels._session_lock(TOKEN):
            self.assertTrue(channels.read_status(self.state)["active_local_session_or_setup"])
            with self.assertRaises(ActionRequired):
                self.run_action("start")
            with self.assertRaises(ActionRequired):
                self.run_action("setup")
            self.run_action("disable")
            self.assertIn("已有会话仍在原窗口运行", self.output.getvalue())
        self.assertFalse(channels.read_status(self.state)["active_local_session_or_setup"])
        self.launch.assert_not_called()

    def test_disable_during_dependency_check_is_seen_before_launch(self):
        self.run_action("setup")
        def disabled(*args, **kwargs):
            result = self.deps(*args, **kwargs)
            channels._disable(self.state, "telegram")
            return result
        self.dependencies.side_effect = disabled
        with self.assertRaises(ActionRequired):
            self.run_action("start")
        self.launch.assert_not_called()

    def test_live_or_unknown_telegram_pid_is_never_signalled_and_blocks_setup_and_start(self):
        self.run_action("setup")
        _, state = channels._paths(self.state, "telegram")
        write_private(state / "bot.pid", "424242\n")
        before = self.config()
        for outcome in (None, PermissionError(), OSError()):
            for action in ("setup", "start"):
                with self.subTest(outcome=outcome, action=action), \
                     mock.patch.object(channels.os, "kill", side_effect=outcome) as signal_probe, \
                     self.assertRaises(ActionRequired):
                    self.run_action(action)
                signal_probe.assert_called_once_with(424242, 0)
                self.assertEqual((state / "bot.pid").read_text(), "424242\n")
                self.assertEqual(self.config(), before)
        self.launch.assert_not_called()

    def test_only_private_valid_dead_pid_hint_is_removed_before_launch(self):
        self.run_action("setup")
        _, state = channels._paths(self.state, "telegram")
        write_private(state / "bot.pid", "424242")
        with mock.patch.object(channels.os, "kill", side_effect=ProcessLookupError()) as signal_probe:
            self.run_action("start")
        signal_probe.assert_called_once_with(424242, 0)
        self.assertFalse((state / "bot.pid").exists())
        self.launch.assert_called_once()

    def test_malformed_public_linked_and_changed_pid_hints_do_not_reach_plugin(self):
        self.run_action("setup")
        _, state = channels._paths(self.state, "telegram")
        pid_file = state / "bot.pid"
        for value in ("-7", "1", "abc", "42\n99", "9999999999999999999"):
            write_private(pid_file, value)
            with self.subTest(value=value), mock.patch.object(channels.os, "kill") as probe, self.assertRaises(SetupError):
                self.run_action("start")
            probe.assert_not_called()
        write_private(pid_file, "424242")
        pid_file.chmod(0o644)
        with self.assertRaises(SetupError):
            self.run_action("start")
        pid_file.chmod(0o600)
        def changed(pid, sig):
            write_private(pid_file, "424243")
            raise ProcessLookupError()
        with mock.patch.object(channels.os, "kill", side_effect=changed), self.assertRaises(ActionRequired):
            self.run_action("start")
        self.assertEqual(pid_file.read_text(), "424243")
        pid_file.unlink()
        pid_file.symlink_to(self.token_file)
        with self.assertRaises(SetupError):
            self.run_action("start")
        self.launch.assert_not_called()

    def test_status_menu_back_and_disable_do_not_trigger_cleanup_or_dependencies(self):
        self.run_action("setup")
        self.cleanup.reset_mock()
        self.dependencies.reset_mock()
        self.context_mock.reset_mock()
        self.run_action("status")
        self.run_action("disable")
        with mock.patch("builtins.input", return_value="0"):
            self.assertEqual(self.run_action("menu"), 0)
        self.cleanup.assert_not_called()
        self.dependencies.assert_not_called()
        self.context_mock.assert_not_called()
        self.launch.assert_not_called()

    def test_menu_still_offers_repair_when_binding_is_invalid(self):
        self.run_action("setup")
        _, state = channels._paths(self.state, "telegram")
        write_json(state / "access.json", {**channels._access("42"), "allowFrom": ["42", "99"]})
        with mock.patch("builtins.input", side_effect=["1", "1"]), \
             mock.patch.object(channels, "_setup", return_value=0) as repair:
            self.run_action("menu")
        repair.assert_called_once()
        self.assertIn("配置需要修复", self.output.getvalue())
        self.assertIn("配置或更新入口", self.output.getvalue())

    def test_session_env_drops_external_credentials_and_refuses_settings_override(self):
        hostile = {"ANTHROPIC_API_KEY": "PRIVATE", "ANTHROPIC_BASE_URL": "http://elsewhere", "TELEGRAM_BOT_TOKEN": "wrong",
                   "DISCORD_STATE_DIR": "/elsewhere", "TELEGRAM_ACCESS_MODE": "pairing", "PATH": "/usr/bin"}
        with mock.patch.dict(os.environ, hostile, clear=True):
            env = channels._child_environment(self.context, self.bun)
        for key in ("ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "TELEGRAM_BOT_TOKEN"):
            self.assertNotIn(key, env)
        for key in ("TELEGRAM_BOT_TOKEN", "DISCORD_STATE_DIR", "BUN_INSTALL_CACHE_DIR", "PATH", "LD_PRELOAD",
                    "FORCE_AUTOUPDATE_PLUGINS", "DISABLE_AUTOUPDATER", "DISABLE_UPDATES"):
            write_json(Path(self.plan["config_directory"]) / "settings.json", {"env": {key: "PRIVATE"}})
            with self.subTest(key=key), self.assertRaises(ActionRequired):
                channels._child_environment(self.context, self.bun)
        self.assertNotIn("PRIVATE", self.output.getvalue())


class BindingAndNetworkTests(unittest.TestCase):
    def message(self, owner=42, **changes):
        message = {"text": "/status CODE", "date": 100, "from": {"id": owner, "is_bot": False},
                   "entities": [{"type": "bot_command", "offset": 0, "length": 7}],
                   "chat": {"id": owner, "type": "private"}}
        message.update(changes)
        return {"message": message}

    def test_only_fresh_exact_private_human_message_matches(self):
        for change in ({"text": " CODE"}, {"date": 1}, {"date": 200}, {"from": {"id": 42, "is_bot": True}},
                       {"chat": {"id": 42, "type": "group"}}, {"chat": {"id": 99, "type": "private"}},
                       {"forward_origin": {}}, {"via_bot": {}}, {"date": True}, {"entities": []},
                       {"entities": [{"type": "bot_command", "offset": 0, "length": 6}]}):
            with self.subTest(change=change):
                self.assertIsNone(channels._match_owner([self.message(**change)], "/status CODE", 100, 100))
        self.assertEqual(channels._match_owner([self.message()], "/status CODE", 100, 100), "42")
        with self.assertRaises(ActionRequired):
            channels._match_owner([self.message(42), self.message(77)], "/status CODE", 100, 100)

    def test_api_allowlist_cannot_send_or_change_webhooks(self):
        with mock.patch.object(channels.urllib.request, "build_opener") as network:
            for method in ("sendMessage", "setWebhook", "deleteWebhook", "getUpdates/../sendMessage"):
                with self.subTest(method=method), self.assertRaises(SetupError):
                    channels._telegram(TOKEN, method)
        network.assert_not_called()

    def test_network_failures_do_not_echo_token_urls_or_response(self):
        opener = mock.Mock()
        opener.open.side_effect = urllib.error.URLError("https://api.telegram.org/bot" + TOKEN)
        with mock.patch.object(channels.urllib.request, "build_opener", return_value=opener), self.assertRaises(ActionRequired) as error:
            channels._telegram(TOKEN, "getMe")
        self.assertNotIn(TOKEN, str(error.exception))
        request = opener.open.call_args.args[0]
        self.assertEqual(request.get_method(), "GET")
        self.assertIsNone(request.data)

    def test_webhook_is_not_silently_deleted(self):
        bot = {"id": 123456789, "is_bot": True, "username": "fixture_bot"}
        with mock.patch.object(channels, "_telegram", side_effect=[bot, {"url": "https://private.example/hook"}]) as api, \
             self.assertRaises(ActionRequired) as raised:
            channels._telegram_identity(TOKEN)
        self.assertEqual([call.args[1] for call in api.call_args_list], ["getMe", "getWebhookInfo"])
        self.assertNotIn("private.example", str(raised.exception))


class ForegroundTerminalTests(unittest.TestCase):
    def test_real_pty_keeps_controlling_terminal_reads_input_and_reaps_own_group(self):
        self.exercise_terminal(interrupt=False)

    def test_real_pty_ctrl_c_restores_terminal_and_ends_session_group(self):
        self.exercise_terminal(interrupt=True)

    def exercise_terminal(self, *, interrupt):
        # No official executable: a tiny Python process opens /dev/tty, starts
        # one idle child, consumes terminal input, then returns to our launcher.
        with tempfile.TemporaryDirectory() as temporary:
            pid_file = Path(temporary) / "child.pid"
            program = (
                "import os,subprocess,sys,time\n"
                "tty=os.open('/dev/tty',os.O_RDWR)\n"
                "assert os.tcgetpgrp(tty)==os.getpgrp()\n"
                "child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)'])\n"
                "open(sys.argv[1],'w').write(str(child.pid))\n"
                "print('PTY_READY',flush=True)\n"
                "value=os.read(tty,100)\n"
                "assert value.strip()==b'fixture input'\n"
                "print('PTY_READ_OK',flush=True)\n"
            )
            pid, master = pty.fork()
            if pid == 0:
                try:
                    try:
                        result = channels._launch([sys.executable, "-c", program, str(pid_file)], dict(os.environ), temporary)
                    except InputCancelled:
                        if not interrupt:
                            raise
                        result = 0
                        print("PTY_CANCELLED", flush=True)
                    tty = os.open("/dev/tty", os.O_RDWR)
                    assert os.tcgetpgrp(tty) == os.getpgrp()
                    os.close(tty)
                    print("PTY_RESTORED", flush=True)
                    os._exit(result)
                except BaseException as error:
                    print("PTY_FAILURE:" + type(error).__name__, flush=True)
                    os._exit(99)
            output, sent, waited = b"", False, False
            try:
                deadline = time.monotonic() + 12
                status = None
                while time.monotonic() < deadline:
                    ready, _, _ = select.select([master], [], [], 0.1)
                    if ready:
                        try:
                            part = os.read(master, 8192)
                        except OSError:
                            part = b""
                        output += part
                        if b"PTY_READY" in output and not sent:
                            os.write(master, b"\x03" if interrupt else b"fixture input\n")
                            sent = True
                    found, status = os.waitpid(pid, os.WNOHANG)
                    if found:
                        waited = True
                        break
                self.assertTrue(waited, output.decode(errors="replace"))
                self.assertEqual(os.waitstatus_to_exitcode(status), 0, output.decode(errors="replace"))
                self.assertIn(b"PTY_CANCELLED" if interrupt else b"PTY_READ_OK", output)
                self.assertIn(b"PTY_RESTORED", output)
                child = int(pid_file.read_text())
                # A dead orphan can remain a zombie until container init reaps
                # it; it must not remain a running or sleeping bot process.
                proc = Path(f"/proc/{child}/stat")
                if proc.exists():
                    self.assertEqual(proc.read_text().split()[2], "Z")
            finally:
                os.close(master)
                if not waited:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    os.waitpid(pid, 0)
                if pid_file.exists():
                    try:
                        os.kill(int(pid_file.read_text()), signal.SIGKILL)
                    except ProcessLookupError:
                        pass


if __name__ == "__main__":
    unittest.main()

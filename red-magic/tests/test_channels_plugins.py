"""Real subprocess contracts against a local fake official plugin CLI.

No real Claude session, Bun, bot, network, or upstream plugin is run. Synthetic
source bytes have their own test-only pins so the same content and path checks
exercise both intact and tampered installations without vendoring test bots.
"""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from provisioning import channels_plugins as plugins
from provisioning.common import ActionRequired, SetupError, private_dir, write_json, write_private


class PluginFixture(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.state = private_dir(self.root / "personal")
        self.config = private_dir(self.state / "claude-config")
        self.cache = private_dir(self.config / "plugins")
        private_dir(self.state / "anthropic-profiles")
        self.cli = self.root / "official-cli-fixture"
        self.plan = {"schema": 1, "config_directory": str(self.config),
                     "anthropic_directory": str(self.state / "anthropic-profiles"),
                     "application_directory": str(self.state / "application"),
                     "requested_binary": str(self.cli), "claude_version": None}
        self.application = {"binary": str(self.cli), "version": "2.1.311"}
        self.source = private_dir(self.root / "reviewed-source")
        self.market = self.cache / "marketplaces" / plugins.MARKETPLACE
        self.scenario_file = self.root / "scenario.json"
        self.calls_file = self.root / "calls.jsonl"
        catalog = {"name": plugins.MARKETPLACE, "owner": {"name": "Anthropic"},
                   "plugins": [{"name": name, "source": "./external_plugins/" + name}
                               for name in ("telegram", "discord")]}
        write_json(self.source / ".claude-plugin/marketplace.json", catalog)
        hashes = {}
        for provider, files in plugins.FILE_HASHES.items():
            hashes[provider] = {}
            private_dir(self.source / "external_plugins" / provider)
            for filename in files:
                raw = ("Fixture only. Do not execute. " + provider + " " + filename + "\n").encode()
                if filename == ".claude-plugin/plugin.json":
                    raw = json.dumps({"name": provider, "version": plugins.VERSIONS[provider]}).encode()
                destination = self.source / "external_plugins" / provider / filename
                write_private(destination, raw)
                hashes[provider][filename] = hashlib.sha256(raw).hexdigest()
        raw = (self.source / ".claude-plugin/marketplace.json").read_bytes()
        blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        for patcher in (mock.patch.object(plugins, "FILE_HASHES", hashes),
                        mock.patch.object(plugins, "CATALOG_BLOB", blob),
                        mock.patch.object(plugins.personal, "_normal_user")):
            patcher.start()
            self.addCleanup(patcher.stop)
        write_private(self.cli, self.script())
        self.cli.chmod(0o700)
        self.scenario = {"marketplaces": [], "plugins": [], "mutations": {}, "raw_commands": {}}
        self.save()
        self.output = io.StringIO()
        redirect = contextlib.redirect_stdout(self.output)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)
        self.environment = {"PATH": str(self.root / "controlled-bun-bin") + ":/usr/bin:/bin",
                            "HOME": str(self.root / "synthetic-home"),
                            "TELEGRAM_BOT_TOKEN": "SECRET-TG", "DISCORD_BOT_TOKEN": "SECRET-DS",
                            "ANTHROPIC_API_KEY": "SECRET-API", "CLAUDE_CODE_PLUGIN_CACHE_DIR": "/unrelated",
                            "TELEGRAM_STATE_DIR": "/unrelated-telegram", "DISCORD_STATE_DIR": "/unrelated-discord",
                            "FORCE_AUTOUPDATE_PLUGINS": "1", "NODE_OPTIONS": "SECRET-NODE",
                            "BASH_ENV": "SECRET-BASH", "BUN_OPTIONS": "SECRET-BUN"}

    def save(self):
        write_json(self.scenario_file, self.scenario)

    def load(self):
        self.scenario = json.loads(self.scenario_file.read_text())
        return self.scenario

    def installed_path(self, provider="telegram"):
        return self.cache / "cache" / plugins.MARKETPLACE / provider / plugins.VERSIONS[provider]

    def add_market(self, *, ref=plugins.REVIEWED_COMMIT, **overrides):
        if not self.market.exists():
            self.market.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            shutil.copytree(self.source, self.market)
        entry = {"name": plugins.MARKETPLACE, "source": "github", "repo": plugins.REPOSITORY,
                 "installLocation": str(self.market)}
        if ref is not None:
            entry["ref"] = ref
        entry.update(overrides)
        self.scenario["marketplaces"] = [entry]
        self.save()

    def add_plugin(self, provider="telegram", **overrides):
        destination = self.installed_path(provider)
        destination.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        shutil.copytree(self.source / "external_plugins" / provider, destination)
        entry = {"id": provider + "@" + plugins.MARKETPLACE, "scope": "user", "enabled": False,
                 "version": plugins.VERSIONS[provider], "installPath": str(destination)}
        entry.update(overrides)
        self.scenario["plugins"].append(entry)
        self.save()

    def run_plugin(self, provider="telegram", *, install=False):
        return plugins.ensure_plugin(self.application, self.plan, provider, install_missing=install,
                                     progress=print, env=self.environment)

    def calls(self):
        if not self.calls_file.exists():
            return []
        return [json.loads(line) for line in self.calls_file.read_text().splitlines()]

    def actions(self):
        return [call["argv"][2:] for call in self.calls()]

    def script(self):
        return f'''#!{sys.executable}
import json, os, pathlib, shutil, stat, sys
scenario_file = pathlib.Path({str(self.scenario_file)!r})
calls_file = pathlib.Path({str(self.calls_file)!r})
source = pathlib.Path({str(self.source)!r})
market = pathlib.Path({str(self.market)!r})
cache = pathlib.Path({str(self.cache)!r})
versions = {plugins.VERSIONS!r}
value = json.loads(scenario_file.read_text())
args = sys.argv[1:]
with calls_file.open("a") as stream:
    stream.write(json.dumps({{"argv": args, "env": dict(os.environ), "cwd": os.getcwd(),
                            "stdin_is_null": stat.S_ISCHR(os.fstat(0).st_mode)}}) + "\\n")
if args[:2] != ["--setting-sources", "user"]:
    raise SystemExit(90)
action = args[2:]
if action == ["plugin", "marketplace", "list", "--json"]:
    command, result = "marketplace-list", value["marketplaces"]
elif action == ["plugin", "list", "--json"]:
    command, result = "list", value["plugins"]
else:
    if action[:3] == ["plugin", "marketplace", "add"]:
        command = "marketplace-add"
    elif action[:2] in (["plugin", "install"], ["plugin", "disable"]):
        command = action[1]
    else:
        raise SystemExit(91)
    if action[-3:] != ["--scope", "user", "--json"]:
        raise SystemExit(92)
    override = value.get("mutations", {{}}).get(command, {{}})
    result = {{"command": command, "outcome": "ok", "message": "SECRET-MUTATION-MESSAGE"}}
    if command == "marketplace-add":
        result["marketplace"] = {plugins.MARKETPLACE!r}
        if not override.get("skip_changes"):
            market.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            shutil.copytree(source, market)
            value["marketplaces"] = [{{"name": {plugins.MARKETPLACE!r}, "source": "github",
                "repo": {plugins.REPOSITORY!r}, "ref": {plugins.REVIEWED_COMMIT!r}, "installLocation": str(market)}}]
    else:
        identifier = action[2]
        provider = identifier.split("@")[0]
        result.update({{"pluginId": identifier, "scope": "user"}})
        if not override.get("skip_changes"):
            if command == "install":
                target = cache / "cache" / {plugins.MARKETPLACE!r} / provider / versions[provider]
                target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                shutil.copytree(market / "external_plugins" / provider, target)
                entry = {{"id": identifier, "scope": "user", "enabled": True,
                         "version": versions[provider], "installPath": str(target)}}
                entry.update(value.get("install_record_override", {{}}))
                value["plugins"].append(entry)
                if value.get("refresh_catalog"):
                    (market / ".claude-plugin/marketplace.json").write_text("{{}}\\n")
            elif command == "disable":
                for entry in value["plugins"]:
                    if entry["id"] == identifier and entry["scope"] == "user":
                        entry["enabled"] = False
    scenario_file.write_text(json.dumps(value))
    print("SECRET-DISPLAYED-COMMAND must not be forwarded or executed")
    print("SECRET-STDERR", file=sys.stderr)
    result = override.get("json", result)
    if "raw" in override:
        print(override["raw"])
        raise SystemExit(override.get("code", 0))
    print(json.dumps(result))
    raise SystemExit(override.get("code", 0))
if command in value.get("raw_commands", {{}}):
    override = value["raw_commands"][command]
    print(override["raw"])
    raise SystemExit(override.get("code", 0))
print(json.dumps(result))
'''


class PluginInstallTests(PluginFixture):
    def test_fresh_install_uses_pinned_marketplace_then_persistently_disables(self):
        result = self.run_plugin(install=True)
        self.assertEqual(result["plugin_id"], "telegram@claude-plugins-official")
        self.assertEqual(result["reviewed_commit"], plugins.REVIEWED_COMMIT)
        self.assertEqual(result["version"], "0.0.7")
        self.assertTrue(result["verified"])
        self.assertFalse(result["enabled"])
        self.assertFalse(self.load()["plugins"][0]["enabled"])
        self.assertEqual(self.actions(), [
            ["plugin", "marketplace", "list", "--json"],
            ["plugin", "marketplace", "add", plugins.REPOSITORY + "#" + plugins.REVIEWED_COMMIT,
             "--scope", "user", "--json"],
            ["plugin", "marketplace", "list", "--json"],
            ["plugin", "list", "--json"],
            ["plugin", "install", "telegram@claude-plugins-official", "--scope", "user", "--json"],
            ["plugin", "list", "--json"],
            ["plugin", "disable", "telegram@claude-plugins-official", "--scope", "user", "--json"],
            ["plugin", "list", "--json"],
            ["plugin", "marketplace", "list", "--json"],
        ])
        self.assertNotIn("SECRET", self.output.getvalue())
        self.assertFalse((self.state / "channels").exists())

    def test_management_only_with_private_environment_and_null_stdin(self):
        self.run_plugin("discord", install=True)
        for call in self.calls():
            self.assertEqual(call["cwd"], str(self.config))
            self.assertTrue(call["stdin_is_null"])
            self.assertEqual(call["env"]["CLAUDE_CONFIG_DIR"], str(self.config))
            self.assertEqual(call["env"]["CLAUDE_CODE_PLUGIN_CACHE_DIR"], str(self.cache))
            self.assertEqual(call["env"]["BUN_INSTALL_CACHE_DIR"], str(self.state / "channels/cache"))
            self.assertEqual(call["env"]["PATH"], self.environment["PATH"])
            for provider in ("telegram", "discord"):
                self.assertEqual(call["env"][provider.upper() + "_STATE_DIR"],
                                 str(self.state / "channels" / provider / "state"))
            for name in ("TELEGRAM_BOT_TOKEN", "DISCORD_BOT_TOKEN", "ANTHROPIC_API_KEY", "NODE_OPTIONS",
                         "FORCE_AUTOUPDATE_PLUGINS", "BASH_ENV", "BUN_OPTIONS"):
                self.assertNotIn(name, call["env"])
            self.assertEqual(call["env"]["DISABLE_AUTOUPDATER"], "1")
            self.assertEqual(call["env"]["DISABLE_UPDATES"], "1")
            self.assertEqual(call["env"]["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"], "1")
            self.assertNotIn("--yes", call["argv"])
            self.assertFalse(any(arg.startswith("--dangerously") for arg in call["argv"]))

    def test_existing_verified_install_only_lists_and_never_enables(self):
        self.add_market()
        self.add_plugin()
        self.assertTrue(self.run_plugin()["verified"])
        self.assertEqual(self.actions(), [["plugin", "marketplace", "list", "--json"],
                                         ["plugin", "list", "--json"]])

    def test_check_only_does_not_install_missing_source_or_plugin(self):
        with self.assertRaises(ActionRequired):
            self.run_plugin()
        self.add_market()
        with self.assertRaises(ActionRequired):
            self.run_plugin()
        self.assertTrue(all("install" not in action and "add" not in action for action in self.actions()))

    def test_official_default_source_is_accepted_only_with_reviewed_contents(self):
        for ref in (None, "main"):
            with self.subTest(ref=ref):
                self.add_market(ref=ref)
                if not self.scenario["plugins"]:
                    self.add_plugin()
                self.assertEqual(self.run_plugin()["marketplace_ref"], ref)
        (self.market / ".claude-plugin/marketplace.json").write_text("{}\n")
        with self.assertRaisesRegex(ActionRequired, "审核版本"):
            self.run_plugin(install=True)
        self.assertTrue(all("install" not in action for action in self.actions()))

    def test_install_refresh_changing_catalog_is_disabled_and_stopped(self):
        self.add_market(ref=None)
        self.scenario["refresh_catalog"] = True
        self.save()
        with self.assertRaisesRegex(ActionRequired, "审核版本"):
            self.run_plugin(install=True)
        self.assertFalse(self.load()["plugins"][0]["enabled"])
        self.assertTrue(self.installed_path().exists())

    def test_partial_failed_install_is_disabled_and_preserved(self):
        self.add_market()
        self.scenario["mutations"]["install"] = {"code": 1, "json": {
            "command": "install", "outcome": "failed", "message": "SECRET-FAILURE",
            "failureCode": "dependency_install_failed"}}
        self.save()
        with self.assertRaises(ActionRequired) as caught:
            self.run_plugin(install=True)
        self.assertFalse(self.load()["plugins"][0]["enabled"])
        self.assertTrue(self.installed_path().is_dir())
        self.assertNotIn("SECRET", str(caught.exception) + self.output.getvalue())
        self.assertFalse(any("uninstall" in action or "remove" in action for action in self.actions()))

    def test_displayed_install_command_is_not_accepted_or_leaked(self):
        self.add_market()
        self.scenario["mutations"]["install"] = {"skip_changes": True, "code": 1, "json": {
            "command": "install", "outcome": "failed", "message": "SECRET-COMMAND",
            "shownCommand": {"command": "SECRET-COMMAND", "sha256": "f" * 64}}}
        self.save()
        with self.assertRaises(ActionRequired) as caught:
            self.run_plugin(install=True)
        self.assertEqual(self.load()["plugins"], [])
        self.assertNotIn("SECRET", str(caught.exception) + self.output.getvalue())
        self.assertFalse(any("--accept-command" in action for action in self.actions()))


class PluginValidationTests(PluginFixture):
    def test_foreign_or_other_pinned_marketplace_is_never_adopted(self):
        variants = [dict(repo="other/claude-plugins-official"), dict(ref="a" * 40), dict(ref="develop"),
                    dict(source="directory", path="/unrelated"),
                    dict(source="git", url="https://github.com.attacker.test/anthropics/claude-plugins-official.git")]
        for variant in variants:
            with self.subTest(variant=variant):
                self.add_market(**variant)
                with self.assertRaises(ActionRequired):
                    self.run_plugin(install=True)
        self.assertTrue(all(action == ["plugin", "marketplace", "list", "--json"]
                            for action in self.actions()))

    def test_tampered_source_is_rejected_before_install(self):
        self.add_market()
        (self.market / "external_plugins/telegram/server.ts").write_text("unexpected code")
        with self.assertRaisesRegex(ActionRequired, "固定版本"):
            self.run_plugin(install=True)
        self.assertFalse(any("install" in action for action in self.actions()))

    def test_same_version_does_not_hide_modified_execution_files(self):
        self.add_market()
        self.add_plugin()
        (self.installed_path() / "server.ts").write_text("unexpected code")
        with self.assertRaisesRegex(ActionRequired, "固定版本"):
            self.run_plugin()

    def test_unreviewed_additional_hook_or_missing_file_stops(self):
        self.add_market()
        self.add_plugin()
        extra = self.installed_path() / "hooks/hooks.json"
        write_json(extra, {"hooks": {}})
        with self.assertRaisesRegex(ActionRequired, "附加文件"):
            self.run_plugin()
        shutil.rmtree(extra.parent)
        (self.installed_path() / "LICENSE").unlink()
        with self.assertRaisesRegex(ActionRequired, "必需的文件"):
            self.run_plugin()

    def test_links_and_writable_execution_files_are_rejected(self):
        self.add_market()
        self.add_plugin()
        target = self.installed_path() / "server.ts"
        original = target.read_bytes()
        outside = self.root / "outside.ts"
        outside.write_bytes(original)
        target.unlink()
        target.symlink_to(outside)
        with self.assertRaises(SetupError):
            self.run_plugin()
        target.unlink()
        os.link(outside, target)
        with self.assertRaises(ActionRequired):
            self.run_plugin()
        target.unlink()
        target.write_bytes(original)
        target.chmod(0o666)
        with self.assertRaises(ActionRequired):
            self.run_plugin()

    def test_node_modules_root_cannot_escape_plugin_tree(self):
        self.add_market()
        self.add_plugin()
        outside = private_dir(self.root / "outside-modules")
        (self.installed_path() / "node_modules").symlink_to(outside, target_is_directory=True)
        with self.assertRaises(SetupError):
            self.run_plugin()

    def test_node_modules_does_not_claim_runtime_verification(self):
        self.add_market()
        self.add_plugin()
        dependency = self.installed_path() / "node_modules/fixture/index.js"
        write_private(dependency, "throw new Error('must not execute');")
        result = self.run_plugin()
        self.assertTrue(result["verified"])
        self.assertNotIn("connected", result)
        self.assertNotIn("paired", result)
        self.assertNotIn("runtime_verified", result)

    def test_wrong_scope_version_path_or_in_place_install_stops(self):
        self.add_market()
        self.add_plugin()
        original = dict(self.scenario["plugins"][0])
        for variant in ({"scope": "project"}, {"version": "9.9.9"}, {"installPath": str(self.root)},
                        {"readFromFolder": str(self.market)}, {"enabled": "false"}):
            with self.subTest(variant=variant):
                self.scenario["plugins"] = [dict(original, **variant)]
                self.save()
                with self.assertRaises(ActionRequired):
                    self.run_plugin()

    def test_duplicate_scope_or_enabled_shadow_plugin_stops(self):
        self.add_market()
        self.add_plugin()
        original = dict(self.scenario["plugins"][0])
        for extra in (dict(original, scope="local"), dict(original, id="telegram@skills-dir", enabled=True)):
            with self.subTest(extra=extra["id"]):
                self.scenario["plugins"] = [original, extra]
                self.save()
                with self.assertRaises(ActionRequired):
                    self.run_plugin()

    def test_check_does_not_mutate_enabled_install_but_setup_disables_it(self):
        self.add_market()
        self.add_plugin(enabled=True)
        with self.assertRaises(ActionRequired):
            self.run_plugin()
        self.assertTrue(self.load()["plugins"][0]["enabled"])
        self.assertFalse(self.run_plugin(install=True)["enabled"])

    def test_successful_disable_exit_requires_fresh_disabled_record(self):
        self.add_market()
        self.add_plugin(enabled=True)
        self.scenario["mutations"]["disable"] = {"skip_changes": True}
        self.save()
        with self.assertRaisesRegex(ActionRequired, "尚未确认"):
            self.run_plugin(install=True)

    def test_already_disabled_exit_one_is_accepted_only_with_postcheck(self):
        self.add_market()
        self.add_plugin(enabled=True)
        self.scenario["mutations"]["disable"] = {"code": 1, "json": {
            "command": "disable", "outcome": "failed", "message": "already disabled",
            "failureCode": "already_in_goal_state", "alreadyInGoalState": True}}
        self.save()
        self.assertFalse(self.run_plugin(install=True)["enabled"])

    def test_bad_list_json_is_not_treated_as_no_plugins(self):
        for raw in ("{}", '[{"name":"claude-plugins-official","name":"other"}]',
                    "[NaN]", '[{"name":"claude-plugins-official","ref":[]}]', "SECRET-RAW-OUTPUT"):
            with self.subTest(raw=raw):
                self.scenario["raw_commands"]["marketplace-list"] = {"raw": raw}
                self.save()
                with self.assertRaises(ActionRequired) as caught:
                    self.run_plugin(install=True)
                self.assertNotIn("SECRET", str(caught.exception))
        self.assertTrue(all(action == ["plugin", "marketplace", "list", "--json"]
                            for action in self.actions()))

    def test_invalid_install_json_preserves_and_disables_partial_record(self):
        self.add_market()
        self.scenario["mutations"]["install"] = {"raw": "SECRET-INVALID-JSON"}
        self.save()
        with self.assertRaises(ActionRequired) as caught:
            self.run_plugin(install=True)
        self.assertFalse(self.load()["plugins"][0]["enabled"])
        self.assertNotIn("SECRET", str(caught.exception) + self.output.getvalue())

    def test_old_cli_bad_plan_and_settings_injection_fail_before_commands(self):
        self.application["version"] = "2.1.286"
        with self.assertRaisesRegex(ActionRequired, "2.1.287"):
            self.run_plugin(install=True)
        self.application["version"] = "2.1.311"
        original = self.plan["config_directory"]
        self.plan["config_directory"] = str(self.root / "unrelated")
        with self.assertRaises(SetupError):
            self.run_plugin(install=True)
        self.plan["config_directory"] = original
        for name in ("TELEGRAM_STATE_DIR", "DISCORD_BOT_TOKEN", "BUN_OPTIONS", "PATH", "LD_PRELOAD",
                     "NPM_CONFIG_USERCONFIG", "XDG_CONFIG_HOME"):
            write_json(self.config / "settings.json", {"env": {name: "SECRET-SETTING"}})
            with self.assertRaises(ActionRequired):
                self.run_plugin(install=True)
        self.assertEqual(self.calls(), [])

    def test_settings_cannot_force_plugin_updates_or_clear_update_guards(self):
        self.add_market()
        self.add_plugin()
        for name, value in (("FORCE_AUTOUPDATE_PLUGINS", "1"), ("DISABLE_AUTOUPDATER", ""),
                            ("DISABLE_UPDATES", "0")):
            with self.subTest(name=name):
                write_json(self.config / "settings.json", {"env": {name: value}})
                with self.assertRaises(ActionRequired):
                    self.run_plugin(install=True)
        self.assertEqual(self.calls(), [])

    def test_invalid_provider_and_root_are_rejected_before_commands(self):
        with self.assertRaises(SetupError):
            self.run_plugin("other", install=True)
        with mock.patch.object(plugins.personal, "_normal_user", side_effect=ActionRequired("root refused")):
            with self.assertRaises(ActionRequired):
                self.run_plugin(install=True)
        self.assertEqual(self.calls(), [])


class ReviewedPinTests(unittest.TestCase):
    def test_reviewed_pin_contains_entire_execution_and_skill_contract(self):
        self.assertEqual(plugins.REVIEWED_COMMIT, "b5b01ac4f889fec0c4c6bb89f27ca7c8574473f6")
        self.assertEqual(plugins.CATALOG_BLOB, "58c2561c07bd7011bda48e5b15d361a480b3b9ec")
        required = {"server.ts", ".mcp.json", ".claude-plugin/plugin.json", "package.json", "bun.lock", ".npmrc",
                    "LICENSE", "README.md", "ACCESS.md", "skills/access/SKILL.md", "skills/configure/SKILL.md"}
        for provider, hashes in plugins.FILE_HASHES.items():
            self.assertEqual(set(hashes), required)
            for digest in hashes.values():
                self.assertRegex(digest, "^[0-9a-f]{64}$")
        self.assertEqual(plugins.FILE_HASHES["telegram"]["server.ts"],
                         "d902d7195a527b579b889cfdbf251fc24fd224a68e319ac6b7c3b691515c3458")
        self.assertEqual(plugins.FILE_HASHES["discord"]["server.ts"],
                         "6edc17d9e9d04930967361ba51c8e03b8f8508647a1dfc11d79ee6a0eb1010b7")


if __name__ == "__main__":
    unittest.main()

"""Offline Cage application and resumable onboarding contract tests.

These tests never install a package, launch Cage, change host networking, or
create a real VM. Agent replies model the published Agent protocol.
"""
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import plistlib
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from provisioning import cage_setup as setup


PASSWORD = "private-cage-test-password"
PROXY = "proxies:\n - {name: Office, type: socks5, server: proxy.example, port: 443, password: private-node-secret}\n"
NODE = "a" * 16
JOB = "b" * 12
OPERATIONS = ["status", "account.status", "account.create", "account.unlock",
              "proxy.status", "proxy.import", "proxy.select", "guest.options",
              "environment.start", "network.check", "initialization.status", "initialization.set"]


def completed(data):
    return {"status": "completed", "data": copy.deepcopy(data)}


class FakeAgent:
    def __init__(self):
        self.calls = []
        self.account = {"exists": False, "unlocked": False}
        self.proxy = {"sources": [], "selected": "", "active": False, "network_open": False}
        self.status = {"ready": False, "vm_running": False, "guest_system": "ubuntu-22.04"}
        self.options = {"fresh": True, "available": True, "linux_systems": ["ubuntu-22.04"]}
        self.initialization = {"required": True, "prepared": False}
        self.before = {}
        self.after = {}
        self.async_operations = set()
        self.waits = 0
        self.job = None
        self.job_error = None
        self.names = OPERATIONS[:]

    def __call__(self, binary, config, command, *, payload=None, wait=None):
        self.calls.append((list(command), copy.deepcopy(payload), wait))
        if command == ["capabilities"]:
            return completed({"operations": [{"name": name} for name in self.names]})
        if command == ["init"]:
            config.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            config.write_text("{}\n")
            config.chmod(0o600)
            return completed({"created": True})
        if command == ["service.start"]:
            return completed({})
        if command[0] == "job":
            if self.job_error:
                return {"status": "error", "code": self.job_error}
            if self.waits:
                self.waits -= 1
                return {"status": "error", "code": "wait_timeout"}
            operation, body = self.job
            self.apply(operation, body)
            return completed({"id": command[1], "running": False})
        operation = command[1]
        if operation in self.before and self.before[operation]:
            return self.before[operation].pop(0)
        query = {"account.status": self.account, "proxy.status": self.proxy,
                 "status": self.status, "guest.options": self.options,
                 "initialization.status": self.initialization}
        if operation in query:
            return completed(query[operation])
        if operation in self.async_operations:
            self.job = (operation, copy.deepcopy(payload))
            return {"status": "accepted", "data": {"id": JOB, "running": True}}
        self.apply(operation, payload)
        if operation in self.after and self.after[operation]:
            return self.after[operation].pop(0)
        return completed({})

    def apply(self, operation, payload):
        if operation == "account.create":
            self.account.update(exists=True, unlocked=True, username=payload["username"].strip())
        elif operation == "account.unlock":
            self.account["unlocked"] = True
        elif operation == "proxy.import":
            self.proxy["sources"].append({"name": payload["name"], "id": "source1",
                                         "nodes": [{"id": NODE, "name": "Office", "type": "socks5"}]})
        elif operation == "proxy.select":
            self.proxy.update(selected=payload["node_id"], active=True)
        elif operation == "environment.start":
            self.status.update(ready=True, vm_running=True,
                               guest_system=payload.get("guest_system", self.status["guest_system"]))
            self.options["fresh"] = False
            self.initialization["prepared"] = True
        elif operation == "network.check":
            self.proxy["network_open"] = True
        elif operation == "initialization.set":
            self.initialization["required"] = False
        else:
            raise AssertionError("Unexpected mutation " + operation)

    def count(self, operation):
        return sum(command == ["call", operation] for command, _, _ in self.calls)


class LocalFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.state = self.root / "state"
        self.profile = self.root / "profile"
        self.config = self.profile / "config.json"
        self.binary = self.root / "cage"
        self.binary.write_text("#!/bin/sh\nexit 0\n")
        self.binary.chmod(0o700)
        self.owner = mock.patch.object(setup, "_normal_user")
        self.owner.start()

    def tearDown(self):
        self.owner.stop()
        self.temp.cleanup()

    def write_config(self):
        self.profile.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.config.write_text("{\"untouched_policy\":true}\n")
        self.config.chmod(0o600)


class ProfileTests(LocalFixture):
    def setUp(self):
        super().setUp()
        self.agent = FakeAgent()

    def prepare(self, **kwargs):
        with mock.patch.object(setup, "_agent", side_effect=self.agent):
            return setup.prepare_profile(self.binary, self.config, state_dir=self.state, **kwargs)

    def fresh(self, **kwargs):
        options = {"account": {"username": "alice", "password": PASSWORD},
                   "proxy": {"content": PROXY}, "selected_node_id": NODE,
                   "create_environment": True}
        options.update(kwargs)
        return self.prepare(**options)

    def existing(self, *, running=True, network=True):
        self.write_config()
        self.agent.account.update(exists=True, unlocked=True, username="alice")
        self.agent.proxy.update(sources=[{"name": "user-existing", "nodes": [{"id": NODE, "name": "Office"}]}],
                                selected=NODE, active=True, network_open=network)
        self.agent.status.update(ready=running, vm_running=running)
        self.agent.options["fresh"] = False
        self.agent.initialization.update(required=False, prepared=True)

    def receipt(self):
        return json.loads(next(self.state.glob("cage-profile-*.json")).read_text())

    def test_fresh_profile_completes_real_sequence_and_secrets_are_not_persisted(self):
        result = self.fresh()
        self.assertEqual(result["status"], "ready")
        self.assertFalse(result["gateway_configured"])
        mutations = [command[1] for command, payload, _ in self.agent.calls if payload is not None]
        self.assertEqual(mutations, ["account.create", "proxy.import", "proxy.select", "environment.start",
                                     "network.check", "initialization.set"])
        for path in self.state.rglob("*"):
            if path.is_file():
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertNotIn(PASSWORD, path.read_text())
                self.assertNotIn("private-node-secret", path.read_text())
        self.assertTrue(self.receipt()["ready"])

    def test_missing_vault_credentials_is_action_required(self):
        result = self.prepare(create_environment=True)
        self.assertEqual(result["reason"], "cage_account_credentials_required")
        self.assertFalse(result["account_exists"])
        self.assertEqual(self.agent.count("account.create"), 0)
        self.assertEqual(self.agent.count("environment.start"), 0)

    def test_new_guest_requires_explicit_selection(self):
        result = self.fresh(create_environment=False)
        self.assertEqual(result["reason"], "new_cage_guest_installation_not_selected")
        self.assertEqual(self.agent.count("environment.start"), 0)

    def test_import_does_not_pick_first_node_and_rerun_does_not_duplicate_source(self):
        result = self.fresh(selected_node_id=None)
        self.assertEqual(result["reason"], "cage_proxy_node_selection_required")
        self.assertEqual(result["nodes"], [{"id": NODE, "name": "Office"}])
        self.assertEqual(self.agent.count("proxy.select"), 0)
        result = self.fresh(selected_node_name="Office", selected_node_id=None)
        self.assertEqual(result["status"], "ready")
        self.assertEqual(self.agent.count("proxy.import"), 1)

    def test_new_source_cannot_silently_reuse_old_selected_node(self):
        self.existing()
        old = "c" * 16
        self.agent.proxy["sources"][0]["nodes"][0]["id"] = old
        self.agent.proxy["selected"] = old
        result = self.prepare(proxy={"content": PROXY})
        self.assertEqual(result["reason"], "cage_proxy_node_selection_required")
        self.assertEqual(result["nodes"], [{"id": NODE, "name": "Office"}])
        self.assertEqual(self.agent.count("proxy.select"), 0)

    def test_existing_running_profile_and_config_are_preserved(self):
        self.existing()
        before = self.config.read_bytes()
        result = self.prepare()
        self.assertEqual(result["status"], "ready")
        self.assertEqual(self.config.read_bytes(), before)
        self.assertFalse(any(payload is not None for _, payload, _ in self.agent.calls))

    def test_existing_paused_network_requires_explicit_resume(self):
        self.existing(network=False)
        self.assertEqual(self.prepare()["reason"], "existing_cage_network_pause_preserved")
        self.assertEqual(self.agent.count("network.check"), 0)
        self.assertEqual(self.prepare(reopen_network=True)["status"], "ready")

    def test_existing_stopped_vm_requires_explicit_start(self):
        self.existing(running=False)
        self.assertEqual(self.prepare()["reason"], "existing_cage_environment_start_not_selected")
        self.assertEqual(self.agent.count("environment.start"), 0)
        self.assertEqual(self.prepare(start_existing=True)["status"], "ready")

    def test_successful_fresh_install_does_not_reopen_later_user_pause(self):
        self.assertEqual(self.fresh()["status"], "ready")
        self.agent.proxy["network_open"] = False
        count = self.agent.count("network.check")
        self.assertEqual(self.prepare()["reason"], "existing_cage_network_pause_preserved")
        self.assertEqual(self.agent.count("network.check"), count)

    def test_successful_fresh_install_does_not_restart_later_user_stop(self):
        self.assertEqual(self.fresh()["status"], "ready")
        self.agent.status.update(ready=False, vm_running=False)
        count = self.agent.count("environment.start")
        self.assertEqual(self.prepare()["reason"], "existing_cage_environment_start_not_selected")
        self.assertEqual(self.agent.count("environment.start"), count)

    def test_accepted_job_has_bounded_wait_and_resumes_original_job(self):
        self.agent.async_operations.add("environment.start")
        result = self.fresh(wait_seconds=0)
        self.assertEqual(result["reason"], "cage_job_still_running")
        self.assertEqual(result["job_id"], JOB)
        self.assertEqual(self.receipt()["pending"]["job_id"], JOB)
        self.agent.waits = 1
        result = self.prepare(wait_seconds=10)
        self.assertEqual(result["status"], "ready")
        self.assertEqual(self.agent.count("environment.start"), 1)
        self.assertEqual(self.agent.count("proxy.import"), 1)
        self.assertTrue(all(wait == 5 for command, _, wait in self.agent.calls if command[0] == "job"))

    def test_lost_import_response_is_reconciled_without_duplicate(self):
        self.agent.after["proxy.import"] = [{"status": "error", "code": "outcome_unknown"}]
        self.assertEqual(self.fresh()["reason"], "cage_outcome_unknown")
        self.assertEqual(self.fresh()["status"], "ready")
        self.assertEqual(self.agent.count("proxy.import"), 1)

    def test_unknown_mutation_without_observed_effect_is_not_replayed(self):
        self.agent.before["proxy.import"] = [{"status": "error", "code": "outcome_unknown"}]
        self.assertEqual(self.fresh()["reason"], "cage_outcome_unknown")
        self.assertEqual(self.fresh()["reason"], "previous_cage_operation_outcome_unknown")
        self.assertEqual(self.agent.count("proxy.import"), 1)

    def test_lost_account_create_response_normalizes_identity_for_recovery(self):
        self.agent.after["account.create"] = [{"status": "error", "code": "outcome_unknown"}]
        account = {"username": " alice ", "password": PASSWORD}
        self.assertEqual(self.fresh(account=account)["reason"], "cage_outcome_unknown")
        self.assertEqual(self.receipt()["account_username"], "alice")
        self.assertEqual(self.fresh(account=account)["status"], "ready")
        self.assertEqual(self.agent.count("account.create"), 1)

    def test_rejected_password_can_be_corrected_on_next_explicit_run(self):
        self.existing()
        self.agent.account["unlocked"] = False
        self.agent.before["account.unlock"] = [{"status": "error", "code": "request_rejected", "http_status": 400}]
        self.assertEqual(self.prepare(account={"password": PASSWORD})["reason"], "cage_request_rejected")
        self.assertIsNone(self.receipt()["pending"])
        self.assertEqual(self.prepare(account={"password": PASSWORD + "2"})["status"], "ready")
        self.assertEqual(self.agent.count("account.unlock"), 2)

    def test_supplied_password_is_verified_even_if_account_was_already_unlocked(self):
        self.existing()
        self.agent.before["account.unlock"] = [{"status": "error", "code": "request_rejected", "http_status": 400}]
        self.assertEqual(self.prepare(account={"password": PASSWORD})["reason"], "cage_request_rejected")
        self.assertEqual(self.agent.count("account.unlock"), 1)
        self.assertTrue(self.agent.account["unlocked"])
        self.assertEqual(self.agent.count("account.create"), 0)

    def test_server_error_does_not_clear_uncertain_mutation(self):
        self.agent.before["proxy.import"] = [{"status": "error", "code": "request_rejected", "http_status": 500}]
        self.assertEqual(self.fresh()["reason"], "cage_request_rejected")
        self.assertEqual(self.receipt()["pending"]["operation"], "proxy.import")
        self.assertEqual(self.fresh()["reason"], "previous_cage_operation_outcome_unknown")
        self.assertEqual(self.agent.count("proxy.import"), 1)

    def test_failed_job_is_recorded_and_requires_explicit_rerun(self):
        self.agent.async_operations.add("environment.start")
        self.agent.job_error = "job_failed"
        self.assertEqual(self.fresh()["reason"], "cage_job_failed")
        self.assertIsNone(self.receipt()["pending"])
        self.assertEqual(self.receipt()["last_failure"]["operation"], "environment.start")
        self.agent.job_error = None
        self.assertEqual(self.fresh()["status"], "ready")

    def test_expired_job_reconciles_finished_environment(self):
        self.agent.async_operations.add("environment.start")
        self.fresh(wait_seconds=0)
        self.agent.apply(*self.agent.job)
        self.agent.job_error = "job_not_found"
        self.assertEqual(self.prepare()["status"], "ready")
        self.assertEqual(self.agent.count("environment.start"), 1)

    def test_pending_guest_choice_is_never_changed(self):
        self.agent.options["pending"] = {"system": "debian-13"}
        self.assertEqual(self.fresh()["reason"], "existing_guest_installation_choice_differs")
        self.assertEqual(self.agent.count("environment.start"), 0)

    def test_existing_pending_linux_choice_is_used_for_resume(self):
        self.existing(running=False)
        self.agent.options["pending"] = {"system": "debian-13"}
        result = self.prepare(start_existing=True)
        self.assertEqual(result["guest_system"], "debian-13")
        payloads = [p for command, p, _ in self.agent.calls if command == ["call", "environment.start"]]
        self.assertEqual(payloads, [{"guest_system": "debian-13"}])

    def test_unsupported_linux_catalog_does_not_invent_guest_image(self):
        self.agent.options["linux_systems"] = []
        self.assertEqual(self.fresh()["reason"], "selected_linux_guest_not_available")
        self.assertEqual(self.agent.count("environment.start"), 0)

    def test_guest_and_runtime_blockers_cannot_report_ready(self):
        self.existing()
        self.agent.status["environment_update_required"] = True
        self.assertEqual(self.prepare()["reason"], "cage_readiness_verification_failed")
        self.agent.status["environment_update_required"] = False
        self.agent.status["guest_system"] = "macos"
        self.assertEqual(self.prepare()["reason"], "cage_gateway_adapter_requires_linux_guest")

    def test_nonempty_profile_without_config_is_not_reinitialized(self):
        self.profile.mkdir(mode=0o700)
        (self.profile / "existing-account.json").write_text("keep")
        self.assertEqual(self.fresh()["reason"], "cage_profile_directory_not_empty")
        self.assertFalse(any(command == ["init"] for command, _, _ in self.agent.calls))

    def test_config_symlink_is_refused_but_executable_symlink_is_supported(self):
        self.write_config()
        alias = self.root / "alias-profile"
        alias.symlink_to(self.profile, target_is_directory=True)
        with self.assertRaisesRegex(setup.CageSetupError, "unsafe_local_path"):
            setup.prepare_profile(self.binary, alias / "config.json", state_dir=self.state)
        executable = self.root / "claude-cage"
        executable.symlink_to(self.binary)
        self.assertEqual(setup._binary(executable), self.binary)

    def test_file_lock_is_reusable_after_exception_and_blocks_concurrent_owner(self):
        lock = self.root / "setup.lock"
        with setup._profile_lock(lock):
            with self.assertRaisesRegex(setup.CageSetupError, "already_running"):
                with setup._profile_lock(lock):
                    self.fail("second lock acquired")
        try:
            with setup._profile_lock(lock):
                raise RuntimeError("simulate abort")
        except RuntimeError:
            pass
        with setup._profile_lock(lock):
            self.assertTrue(lock.is_file())

    def test_missing_setup_capability_does_not_initialize(self):
        self.agent.names.remove("environment.start")
        self.assertEqual(self.fresh()["reason"], "cage_setup_capabilities_missing")
        self.assertFalse(self.config.exists())


class ProtocolTests(LocalFixture):
    def reply(self, **changes):
        return json.dumps({"protocol": 1, "config_path": str(self.config), "status": "completed",
                           "data": {}, **changes}).encode()

    def test_credentials_use_stdin_and_host_credentials_are_not_inherited(self):
        response = subprocess.CompletedProcess([], 0, self.reply(), b"")
        with mock.patch.object(subprocess, "run", return_value=response) as process, \
             mock.patch.dict(os.environ, {"ANTHROPIC_AUTH_TOKEN": "host-private-token", "CLAUDE_CONFIG_DIR": "/host/profile"}):
            setup._agent(self.binary, self.config, ["call", "account.unlock"], payload={"password": PASSWORD})
        call = process.call_args
        self.assertNotIn(PASSWORD, repr(call.args))
        self.assertNotIn("host-private-token", repr(call.kwargs["env"]))
        self.assertNotIn("CLAUDE_CONFIG_DIR", call.kwargs["env"])
        self.assertEqual(call.kwargs["env"]["CLAUDE_CAGE_CONFIG"], str(self.config))
        self.assertEqual(json.loads(call.kwargs["input"]), {"password": PASSWORD})
        self.assertIn("--input", call.args[0])

    def test_protocol_config_and_exit_code_must_agree(self):
        cases = [({"protocol": True}, 0), ({"protocol": 2}, 0),
                 ({"config_path": str(self.root / "other")}, 0), ({"status": "pending"}, 0), ({}, 1)]
        for changes, code in cases:
            with self.subTest(changes=changes), mock.patch.object(setup, "_execute", return_value=
                    subprocess.CompletedProcess([], code, self.reply(**changes), b"")):
                with self.assertRaises(setup.CageSetupError):
                    setup._agent(self.binary, self.config, ["status"])

    def test_private_error_details_are_stripped(self):
        raw = self.reply(status="error", error={"code": "request_rejected", "http_status": 400, "message": PASSWORD}, data={"token": PASSWORD})
        with mock.patch.object(setup, "_execute", return_value=subprocess.CompletedProcess([], 1, raw, PASSWORD.encode())):
            result = setup._agent(self.binary, self.config, ["call", "account.unlock"])
        self.assertEqual(result, {"status": "error", "code": "request_rejected", "http_status": 400})
        self.assertNotIn(PASSWORD, repr(result))


class ApplicationTests(LocalFixture):
    def test_only_published_architectures_are_supported(self):
        self.assertEqual(setup.platform_key("Linux", "x86_64"), "linux-amd64")
        self.assertEqual(setup.platform_key("Darwin", "arm64"), "darwin-arm64")
        for system, machine in [("Linux", "arm64"), ("Darwin", "x86_64"), ("Windows", "AMD64")]:
            with self.subTest(system=system, machine=machine), self.assertRaises(setup.CageSetupError):
                setup.platform_key(system, machine)

    def test_existing_application_is_kept_even_when_capability_check_fails(self):
        with mock.patch.object(setup, "_capabilities", side_effect=setup.CageSetupError("missing")), \
             mock.patch.object(setup, "download_package") as download:
            result = setup.ensure_application(self.state, binary=self.binary, install_missing=True)
        self.assertEqual(result["status"], "action_required")
        self.assertTrue(result["existing_preserved"])
        download.assert_not_called()

    def test_application_success_does_not_claim_guest_ready(self):
        with mock.patch.object(setup, "_capabilities", return_value=set(OPERATIONS)):
            result = setup.ensure_application(self.state, binary=self.binary)
        self.assertEqual(result["status"], "application_ready")
        self.assertFalse(result["guest_ready"])

    def test_missing_application_only_installs_after_explicit_choice(self):
        with mock.patch.object(setup, "_candidates", return_value=[]), \
             mock.patch.object(setup, "download_package") as download:
            self.assertEqual(setup.ensure_application(self.state)["reason"], "cage_application_missing")
            download.assert_not_called()
        with mock.patch.object(setup, "_candidates", return_value=[]), \
             mock.patch.object(setup, "platform_key", return_value="linux-amd64"), \
             mock.patch.object(setup, "download_package", return_value=self.root / "package.deb"), \
             mock.patch.object(setup, "_linux_install", return_value=self.binary) as install, \
             mock.patch.object(setup, "_capabilities", return_value=set(OPERATIONS)):
            result = setup.ensure_application(self.state, install_missing=True)
        install.assert_called_once()
        self.assertEqual(result["pinned_release"], "v0.1.7")

    def test_linux_package_installs_with_apt_and_ordinary_user_sudo(self):
        package = self.root / "Cage.deb"
        with mock.patch.object(Path, "read_text", return_value='ID="ubuntu"\n'), \
             mock.patch.object(shutil, "which", side_effect=lambda x: "/usr/bin/" + x), \
             mock.patch.object(setup, "_binary", return_value=self.binary), \
             mock.patch.object(setup, "_execute", return_value=subprocess.CompletedProcess([], 0)) as execute:
            self.assertEqual(setup._linux_install(package), self.binary)
        self.assertEqual(execute.call_args.args[0], ["sudo", "--", "apt-get", "install", "-y", "--", package])
        self.assertTrue(execute.call_args.kwargs["visible"])

    def test_macos_signature_failure_detaches_and_does_not_copy(self):
        volume = self.root / "mounted"
        (volume / "Cage.app").mkdir(parents=True)
        metadata = plistlib.dumps({"system-entities": [{"mount-point": str(volume)}]})
        calls = []
        def run(argv, **kwargs):
            calls.append(argv)
            if argv[1] == "attach":
                return subprocess.CompletedProcess(argv, 0, metadata, b"")
            if "codesign" in argv[0] and argv[-1] == volume / "Cage.app":
                return subprocess.CompletedProcess(argv, 1, b"", b"private diagnostic")
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        with mock.patch.object(Path, "home", return_value=self.root), \
             mock.patch.object(setup.platform, "mac_ver", return_value=("14.1", (), "")), \
             mock.patch.object(setup, "_execute", side_effect=run):
            with self.assertRaisesRegex(setup.CageSetupError, "signature_or_gatekeeper"):
                setup._mac_install(self.root / "Cage.dmg")
        self.assertTrue(any("detach" in command for command in calls))
        self.assertFalse(any("ditto" in command[0] for command in calls))
        self.assertFalse((self.root / "Applications/Cage.app").exists())

    def test_macos_unverified_package_is_never_mounted(self):
        with mock.patch.object(Path, "home", return_value=self.root), \
             mock.patch.object(setup.platform, "mac_ver", return_value=("14.1", (), "")), \
             mock.patch.object(setup, "_execute", return_value=subprocess.CompletedProcess([], 1, b"", b"")) as execute:
            with self.assertRaisesRegex(setup.CageSetupError, "package_signature_or_gatekeeper"):
                setup._mac_install(self.root / "Cage.dmg")
        self.assertFalse(any("attach" in c.args[0] for c in execute.call_args_list))

    def test_macos_existing_app_is_never_replaced(self):
        (self.root / "Applications/Cage.app").mkdir(parents=True)
        with mock.patch.object(Path, "home", return_value=self.root), \
             mock.patch.object(setup.platform, "mac_ver", return_value=("14.1", (), "")), \
             mock.patch.object(setup, "_execute") as execute:
            with self.assertRaisesRegex(setup.CageSetupError, "existing_cage_application_preserved"):
                setup._mac_install(self.root / "Cage.dmg")
        execute.assert_not_called()


class PackageTests(LocalFixture):
    def download(self, *, content=b"verified-package", received=None, sums_extra=b"", digest=None):
        asset = {"name": "Cage-test.deb", "bytes": len(content), "sha256": hashlib.sha256(content).hexdigest()}
        sums = (asset["sha256"] + "  " + asset["name"] + "\n").encode() + sums_extra
        streams = [io.BytesIO(sums), io.BytesIO(content if received is None else received)]
        with mock.patch.dict(setup.ASSETS, {"fixture": asset}), \
             mock.patch.object(setup, "SUMS_SHA256", digest or hashlib.sha256(sums).hexdigest()), \
             mock.patch.object(setup, "_open_public", side_effect=streams) as open_public:
            result = setup.download_package(self.state, "fixture")
        return result, asset, open_public

    def test_fixed_manifest_and_package_are_verified_and_cached_privately(self):
        result, asset, downloader = self.download()
        self.assertEqual(result.read_bytes(), b"verified-package")
        self.assertEqual(stat.S_IMODE(result.stat().st_mode), 0o600)
        self.assertIn("/releases/download/v0.1.7/SHA256SUMS", downloader.call_args_list[0].args[0])
        with mock.patch.dict(setup.ASSETS, {"fixture": asset}), mock.patch.object(setup, "_open_public") as remote:
            self.assertEqual(setup.download_package(self.state, "fixture"), result)
        remote.assert_not_called()

    def test_wrong_manifest_digest_fails_before_package_download(self):
        with self.assertRaisesRegex(setup.CageSetupError, "manifest_mismatch"):
            self.download(digest="0" * 64)
        self.assertFalse(list(self.state.rglob("*.deb")))

    def test_duplicate_asset_in_even_pinned_manifest_is_rejected(self):
        content = b"verified-package"
        duplicate = (hashlib.sha256(content).hexdigest() + "  Cage-test.deb\n").encode()
        with self.assertRaisesRegex(setup.CageSetupError, "not_in_pinned_manifest"):
            self.download(sums_extra=duplicate)

    def test_corrupt_or_oversized_download_never_publishes_package(self):
        for received in (b"wrong", b"x" * 100):
            with self.subTest(received=received), self.assertRaises(setup.CageSetupError):
                self.download(received=received)
        self.assertFalse(list(self.state.rglob("*.deb")))
        self.assertFalse(list(self.state.rglob(".package-*")))

    def test_bad_cached_file_is_not_silently_replaced(self):
        result, asset, _ = self.download()
        result.write_bytes(b"x" * asset["bytes"])
        with mock.patch.dict(setup.ASSETS, {"fixture": asset}), mock.patch.object(setup, "_open_public") as remote:
            with self.assertRaisesRegex(setup.CageSetupError, "cached_cage_package_hash_mismatch"):
                setup.download_package(self.state, "fixture")
        remote.assert_not_called()

    def test_release_redirects_allow_only_https_official_hosts(self):
        for url in ("http://github.com/a", "https://evil.example/a", "https://github.com:444/a",
                    "https://u:p@github.com/a", "https://github.com:bad/a", "https://github.com/a#b"):
            with self.subTest(url=url), self.assertRaises(setup.CageSetupError):
                setup._public_url(url)
        self.assertEqual(setup._public_url("https://release-assets.githubusercontent.com/a?signature=x"),
                         "https://release-assets.githubusercontent.com/a?signature=x")


if __name__ == "__main__":
    unittest.main()

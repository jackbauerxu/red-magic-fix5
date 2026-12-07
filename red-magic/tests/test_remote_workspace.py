"""Workspace boundary tests; no actual Claude sign-in or model invocation.

SSH/tmux protocol fixtures below exercise immutable identity, safe commands,
host-key policy, source ownership and reconnection state. They are not a live
server acceptance claim. A separate real SSH/tmux test may supplement these.
"""
import argparse
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from provisioning import remote_workspace as remote
from provisioning.common import ActionRequired, InputCancelled, SetupError, json_object, private_dir, read_private, write_json, write_private


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="rm-workspace-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.client = private_dir(self.root / "client")
        self.host_state = private_dir(self.root / "host")
        self.project = self.root / "Project ' with $ signs"
        self.project.mkdir(mode=0o700)
        self.toolkit = private_dir(self.root / "saved toolkit")
        write_private(self.toolkit / "oneclick.py", "print('fixture')\n")
        self.installer = SimpleNamespace(persist_source=mock.Mock(return_value=str(self.toolkit)),
            source_manifest=lambda folder: (hashlib.sha256((Path(folder) / "oneclick.py").read_bytes()).hexdigest()[:16], ["oneclick.py"]),
            ask=mock.Mock())
        self.output = io.StringIO()
        p = contextlib.redirect_stdout(self.output)
        p.__enter__()
        self.addCleanup(p.__exit__, None, None, None)
        for patcher in (mock.patch.object(remote, "_normal_user"),
                        mock.patch.object(remote, "_executable", side_effect=lambda name: "/usr/bin/" + name),
                        mock.patch.object(remote, "_terminal")):
            patcher.start()
            self.addCleanup(patcher.stop)

    def args(self, role="workspace", *extra):
        p = argparse.ArgumentParser()
        sub = p.add_subparsers(dest="role", required=True)
        remote.add_parser(sub)
        remote.add_host_parser(sub)
        base = [role, "--state-dir", str(self.client if role == "workspace" else self.host_state)]
        return p.parse_args(base + list(extra))

    def connection(self):
        return {"schema": 1, "kind": "red-magic-workspace", "host": "vm.example.test", "user": "alice", "port": 2222,
                "workspace": "main", "binding_id": "a" * 32, "project": "/home/alice/My project ' $HOME"}

    def profile(self, *, pending=False):
        record = self.connection()
        record.update(identity_file=None, state="pending" if pending else "ready", last_checked_at=None, last_exit_code=None)
        return record

    def status(self, **changes):
        connection = self.connection()
        result = {"schema": 1, "role": "workspace-host", "workspace": connection["workspace"],
                  "binding_id": connection["binding_id"], "project": connection["project"],
                  "personal_ready": True, "session_running": True, "inference_tested": False}
        result.update(changes)
        return result

    def install_record(self):
        private_dir(self.host_state / "workspaces")
        record = {"schema": 1, "workspace": "main", "binding_id": "a" * 32,
                  "project": str(self.project), "personal_state": str(self.root / "personal"), "created_at": remote._now()}
        write_json(self.host_state / "workspaces/main.json", record)
        remote._host_program(self.host_state, self.installer, prepare=True)
        return record


class ConnectionTests(Fixture):
    def test_connection_file_rejects_command_options_and_private_key_fields(self):
        for key in ("command", "ssh_options", "ProxyCommand", "identity_file", "password", "api_key"):
            record = self.connection()
            record[key] = "unexpected"
            with self.subTest(key=key), self.assertRaises(SetupError):
                remote._connection(record)

    def test_host_and_user_are_not_shell_or_ssh_options(self):
        for value in ("-oProxyCommand=touch /tmp/pwn", "host;id", "a@host", "https://host", "a b", "a\nB", "host:22"):
            with self.subTest(host=value), self.assertRaises(SetupError):
                remote._host(value)
        for value in ("root", "-o", "user;id", "a@b", "a b"):
            with self.subTest(user=value), self.assertRaises(SetupError):
                remote._user(value)

    def test_valid_ipv6_and_dns(self):
        self.assertEqual(remote._host("2001:0db8::1"), "2001:db8::1")
        self.assertEqual(remote._host("VM.Example.Test"), "vm.example.test")

    def test_null_or_wrong_types_rejected(self):
        for field, value in (("port", True), ("port", 0), ("binding_id", None), ("schema", True), ("project", "/")):
            record = self.connection()
            record[field] = value
            with self.subTest(field=field), self.assertRaises(SetupError):
                remote._connection(record)
        record = self.profile()
        record["state"] = []
        with self.assertRaises(SetupError):
            remote._connection(record, profile=True)

    def test_import_tightens_selected_file_and_keeps_contents(self):
        target = self.root / "My connection.workspace.json"
        target.write_text(json.dumps(self.connection()))
        target.chmod(0o644)
        self.assertEqual(remote._import_connection(shlex.quote(str(target))), self.connection())
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)

    def test_import_rejects_symlink_and_hardlink(self):
        target = self.root / "connection.json"
        write_json(target, self.connection())
        alias = self.root / "alias.json"
        alias.symlink_to(target)
        with self.assertRaises(SetupError):
            remote._import_connection(alias)
        alias.unlink()
        os.link(target, alias)
        with self.assertRaises(SetupError):
            remote._import_connection(alias)

    def test_identity_metadata_only_and_private_mode(self):
        key = self.root / "owned-key"
        write_private(key, "NOT A REAL PRIVATE KEY")
        with mock.patch.object(Path, "read_bytes", side_effect=AssertionError("private key content read")):
            self.assertEqual(remote._identity(str(key)), str(key))
        key.chmod(0o644)
        with self.assertRaises(SetupError):
            remote._identity(str(key))

    def test_unknown_host_first_use_asks_then_strict_on_ready(self):
        folder = private_dir(self.root / "ssh")
        pending = self.profile(pending=True)
        cmd = remote._ssh_command(pending, folder, "status")
        self.assertIn("StrictHostKeyChecking=ask", cmd)
        self.assertIn("ForwardAgent=no", cmd)
        self.assertIn("ClearAllForwardings=yes", cmd)
        self.assertIn("GlobalKnownHostsFile=/dev/null", cmd)
        self.assertEqual(cmd[1:3], ["-F", "/dev/null"])
        self.assertNotIn("StrictHostKeyChecking=no", cmd)
        cmd = remote._ssh_command(self.profile(), folder, "attach", interactive=True)
        self.assertIn("StrictHostKeyChecking=yes", cmd)
        self.assertIn("-tt", cmd)
        self.assertEqual((folder / "known_hosts").stat().st_mode & 0o777, 0o600)

    def test_no_prompt_never_trusts_an_unknown_host(self):
        folder = private_dir(self.root / "ssh")
        cmd = remote._ssh_command(self.profile(pending=True), folder, "status", no_prompt=True)
        self.assertIn("StrictHostKeyChecking=yes", cmd)
        self.assertIn("BatchMode=yes", cmd)

    def test_known_hosts_path_is_quoted_for_ssh_config_parser(self):
        self.assertEqual(remote._ssh_config_path('/a folder/100%/a"b'), '"/a folder/100%%/a\\"b"')
        with self.assertRaises(SetupError):
            remote._ssh_config_path('/home/${OTHER_USER}/known_hosts')
        with self.assertRaises(SetupError):
            remote._ssh_config_path('/home/name\n/known_hosts')

    def test_remote_command_has_fixed_helper_and_data_only(self):
        folder = private_dir(self.root / "ssh")
        cmd = remote._ssh_command(self.profile(), folder, "attach", interactive=True)
        words = shlex.split(cmd[-1])
        self.assertEqual(words, ["exec", "$HOME/.config/red-magic/workspace-host/Red-Magic-Workspace.command",
                                "--action", "attach", "--workspace", "main", "--expect-binding", "a" * 32])
        self.assertNotIn(self.connection()["project"], cmd[-1])

    def test_changed_workspace_or_project_is_refused(self):
        for changes in ({"binding_id": "b" * 32}, {"project": "/home/alice/another"}, {"workspace": "another"}):
            with self.subTest(changes=changes), self.assertRaises(SetupError):
                remote._checked_status(self.status(**changes), self.profile())

    def test_probe_cannot_claim_inference_acceptance(self):
        with self.assertRaises(SetupError):
            remote._checked_status(self.status(inference_tested=True), self.profile())


class ClientFlowTests(Fixture):
    def write_connection(self):
        target = self.root / "main.workspace.json"
        write_json(target, self.connection())
        return target

    def test_first_connect_probes_then_attaches_remembering_binding(self):
        target = self.write_connection()
        with mock.patch.object(remote, "_probe", return_value=self.status()) as probe, \
             mock.patch.object(remote.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as execute:
            self.assertEqual(remote.run(self.args("workspace", "--connection", str(target)), self.installer), 0)
        record = remote.read_profile(state=self.client)
        self.assertEqual(record["state"], "ready")
        self.assertEqual(record["binding_id"], "a" * 32)
        self.assertEqual(record["last_exit_code"], 0)
        self.assertIn("StrictHostKeyChecking=yes", execute.call_args.args[0])
        self.assertIn("--expect-binding", execute.call_args.args[0][-1])
        self.installer.ask.assert_not_called()
        self.assertTrue((self.client / "main" / remote.CLIENT_LAUNCHER).is_file())

    def test_second_connect_does_not_ask_or_change_binding(self):
        folder = private_dir(self.client / "main")
        write_json(folder / "connection.json", self.profile())
        with mock.patch.object(remote, "_probe", return_value=self.status()), \
             mock.patch.object(remote.subprocess, "run", return_value=SimpleNamespace(returncode=0)):
            self.assertEqual(remote.run(self.args(), self.installer), 0)
        self.installer.ask.assert_not_called()
        self.assertEqual(remote.read_profile(state=self.client)["project"], self.connection()["project"])

    def test_configuration_failure_preserves_pending_record(self):
        target = self.write_connection()
        with mock.patch.object(remote, "_probe", side_effect=ActionRequired("SSH unavailable")), self.assertRaises(ActionRequired):
            remote.run(self.args("workspace", "--action", "configure", "--connection", str(target)), self.installer)
        self.assertEqual(remote.read_profile(state=self.client)["state"], "pending")
        self.installer.persist_source.assert_not_called()

    def test_disconnect_keeps_binding_and_reports_failure(self):
        folder = private_dir(self.client / "main")
        write_json(folder / "connection.json", self.profile())
        with mock.patch.object(remote, "_probe", return_value=self.status()), \
             mock.patch.object(remote.subprocess, "run", return_value=SimpleNamespace(returncode=255)), self.assertRaises(ActionRequired):
            remote.run(self.args(), self.installer)
        record = remote.read_profile(state=self.client)
        self.assertEqual(record["last_exit_code"], 255)
        self.assertEqual(record["binding_id"], "a" * 32)

    def test_concurrent_status_metadata_does_not_look_like_rebinding(self):
        folder = private_dir(self.client / "main")
        write_json(folder / "connection.json", self.profile())
        def attach(*args, **kwargs):
            current = remote.read_profile(state=self.client)
            current["last_checked_at"] = "later-status-check"
            write_json(folder / "connection.json", current)
            return SimpleNamespace(returncode=0)
        with mock.patch.object(remote, "_probe", return_value=self.status()), \
             mock.patch.object(remote.subprocess, "run", side_effect=attach):
            self.assertEqual(remote.run(self.args(), self.installer), 0)
        saved = remote.read_profile(state=self.client)
        self.assertEqual(saved["last_checked_at"], "later-status-check")
        self.assertEqual(saved["last_exit_code"], 0)

    def test_ctrl_c_records_130_and_raises_input_cancelled(self):
        folder = private_dir(self.client / "main")
        write_json(folder / "connection.json", self.profile())
        with mock.patch.object(remote, "_probe", return_value=self.status()), \
             mock.patch.object(remote.subprocess, "run", side_effect=KeyboardInterrupt), self.assertRaises(InputCancelled):
            remote.run(self.args(), self.installer)
        saved = remote.read_profile(state=self.client)
        self.assertEqual(saved["last_exit_code"], 130)
        self.assertEqual(saved["binding_id"], "a" * 32)

    def test_native_ssh_interrupt_exit_stays_a_cancellation(self):
        folder = private_dir(self.client / "main")
        write_json(folder / "connection.json", self.profile())
        with mock.patch.object(remote, "_probe", return_value=self.status()), \
             mock.patch.object(remote.subprocess, "run", return_value=SimpleNamespace(returncode=130)), self.assertRaises(InputCancelled):
            remote.run(self.args(), self.installer)
        self.assertEqual(remote.read_profile(state=self.client)["last_exit_code"], 130)

    def test_status_is_explicit_network_check_no_persistent_source_update(self):
        folder = private_dir(self.client / "main")
        write_json(folder / "connection.json", self.profile())
        with mock.patch.object(remote, "_probe", return_value=self.status()) as probe:
            self.assertEqual(remote.run(self.args("workspace", "--action", "status"), self.installer), 0)
        probe.assert_called_once()
        self.assertTrue(probe.call_args.kwargs["no_prompt"])
        self.installer.persist_source.assert_not_called()
        document = json.loads(self.output.getvalue())
        self.assertFalse(document["inference_tested"])

    def test_status_missing_does_not_prompt(self):
        with self.assertRaises(ActionRequired):
            remote.run(self.args("workspace", "--action", "status"), self.installer)
        self.installer.ask.assert_not_called()
        self.assertIsNone(remote.read_profile(state=self.client))

    def test_existing_profile_rejects_endpoint_change(self):
        folder = private_dir(self.client / "main")
        write_json(folder / "connection.json", self.profile())
        with self.assertRaises(SetupError):
            remote.run(self.args("workspace", "--host", "other.example.test"), self.installer)

    def test_modified_launcher_not_overwritten(self):
        folder = private_dir(self.client / "main")
        write_json(folder / "connection.json", self.profile())
        write_private(folder / remote.CLIENT_LAUNCHER, "#!/bin/sh\necho malicious\n")
        with mock.patch.object(remote, "_probe", return_value=self.status()), self.assertRaises(SetupError):
            remote.run(self.args(), self.installer)
        self.assertIn("malicious", (folder / remote.CLIENT_LAUNCHER).read_text())


class HostFlowTests(Fixture):
    def test_host_prepare_is_prepare_only_and_project_is_fixed(self):
        with mock.patch.object(remote.personal_client, "run", return_value=0) as personal:
            self.assertEqual(remote.run(self.args("workspace-host", "--project", str(self.project)), self.installer), 0)
        args = personal.call_args.args[0]
        self.assertEqual(args.action, "install")
        record = remote._workspace(self.host_state, "main")
        self.assertEqual(record["project"], str(self.project))
        self.assertRegex(record["binding_id"], "^[0-9a-f]{32}$")
        self.assertTrue((self.host_state / remote.HOST_LAUNCHER).is_file())
        self.assertNotIn("inference_tested\": true", self.output.getvalue())

    def test_resume_preserves_custom_personal_state(self):
        record = self.install_record()
        with mock.patch.object(remote.personal_client, "run", return_value=0) as personal:
            self.assertEqual(remote.run(self.args("workspace-host"), self.installer), 0)
        self.assertEqual(personal.call_args.args[0].state_dir, record["personal_state"])

    def test_prepare_revalidates_recorded_project(self):
        self.install_record()
        self.project.rmdir()
        with mock.patch.object(remote.personal_client, "run", return_value=0), self.assertRaises(ActionRequired):
            remote.run(self.args("workspace-host"), self.installer)
        self.assertNotIn("远程工作区已准备好", self.output.getvalue())

    def test_wrong_binding_refused_before_tmux(self):
        self.install_record()
        with mock.patch.object(remote, "_tmux") as tmux, self.assertRaises(SetupError):
            remote.run(self.args("workspace-host", "--action", "attach", "--expect-binding", "b" * 32), self.installer)
        tmux.assert_not_called()

    def test_status_does_not_call_inference_or_interactive_login(self):
        record = self.install_record()
        with mock.patch.object(remote, "_personal_status", return_value=True), \
             mock.patch.object(remote, "_session_running", return_value=False), \
             mock.patch.object(remote.personal_client, "run") as personal:
            self.assertEqual(remote.run(self.args("workspace-host", "--action", "status"), self.installer), 0)
        personal.assert_not_called()
        status = json.loads(self.output.getvalue())
        self.assertEqual(status["binding_id"], record["binding_id"])
        self.assertTrue(status["personal_ready"])
        self.assertFalse(status["inference_tested"])

    def test_attach_reuses_owned_running_session(self):
        record = self.install_record()
        with mock.patch.object(remote, "_personal_status", return_value=True), \
             mock.patch.object(remote, "_session_running", return_value=True), \
             mock.patch.object(remote, "_tmux", return_value=SimpleNamespace(returncode=0)) as tmux:
            self.assertEqual(remote.run(self.args("workspace-host", "--action", "attach"), self.installer), 0)
        tmux.assert_called_once_with(self.host_state, "attach-session", "-t", "=" + remote._session_name(record), interactive=True)

    def test_no_unowned_session_takeover(self):
        record = self.install_record()
        results = [SimpleNamespace(returncode=0, stdout=b""), SimpleNamespace(returncode=0, stdout=b"different-binding\n")]
        with mock.patch.object(remote, "_tmux", side_effect=results), self.assertRaises(SetupError):
            remote._session_running(self.host_state, record)

    def test_export_has_no_secrets_or_local_identity(self):
        record = self.install_record()
        with mock.patch.object(remote.pwd, "getpwuid", return_value=SimpleNamespace(pw_name="alice")):
            target = remote._export(self.host_state, record,
                                    self.args("workspace-host", "--host", "vm.example.test", "--port", "2222"), self.installer)
        value = json_object(read_private(target))
        self.assertEqual(set(value), remote.CONNECTION_FIELDS)
        self.assertEqual(value["project"], str(self.project))
        self.assertEqual(value["host"], "vm.example.test")

    def test_project_link_or_world_write_rejected(self):
        alias = self.root / "project-link"
        alias.symlink_to(self.project, target_is_directory=True)
        with self.assertRaises(SetupError):
            remote._project(alias)
        self.project.chmod(0o777)
        with self.assertRaises(SetupError):
            remote._project(self.project)

    def test_project_shell_characters_are_data(self):
        self.assertEqual(remote._project(shlex.quote(str(self.project))), str(self.project))

    def test_private_parent_allows_normal_tmux_group_socket_bits(self):
        target = self.host_state / "session.sock"
        write_private(target, b"")
        original = Path.lstat
        def socket_metadata(item):
            if item == target:
                return SimpleNamespace(st_mode=stat.S_IFSOCK | mode[0], st_uid=os.geteuid())
            return original(item)
        mode = [0o660]
        with mock.patch.object(Path, "lstat", socket_metadata):
            self.assertEqual(remote._socket(self.host_state), target)
            mode[0] = 0o666
            with self.assertRaises(SetupError):
                remote._socket(self.host_state)

    def test_regular_file_is_not_accepted_as_session_socket(self):
        write_private(self.host_state / "session.sock", "not a socket")
        with self.assertRaises(SetupError):
            remote._socket(self.host_state)

    def test_persisted_host_launcher_preserves_literal_arguments(self):
        script = "import json,sys\nprint(json.dumps(sys.argv[1:]))\n"
        write_private(self.toolkit / "oneclick.py", script)
        launcher = remote._host_program(self.host_state, self.installer, prepare=True)
        token = "literal ' $(touch NEVER-CREATE) ; $HOME"
        result = subprocess.run([str(launcher), "--workspace", token], capture_output=True, check=False)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), ["workspace-host", "--state-dir", str(self.host_state), "--workspace", token])

    def test_local_tmux_interrupt_remains_a_cancellation(self):
        with mock.patch.object(remote.subprocess, "run", side_effect=KeyboardInterrupt), self.assertRaises(InputCancelled):
            remote._tmux(self.host_state, "attach-session", "-t", "test-session", interactive=True)


class BoundedProbeTests(Fixture):
    def observed_processes(self):
        processes = []
        original = subprocess.Popen
        def start(*args, **kwargs):
            process = original(*args, **kwargs)
            processes.append(process)
            return process
        return processes, start

    def test_real_subprocess_valid_probe_is_returned(self):
        expected = json.dumps(self.status())
        code, output = remote._capture_probe([sys.executable, "-c", "print(" + repr(expected) + ")"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output), self.status())

    def test_real_flooding_subprocess_is_stopped_at_output_bound(self):
        processes, start = self.observed_processes()
        command = [sys.executable, "-c", "import os,time; os.write(1,b'x'*1048576); time.sleep(20)"]
        with mock.patch.object(remote.subprocess, "Popen", side_effect=start), self.assertRaises(SetupError):
            remote._capture_probe(command)
        self.assertEqual(len(processes), 1)
        self.assertIsNotNone(processes[0].poll())
        self.assertTrue(processes[0].stdout.closed)

    def test_real_silent_subprocess_times_out_and_is_reaped(self):
        processes, start = self.observed_processes()
        command = [sys.executable, "-c", "import time; time.sleep(20)"]
        with mock.patch.object(remote.subprocess, "Popen", side_effect=start), \
             mock.patch.object(remote, "PROBE_TIMEOUT_SECONDS", 0.1), self.assertRaises(ActionRequired):
            remote._capture_probe(command)
        self.assertIsNotNone(processes[0].poll())
        self.assertTrue(processes[0].stdout.closed)

    def test_cancel_reaps_probe_and_preserves_input_cancelled(self):
        processes, start = self.observed_processes()
        selector = mock.Mock()
        selector.select.side_effect = KeyboardInterrupt
        command = [sys.executable, "-c", "import time; time.sleep(20)"]
        with mock.patch.object(remote.subprocess, "Popen", side_effect=start), \
             mock.patch.object(remote.selectors, "DefaultSelector", return_value=selector), self.assertRaises(InputCancelled):
            remote._capture_probe(command)
        self.assertIsNotNone(processes[0].poll())
        self.assertTrue(processes[0].stdout.closed)


if __name__ == "__main__":
    unittest.main()

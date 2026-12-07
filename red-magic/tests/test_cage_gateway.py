"""Cage guest transport boundaries; no VM, Docker, or cloud resource is used."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from provisioning import cage_gateway as local
from provisioning.common import ActionRequired


IDENTITY = "a" * 32
BINDING = {"cage_bin": "/Applications/Cage.app/Contents/Resources/cage",
           "config": "/private/test/config.json", "binding_id": "b" * 32}
ARGUMENTS = ["--domain", "api.example.com", "--user", "alice", "--updates", "off"]
SECRET = "private-test-secret-never-in-command-line"


def source_fixture(folder):
    content = {"oneclick.py": b"# fixture\n", "gateway.py": b"# fixture\n",
               "bootstrap.sh": b"# fixture\n", "install.sh": b"# fixture\n"}
    for name, data in content.items():
        (folder / name).write_bytes(data)
    manifest = "".join(hashlib.sha256(raw).hexdigest() + "  " + name + "\n"
                       for name, raw in sorted(content.items()))
    (folder / "SHA256SUMS").write_text(manifest)
    return local.source_bundle(folder)


def guest_namespace():
    namespace = {"__name__": "test_guest"}
    exec(compile(local.GUEST_SOURCE, "cage-guest-bootstrap", "exec"), namespace)
    return namespace


class ArgumentTests(unittest.TestCase):
    def test_protocol_and_nonconflicting_port_are_fixed(self):
        args = local._arguments(ARGUMENTS)
        self.assertEqual(args[-4:], ["--tunnel-protocol", "http2", "--local-port", "18443"])

    def test_refuses_shell_flags_secrets_duplicate_and_unsafe_override(self):
        bad = [["--root", "/tmp/other"], ["--anthropic-api-key-file", "/tmp/secret"],
               ["--domain", "other.example.com"], ["--tunnel-protocol", "quic"],
               ["--local-port", "18080"], ["--model", "x\nsecret"], ["--model", "--root"]]
        for suffix in bad:
            with self.subTest(suffix=suffix), self.assertRaises(local.CageGatewayError):
                local._arguments(ARGUMENTS + suffix)

    def test_guest_enforces_same_transport_policy(self):
        guest = guest_namespace()
        valid = local._arguments(ARGUMENTS)
        self.assertEqual(guest["arguments"](valid)["--local-port"], "18443")
        for before, after in (("http2", "quic"), ("18443", "18080")):
            changed = [after if value == before else value for value in valid]
            with self.assertRaises(guest["Failure"]):
                guest["arguments"](changed)


class SourceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bundle = source_fixture(self.root)

    def test_complete_manifest_crosses_transport_with_matching_bytes(self):
        guest = guest_namespace()
        decoded = guest["source_files"](self.bundle)
        self.assertEqual(decoded["oneclick.py"], (self.root / "oneclick.py").read_bytes())
        self.assertEqual(decoded["SHA256SUMS"], (self.root / "SHA256SUMS").read_bytes())

    def test_changed_byte_stops_before_transfer(self):
        (self.root / "oneclick.py").write_text("modified")
        with self.assertRaises(local.CageGatewayError):
            local.source_bundle(self.root)

    def test_manifest_cannot_include_runtime_files_or_traversal(self):
        for name in ("../escape.py", "/etc/passwd", "secrets/token", "config.json", "provisioning/../x.py"):
            with self.subTest(name=name):
                (self.root / "SHA256SUMS").write_text("a" * 64 + "  " + name + "\n")
                with self.assertRaises(local.CageGatewayError):
                    local.source_bundle(self.root)

    def test_symlink_source_file_is_rejected(self):
        original = self.root / "oneclick.py"
        original.unlink()
        target = self.root / "outside"
        target.write_text("# fixture\n")
        original.symlink_to(target)
        with self.assertRaises((local.CageGatewayError, local.SetupError)):
            local.source_bundle(self.root)

    def test_guest_rejects_duplicates_and_corruption_independently(self):
        guest = guest_namespace()
        for mode in ("duplicate", "bad-data", "bad-digest"):
            bundle = json.loads(json.dumps(self.bundle))
            if mode == "duplicate":
                bundle["files"][1] = bundle["files"][0]
            elif mode == "bad-data":
                bundle["files"][0]["data"] = base64.b64encode(b"wrong").decode()
            else:
                bundle["digest"] = "0" * 64
            with self.subTest(mode=mode), self.assertRaises(guest["Failure"]):
                guest["source_files"](bundle)


class TransportTests(unittest.TestCase):
    def test_credentials_are_stdin_only_and_raw_output_is_not_returned(self):
        reply = (local.MARKER + '{"status":"running"}\n').encode()
        with mock.patch.object(local.cage, "probe") as ready, mock.patch.object(local.cage, "_env", return_value={}), \
                mock.patch.object(local.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, reply, SECRET.encode())) as run:
            result = local._call(BINDING, {"operation": "start", "credentials": {"anthropic_api": SECRET}})
        argv = run.call_args.args[0]
        self.assertNotIn(SECRET, " ".join(argv))
        self.assertIn(SECRET.encode(), run.call_args.kwargs["input"])
        self.assertEqual(argv[:7], [BINDING["cage_bin"], "run", "sudo", "-n", "python3", "-I", "-c"])
        self.assertEqual(result, {"status": "running"})
        ready.assert_called_once_with(BINDING, ready=True)

    def test_transport_timeout_hides_secret_and_does_not_retry(self):
        with mock.patch.object(local.cage, "probe"), mock.patch.object(local.cage, "_env", return_value={}), \
                mock.patch.object(local.subprocess, "run", side_effect=subprocess.TimeoutExpired([SECRET], 90, output=SECRET.encode())) as run:
            with self.assertRaises(ActionRequired) as caught:
                local._call(BINDING, {"operation": "status", "installation_id": IDENTITY})
        self.assertNotIn(SECRET, str(caught.exception))
        self.assertEqual(run.call_count, 1)

    def test_two_reply_markers_are_ambiguous(self):
        raw = ((local.MARKER + '{"status":"complete"}\n') * 2).encode()
        with mock.patch.object(local.cage, "probe"), mock.patch.object(local.cage, "_env", return_value={}), \
                mock.patch.object(local.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, raw, b"")):
            with self.assertRaises(ActionRequired):
                local._call(BINDING, {"operation": "status"})


class ResumeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bundle = source_fixture(self.root)
        self.args = local._arguments(ARGUMENTS)

    def state(self, status):
        return {"status": status, "source_digest": self.bundle["digest"], "server_args": self.args}

    def deploy(self, **kwargs):
        return local.deploy(BINDING, source=self.root, installation_id=IDENTITY,
                            server_args=ARGUMENTS, credentials={"anthropic_api": SECRET}, **kwargs)

    def test_unknown_job_is_not_restarted(self):
        with mock.patch.object(local, "status", return_value=self.state("unknown")), mock.patch.object(local, "_call") as call:
            with self.assertRaises(ActionRequired): self.deploy(wait_seconds=0)
        call.assert_not_called()

    def test_running_job_wait_expiry_neither_restarts_nor_terminates(self):
        with mock.patch.object(local, "status", return_value=self.state("running")), mock.patch.object(local, "_call") as call:
            with self.assertRaises(ActionRequired): self.deploy(wait_seconds=0)
        call.assert_not_called()

    def test_first_attempt_sends_only_once_and_returns_verified_complete(self):
        with mock.patch.object(local, "status", return_value={"status": "absent"}), \
                mock.patch.object(local, "_call", return_value=self.state("complete")) as call:
            self.assertEqual(self.deploy(wait_seconds=0)["status"], "complete")
        request = call.call_args.args[1]
        self.assertEqual(request["operation"], "start")
        self.assertEqual(request["credentials"], {"anthropic_api": SECRET})
        self.assertEqual(request["server_args"], self.args)

    def test_failed_attempt_is_restarted_once_not_looped(self):
        with mock.patch.object(local, "status", return_value=self.state("failed")), \
                mock.patch.object(local, "_call", return_value=self.state("failed")) as call:
            with self.assertRaises(ActionRequired): self.deploy(wait_seconds=0)
        self.assertEqual(call.call_count, 1)

    def test_changed_plan_is_rejected_even_for_complete_job(self):
        bad = self.state("complete")
        bad["server_args"] = ["--domain", "other.example.com"]
        with mock.patch.object(local, "status", return_value=bad), mock.patch.object(local, "_call") as call:
            with self.assertRaises(local.CageGatewayError): self.deploy(wait_seconds=0)
        call.assert_not_called()


class GuestReceiptTests(unittest.TestCase):
    def setUp(self):
        self.ns = guest_namespace()
        self.plan = {"schema": 1, "installation_id": IDENTITY, "source_digest": "c" * 64,
                     "server_args": local._arguments(ARGUMENTS)}
        self.doc = {"schema": 1, "kind": "claude-gateway-connection", "name": "alice",
                    "url": "https://api.example.com", "model": "anthropic/claude-model", "key": SECRET}
        self.journal = {"role": "server", "identity": local.GATEWAY_ROOT, "status": "complete",
                        "plan": {"root": local.GATEWAY_ROOT, "user": "alice", "domain": "api.example.com", "mode": "tunnel"}}
        self.job = {"status": "complete", "installation_id": IDENTITY, "attempt": "d" * 32, "exit_code": 0}
        self.files = {}
        self.ns["read"] = self.read

    def read(self, path, optional=False, **kwargs):
        name = str(path)
        if name.endswith("/job.json"): return json.dumps(self.job).encode()
        if name.endswith("/installation.json"): return json.dumps(self.plan).encode()
        if name.endswith("/installer.json"): return json.dumps(self.journal).encode()
        if name.endswith(".connection.json"): return json.dumps(self.doc).encode()
        return self.files.get(name)

    def test_exit_zero_without_server_journal_completion_is_not_success(self):
        self.journal["status"] = "running"
        with self.assertRaises(self.ns["Failure"]): self.ns["status"](self.plan)

    def test_complete_receipt_never_contains_key(self):
        value = self.ns["status"](self.plan)
        self.assertEqual(value["status"], "complete")
        self.assertNotIn(SECRET, json.dumps(value))
        self.assertFalse(value["current_service_verified"])

    def test_credential_readiness_only_reveals_boolean_for_selected_strategy(self):
        self.files[local.TASK_ROOT + "/secrets/anthropic_api"] = SECRET.encode()
        self.assertFalse(self.ns["status"](self.plan)["credentials_ready"])
        self.files[local.TASK_ROOT + "/secrets/cloudflare_api"] = SECRET.encode()
        value = self.ns["status"](self.plan)
        self.assertTrue(value["credentials_ready"])
        self.assertNotIn(SECRET, json.dumps(value))
        self.plan["server_args"].extend(["--cloudflare", "token"])
        self.assertFalse(self.ns["status"](self.plan)["credentials_ready"])
        self.files[local.TASK_ROOT + "/secrets/tunnel_token"] = SECRET.encode()
        self.assertTrue(self.ns["status"](self.plan)["credentials_ready"])

    def test_missing_job_with_existing_gateway_is_unknown(self):
        original_read = self.ns["read"]
        self.ns["read"] = lambda path, **kw: None if str(path).endswith("/job.json") else original_read(path, **kw)
        with mock.patch.object(Path, "exists", return_value=True):
            self.assertEqual(self.ns["status"](self.plan)["status"], "unknown")

    def test_mismatched_connection_and_other_identity_are_blocked(self):
        self.doc["name"] = "bob"
        with self.assertRaises(self.ns["Failure"]): self.ns["connection"](self.plan)
        with self.assertRaises(self.ns["Failure"]): self.ns["plan_for"]({"installation_id": "f" * 32})

    def test_missing_worker_process_becomes_unknown(self):
        self.job.update(status="running", pid=100, fingerprint=["old", "2"])
        self.ns["alive"] = lambda _: False
        self.assertEqual(self.ns["status"](self.plan)["status"], "unknown")

    def test_live_check_runs_doctor_without_revealing_output(self):
        manifest = hashlib.sha256(b"fixture").hexdigest() + "  gateway.py\n"
        self.plan["source_digest"] = hashlib.sha256(manifest.encode()).hexdigest()
        self.files[local.TASK_ROOT + "/source/SHA256SUMS"] = manifest.encode()
        self.files[local.TASK_ROOT + "/source/gateway.py"] = b"fixture"
        with mock.patch.object(self.ns["subprocess"], "run", return_value=subprocess.CompletedProcess([], 0, SECRET.encode(), SECRET.encode())) as run:
            result = self.ns["check_service"](self.plan)
        self.assertEqual(result["status"], "checked")
        self.assertTrue(result["current_service_verified"])
        self.assertFalse(result["inference_tested"])
        self.assertNotIn(SECRET, json.dumps(result))
        self.assertEqual(run.call_args.args[0][-4:], ["doctor", "--external", "--user", "alice"])

    def test_failed_live_doctor_does_not_report_complete(self):
        manifest = hashlib.sha256(b"fixture").hexdigest() + "  gateway.py\n"
        self.plan["source_digest"] = hashlib.sha256(manifest.encode()).hexdigest()
        self.files[local.TASK_ROOT + "/source/SHA256SUMS"] = manifest.encode()
        self.files[local.TASK_ROOT + "/source/gateway.py"] = b"fixture"
        with mock.patch.object(self.ns["subprocess"], "run", return_value=subprocess.CompletedProcess([], 1, b"", b"")):
            with self.assertRaises(self.ns["Failure"]): self.ns["check_service"](self.plan)


class GuestPlatformTests(unittest.TestCase):
    def test_container_backend_is_rejected_even_with_systemd(self):
        guest = guest_namespace()
        with mock.patch.object(guest["shutil"], "which", return_value="/usr/bin/systemd-detect-virt"), \
                mock.patch.object(guest["subprocess"], "run", return_value=subprocess.CompletedProcess([], 0, b"docker\n", b"")):
            with self.assertRaisesRegex(guest["Failure"], "guest_container_not_supported"):
                guest["check_container"]()

    def test_detection_failure_is_not_a_bare_vm(self):
        guest = guest_namespace()
        with mock.patch.object(guest["shutil"], "which", return_value=None):
            with self.assertRaisesRegex(guest["Failure"], "guest_virtualization_unknown"):
                guest["check_container"]()
        with mock.patch.object(guest["shutil"], "which", return_value="/usr/bin/systemd-detect-virt"), \
                mock.patch.object(guest["subprocess"], "run", return_value=subprocess.CompletedProcess([], 127, b"", b"")):
            with self.assertRaisesRegex(guest["Failure"], "guest_virtualization_unknown"):
                guest["check_container"]()

    def test_confirmed_noncontainer_can_continue(self):
        guest = guest_namespace()
        with mock.patch.object(guest["shutil"], "which", return_value="/usr/bin/systemd-detect-virt"), \
                mock.patch.object(guest["subprocess"], "run", return_value=subprocess.CompletedProcess([], 1, b"none\n", b"")):
            guest["check_container"]()


class PreparedSourceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.guest = guest_namespace()
        self.guest["BASE"] = self.base
        # The fixture is deliberately user-owned; production's root ownership
        # check is kept outside these interrupted-copy behavior tests.
        self.guest["chain"] = lambda target: None

    def test_initial_interruption_can_fill_only_missing_source_files(self):
        files = {"oneclick.py": b"first", "provisioning/test.py": b"second"}
        self.guest["materialize_source"]({"oneclick.py": b"first"}, True)
        self.guest["materialize_source"](files, True)
        self.assertEqual((self.base / "source/provisioning/test.py").read_bytes(), b"second")
        (self.base / "source/oneclick.py").write_bytes(b"changed")
        with self.assertRaisesRegex(self.guest["Failure"], "installed_source_changed"):
            self.guest["materialize_source"](files, True)

    def test_after_job_started_missing_source_does_not_get_repaired(self):
        with self.assertRaisesRegex(self.guest["Failure"], "installed_source_changed"):
            self.guest["materialize_source"]({"oneclick.py": b"first"}, False)

    def test_unlisted_file_cannot_be_imported_during_resume(self):
        self.guest["materialize_source"]({"oneclick.py": b"first"}, True)
        extra = self.base / "source/evil.py"
        extra.write_text("# not in the manifest")
        with self.assertRaisesRegex(self.guest["Failure"], "unexpected_source_file"):
            self.guest["materialize_source"]({"oneclick.py": b"first"}, True)


class WorkerProcessTests(unittest.TestCase):
    def test_real_detached_worker_persists_exit_receipt(self):
        # Substitute a local no-network fixture for oneclick.py; exercise the
        # actual supervisor process, locks, PID identity and durable result.
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory) / "task"
            gateway = Path(directory) / "gateway"
            base.mkdir(mode=0o700)
            (base / "source").mkdir(mode=0o700)
            (base / "secrets").mkdir(mode=0o700)
            attempt = "d" * 32
            def write_json(target, value):
                target.write_text(json.dumps(value))
                target.chmod(0o600)
            write_json(base / "installation.json", {"schema": 1, "installation_id": IDENTITY,
                "source_digest": "a" * 64, "server_args": local._arguments(ARGUMENTS)})
            write_json(base / "job.json", {"schema": 1, "installation_id": IDENTITY,
                "attempt": attempt, "status": "starting", "started": 1})
            fixture = "import sys, time\ntime.sleep(.25)\nassert '--tunnel-protocol' in sys.argv\nassert '--local-port' in sys.argv\nraise SystemExit(10)\n"
            (base / "source/oneclick.py").write_text(fixture)
            worker_source = local.WORKER_SOURCE.replace('BASE = pathlib.Path("/opt/red-magic-local")', "BASE = pathlib.Path(" + repr(str(base)) + ")")
            worker_source = worker_source.replace('GATEWAY = pathlib.Path("/opt/red-magic-gateway")', "GATEWAY = pathlib.Path(" + repr(str(gateway)) + ")")
            # No OS package commands in this fixture: capability has its own
            # tests, and all subprocess execution here stays within the temp.
            worker_source = worker_source.replace('if subprocess.run(["/bin/sh", "-c", "command -v gpg >/dev/null && test -s /etc/ssl/certs/ca-certificates.crt"], env=env).returncode:', "if False:")
            worker_file = base / "worker.py"
            worker_file.write_text(worker_source)
            worker_file.chmod(0o600)
            log_path = base / "install.log"
            log_path.touch(mode=0o600)
            with log_path.open("ab") as log:
                process = subprocess.Popen([os.sys.executable, "-I", str(worker_file), attempt],
                    stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True, close_fds=True)
                self.assertEqual(os.getsid(process.pid), process.pid)
                self.assertEqual(process.wait(timeout=10), 0)
            receipt = json.loads((base / "job.json").read_bytes())
            self.assertEqual(receipt["status"], "action_required")
            self.assertEqual(receipt["exit_code"], 10)
            self.assertEqual(receipt["pid"], process.pid)
            self.assertEqual(receipt["attempt"], attempt)
            self.assertEqual((base / "job.json").stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()

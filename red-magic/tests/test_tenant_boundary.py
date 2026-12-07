"""Adversarial policy/launch/credential boundaries; no real model calls."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import types
import unittest
from unittest import mock

from provisioning import tenant_boundary as boundary
from provisioning import tenant_api_broker as broker
from provisioning.common import write_json, write_private


class BoundaryPolicyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="red-magic-boundary-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.state = self.root / "instance"
        self.state.mkdir(mode=0o700)
        self.cli = self.root / "claude"
        shutil.copyfile("/usr/bin/true", self.cli); self.cli.chmod(0o700)
        write_json(self.state / "instance.json", {"schema": 1, "format": "red-magic-desk-instance-v1",
            "customer_id": "alice", "binding_id": "alice-one", "claude_path": str(self.cli)})
        for name in ("home", "claude-config", "data", "data/native", "data/native/session-one", "secrets"):
            (self.state / name).mkdir(mode=0o700, exist_ok=True)
        self.key = b"sk-ant-api03-" + b"s" * 48
        write_private(self.state / "secrets/anthropic.key", self.key)

    def configure(self):
        with mock.patch.object(boundary.platform, "system", return_value="Linux"):
            return boundary.configure(self.state)

    def test_unconfigured_is_honest_and_read_only(self):
        before = sorted(str(p) for p in self.state.rglob("*"))
        result = boundary.status(self.state)
        self.assertEqual(result["mode"], "trusted-system-user")
        self.assertFalse(result["runtime_verified"])
        self.assertEqual(before, sorted(str(p) for p in self.state.rglob("*")))

    def test_strict_intent_is_saved_even_when_system_tools_are_unavailable(self):
        with mock.patch.object(boundary, "_tools", side_effect=boundary.BoundaryError("system_tool_untrusted")):
            result = self.configure()
        self.assertTrue(result["configured"])
        self.assertEqual(result["mode"], boundary.MODE)
        self.assertEqual(result["status"], "blocked")
        self.assertFalse(result["provider_key_in_execution"])
        self.assertNotIn(self.key.decode(), (self.state / "tenant-boundary/policy.json").read_text())

    def test_missing_cli_still_leaves_a_strict_blocked_policy(self):
        self.cli.unlink()
        result = self.configure()
        self.assertEqual(result["reason"], "cli_missing")
        self.assertTrue(result["configured"])
        with self.assertRaises(boundary.BoundaryError):
            with boundary.execution_environment(self.state, self.cli, {"ANTHROPIC_API_KEY": self.key.decode()}):
                self.fail("Missing strict CLI fell back to trusted execution")

    def test_mac_strict_policy_is_rejected_without_writing(self):
        with mock.patch.object(boundary.platform, "system", return_value="Darwin"), self.assertRaises(boundary.BoundaryError) as error:
            boundary.configure(self.state)
        self.assertEqual(error.exception.reason, "platform_unsupported")
        self.assertFalse((self.state / "tenant-boundary").exists())

    def test_non_native_or_writable_cli_is_rejected(self):
        for raw, mode in ((b"#!/bin/sh\necho hi", 0o700), (b"\x7fELF" + b"x" * 20, 0o722)):
            with self.subTest(mode=mode):
                self.cli.write_bytes(raw); self.cli.chmod(mode)
                with self.assertRaises(boundary.BoundaryError):
                    self.configure()

    def test_config_missing_corrupt_or_cross_customer_cannot_downgrade(self):
        self.configure()
        policy = self.state / "tenant-boundary/policy.json"
        original = policy.read_bytes()
        for mode in ("missing", "invalid", "identity"):
            with self.subTest(mode=mode):
                write_private(policy, original)
                if mode == "missing": policy.unlink()
                elif mode == "invalid": write_private(policy, b"{broken")
                else:
                    value = json.loads(original); value["identity"]["customer_id"] = "bob"; write_json(policy, value)
                with self.assertRaises(boundary.BoundaryError), mock.patch.object(boundary.subprocess, "Popen") as launch:
                    with boundary.execution_environment(self.state, self.cli, {}):
                        self.fail("Invalid strict policy fell back")
                launch.assert_not_called()

    def test_native_cwd_rejects_control_parent_siblings_and_symlink(self):
        good = self.state / "data/native/session-one"
        self.assertEqual(boundary._native_work(self.state, good), good)
        link = self.state / "data/native/link"; link.symlink_to(good, target_is_directory=True)
        for target in (self.state, self.state / "secrets", self.state / "data/native", self.root, link):
            with self.subTest(target=target), self.assertRaises(boundary.BoundaryError):
                boundary._native_work(self.state, target)

    def test_cli_or_helper_change_stops_before_launch(self):
        self.configure()
        with self.cli.open("ab") as target: target.write(b"changed")
        with self.assertRaises(boundary.BoundaryError) as error:
            with boundary.execution_environment(self.state, self.cli, {}): pass
        self.assertEqual(error.exception.reason, "cli_changed")
        self.configure()
        with mock.patch.object(boundary, "_helpers", return_value={name: "0" * 64 for name in boundary.HELPERS}):
            self.assertEqual(boundary.status(self.state)["reason"], "helper_changed")

    def test_writable_mount_rejects_hardlinked_control_file_and_host_fifo(self):
        target = self.state / "data/native/session-one"
        linked = target / "linked-key"
        os.link(self.state / "secrets/anthropic.key", linked)
        with self.assertRaises(boundary.BoundaryError):
            boundary._open_directory(target)
        linked.unlink()
        os.mkfifo(target / "host-channel", mode=0o600)
        with self.assertRaises(boundary.BoundaryError):
            boundary._open_directory(target)

    def test_helper_installed_in_customer_writable_tree_is_rejected(self):
        self.configure()
        state, policy = boundary._read(self.state)
        with mock.patch.object(boundary, "__file__", str(self.state / "home/toolkit/provisioning/tenant_boundary.py")):
            with self.assertRaises(boundary.BoundaryError) as failure:
                boundary._verify_policy(policy)
        self.assertEqual(failure.exception.reason, "helper_changed")

    def test_command_requires_namespaces_without_try_flags_or_host_network(self):
        command = boundary._base_command(Path("/usr/bin/bwrap"), 9)
        for option in ("--unshare-user", "--unshare-pid", "--unshare-net", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup",
                       "--disable-userns", "--assert-userns-disabled", "--new-session", "--die-with-parent", "--clearenv", "--seccomp"):
            self.assertIn(option, command)
        self.assertFalse(any("-try" in value for value in command))
        self.assertNotIn("--share-net", command)
        self.assertNotIn("--not-a-security-boundary", command)
        self.assertNotIn("/run/docker.sock", command)
        self.assertNotIn(str(self.state), command)
        run_index = command.index("/run")
        self.assertEqual(command[run_index-3:run_index+1], ["--size", str(8*1024*1024), "--tmpfs", "/run"])

    def test_bpf_blocks_namespace_clone_and_host_attack_syscalls(self):
        # Small interpreter checks behavior, not just presence of serialized bytes.
        with mock.patch.object(boundary.platform, "machine", return_value="x86_64"):
            raw = boundary._seccomp_bytes()
        program = [struct.unpack("HBBI", raw[i:i+8]) for i in range(0, len(raw), 8)]
        def execute(nr, flags=0, arch=0xc000003e):
            data, accumulator, pc = {0: nr, 4: arch, 16: flags}, 0, 0
            while pc < len(program):
                opcode, yes, no, value = program[pc]
                if opcode == 0x20: accumulator = data[value]
                elif opcode == 0x15: pc += yes if accumulator == value else no
                elif opcode == 0x45: pc += yes if accumulator & value else no
                elif opcode == 0x06: return value
                else: self.fail("Unknown BPF opcode")
                pc += 1
        for nr in (101, 165, 272, 308, 310, 311, 321, 323, 425, 428, 438):
            self.assertEqual(execute(nr) & 0xffff0000, 0x50000)
        self.assertEqual(execute(56, 0x10000000) & 0xffff0000, 0x50000)
        self.assertEqual(execute(56, 0x100), 0x7fff0000)
        self.assertEqual(execute(0), 0x7fff0000)
        self.assertEqual(execute(0x40000000), 0x80000000)
        self.assertEqual(execute(0, arch=0x40000003), 0x80000000)

    def test_probe_failure_never_reaches_sdk_execution(self):
        self.configure()
        result = {"status": "blocked", "reason": "namespace_unavailable"}
        with mock.patch.object(boundary, "probe", return_value=result), mock.patch.object(broker, "ModelBroker") as proxy:
            with self.assertRaises(boundary.BoundaryError):
                with boundary.execution_environment(self.state, self.cli, {}): pass
            proxy.assert_not_called()

    def test_probe_refuses_same_namespace_or_missing_no_new_privs(self):
        self.configure()
        tools = (Path("/usr/bin/bwrap"), Path("/usr/bin/python3"))
        actual = {"ns": {n: os.readlink("/proc/self/ns/" + n) for n in ("user", "pid", "net", "mnt")},
                  "nnp": "1", "caps": "0000000000000000", "control_visible": False}
        with mock.patch.object(boundary, "_tools", return_value=tools), \
             mock.patch.object(boundary.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, json.dumps(actual).encode(), b"")):
            self.assertEqual(boundary.probe(self.state)["reason"], "probe_invalid")

    def test_runtime_keeps_provider_key_out_of_sdk_environment_and_cleans_up(self):
        self.configure()
        original = {"ANTHROPIC_API_KEY": self.key.decode(), "ANTHROPIC_AUTH_TOKEN": "other-secret",
                    "ANTHROPIC_BASE_URL": "https://unselected.invalid", "CLAUDE_CODE_OAUTH_TOKEN": "oauth-secret", "PROXY_TOKEN": "control-secret"}
        class BrokerFixture:
            def __init__(self, file, key): self.file = file
            def __enter__(self): self.file.touch(mode=0o600); return self
            def __exit__(self, *_): self.file.unlink()
        with mock.patch.object(boundary, "probe", return_value={"status": "ready"}), mock.patch.object(broker, "ModelBroker", BrokerFixture):
            with boundary.execution_environment(self.state, self.cli, original) as environment:
                self.assertEqual(environment["ANTHROPIC_API_KEY"], "sk-ant-red-magic-isolated-placeholder")
                self.assertNotIn("ANTHROPIC_AUTH_TOKEN", environment)
                self.assertNotIn("CLAUDE_CODE_OAUTH_TOKEN", environment)
                self.assertNotIn("ANTHROPIC_BASE_URL", environment)
                self.assertEqual(environment["RED_MAGIC_EXECUTION_BOUNDARY"], boundary.MODE)
                runtime = json.loads((self.state / "tenant-boundary/runtime.json").read_text())
                socket_path = Path(runtime["socket"])
                self.assertTrue(socket_path.exists())
                self.assertNotIn(self.key.decode(), json.dumps(runtime))
        self.assertFalse((self.state / "tenant-boundary/runtime.json").exists())
        self.assertFalse(socket_path.exists())

    def test_executor_mounts_only_tenant_data_and_clears_host_credentials(self):
        self.configure()
        seen = {}
        class Child:
            returncode = 0
            def wait(self, timeout=None): return 0
            def poll(self): return 0
        def launch(command, **kwargs):
            seen.update(command=command, env=kwargs["env"], fds={fd: os.readlink('/proc/self/fd/'+str(fd)) for fd in kwargs['pass_fds']})
            return Child()
        socket_fixture = self.root / "model.sock"; socket_fixture.touch(mode=0o600)
        with mock.patch.object(boundary, "_runtime_record", return_value={"socket": str(socket_fixture)}), \
             mock.patch.object(boundary, "_tools", return_value=(Path('/usr/bin/bwrap'),Path('/usr/bin/python3'))), \
             mock.patch.object(boundary, "_parent_death_guard"), \
             mock.patch.object(boundary.Path, "cwd", return_value=self.state / "data/native/session-one"), \
             mock.patch.object(boundary.subprocess, "Popen", side_effect=launch):
            self.assertEqual(boundary.executor_main(self.state, ["--version"]), 0)
        self.assertEqual(seen["env"], {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
        mounted = list(seen["fds"].values())
        self.assertIn(str(self.state / "data/native/session-one"), mounted)
        self.assertIn(str(self.state / "home"), mounted)
        self.assertNotIn(str(self.state), mounted)
        self.assertNotIn(str(self.state / "secrets"), mounted)
        self.assertFalse(any('anthropic.key' in item or 'audit.json' in item for item in mounted))
        self.assertNotIn(self.key.decode(), json.dumps(seen))
        self.assertIn("--ro-bind-fd", seen["command"])
        command = seen["command"]
        end = command.index("--")
        self.assertEqual(command[end-2:end], ["--remount-ro", "/"])
        self.assertLess(max(i for i, value in enumerate(command) if value in {"--bind-fd", "--ro-bind-fd"}), end-2)


class ModelBrokerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="rm-broker-"); self.addCleanup(self.temp.cleanup)
        self.socket_path = Path(self.temp.name) / "model.sock"
        self.key = b"sk-ant-api03-" + b"synthetic-host-key" * 3
        self.calls = []
        @contextmanager
        def transport(request, key, stopped):
            self.calls.append((request, key))
            yield 200, "application/json", iter([b'{"ok":true}'])
        self.transport = transport

    @contextmanager
    def service(self, transport=None):
        # The exact production parser and handler over bounded in-memory I/O.
        # Actual Unix IPC acceptance is separate and may be blocked by the host.
        self.owner = broker.ModelBroker(self.socket_path, self.key, transport=transport or self.transport)
        try:
            yield self.owner
        finally:
            self.owner.stopped.set()
            self.owner.key = b""

    def request(self, raw):
        class Stream:
            def __init__(self, data): self.data, self.output = data, bytearray()
            def recv(self, count):
                result, self.data = self.data[:count], self.data[count:]
                return result
            def sendall(self, data): self.output.extend(data)
            def settimeout(self, value): pass
        stream = Stream(raw)
        broker._Handler(stream, None, types.SimpleNamespace(owner=self.owner))
        return bytes(stream.output)

    def wire(self, method="POST", target="/v1/messages", body=b'{"messages":[]}', extra=b""):
        return (method + " " + target + " HTTP/1.1\r\nHost: 127.0.0.1:12345\r\nContent-Type: application/json\r\nContent-Length: " + str(len(body)) + "\r\n").encode() + extra + b"\r\n" + body

    def test_protocol_forwards_only_fixed_path_and_safe_headers(self):
        with self.service():
            result = self.request(self.wire(extra=b"Authorization: Bearer attacker\r\nx-api-key: attacker\r\nX-Forwarded-Host: evil.invalid\r\nanthropic-beta: fixture\r\n"))
        self.assertIn(b'200 Response', result)
        self.assertTrue(result.endswith(b'{"ok":true}'))
        forwarded, key = self.calls[0]
        self.assertEqual(forwarded["target"], "/v1/messages")
        self.assertEqual(forwarded["headers"], {"anthropic-beta": "fixture"})
        self.assertEqual(key, self.key)
        self.assertNotIn(self.key, result)
        self.assertFalse(self.socket_path.exists())

    def test_connect_absolute_url_central_api_encoded_paths_and_credentials_are_not_forwarded(self):
        requests = [self.wire("CONNECT", "example.com:443"), self.wire(target="https://evil.invalid/v1/messages"),
                    self.wire(target="/v1/transcripts"), self.wire(target="/api/admin"),
                    self.wire(target="/v1/../v1/messages"), self.wire(target="/v1/%6dessages"),
                    self.wire(target="/v1/messages?url=https://evil.invalid"), self.wire("DELETE")]
        with self.service():
            for raw in requests:
                with self.subTest(request=raw.split(b'\r\n')[0]):
                    self.assertIn(b'502 Bad Gateway', self.request(raw))
        self.assertEqual(self.calls, [])

    def test_request_smuggling_compression_and_duplicate_json_are_refused(self):
        requests = [self.wire(extra=b"Content-Length: 0\r\n"), self.wire(extra=b"Transfer-Encoding: chunked\r\n"),
                    self.wire(extra=b"Content-Encoding: gzip\r\n"), self.wire(extra=b"Expect: 100-continue\r\n"),
                    self.wire(extra=b"Host: evil.invalid\r\n"), self.wire(body=b'{"messages":[],"messages":[]}'),
                    self.wire() + b"GET /v1/models HTTP/1.1\r\n\r\n"]
        with self.service():
            for raw in requests:
                with self.subTest(raw=raw[:160]):
                    self.assertIn(b'502 Bad Gateway', self.request(raw))
        self.assertEqual(self.calls, [])

    def test_response_redirect_or_secret_reflection_is_not_delivered(self):
        @contextmanager
        def redirect(request, key, stopped): yield 302, "application/json", iter([b"redirect"])
        with self.service(transport=redirect):
            self.assertIn(b'502 Bad Gateway', self.request(self.wire()))
        @contextmanager
        def reflects(request, key, stopped): yield 200, "application/json", iter([b'prefix'+key[:20], key[20:]+b'suffix'])
        with self.service(transport=reflects):
            response = self.request(self.wire())
            self.assertNotIn(self.key, response)
            self.assertNotIn(b'suffix', response)

    def test_response_budget_and_request_rate_are_bounded(self):
        @contextmanager
        def large(request, key, stopped): yield 200, "application/json", iter([b'x'*256])
        with mock.patch.object(broker, "MAX_RESPONSE", 128), self.service(transport=large):
            self.assertNotIn(b'x'*128, self.request(self.wire()))
        with self.service() as service:
            service.times.extend([time.monotonic()] * 60)
            self.assertIn(b'429 Too Many Requests', self.request(self.wire()))
        self.assertEqual(self.calls, [])

    def test_dns_rebinding_to_private_destination_is_rejected(self):
        for address in ('127.0.0.1', '10.1.1.1', '169.254.169.254', '::1'):
            family = socket.AF_INET6 if ':' in address else socket.AF_INET
            with self.subTest(address=address), mock.patch.object(broker.socket, 'getaddrinfo', return_value=[(family,socket.SOCK_STREAM,6,'',(address,443))]), self.assertRaises(broker.BrokerError):
                broker._resolve(time.monotonic()+2, __import__('threading').Event())


class ModelBrokerUnixAcceptanceTests(unittest.TestCase):
    def test_real_private_socket_roundtrip_and_shutdown(self):
        try:
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        except PermissionError:
            self.skipTest("This environment forbids AF_UNIX sockets; no Unix boundary assertions ran.")
        else:
            probe.close()
        with tempfile.TemporaryDirectory(prefix="rm-broker-") as temp:
            location = Path(temp) / "model.sock"
            key = b"sk-ant-api03-" + b"controlled-key" * 3
            @contextmanager
            def transport(request, credential, stopped):
                self.assertEqual(credential, key)
                yield 200, "application/json", iter([b'{"ok":true}'])
            with broker.ModelBroker(location, key, transport=transport) as service:
                self.assertEqual(location.stat().st_mode & 0o777, 0o600)
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                    client.settimeout(3); client.connect(str(location))
                    client.sendall(b'GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:12345\r\n\r\n')
                    result = b""
                    while True:
                        chunk = client.recv(65536)
                        if not chunk: break
                        result += chunk
                    self.assertTrue(result.endswith(b'{"ok":true}'))
                    self.assertNotIn(key, result)
                idle = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.addCleanup(idle.close)
                idle.connect(str(location)); idle.sendall(b'POST ')
                before = time.monotonic()
            self.assertLess(time.monotonic() - before, 2)
            self.assertFalse(location.exists())
            self.assertEqual(service.key, b"")


if __name__ == "__main__":
    unittest.main()

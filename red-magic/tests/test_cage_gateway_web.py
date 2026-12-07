"""Private guest UI ownership, forwarding proof and foreground cleanup checks."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import queue
import stat
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

import oneclick
from provisioning import cage_gateway_web as web
from provisioning import easy_state, web_admin, web_extensions
from provisioning.common import ActionRequired


IDENTITY = "a" * 32
NONCE = "b" * 64
CODE = "c" * 43
BINDING = {"cage_bin": "/private/Cage", "config": "/private/config.json"}


def marker(**value):
    return (web.MARKER + json.dumps({"nonce": NONCE, **value}) + "\n").encode()


class ProtocolTests(unittest.TestCase):
    def test_accepts_only_the_exact_loopback_origin_and_nonce(self):
        valid = dict(status="ready", origin=web.ORIGIN, code=CODE)
        self.assertEqual(web._event(marker(**valid), NONCE)["code"], CODE)
        for change in ({"origin": "http://0.0.0.0:17644"}, {"origin": "https://api.example.com"},
                       {"origin": web.ORIGIN + "/"}, {"code": "secret\ncontrol"},
                       {"nonce": "d" * 64}, {"other": "unrequested"}):
            with self.subTest(change=change), self.assertRaises(web.CageGatewayWebError):
                web._event(marker(**{**valid, **change}), NONCE)

    def test_raw_output_is_ignored_and_error_details_are_not_echoed(self):
        self.assertIsNone(web._event(b"PRIVATE_SENTINEL\n", NONCE))
        with self.assertRaises(web.CageGatewayWebError) as error:
            web._event(marker(status="error", reason="PRIVATE_SENTINEL"), NONCE)
        self.assertNotIn("PRIVATE_SENTINEL", str(error.exception))
        with self.assertRaises(web.CageGatewayWebError):
            web._event(b"x" * (web.MAX_LINE + 1), NONCE)

    def test_host_proof_needs_an_independent_exact_response(self):
        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.status = 200
        response.geturl.return_value = web.ORIGIN + web.PROBE_PATH
        response.read.return_value = json.dumps({"nonce": NONCE}).encode()
        opener = mock.Mock()
        opener.open.return_value = response
        with mock.patch.object(web.urllib.request, "build_opener", return_value=opener) as build:
            self.assertTrue(web.host_forward_verified(NONCE))
            self.assertEqual(build.call_args.args[0].proxies, {})
            self.assertIsInstance(build.call_args.args[1], web._NoRedirect)
            opener.open.assert_called_with(web.ORIGIN + web.PROBE_PATH, timeout=2)
            self.assertNotIn(NONCE, opener.open.call_args.args[0])
            for body in (b"{}", b"PRIVATE_SENTINEL", json.dumps({"nonce": "d" * 64}).encode()):
                response.read.return_value = body
                self.assertFalse(web.host_forward_verified(NONCE))
            response.read.return_value = json.dumps({"nonce": NONCE}).encode()
            response.geturl.return_value = "https://other.example"
            self.assertFalse(web.host_forward_verified(NONCE))

    def test_no_ui_launch_for_an_unfinished_installation(self):
        with mock.patch.object(web.cage, "probe") as probe, \
             mock.patch.object(web.cage_gateway, "status", return_value={"status": "running"}), \
             mock.patch.object(web.subprocess, "Popen") as process:
            with self.assertRaises(ActionRequired):
                web.run(BINDING, IDENTITY)
        probe.assert_called_once_with(BINDING, ready=True)
        process.assert_not_called()


class GuestTests(unittest.TestCase):
    def setUp(self):
        self.ns = {"__name__": "red_magic_guest_fixture"}
        exec(compile(web.GUEST_SOURCE, "<fixed-guest-program>", "exec"), self.ns)
        self.failure = self.ns["Failure"]

    def fixture(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        releases = Path(temporary.name) / "releases"
        toolkit = releases / "4.6.0-fixture"
        toolkit.mkdir(parents=True)
        self.ns["RELEASES"] = releases
        plan = {"schema": 1, "installation_id": IDENTITY,
            "server_args": ["--user", "alice", "--domain", "api.example.com"]}
        job = {"installation_id": IDENTITY, "status": "complete", "exit_code": 0}
        journal = {"role": "server", "identity": str(self.ns["GATEWAY"]), "status": "complete",
            "plan": {"root": str(self.ns["GATEWAY"]), "mode": "tunnel", "user": "alice", "domain": "api.example.com"},
            "toolkit_directory": str(toolkit)}
        files = {name: b"# verified source\n" for name in ("oneclick.py", "gateway.py",
            "provisioning/easy_state.py", "provisioning/web_admin.py", "provisioning/web_extensions.py")}
        manifest = "".join(hashlib.sha256(raw).hexdigest() + "  " + name + "\n" for name, raw in files.items()).encode()
        objects = {self.ns["BASE"] / "installation.json": plan, self.ns["BASE"] / "job.json": job,
            self.ns["JOURNAL"]: journal}
        def read(target, **kwargs):
            if target in objects:
                return json.dumps(objects[target]).encode()
            if target == toolkit / "SHA256SUMS":
                return manifest
            return files[target.relative_to(toolkit).as_posix()]
        self.ns["read"] = read
        self.ns["chain"] = mock.Mock()
        return toolkit, plan, job, journal, files

    def test_verified_installation_binds_identity_user_domain_and_source(self):
        toolkit, plan, job, journal, files = self.fixture()
        self.assertEqual(self.ns["verified_installation"](IDENTITY), toolkit)
        journal["plan"]["user"] = "bob"
        with self.assertRaises(self.failure): self.ns["verified_installation"](IDENTITY)
        journal["plan"]["user"] = "alice"
        plan["installation_id"] = "d" * 32
        with self.assertRaises(self.failure): self.ns["verified_installation"](IDENTITY)
        plan["installation_id"] = IDENTITY
        job["status"] = "running"
        with self.assertRaises(self.failure): self.ns["verified_installation"](IDENTITY)
        job["status"] = "complete"
        files["provisioning/web_admin.py"] = b"tampered"
        with self.assertRaises(self.failure): self.ns["verified_installation"](IDENTITY)

    def test_private_state_cannot_choose_an_arbitrary_python_directory(self):
        toolkit, plan, job, journal, files = self.fixture()
        journal["toolkit_directory"] = "/tmp/untrusted-python"
        with self.assertRaises(self.failure): self.ns["verified_installation"](IDENTITY)

    def test_chain_rejects_links_unprivileged_owners_and_writable_ancestors(self):
        target = mock.Mock()
        target.is_absolute.return_value = True
        target.parts = ("/", "opt", "source")
        parent = mock.Mock()
        target.parents = (parent,)
        parent.lstat.return_value = types.SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755)
        for owner, mode in ((0, stat.S_IFLNK | 0o777), (1000, stat.S_IFDIR | 0o700),
                            (0, stat.S_IFDIR | 0o775)):
            target.lstat.return_value = types.SimpleNamespace(st_uid=owner, st_mode=mode)
            with self.subTest(owner=owner, mode=mode), self.assertRaises(self.failure):
                self.ns["chain"](target)
        target.lstat.return_value = types.SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o700)
        parent.lstat.return_value = types.SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o777)
        with self.assertRaises(self.failure): self.ns["chain"](target)

    def test_probe_handler_preserves_ui_and_does_not_consume_login(self):
        toolkit = Path(__file__).resolve().parents[1]
        self.ns["verified_installation"] = mock.Mock(return_value=toolkit)
        server = mock.Mock()
        record = {"role": "server", "status": "complete", "runtime_prepared": True}
        previous_path = list(sys.path)
        self.addCleanup(lambda: sys.path.__setitem__(slice(None), previous_path))
        with mock.patch.object(oneclick, "source_manifest") as manifest, \
             mock.patch.object(easy_state, "read_installation", return_value=record), \
             mock.patch.object(web_extensions, "extensions", return_value={"backup": "fixture"}) as extensions, \
             mock.patch.object(web_admin, "create_server", return_value=server) as create:
            self.assertIs(self.ns["create_ui"](IDENTITY, NONCE), server)
        manifest.assert_called_once_with(toolkit)
        extensions.assert_called_once_with(record)
        create.assert_called_once_with(record, port=17644, extensions={"backup": "fixture"})
        handler = object.__new__(server.RequestHandlerClass)
        handler.path = web.PROBE_PATH
        handler._headers_valid = mock.Mock()
        handler._send = mock.Mock()
        handler._failure = mock.Mock()
        handler.do_GET()
        self.assertEqual(json.loads(handler._send.call_args.args[1]), {"nonce": NONCE})
        server.app.login.assert_not_called()
        handler.path = "/"
        with mock.patch.object(web_admin._Handler, "do_GET") as original:
            handler.do_GET()
        original.assert_called_once_with()

    def test_eof_and_expired_lease_close_listener_and_application(self):
        class Server:
            def __init__(self):
                self.done = threading.Event()
                self.socket = mock.Mock()
                self.server_close = mock.Mock()
            def shutdown(self): self.done.set()
            def serve_forever(self, **kwargs):
                if not self.done.wait(2): raise AssertionError("lease did not stop server")
        stopped = threading.Event()
        server = Server()
        self.ns["serve"](server, io.BytesIO(), stopped)
        self.assertTrue(stopped.is_set())
        server.socket.close.assert_called_once_with()
        server.server_close.assert_called_once_with()

        unblock = threading.Event()
        incoming = mock.Mock()
        incoming.readline.side_effect = lambda *_: (unblock.wait(2), b"")[1]
        times = iter((0, web.LEASE_SECONDS + 1))
        server = Server()
        try:
            self.ns["serve"](server, incoming, threading.Event(), clock=lambda: next(times, web.LEASE_SECONDS + 1))
        finally:
            unblock.set()
        server.socket.close.assert_called_once_with()
        server.server_close.assert_called_once_with()


CHILD = '''import json, sys
request = json.loads(sys.stdin.buffer.readline())
print("PRIVATE_RAW_SENTINEL", flush=True)
print("RED_MAGIC_GATEWAY_WEB_V1 " + json.dumps({"status":"ready", "nonce":request["nonce"],
    "origin":"http://127.0.0.1:17644", "code":"c"*43}), flush=True)
{wait}
print("RED_MAGIC_GATEWAY_WEB_V1 " + json.dumps({"status":"stopped", "nonce":request["nonce"]}), flush=True)
'''


class ForegroundTests(unittest.TestCase):
    def execute(self, *, forwarded=False, open_browser=False, interrupt=False):
        command = CHILD.replace("{wait}", "sys.stdin.buffer.read()" if interrupt else "pass")
        original = subprocess.Popen
        launched = []
        def spawn(argv, **kwargs):
            launched.append(argv)
            return original([sys.executable, "-u", "-c", command], **kwargs)
        ordinary_queue = queue.Queue
        class InterruptQueue(ordinary_queue):
            calls = 0
            def get(self, block=True, timeout=None):
                if block and timeout == 0.25:
                    self.calls += 1
                    if self.calls == 2: raise KeyboardInterrupt()
                return super().get(block=block, timeout=timeout)
        output = io.StringIO()
        with mock.patch.object(web.cage, "probe"), \
             mock.patch.object(web.cage, "_env", return_value=os.environ.copy()), \
             mock.patch.object(web.cage_gateway, "status", return_value={"status": "complete"}), \
             mock.patch.object(web.subprocess, "Popen", side_effect=spawn), \
             mock.patch.object(web, "host_forward_verified", return_value=forwarded), \
             mock.patch.object(web.webbrowser, "open", return_value=True) as browser, \
             mock.patch.object(web.queue, "Queue", InterruptQueue if interrupt else ordinary_queue), \
             contextlib.redirect_stdout(output):
            result = web.run(BINDING, IDENTITY, open_browser=open_browser)
        self.assertNotIn(IDENTITY, " ".join(launched[0]))
        self.assertEqual(launched[0][:7], [BINDING["cage_bin"], "run", "sudo", "-n", "python3", "-I", "-c"])
        self.assertEqual(launched[0][-1], web.GUEST_SOURCE)
        self.assertNotIn("PRIVATE_RAW_SENTINEL", output.getvalue())
        self.assertIn(CODE, output.getvalue())
        self.assertIn("已关闭", output.getvalue())
        return result, browser, output.getvalue()

    def test_unmapped_ui_does_not_open_wrong_host_service(self):
        result, browser, output = self.execute(open_browser=True)
        self.assertEqual(result, 0)
        browser.assert_not_called()
        self.assertIn("尚未确认主机端口映射", output)

    def test_browser_is_opt_in_after_verified_mapping(self):
        result, browser, _ = self.execute(forwarded=True)
        self.assertEqual(result, 0)
        browser.assert_not_called()
        result, browser, _ = self.execute(forwarded=True, open_browser=True)
        self.assertEqual(result, 0)
        browser.assert_called_once_with(web.ORIGIN + "/")

    def test_interrupt_closes_stdin_and_waits_for_guest_acknowledgement(self):
        result, _, _ = self.execute(interrupt=True)
        self.assertEqual(result, 130)


if __name__ == "__main__":
    unittest.main()

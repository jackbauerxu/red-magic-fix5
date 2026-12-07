"""Optional real-Nginx HTTP regression tests; no Docker or real credentials.

Run with GATEWAY_TEST_NGINX=/absolute/path/to/nginx python3 -m unittest
discover -s tests -p 'test_nginx_live.py' -v. The binary must already exist;
these tests never download or install software. Every listener is loopback.
"""
from __future__ import annotations

import contextlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tenant_ingress import NginxVersionError, detect_nginx_version, render


NGINX = os.environ.get("GATEWAY_TEST_NGINX", "")
NGINX_VERSION_REFUSAL = ""
NGINX_VERSION = ""
if NGINX and Path(NGINX).is_file():
    # fix2: the ingress is refused on nginx < 1.23.0 (duplicated x-api-key
    # lines are invisible there), so its HTTP tests can only run on newer ones.
    try:
        NGINX_VERSION = ".".join(str(part) for part in detect_nginx_version(NGINX))
    except NginxVersionError as error:
        NGINX_VERSION_REFUSAL = str(error)


def user(name="alice", *, concurrency=1, rpm=60_000, suffix="a"):
    return {"name": name, "token": "cg_" + name + suffix * 40,
            "status": "active", "max_concurrency": concurrency, "rpm": rpm}


@unittest.skipUnless(NGINX and Path(NGINX).is_file(), "Set GATEWAY_TEST_NGINX to an existing nginx binary for real HTTP tests.")
class NginxVersionGateLiveTests(unittest.TestCase):
    """The real binary decides: nginx < 1.23.0 must be refused explicitly, newer must be accepted."""

    def banner(self):
        done = subprocess.run([NGINX, "-v"], capture_output=True, text=True, timeout=10)
        self.assertEqual(done.returncode, 0)
        return (done.stdout + done.stderr).strip()

    def test_generation_and_check_command_follow_the_real_nginx_version(self):
        banner = self.banner()
        numbers = banner.split("nginx/", 1)[1].split()[0].split(".")
        old = (int(numbers[0]), int(numbers[1])) < (1, 23)
        cli = subprocess.run([sys.executable, "-B", str(Path(__file__).resolve().parents[1] / "tenant_ingress.py"),
                              "check-nginx", NGINX], capture_output=True, text=True, timeout=30)
        if old:
            with self.assertRaises(NginxVersionError) as raised:
                detect_nginx_version(NGINX)
            self.assertIn("1.23.0", str(raised.exception))
            self.assertIn("x-api-key", str(raised.exception))
            with self.assertRaises(NginxVersionError):
                render([user()], nginx_version=banner)
            self.assertEqual(cli.returncode, 3, cli.stderr)
            self.assertIn("REFUSED", cli.stderr)
            self.assertIn(".".join(numbers[:3]), cli.stderr)
        else:
            self.assertGreaterEqual(detect_nginx_version(NGINX), (1, 23, 0))
            self.assertIn("map ", render([user()], nginx_version=banner))
            self.assertEqual(cli.returncode, 0, cli.stderr)
            self.assertTrue(cli.stdout.startswith("OK: nginx "))


@unittest.skipUnless(NGINX and Path(NGINX).is_file(), "Set GATEWAY_TEST_NGINX to an existing nginx binary for real HTTP tests.")
class RealNginxIngressTests(unittest.TestCase):
    def setUp(self):
        if NGINX_VERSION_REFUSAL:
            self.skipTest("tenant_ingress refuses this nginx (see NginxVersionGateLiveTests): " + NGINX_VERSION_REFUSAL)
        self.temp = tempfile.TemporaryDirectory(prefix="gateway-nginx-test-")
        self.root = Path(self.temp.name)
        self.release = threading.Event()
        self.requests = []
        self.requests_lock = threading.Lock()
        owner = self

        class Upstream(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.handle_api()

            def do_POST(self):
                self.handle_api()

            def handle_api(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                with owner.requests_lock:
                    owner.requests.append({"path": self.path, "headers": dict(self.headers), "body": body})
                is_stream = bool(body and json.loads(body).get("stream"))
                self.send_response(200)
                if is_stream:
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.close_connection = True
                    try:
                        self.wfile.write(b'event: message_start\ndata: {"type":"message_start"}\n\n')
                        self.wfile.flush()
                        owner.release.wait(15)
                        self.wfile.write(b'event: message_stop\ndata: {"type":"message_stop"}\n\n')
                        self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError):
                        pass
                else:
                    response = b'{"data":[{"id":"anthropic/test-model"}]}'
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(response)))
                    self.end_headers()
                    self.wfile.write(response)

        self.upstream = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
        self.thread = threading.Thread(target=self.upstream.serve_forever, daemon=True)
        self.thread.start()
        with socket.socket() as candidate:
            candidate.bind(("127.0.0.1", 0))
            self.port = candidate.getsockname()[1]
        self.proc = None
        self.streams = []
        self.log = (self.root / "process.log").open("w+")

    def tearDown(self):
        self.release.set()
        for connection, response in self.streams:
            response.close()
            connection.close()
        if self.proc:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(self.proc.pid, signal.SIGTERM)
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(self.proc.pid, signal.SIGKILL)
                self.proc.wait(timeout=5)
        self.log.close()
        self.upstream.shutdown()
        self.upstream.server_close()
        self.thread.join(timeout=2)
        self.temp.cleanup()

    def write_config(self, users):
        config = render(users, nginx_version=NGINX_VERSION)
        config = config.replace("worker_processes auto;", "worker_processes 1;")
        config = config.replace("listen 8080;", f"listen 127.0.0.1:{self.port};")
        config = config.replace("http://magpie:3425", f"http://127.0.0.1:{self.upstream.server_port}")
        config = config.replace("/tmp/", str(self.root) + "/")
        self.config = self.root / "nginx.conf"
        self.config.write_text(config)

    def start(self, users):
        self.write_config(users)
        self.proc = subprocess.Popen(
            [NGINX, "-p", str(self.root) + "/", "-c", str(self.config),
             "-e", str(self.root / "error.log"), "-g", "daemon off;"],
            stdout=self.log, stderr=self.log, start_new_session=True,
        )
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try:
                if self.call("/healthz")[0] == 200:
                    return
            except OSError:
                pass
            if self.proc.poll() is not None:
                self.log.flush()
                self.fail("Nginx did not start: " + (self.root / "process.log").read_text())
            time.sleep(0.02)
        self.fail("Loopback Nginx readiness timed out.")

    def call(self, path="/v1/models", token=None, headers=(), method="GET", body=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        try:
            connection.putrequest(method, path)
            if token:
                connection.putheader("Authorization", "Bearer " + token)
            for name, value in headers:
                connection.putheader(name, value)
            payload = json.dumps(body).encode() if body is not None else None
            if payload is not None:
                connection.putheader("Content-Type", "application/json")
                connection.putheader("Content-Length", str(len(payload)))
            connection.endheaders(payload)
            response = connection.getresponse()
            return response.status, response.read(), dict(response.getheaders())
        finally:
            connection.close()

    def stream(self, token):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        connection.request("POST", "/v1/messages", body=json.dumps({"stream": True}),
                           headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        response = connection.getresponse()
        self.streams.append((connection, response))
        self.assertEqual(response.status, 200)
        self.assertIn(b"message_start", response.readline())
        return connection, response

    def test_real_authentication_header_filter_and_query_identity_boundary(self):
        alice, bob = user(), user("bob")
        self.start([alice, bob])
        self.assertEqual(self.call()[0], 401)
        self.assertEqual(self.call(token=alice["token"].upper())[0], 401)
        self.assertEqual(self.call(token=alice["token"], headers=[("x-api-key", alice["token"])])[0], 401)
        self.assertEqual(self.call(headers=[("x-api-key", alice["token"]), ("x-api-key", alice["token"])])[0], 401)
        # fix2: every duplicate order fails closed on the supported (>= 1.23.0) nginx.
        self.assertEqual(self.call(headers=[("x-api-key", alice["token"]), ("x-api-key", "cg_other")])[0], 401)
        self.assertEqual(self.call(headers=[("x-api-key", "cg_other"), ("x-api-key", alice["token"])])[0], 401)
        self.assertEqual(self.call(headers=[("x-api-key", alice["token"]), ("x-api-key", bob["token"])])[0], 401)
        self.assertEqual(self.call(token=alice["token"], headers=[("Authorization", "Bearer " + bob["token"])])[0], 400)
        for args in ("key=" + bob["token"], "%6bey=" + bob["token"], "beta=true&key=" + bob["token"],
                     "beta=true&beta=true", "BETA=true", "beta=%74rue"):
            self.assertEqual(self.call("/v1/models?" + args, token=alice["token"])[0], 400)
        self.assertEqual(self.requests, [])
        status, _, _ = self.call("/v1/models?beta=true", token=alice["token"], headers=[
            ("X-Magpie-Account", "other@example.com"), ("X-Goog-Api-Key", bob["token"]),
            ("Cookie", "admin=session"), ("anthropic-version", "2023-06-01"),
            ("anthropic-beta", "test-feature"),
        ])
        self.assertEqual(status, 200)
        observed = self.requests[-1]
        self.assertEqual(observed["path"], "/v1/models?beta=true")
        headers = {name.lower(): value for name, value in observed["headers"].items()}
        self.assertEqual(headers["authorization"], "Bearer " + alice["token"])
        self.assertEqual(headers["anthropic-beta"], "test-feature")
        self.assertEqual(headers["anthropic-version"], "2023-06-01")
        for name in ("x-magpie-account", "x-goog-api-key", "cookie", "x-api-key"):
            self.assertNotIn(name, headers)
        self.assertEqual(self.call(headers=[("x-api-key", bob["token"])])[0], 200)
        self.assertEqual(self.call("/v1/magpie/usage", token=alice["token"])[0], 404)

    def test_stream_holds_per_user_concurrency_without_blocking_other_users(self):
        alice, bob = user(), user("bob")
        self.start([alice, bob])
        connection, response = self.stream(alice["token"])
        status, data, headers = self.call(token=alice["token"])
        self.assertEqual(status, 429)
        self.assertEqual(json.loads(data)["error"]["type"], "rate_limit_error")
        self.assertIn("Retry-After", headers)
        self.assertEqual(self.call(token=bob["token"])[0], 200)
        response.close()
        connection.close()
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if self.call(token=alice["token"])[0] == 200:
                break
            time.sleep(0.02)
        else:
            self.fail("Client disconnect did not release the concurrency slot.")

    def test_graceful_reload_key_rotation_keeps_active_stream_reservation(self):
        alice = user()
        self.start([alice])
        self.stream(alice["token"])
        replacement = user(suffix="b")
        self.write_config([replacement])
        result = subprocess.run([NGINX, "-p", str(self.root) + "/", "-c", str(self.config),
                                 "-e", str(self.root / "error.log"), "-s", "reload"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if self.call(token=alice["token"])[0] == 401:
                break
            time.sleep(0.02)
        else:
            self.fail("The rotated credential remained admitted after reload.")
        # During the short overlap, an old worker may still accept a connection
        # and reject the new credential with 401. Wait only for that readiness
        # condition: the first authenticated response MUST be 429, never 200.
        deadline = time.monotonic() + 3
        status = self.call(token=replacement["token"])[0]
        while status == 401 and time.monotonic() < deadline:
            time.sleep(0.02)
            status = self.call(token=replacement["token"])[0]
        self.assertEqual(status, 429)
        self.release.set()
        for connection, response in self.streams:
            self.assertIn(b"message_stop", response.read())
            response.close()
            connection.close()
        # The old worker releases its shared-memory reservation asynchronously
        # after its response has reached the client. Retain the strict in-flight
        # 429 assertion above, and allow only a bounded cleanup interval here.
        deadline = time.monotonic() + 3
        observed = {}
        while time.monotonic() < deadline:
            status = self.call(token=replacement["token"])[0]
            observed[status] = observed.get(status, 0) + 1
            if status == 200:
                break
            time.sleep(0.02)
        else:
            error_log = self.root / "error.log"
            tail = error_log.read_text(errors="replace")[-3000:] if error_log.exists() else "(no error log)"
            self.fail("The completed pre-reload stream did not become available; "
                      f"HTTP status counts={observed}; Nginx error tail={tail}")

    def test_rate_limit_uses_independent_user_buckets(self):
        alice, bob = user(concurrency=10, rpm=1), user("bob", concurrency=10, rpm=1)
        self.start([alice, bob])
        self.assertEqual(self.call(token=alice["token"])[0], 200)
        self.assertEqual(self.call(token=alice["token"])[0], 200)
        status, _, headers = self.call(token=alice["token"])
        self.assertEqual(status, 429)
        self.assertEqual(headers["Retry-After"], "60")
        self.assertEqual(self.call(token=bob["token"])[0], 200)


if __name__ == "__main__":
    unittest.main()

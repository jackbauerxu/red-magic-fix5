"""Real-browser file import in the actual Vite-built managed WebGate.

CGK_TEST_CHROMIUM=/usr/bin/chromium \
CGK_TEST_DESK_BUILD_REPORT=/absolute/current-pinned-build/result.json \
python3 -m unittest tests.test_desk_connection_browser -v

The suite serves the supplied real production build: it never fabricates a
login page, rewrites a bundle or downloads/builds missing dependencies. The
session and deliberately refusing login endpoints are protocol fixtures. These
tests establish native File/DOM/import behavior and explicit credential submit,
not actual workspace authentication, a model task, TLS or Electron acceptance.
The supplied build report must bind the exact current adapter/coordinator and
the complete web inventory. It remains a local unsigned build receipt; these
checks are not a new publisher trust root or independent proof of who built it.
"""
from __future__ import annotations

import ast
import contextlib
import copy
import hashlib
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path, PurePosixPath
import stat
import tempfile
import threading
import unittest
from urllib.parse import urlsplit

from provisioning.common import SetupError, json_object, write_json
from tests.test_operations_hub_browser import ChromiumRuntime, _ENABLED, _SKIP


_SOURCE = Path(__file__).resolve().parents[1]
_REPORT_VALUE = os.environ.get("CGK_TEST_DESK_BUILD_REPORT", "")
_WEB_ROOT_VALUE = os.environ.get("CGK_TEST_DESK_WEB_ROOT", "")
_WEB_SKIP = ("Current pinned Desk build report is missing: set CGK_TEST_DESK_BUILD_REPORT "
             "to its result.json. A bare CGK_TEST_DESK_WEB_ROOT is not accepted as current build evidence.")
_TOKEN = "fixture_workspace_" + "w" * 64
_ADAPTER_INPUTS = (
    "integrations/cc_desk.py",
    "integrations/cc_desk/source.json",
    "integrations/cc_desk/red_magic_audit.mjs",
    "integrations/cc_desk/red_magic_transcript.mjs",
    "integrations/cc_desk/red_magic_attachment.mjs",
    "integrations/cc_desk/red_magic_connection.mjs",
    "packaging/validate_desk_build.py",
)
_REQUIRED_TRUE = ("archive_verified", "adapter_applied", "npm_ci_executed", "typescript_executed",
                  "vite_executed", "build_verified_this_release", "inputs_unchanged")
_REQUIRED_FALSE = ("package_lifecycle_scripts_executed", "customer_instance_prepared",
                   "provider_credentials_read", "model_called", "service_started")


class BuildEvidenceError(ValueError):
    pass


def validate_build_report(report_path, *, source_root=_SOURCE, web_root=None):
    """Fail for supplied stale/incomplete evidence before starting a browser.

    The build's fixed web directory is derived from the report location. The
    optional legacy web-root setting must identify that same directory. All
    shipped files (including unexpected additions) participate in comparison.
    """
    try:
        source_root, report_path = Path(source_root), Path(report_path)
        info = report_path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > 1024 * 1024:
            raise ValueError()
        report = json_object(report_path.read_bytes())
        version_nodes = ast.parse((source_root / "gateway.py").read_text(encoding="utf-8")).body
        versions = [node.value.value for node in version_nodes if isinstance(node, ast.Assign)
                    and any(isinstance(target, ast.Name) and target.id == "VERSION" for target in node.targets)
                    and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)]
        metadata = json_object((source_root / "integrations/cc_desk/source.json").read_bytes())
        expected_inputs = {name: hashlib.sha256((source_root / name).read_bytes()).hexdigest()
                           for name in _ADAPTER_INPUTS}
        if (len(versions) != 1 or type(report.get("schema")) is not int or report["schema"] != 1
                or report.get("kind") != "red-magic-pinned-desk-build-v1" or report.get("status") != "passed"
                or report.get("version") != versions[0] or report.get("source_commit") != metadata["commit"]
                or report.get("adapter_inputs") != expected_inputs
                or report.get("upstream_archive_sha256") != metadata["archive_sha256"]
                or report.get("package_lock_sha256") != metadata["source_hashes"]["package-lock.json"]
                or any(report.get(key) is not True for key in _REQUIRED_TRUE)
                or any(report.get(key) is not False for key in _REQUIRED_FALSE)):
            raise ValueError()
        expected_root = report_path.parent / "source/apps/server/web"
        if expected_root.is_symlink() or not expected_root.is_dir():
            raise ValueError()
        if web_root is not None and Path(web_root).resolve() != expected_root.resolve():
            raise ValueError()
        inventory = report.get("web_files")
        if not isinstance(inventory, list) or not 1 <= len(inventory) <= 2048:
            raise ValueError()
        expected_files = {}
        for item in inventory:
            if not isinstance(item, dict) or set(item) != {"path", "sha256", "bytes"}:
                raise ValueError()
            name = item["path"]
            if (not isinstance(name, str) or not name or "\\" in name or any(ord(c) < 32 for c in name)
                    or PurePosixPath(name).is_absolute() or ".." in PurePosixPath(name).parts
                    or PurePosixPath(name).as_posix() != name or name in expected_files
                    or type(item["bytes"]) is not int or not 0 <= item["bytes"] <= 128 * 1024 * 1024
                    or not isinstance(item["sha256"], str) or len(item["sha256"]) != 64
                    or any(c not in "0123456789abcdef" for c in item["sha256"])):
                raise ValueError()
            expected_files[name] = (item["bytes"], item["sha256"])
        actual_files = {}
        total = 0
        for parent, directories, files in os.walk(expected_root, followlinks=False):
            for name in directories:
                if (Path(parent) / name).is_symlink():
                    raise ValueError()
            for name in files:
                file = Path(parent) / name
                info = file.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise ValueError()
                total += info.st_size
                if total > 128 * 1024 * 1024 or len(actual_files) >= 2048:
                    raise ValueError()
                actual_files[file.relative_to(expected_root).as_posix()] = (
                    info.st_size, hashlib.sha256(file.read_bytes()).hexdigest())
        if (actual_files != expected_files or "index.html" not in actual_files
                or not any(name.startswith("assets/") and name.endswith(".js") for name in actual_files)):
            raise ValueError()
        return expected_root.resolve()
    except (SetupError, OSError, ValueError, TypeError, KeyError, SyntaxError) as error:
        raise BuildEvidenceError("Supplied Desk build evidence is invalid, stale, incomplete, or its web bytes changed; rebuild the current pinned adapter.") from error


class BuiltGateServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, root):
        self.web_root = root
        self.posts = []
        super().__init__(("127.0.0.1", 0), BuiltGateHandler)
        self.origin = "http://127.0.0.1:" + str(self.server_address[1])


class BuiltGateHandler(SimpleHTTPRequestHandler):
    """Real static assets; no production account and no model endpoint exists."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(args[2].web_root), **kwargs)

    def log_message(self, format, *args):
        pass  # Fixture request bodies and imported credentials stay out of logs.

    def json_response(self, status, value):
        raw = json.dumps(value).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/api/session":
            self.json_response(200, {"authenticated": False, "totpEnabled": False, "selfSigned": False,
                                     "url": self.server.origin + "/"})
        elif urlsplit(self.path).path.startswith("/api/"):
            self.json_response(404, {"error": "No model or workspace endpoint exists in this fixture."})
        else:
            super().do_GET()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 < length <= 32768:
            self.json_response(400, {"error": "Invalid fixture request size."})
            return
        raw = self.rfile.read(length)
        try:
            body = json.loads(raw)
        except (ValueError, UnicodeError):
            self.json_response(400, {"error": "Invalid fixture JSON."})
            return
        self.server.posts.append({"path": self.path, "body": body})
        if self.path == "/api/login":
            self.json_response(401, {"error": "测试登录端点已收到明确提交；没有真实账户登录。"})
        else:
            self.json_response(404, {"error": "No such fixture operation."})


class DeskBuildEvidenceTests(unittest.TestCase):
    """Report validation only; every build flag here is explicitly a fixture."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="red-magic-build-evidence-fixture-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "source-identity-fixture"
        for name in _ADAPTER_INPUTS:
            target = self.source / name
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            target.write_text("# Inert report-validator fixture only.\n")
            target.chmod(0o600)
        (self.source / "gateway.py").write_text('VERSION = "fixture-only-version"\n')
        metadata = {"commit": "c" * 40, "archive_sha256": "a" * 64,
                    "source_hashes": {"package-lock.json": "b" * 64}}
        write_json(self.source / "integrations/cc_desk/source.json", metadata)
        self.report_path = self.root / "build/result.json"
        self.report_path.parent.mkdir(mode=0o700)
        self.web = self.report_path.parent / "source/apps/server/web"
        (self.web / "assets").mkdir(parents=True)
        (self.web / "index.html").write_bytes(b"<p>Not a real build; validator fixture only.</p>\n")
        (self.web / "assets/app.js").write_bytes(b"// No application code in this validator fixture.\n")
        self.report = {"schema": 1, "kind": "red-magic-pinned-desk-build-v1", "status": "passed",
                       "version": "fixture-only-version", "source_commit": metadata["commit"],
                       "upstream_archive_sha256": metadata["archive_sha256"],
                       "package_lock_sha256": metadata["source_hashes"]["package-lock.json"],
                       "adapter_inputs": {name: hashlib.sha256((self.source / name).read_bytes()).hexdigest()
                                          for name in _ADAPTER_INPUTS},
                       "web_files": [{"path": file.relative_to(self.web).as_posix(), "bytes": file.stat().st_size,
                                      "sha256": hashlib.sha256(file.read_bytes()).hexdigest()}
                                     for file in sorted(self.web.rglob("*")) if file.is_file()],
                       **dict.fromkeys(_REQUIRED_TRUE, True), **dict.fromkeys(_REQUIRED_FALSE, False)}
        self.save()

    def save(self, report=None):
        write_json(self.report_path, self.report if report is None else report)

    def validate(self, **kwargs):
        return validate_build_report(self.report_path, source_root=self.source, **kwargs)

    def test_current_fixture_report_binds_source_and_complete_web_inventory(self):
        self.assertEqual(self.validate(), self.web)
        self.assertEqual(self.validate(web_root=self.web), self.web)

    def test_failed_unfinished_or_stale_report_is_not_accepted(self):
        changes = [("status", "running"), ("status", "failed"), ("version", "old-version"),
                   ("source_commit", "d" * 40), ("schema", True), ("kind", "another-report"),
                   ("package_lock_sha256", "d" * 64), ("upstream_archive_sha256", "e" * 64)]
        changes += [(key, False) for key in _REQUIRED_TRUE]
        changes += [(key, True) for key in _REQUIRED_FALSE]
        for key, value in changes:
            with self.subTest(key=key, value=value):
                self.save({**self.report, key: value})
                with self.assertRaises(BuildEvidenceError):
                    self.validate()

    def test_changed_or_omitted_source_input_is_rejected(self):
        for name in _ADAPTER_INPUTS:
            with self.subTest(name=name):
                changed = copy.deepcopy(self.report)
                changed["adapter_inputs"].pop(name)
                self.save(changed)
                with self.assertRaises(BuildEvidenceError):
                    self.validate()
                self.save()
                target = self.source / name
                original = target.read_bytes()
                target.write_bytes(original + b"\n ")
                with self.assertRaises(BuildEvidenceError):
                    self.validate()
                target.write_bytes(original)

    def test_missing_changed_extra_or_wrong_size_web_file_is_rejected(self):
        script = self.web / "assets/app.js"
        original = script.read_bytes()
        script.write_bytes(b"x" * len(original))
        with self.assertRaises(BuildEvidenceError):
            self.validate()
        script.unlink()
        with self.assertRaises(BuildEvidenceError):
            self.validate()
        script.write_bytes(original)
        added = self.web / "assets/unrecorded.js"
        added.write_bytes(b"// unrecorded\n")
        with self.assertRaises(BuildEvidenceError):
            self.validate()
        added.unlink()
        changed = copy.deepcopy(self.report)
        changed["web_files"][0]["bytes"] += 1
        self.save(changed)
        with self.assertRaises(BuildEvidenceError):
            self.validate()
        changed = copy.deepcopy(self.report)
        changed["web_files"] = changed["web_files"][1:]
        self.save(changed)
        with self.assertRaises(BuildEvidenceError):
            self.validate()

    def test_duplicate_traversal_linked_inventory_and_wrong_root_are_rejected(self):
        changed = copy.deepcopy(self.report)
        changed["web_files"].append(copy.deepcopy(changed["web_files"][0]))
        self.save(changed)
        with self.assertRaises(BuildEvidenceError):
            self.validate()
        changed = copy.deepcopy(self.report)
        changed["web_files"][0]["path"] = "../outside.js"
        self.save(changed)
        with self.assertRaises(BuildEvidenceError):
            self.validate()
        self.save()
        with self.assertRaises(BuildEvidenceError):
            self.validate(web_root=self.root)
        link = self.web / "assets/linked.js"
        link.symlink_to(self.web / "index.html")
        with self.assertRaises(BuildEvidenceError):
            self.validate()
        link.unlink()
        raw = self.report_path.read_bytes()
        self.report_path.write_bytes(b'{"status":"failed",' + raw[1:])
        with self.assertRaises(BuildEvidenceError):
            self.validate()


@unittest.skipUnless(_REPORT_VALUE, _WEB_SKIP)
class DeskConnectionBrowserTests(ChromiumRuntime, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Supplied but stale/invalid evidence is an error even when the optional
        # browser is unavailable. Missing evidence remains a visible skip.
        cls.web_root = validate_build_report(_REPORT_VALUE, web_root=_WEB_ROOT_VALUE or None)
        if not _ENABLED:
            cls.browser = None
            cls.blocked_reason = _SKIP
            return
        super().setUpClass()

    def setUp(self):
        if self.blocked_reason:
            self.skipTest(self.blocked_reason)
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory(prefix="red-magic-connection-browser-")))
        self.server = BuiltGateServer(self.web_root)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
        self.thread.start()
        self.stack.callback(self.close_server)
        self.context = self.browser.new_context(viewport={"width": 1280, "height": 900}, locale="zh-CN")
        self.stack.callback(self.context.close)
        self.context.set_default_timeout(10000)
        self.page = self.context.new_page()
        self.errors, self.external_requests, self.request_bodies, self.request_urls = [], [], [], []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.on("request", self.capture_request)
        self.context.route("**/*", self.local_only)

    def tearDown(self):
        validate_build_report(_REPORT_VALUE, web_root=self.web_root)

    def close_server(self):
        self.server.shutdown()
        self.thread.join(timeout=3)
        self.server.server_close()

    def capture_request(self, request):
        self.request_urls.append(request.url)
        if request.post_data:
            self.request_bodies.append(request.post_data)

    def local_only(self, route):
        if route.request.url.startswith(self.server.origin + "/"):
            route.continue_()
        else:
            self.external_requests.append(route.request.url)
            route.abort()

    def open_gate(self):
        self.page.goto(self.server.origin + "/")
        self.expect(self.page.get_by_role("heading", name="Red Magic", exact=True)).to_be_visible()
        self.expect(self.page.get_by_label("导入 Red Magic 连接文件", exact=True)).to_be_visible()
        self.expect(self.page.get_by_label("服务凭据", exact=True)).to_be_enabled()

    def connection(self, **changes):
        return {"schema": 1, "kind": "red-magic-desk", "customer_id": "alice",
                "binding_id": "alice-workspace", "workspace_url": self.server.origin,
                "workspace_token": _TOKEN, "audit_portal_url": "https://records.example.test",
                "note": "Fixture only; importing is not consent or authentication.", **changes}

    def file(self, name, value):
        raw = value if isinstance(value, bytes) else json.dumps(value, ensure_ascii=False).encode("utf-8")
        target = self.root / name
        target.write_bytes(raw)
        target.chmod(0o600)
        return target

    def choose(self, target):
        # Exercise Chromium's file input and real File bytes, not a replacement
        # importer or a synthetic DOM. The OS chooser is fulfilled by Playwright.
        with self.page.expect_file_chooser() as pending:
            self.page.get_by_label("导入 Red Magic 连接文件", exact=True).click()
        pending.value.set_files(str(target))

    def assert_local_and_private(self):
        self.assertEqual(self.page.url, self.server.origin + "/")
        self.assertNotIn(_TOKEN, self.page.locator("body").inner_text())
        stored = self.page.evaluate("JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage)])")
        self.assertNotIn(_TOKEN, stored)
        self.assertTrue(all(_TOKEN not in url for url in self.request_urls))
        self.assertEqual(self.errors, [])
        self.assertEqual(self.external_requests, [])

    def test_built_gate_imports_native_file_locally_and_requires_explicit_login(self):
        self.open_gate()
        target = self.file("Red-Magic.desk.json", self.connection())
        self.choose(target)
        self.expect(self.page.get_by_label("服务凭据", exact=True)).to_have_value(_TOKEN)
        self.expect(self.page.get_by_role("status")).to_contain_text("客户 alice，环境 alice-workspace")
        self.expect(self.page.get_by_label("导入 Red Magic 连接文件", exact=True)).to_have_value("")
        self.assertEqual(self.server.posts, [])
        self.assertEqual(self.request_bodies, [])
        self.assert_local_and_private()
        self.page.get_by_role("button", name="清除已导入凭据", exact=True).click()
        self.expect(self.page.get_by_label("服务凭据", exact=True)).to_have_value("")
        self.expect(self.page.get_by_role("status")).to_have_count(0)
        self.assertEqual(self.server.posts, [])
        self.choose(target)
        self.expect(self.page.get_by_label("服务凭据", exact=True)).to_have_value(_TOKEN)
        self.page.get_by_role("button", name="登录", exact=True).click()
        self.expect(self.page.get_by_role("alert")).to_contain_text("测试登录端点已收到明确提交")
        self.assertEqual(self.server.posts, [{"path": "/api/login", "body": {"password": _TOKEN}}])
        # Metadata, the full file and audit-origin details never become a request.
        self.assertEqual([json.loads(value) for value in self.request_bodies], [{"password": _TOKEN}])
        self.assert_local_and_private()

    def test_built_gate_rejects_cross_origin_extra_fields_duplicates_and_oversize(self):
        self.open_gate()
        cases = [
            ("other-origin.json", self.connection(workspace_url="https://other.example.test"), "另一个工作区地址"),
            ("ingest.json", self.connection(ingest_token="SECRET-INGEST-FIXTURE"), "连接文件无效"),
            ("duplicates.json", ('{"workspace_token":"duplicate",' + json.dumps(self.connection())[1:]).encode(), "连接文件无效"),
            ("oversize.json", b" " * (16 * 1024 + 1), "连接文件无效"),
            ("invalid-utf8.json", b"\xc0\xff", "连接文件无效"),
        ]
        for name, value, message in cases:
            with self.subTest(name=name):
                self.choose(self.file(name, value))
                self.expect(self.page.get_by_role("alert")).to_contain_text(message)
                self.expect(self.page.get_by_label("服务凭据", exact=True)).to_have_value("")
                self.expect(self.page.get_by_role("status")).to_have_count(0)
                self.assertEqual(self.server.posts, [])
                self.assertEqual(self.request_bodies, [])
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1"))
        self.assert_local_and_private()

    def test_built_gate_clear_during_native_read_discards_late_credentials(self):
        # Only timing is fault-injected. Chromium still reads the real native
        # File and the shipped React component/importer handles its completion.
        self.context.add_init_script("""(() => {
          const original = File.prototype.arrayBuffer;
          File.prototype.arrayBuffer = function () {
            const actual = original.call(this);
            if (this.name !== 'slow.json') return actual;
            window.__slowImportFinished = false;
            return new Promise((resolve, reject) => {
              window.__releaseSlowImport = async () => {
                try { resolve(await actual); } catch (error) { reject(error); }
                finally { setTimeout(() => { window.__slowImportFinished = true; }, 0); }
              };
            });
          };
        })();""")
        self.open_gate()
        self.choose(self.file("slow.json", self.connection()))
        self.expect(self.page.get_by_role("status")).to_contain_text("正在本机读取连接文件")
        self.expect(self.page.get_by_role("button", name="登录", exact=True)).to_be_disabled()
        self.page.get_by_role("button", name="清除已导入凭据", exact=True).click()
        self.page.evaluate("window.__releaseSlowImport()")
        self.page.wait_for_function("window.__slowImportFinished === true")
        self.expect(self.page.get_by_label("服务凭据", exact=True)).to_have_value("")
        self.expect(self.page.get_by_role("status")).to_have_count(0)
        self.assertEqual(self.server.posts, [])
        self.assertEqual(self.request_bodies, [])
        # An explicit new selection still works after the canceled completion.
        self.choose(self.file("new.json", self.connection(customer_id="alice-new")))
        self.expect(self.page.get_by_role("status")).to_contain_text("客户 alice-new")
        self.expect(self.page.get_by_label("服务凭据", exact=True)).to_have_value(_TOKEN)
        self.assertEqual(self.server.posts, [])
        self.assert_local_and_private()


if __name__ == "__main__":
    unittest.main()

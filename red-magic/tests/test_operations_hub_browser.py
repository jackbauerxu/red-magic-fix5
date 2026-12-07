"""Opt-in real Chromium acceptance of the delivered operations hub.

CGK_TEST_CHROMIUM=/usr/bin/chromium python3 -m unittest \
    tests.test_operations_hub_browser -v

The delivered HTML/JavaScript, loopback HTTP, CSP, cookie/CSRF/session handling,
selection guard, preview tickets and durable Controller journal are real. Only
Controller._execute is a host-action fixture: no systemd service, schedule,
repository download or model is touched. Its successful receipts are fixture
outcomes, not evidence that a target host or provider is healthy.

No browser or dependency is downloaded by this suite. The documented IPC
restriction remains an explicit skip, never a browser pass. Other launch or
page failures fail the test. CGK_TEST_SCREENSHOTS optionally saves private,
fixture-only QA images outside the delivered source.
"""
from __future__ import annotations

import contextlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shutil
import sys
import tempfile
import threading
import unittest
from unittest import mock
from urllib.parse import urlsplit

from provisioning import managed_maintenance, managed_services
from provisioning import operations_cli, operations_control, operations_hub, web_admin
from provisioning.common import private_dir, write_json, write_private


_OPT_IN = os.environ.get("CGK_TEST_CHROMIUM", "")
_CHROMIUM = shutil.which("chromium") if _OPT_IN in {"1", "true"} else _OPT_IN
_PLAYWRIGHT = importlib.util.find_spec("playwright") is not None
_ENABLED = bool(_OPT_IN and _CHROMIUM and Path(_CHROMIUM).is_file() and _PLAYWRIGHT)
_SKIP = ("Optional real Chromium operations-hub acceptance: set "
         "CGK_TEST_CHROMIUM=/usr/bin/chromium and install Python Playwright "
         "separately; this suite never installs a browser.")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_PRIVATE_INGEST = "FIXTURE-ONLY-PRIVATE-INGEST-" + "x" * 48


class ChromiumRuntime:
    """Shared launch lifecycle; deliberately not itself a discovered TestCase."""

    @classmethod
    def setUpClass(cls):
        from playwright.sync_api import expect, sync_playwright
        cls.expect = staticmethod(expect)
        cls.browser = None
        cls.blocked_reason = None
        cls.playwright = sync_playwright().start()
        try:
            cls.browser = cls.playwright.chromium.launch(
                executable_path=_CHROMIUM, headless=True,
                args=["--no-sandbox", "--disable-dev-shm-usage"])
        except Exception as error:
            cls.playwright.stop()
            detail = str(error)
            if "process_singleton_posix.cc" in detail and "socket() failed: Operation not permitted" in detail:
                cls.blocked_reason = ("Chromium could not start: this execution environment "
                                      "forbids its local IPC socket; no browser assertions ran.")
                return
            raise

    @classmethod
    def tearDownClass(cls):
        if cls.browser is not None:
            cls.browser.close()
            cls.playwright.stop()


class HostActionFixture:
    """The only replaced execution boundary; receipt persistence is not mocked."""

    def __init__(self):
        self.calls = []
        self.outcome = "succeeded"

    def execute(self, data, *, toolkit_resolver, guard):
        if guard is not None:
            guard()
        self.calls.append((data["role"], data["action"]))
        action = data["action"]
        if action == "update-enable":
            toolkit_resolver()
        if action.startswith("service-"):
            active = action == "service-start"
            result = {"service": {"status": "running" if active else "disabled" if action == "service-disable" else "stopped",
                                  "active": active, "enabled": action != "service-disable",
                                  "runtime_verified": True}}
            if active:
                ready = self.outcome == "succeeded"
                result["health"] = {"status": "ready" if ready else "not_ready", "authenticated": ready,
                                    "protocol_verified": ready, "application_ready_verified": ready,
                                    "model_called": False}
        elif action in {"update-enable", "update-disable"}:
            enabled = action == "update-enable"
            result = {"maintenance": {"status": "enabled" if enabled else "disabled",
                                      "enabled": enabled, "scheduler_active": enabled,
                                      "runtime_applied": False, "automatic_runtime_updates": False}}
        else:
            # The repository transport has separate native tests. This fixture
            # records an execution outcome without inventing downloaded sources.
            result = {}
        return self.outcome, result


def prepare_installations(root):
    """Valid, private, inert registrations; never install host units or timers."""
    toolkit = private_dir(root / "toolkit")
    for name in ("oneclick.py", "gateway.py", "bootstrap.sh", "install.sh"):
        write_private(toolkit / name, b"# Inert browser-acceptance source identity fixture.\n")
    desk, audit = private_dir(root / "desk"), private_dir(root / "audit")
    write_json(desk / "instance/instance.json", {"schema": 1, "format": "red-magic-desk-instance-v1",
        "customer_id": "alice", "binding_id": "alice-workspace", "port": 17877,
        "build_complete": True, "version": "browser-fixture"})
    write_json(desk / "instance/secrets/audit.json", {"customer_id": "alice", "binding_id": "alice-workspace",
        "audit_url": "https://records.example.test", "ingest_token": _PRIVATE_INGEST})
    private_dir(audit / "data")
    write_json(audit / "installation.json", {"schema": 1, "kind": "red-magic-audit-installation-v1",
        "state_dir": str(audit), "status": "prepared", "port": 17645,
        "toolkit_directory": str(toolkit), "public_origin": "https://records.example.test",
        "version": "browser-fixture"})
    for role, state in (("desk", desk), ("audit", audit)):
        backend, uid = managed_services._host(role)
        plan = {"state_dir": str(state), "role": role, "uid": uid, "backend": backend,
                "identity": managed_services._identity(state, role, uid), "toolkit_directory": str(toolkit),
                "python": sys.executable, "env": "/usr/bin/env", "home": managed_services._home(),
                "unit_directory": str(managed_services._unit_directory(backend))}
        write_json(state / "services" / role / "service.json", {"format": managed_services.FORMAT,
            "active": plan, "pending": None, "desired_enabled": True, "desired_running": True})
        write_json(state / "maintenance/policy.json", {"schema": 1, "format": managed_maintenance.FORMAT,
            "role": role, "state_dir": str(state), "components": list(managed_maintenance.COMPONENTS),
            "mode": managed_maintenance.MODE, "created_at": 1})
    selection = private_dir(root / "selection")
    targets = {"desk_state": str(desk), "audit_state": str(audit)}
    write_json(selection / "selection.json", {"schema": 1, "product": "Red Magic",
        "kind": "operations-selection", "targets": targets})
    return toolkit, desk, audit, selection, targets


def disk_snapshot(root):
    return {str(item.relative_to(root)): (item.stat().st_mode, item.stat().st_ino,
            item.read_bytes() if item.is_file() else None) for item in root.rglob("*")}


@unittest.skipUnless(_ENABLED, _SKIP)
@unittest.skipUnless(platform.system() == "Linux" and os.geteuid() != 0,
                     "Managed operations browser acceptance requires an ordinary Linux user.")
class OperationsHubBrowserTests(ChromiumRuntime, unittest.TestCase):
    def setUp(self):
        if self.blocked_reason:
            self.skipTest(self.blocked_reason)
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory(prefix="red-magic-hub-browser-")))
        self.toolkit, self.desk, self.audit, self.selection, self.targets = prepare_installations(self.root)
        self.host = HostActionFixture()
        self.resolver = mock.Mock(return_value=self.toolkit)
        self.controller_class = operations_control.Controller
        self.stack.enter_context(mock.patch.object(self.controller_class, "_execute", autospec=True,
            side_effect=lambda controller, data, **kwargs: self.host.execute(data, **kwargs)))
        self.servers = []
        self.stack.callback(self.close_servers)
        self.start_server()
        self.context = self.browser.new_context(viewport={"width": 1440, "height": 1000}, locale="zh-CN")
        self.stack.callback(self.context.close)
        self.context.set_default_timeout(10000)
        self.page = self.context.new_page()
        self.requests, self.responses, self.errors, self.external_requests = [], [], [], []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.on("request", self.record_request)
        self.page.on("response", self.record_response)
        self.context.route("**/*", self.local_only)

    def start_server(self, port=0):
        with mock.patch.object(operations_control, "Controller",
                               side_effect=lambda **kwargs: self.controller_class(self.toolkit, **kwargs)):
            self.server = operations_hub.create_server(desk_state=self.desk, audit_state=self.audit, port=port,
                toolkit_resolver=self.resolver, selection_guard=operations_cli._selection_guard(self.selection, self.targets))
        self.bootstrap_code = self.server.bootstrap_code
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
        self.thread.start()
        self.servers.append((self.server, self.thread))

    def close_servers(self):
        for server, thread in self.servers:
            server.shutdown()
            thread.join(timeout=3)
            server.server_close()
        self.servers.clear()

    def record_request(self, request):
        body = None
        if request.method == "POST":
            try:
                body = request.post_data_json
            except Exception:
                pass
        self.requests.append({"method": request.method, "path": urlsplit(request.url).path, "body": body})

    def record_response(self, response):
        if response.request.method == "GET" and urlsplit(response.url).path.startswith("/api/"):
            try:
                self.responses.append(response.text())
            except Exception:
                pass  # A page close can interrupt a poll; it cannot reveal data.

    def local_only(self, route):
        if route.request.url.startswith(self.server.origin + "/"):
            route.continue_()
        else:
            self.external_requests.append(route.request.url)
            route.abort()

    def card(self, role):
        return self.page.locator("#cards article").filter(
            has=self.page.get_by_role("heading", name=operations_hub.LABELS[role], exact=True))

    def login(self):
        self.page.goto(self.server.origin + "/")
        self.expect(self.page.locator("#login-panel")).to_be_visible()
        self.page.get_by_label("一次性登录码", exact=True).fill(self.bootstrap_code)
        self.page.get_by_role("button", name="登录并查看", exact=True).click()
        self.expect(self.card("desk")).to_contain_text("客户：alice；环境：alice-workspace")
        self.expect(self.card("audit")).to_contain_text(str(self.audit))
        self.expect(self.page.locator("#jobs")).to_contain_text("本次登录尚无任务")
        self.expect(self.page.locator("#login-code")).to_have_value("")
        self.assertEqual(self.server.bootstrap_code, "")
        cookie = next(item for item in self.context.cookies() if item["name"] == operations_hub.COOKIE_NAME)
        self.assertTrue(cookie["httpOnly"])
        self.assertEqual(cookie["sameSite"], "Strict")

    def preview(self, action="service-stop", role="desk"):
        button = self.card(role).get_by_role("button", name=operations_hub.CONTROL_LABELS[action], exact=True)
        self.expect(button).to_be_enabled()
        button.click()
        self.expect(self.page.locator("#maintenance-preview")).to_be_visible()
        self.expect(self.page.locator("#maintenance-summary")).to_contain_text(operations_hub.CONTROL_LABELS[action])
        self.expect(self.page.locator("#maintenance-summary")).to_contain_text(str(self.desk if role == "desk" else self.audit))
        self.expect(self.page.locator("#maintenance-confirm")).not_to_be_checked()
        self.expect(self.page.locator("#maintenance-apply")).to_be_disabled()
        return _UUID.search(self.page.locator("#maintenance-summary").inner_text()).group()

    def confirm(self):
        self.page.locator("#maintenance-confirm").check()
        self.expect(self.page.locator("#maintenance-apply")).to_be_enabled()
        self.page.locator("#maintenance-apply").click()
        self.expect(self.page.locator("#maintenance-preview")).to_be_hidden()

    def show_finished_job(self):
        row = self.page.locator("#jobs li").filter(has_text="执行维护操作").first
        self.expect(row).to_contain_text("任务结束，请看实际结果")
        row.get_by_role("button", name="查看结果", exact=True).click()
        self.expect(self.page.locator("#maintenance-result")).to_be_visible()

    def history_row(self, identifier):
        return self.page.locator("#maintenance-history div.receipt").filter(has_text=identifier)

    def assert_private(self):
        visible = self.page.locator("body").inner_text()
        responses = "\n".join(self.responses)
        for secret in (_PRIVATE_INGEST, self.bootstrap_code):
            self.assertNotIn(secret, visible)
            self.assertNotIn(secret, responses)
        stored = self.page.evaluate("JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage)])")
        self.assertNotIn(_PRIVATE_INGEST, stored)
        self.assertEqual(self.errors, [])
        self.assertEqual(self.external_requests, [])

    def screenshot(self, name):
        directory = os.environ.get("CGK_TEST_SCREENSHOTS")
        if directory:
            destination = Path(directory)
            destination.mkdir(mode=0o700, parents=True, exist_ok=True)
            self.page.screenshot(path=str(destination / (name + ".png")), full_page=True)

    def test_selected_home_login_refresh_and_narrow_layout_are_read_only(self):
        before = disk_snapshot(self.root)
        self.login()
        self.requests.clear()
        self.page.locator("#refresh").click()
        self.expect(self.page.locator("#message")).to_contain_text("总览已刷新")
        self.page.locator("#refresh-maintenance").click()
        self.expect(self.page.locator("#maintenance-history")).to_contain_text("暂无持久维护记录")
        for role in ("desk", "audit"):
            self.expect(self.card(role).locator(".maintenance-buttons button")).to_have_count(6)
        self.expect(self.card("personal_acceptance")).to_contain_text("未选择")
        self.assertEqual(self.host.calls, [])
        self.resolver.assert_not_called()
        self.assertTrue(all(item["method"] == "GET" for item in self.requests), self.requests)
        self.assertEqual(disk_snapshot(self.root), before)
        self.screenshot("operations-home-desktop")
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.expect(self.card("desk")).to_be_visible()
        self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1"))
        self.screenshot("operations-home-narrow")
        self.assert_private()

    def test_all_six_actions_require_preview_confirmation_and_keep_queryable_receipts(self):
        self.login()
        for index, action in enumerate(operations_hub.CONTROL_LABELS):
            role = "desk" if index % 2 == 0 else "audit"
            with self.subTest(action=action, role=role):
                before_calls = list(self.host.calls)
                canceled_id = self.preview(action, role)
                self.assertEqual(self.host.calls, before_calls)
                self.page.locator("#maintenance-cancel").click()
                self.expect(self.page.locator("#maintenance-preview")).to_be_hidden()
                self.expect(self.page.locator("#message")).to_contain_text("已取消本次确认")
                self.assertEqual(self.host.calls, before_calls)
                self.assertEqual(self.server.app.tickets, {})
                identifier = self.preview(action, role)
                self.assertNotEqual(identifier, canceled_id)
                self.confirm()
                self.show_finished_job()
                self.expect(self.page.locator("#maintenance-result")).to_contain_text(identifier)
                self.expect(self.page.locator("#maintenance-result h3")).to_contain_text("已核验完成")
                self.assertEqual(self.host.calls, before_calls + [(role, action)])
                self.page.locator("#refresh-maintenance").click()
                self.expect(self.history_row(identifier)).to_have_count(1)
                self.history_row(identifier).get_by_role("button", name="查询原编号", exact=True).click()
                self.expect(self.page.locator("#message")).to_contain_text("没有重新执行维护")
                self.assertEqual(self.host.calls, before_calls + [(role, action)])
                journal = json.loads(((self.desk if role == "desk" else self.audit) / "operations-control/operations.json").read_bytes())
                self.assertIn(identifier, journal["identifiers"])
                self.assertNotIn(canceled_id, journal["identifiers"])
        self.resolver.assert_called_once_with()
        self.assert_private()

    def test_lost_execution_reply_refresh_and_server_reopen_query_without_replay(self):
        self.login()
        identifier = self.preview()
        dropped = []

        def lose_apply_reply(route):
            body = route.request.post_data_json if route.request.method == "POST" else None
            if body and body.get("operation") == "extension_apply" and not dropped:
                response = route.fetch()
                self.assertEqual(response.status, 202)
                dropped.append(body)
                route.abort("failed")
            else:
                route.continue_()

        self.context.route(self.server.origin + "/api/jobs", lose_apply_reply)
        self.confirm()
        self.expect(self.page.locator("#maintenance-result")).to_contain_text(identifier)
        self.expect(self.page.get_by_role("button", name="查询这个原编号", exact=True)).to_be_visible()
        row = self.page.locator("#jobs li").filter(has_text="执行维护操作").first
        self.expect(row).to_contain_text("任务结束，请看实际结果")
        self.page.get_by_role("button", name="查询这个原编号", exact=True).click()
        self.expect(self.page.locator("#maintenance-result h3")).to_contain_text("已核验完成")
        self.assertEqual(self.host.calls, [("desk", "service-stop")])
        self.assertEqual(len(dropped), 1)
        journal = self.desk / "operations-control/operations.json"
        original = journal.read_bytes()
        self.requests.clear()
        self.page.reload()
        self.expect(self.history_row(identifier)).to_have_count(1)
        self.expect(self.page.locator("#maintenance-preview")).to_be_hidden()
        self.assertTrue(all(item["method"] == "GET" for item in self.requests), self.requests)
        self.assertEqual(self.host.calls, [("desk", "service-stop")])
        self.assertEqual(journal.read_bytes(), original)

        # A fresh hub process has new sessions/tickets/jobs but reads the real
        # existing per-instance journal. It cannot replay the operation.
        port = self.server.server_address[1]
        self.context.unroute(self.server.origin + "/api/jobs", lose_apply_reply)
        self.close_servers()
        self.start_server(port=port)
        self.login()
        self.expect(self.history_row(identifier)).to_have_count(1)
        self.history_row(identifier).get_by_role("button", name="查询原编号", exact=True).click()
        self.expect(self.page.locator("#maintenance-result")).to_contain_text(identifier)
        self.assertEqual(self.host.calls, [("desk", "service-stop")])
        self.assertEqual(journal.read_bytes(), original)
        self.assert_private()

    def test_saved_selection_change_revokes_pending_confirmation_before_execution(self):
        self.login()
        self.preview()
        changed = {"schema": 1, "product": "Red Magic", "kind": "operations-selection",
                   "targets": {"audit_state": str(self.audit)}}
        write_json(self.selection / "selection.json", changed)
        before = disk_snapshot(self.root)
        self.confirm()
        self.expect(self.page.locator("#message")).to_contain_text("维护执行尚未提交")
        self.expect(self.page.locator("#message")).to_contain_text("重新打开")
        self.assertTrue(self.server.app.restart_required)
        self.assertEqual(self.host.calls, [])
        self.assertEqual(disk_snapshot(self.root), before)
        self.assertFalse(any(item["body"] and item["body"].get("operation") == "extension_apply"
                             and item["path"] == "/api/jobs" for item in self.requests))
        self.page.locator("#refresh").click()
        self.expect(self.card("desk").locator(".maintenance-buttons")).to_have_count(0)
        self.assert_private()

    def test_partial_start_is_not_presented_as_success_and_source_change_keeps_history(self):
        self.host.outcome = "partial"
        self.login()
        identifier = self.preview("service-start")
        self.confirm()
        self.show_finished_job()
        self.expect(self.page.locator("#maintenance-result h3")).to_contain_text("部分完成，仍需处理")
        self.expect(self.page.locator("#maintenance-result")).to_contain_text("本机应用连接：尚未通过")
        self.expect(self.page.locator("#maintenance-result h3")).not_to_contain_text("已核验完成")
        self.assertEqual(self.host.calls, [("desk", "service-start")])
        self.preview("service-stop")
        write_private(self.toolkit / "gateway.py", b"# Different source: old browser must lose write authority.\n")
        self.confirm()
        self.expect(self.page.locator("#message")).to_contain_text("维护执行尚未提交")
        self.assertEqual(self.host.calls, [("desk", "service-start")])
        self.page.locator("#refresh-maintenance").click()
        self.expect(self.history_row(identifier)).to_have_count(1)
        self.history_row(identifier).get_by_role("button", name="查询原编号", exact=True).click()
        self.expect(self.page.locator("#maintenance-result h3")).to_contain_text("部分完成，仍需处理")
        self.page.locator("#logout").click()
        self.expect(self.page.locator("#login-panel")).to_be_visible()
        self.expect(self.page.locator("#cards")).to_be_empty()
        self.expect(self.page.locator("#maintenance-history")).to_be_empty()
        self.expect(self.page.locator("#maintenance-result")).to_be_empty()
        self.assert_private()


if __name__ == "__main__":
    unittest.main()

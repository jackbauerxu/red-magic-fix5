"""Optional real Chromium acceptance of the local console, without live services.

Run from the toolkit directory:
    CGK_TEST_CHROMIUM=/usr/bin/chromium python3 -m unittest discover -s tests -p test_web_browser.py -v

Python Playwright must already be installed. By default these tests explicitly
skip; they never download a browser or dependencies. HTTP, cookies, CSRF, CSP,
JavaScript and web_extensions are real. Only the business facades are replaced
with stateful temporary fixtures; this does not test Docker, GPG or live feeds.
CGK_TEST_SCREENSHOTS optionally writes private QA images to a scratch directory.
"""
from __future__ import annotations

import contextlib
import copy
import importlib.util
import json
import os
from pathlib import Path
import shutil
import tempfile
import threading
import unittest
from unittest import mock
from urllib.parse import urlsplit

from provisioning import easy_admin, easy_state, recovery, toolkit_release
from provisioning import web_admin, web_extensions
from provisioning.common import ActionRequired, write_json, write_private


_OPT_IN = os.environ.get("CGK_TEST_CHROMIUM", "")
_CHROMIUM = shutil.which("chromium") if _OPT_IN in {"1", "true"} else _OPT_IN
_PLAYWRIGHT = importlib.util.find_spec("playwright") is not None
_ENABLED = bool(_OPT_IN and _CHROMIUM and Path(_CHROMIUM).is_file() and _PLAYWRIGHT)
_SKIP = ("Optional Chromium acceptance: set CGK_TEST_CHROMIUM=/usr/bin/chromium "
         "and install Python playwright separately; no browser is installed by these tests.")
PASSWORD = "fixture-only-passphrase-2026"
CALLER_KEY = "cg_" + "A" * 48
PUBLIC_KEY = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nBrowser fixture public key\n-----END PGP PUBLIC KEY BLOCK-----"
FINGERPRINT = "B" * 40


class Backend:
    """State changes are observable independently of the DOM and HTTP results."""

    def __init__(self, root):
        self.root = root
        self.record = {"role": "server", "runtime_prepared": True, "name": "团队网关",
                       "identity": str(root / "gateway"), "state_dir": str(root / "installer"),
                       "plan": {"mode": "tunnel"}, "target": {"gateway_root": str(root / "gateway")}}
        self.user = {"name": "alice", "key_id": "stable-alice", "status": "active",
                     "account": "授权账户 / alice", "models": ["provider/*"],
                     "limits": {"daily_tokens": 200000, "monthly_cost": "20.00", "max_concurrency": 2, "rpm": 30}}
        self.users_visible = True
        self.calls = []
        self.previews = []
        self.backups = []
        self.backup_users = {}
        self.backup_bytes = b"opaque encrypted backup fixture\x00" * 43
        self.restore_state = {"status": "idle", "message": "没有未完成的恢复任务。", "next_step": "可创建完整备份。"}
        self.restore_ticket = None
        self.configured = False
        self.applied_release = False
        self.release_check_id = "check-browser-fixture"

    def summary(self, record):
        return {"name": "团队网关", "state_dir": str(self.root / "installer"),
                "installation_status": "complete", "installation_label": "安装已完成",
                "runtime_status": "unchecked", "updates": {"mode": "check", "scheduler_active": True}}

    def check_connection(self, record):
        self.calls.append("check")
        return {"status": "ready", "gateway_authenticated": True, "model_available": True,
                "endpoint": "https://gateway.example.test", "inference_tested": False,
                "checked_at": "2026-11-14T12:00:00Z",
                "message": "入口和授权已核验；没有调用模型推理。"}

    def list_users(self, record):
        return [copy.deepcopy(self.user)] if self.users_visible else []

    def preview_change(self, record, name, action, values=None):
        assert name == self.user["name"]
        after = copy.deepcopy(self.user)
        if action == "limits":
            after["limits"] = copy.deepcopy(values)
        elif action in {"enable", "disable"}:
            after["status"] = "active" if action == "enable" else "disabled"
        else:
            raise AssertionError("unexpected fixture action")
        ticket = {"user": {"name": name}, "action": action, "before": copy.deepcopy(self.user),
                  "after": after, "signature": "server-private-signature"}
        self.previews.append(ticket)
        return ticket

    def apply_change(self, record, ticket):
        assert any(ticket is issued for issued in self.previews)
        assert ticket["before"] == self.user
        self.calls.append("user_apply")
        self.user = copy.deepcopy(ticket["after"])
        return {"status": "complete", "user": copy.deepcopy(self.user)}

    def usage(self, record, name, period):
        self.calls.append("usage:" + period)
        return {"user": name, "period": period, "requests": 3, "successful_requests": 2, "failures": 1,
                "canceled_requests": 0, "total_recorded_tokens": 12500, "estimated_cost_usd": "0.12",
                "unpriced_rows": 1, "notes": ["有 1 条未定价记录，不能视为零成本。"]}

    def export_connection(self, record, name):
        self.calls.append("export")
        target = self.root / "alice.connection.json"
        write_json(target, {"kind": "claude-gateway-connection", "name": name,
                            "url": "https://gateway.example.test", "key": CALLER_KEY})
        return target

    def prepare_backup(self, record):
        self.calls.append("backup_prepare")
        return {"status": "ready", "kind": "full_server", "files": 14,
                "included": ["网关账户、Key、权限、额度及用量", "安装收据、用户任务、连接文件和更新记录"],
                "estimated_bytes": 65536, "service_pause_required": True}

    def create_backup(self, record, passphrase):
        assert passphrase == PASSWORD
        self.calls.append("backup_create")
        row = {"backup_id": "b-browser-fixture", "filename": "b-browser-fixture.tar.gz.gpg",
               "bytes": len(self.backup_bytes), "created_at": "2026-11-14T12:00:00Z"}
        write_private(self.root / row["filename"], self.backup_bytes)
        self.backups.append(row)
        self.backup_users[row["backup_id"]] = copy.deepcopy(self.user)
        return {**row, "status": "complete", "message": "完整加密备份已创建，包含安装记录。"}

    def list_backups(self, record):
        return copy.deepcopy(self.backups)

    def get_backup_file(self, record, backup_id):
        self.calls.append("backup_download:" + backup_id)
        return self.root / next(row["filename"] for row in self.backups if row["backup_id"] == backup_id)

    def preview_restore(self, record, backup_id, passphrase):
        if passphrase != PASSWORD:
            raise ActionRequired("备份密码不正确，尚未执行恢复。")
        assert backup_id in self.backup_users
        self.calls.append("restore_preview")
        counts = {"total": 1, "active": 1, "disabled": 0, "pending": 0, "revoked": 0}
        self.restore_ticket = {"private": "opaque-restore-proof", "backup_id": backup_id,
                               "summary": {"操作": "恢复完整备份", "包括": "网关运行数据和安装记录",
                                           "影响": "旧 Key、权限和额度可能恢复；服务保持停止，定期维护暂停。",
                                           "user_counts": {"current": counts, "backup": counts},
                                           "user_changes": [{"name": "alice", "current_status": "active", "backup_status": "active",
                                                             "key_changed": False, "identity_changed": False,
                                                             "account_changed": False, "limits_changed": True}]}}
        return self.restore_ticket

    def apply_restore(self, record, ticket, passphrase):
        assert ticket is self.restore_ticket
        assert passphrase == PASSWORD
        self.calls.append("restore_apply")
        self.user = copy.deepcopy(self.backup_users[ticket["backup_id"]])
        self.restore_state = {"status": "restored_stopped", "transaction_id": "restore-browser-fixture",
                              "message": "网关和安装记录已恢复；服务保持停止，更新已暂停。",
                              "next_step": "先仅启动管理服务进行复核，核对旧 Key、用户状态和账本后，再启动验收。"}
        return copy.deepcopy(self.restore_state)

    def prepare_review(self, record, *, expected_transaction_id):
        assert expected_transaction_id == self.restore_state["transaction_id"]
        self.calls.append("restore_review")
        self.restore_state.update(status="review_ready", ingress_closed=True,
                                  message="本机管理服务已就绪，对外入口继续停止。",
                                  next_step="核对用户和旧 Key 后，明确启动验收。")
        return copy.deepcopy(self.restore_state)

    def activate_restored(self, record, *, acknowledge_old_credentials, expected_transaction_id):
        assert acknowledge_old_credentials is True
        assert expected_transaction_id == self.restore_state["transaction_id"]
        self.calls.append("restore_activate")
        self.restore_state.update(status="activated", ingress_closed=False,
                                  message="恢复后的服务已通过当前策略和连接检查。")
        return copy.deepcopy(self.restore_state)

    def release_status(self, record):
        return {"configured": self.configured, "status": "configured" if self.configured else "not_configured",
                "message": "可信发布者已固定。" if self.configured else "尚未设置可信发布者和发布源。",
                "current_version": "4.5.1" if self.applied_release else "4.5.0", "mode": "check",
                "fingerprint": FINGERPRINT if self.configured else None, "cohort": 12,
                "source": "https://releases.example.test/stable.json" if self.configured else None}

    def configure(self, record, *, public_key_path, expected_fingerprint, manifest_url, mode):
        assert public_key_path.read_text() == PUBLIC_KEY
        assert public_key_path.stat().st_mode & 0o077 == 0
        assert expected_fingerprint == FINGERPRINT
        assert manifest_url == "https://releases.example.test/stable.json"
        assert mode == "check"
        self.calls.append("release_configure")
        self.configured = True
        return {"status": "configured", "message": "可信发布者已固定。"}

    def release_check(self, record):
        assert self.configured
        self.calls.append("release_check")
        return {"status": "available", "check_id": self.release_check_id, "version": "4.5.1",
                "rollout_percent": 25, "cohort": 12}

    def release_apply(self, record, check_id):
        assert check_id == self.release_check_id
        self.calls.append("release_apply")
        self.applied_release = True
        return {"status": "updated", "message": "工具包已切换，请重新启动管理台。", "restart_required": True}


@unittest.skipUnless(_ENABLED, _SKIP)
class BrowserAcceptanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from playwright.sync_api import sync_playwright, expect
        cls.expect = staticmethod(expect)
        cls.browser = None
        cls.blocked_reason = None
        cls.playwright = sync_playwright().start()
        try:
            cls.browser = cls.playwright.chromium.launch(executable_path=_CHROMIUM, headless=True,
                args=["--no-sandbox", "--disable-dev-shm-usage"])
        except Exception as error:
            cls.playwright.stop()
            detail = str(error)
            if "process_singleton_posix.cc" in detail and "socket() failed: Operation not permitted" in detail:
                cls.blocked_reason = "Chromium could not start: this execution environment forbids its local IPC socket; no browser assertions ran."
                return
            raise

    @classmethod
    def tearDownClass(cls):
        if cls.browser is not None:
            cls.browser.close()
            cls.playwright.stop()

    def setUp(self):
        if self.blocked_reason:
            self.skipTest(self.blocked_reason)
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory(prefix="cgk-browser-test-")))
        self.backend = Backend(self.root)
        patches = {
            easy_state: {"_fresh": lambda record: copy.deepcopy(self.backend.record), "summary": self.backend.summary,
                         "check_connection": self.backend.check_connection},
            easy_admin: {"list_users": self.backend.list_users, "preview_change": self.backend.preview_change,
                         "apply_change": self.backend.apply_change, "usage": self.backend.usage,
                         "export_connection": self.backend.export_connection},
            recovery: {"status": lambda record: copy.deepcopy(self.backend.restore_state),
                       "list_backups": self.backend.list_backups, "prepare_backup": self.backend.prepare_backup,
                       "create_backup": self.backend.create_backup, "get_backup_file": self.backend.get_backup_file,
                       "preview_restore": self.backend.preview_restore, "apply_restore": self.backend.apply_restore,
                       "prepare_review": self.backend.prepare_review,
                       "activate_restored": self.backend.activate_restored},
            toolkit_release: {"status": self.backend.release_status, "configure": self.backend.configure,
                              "check": self.backend.release_check, "apply": self.backend.release_apply},
        }
        for module, methods in patches.items():
            for name, implementation in methods.items():
                self.stack.enter_context(mock.patch.object(module, name, side_effect=implementation))
        # This is the actual registry, not a replacement UI contract.
        self.server = web_admin.create_server(self.backend.record, port=0,
                                             extensions=web_extensions.extensions(self.backend.record))
        self.bootstrap_code = self.server.bootstrap_code
        self.thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=.02), daemon=True)
        self.thread.start()
        self.stack.callback(self.close_server)
        self.context = self.browser.new_context(viewport={"width": 1440, "height": 1000}, accept_downloads=True,
                                                locale="zh-CN")
        self.stack.callback(self.context.close)
        self.context.set_default_timeout(8000)
        self.page = self.context.new_page()
        self.errors, self.external_requests, self.responses = [], [], []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.on("response", self.capture_response)
        self.context.route("**/*", self.local_only)

    def close_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def local_only(self, route):
        url = route.request.url
        if url.startswith(self.server.origin + "/") or url.startswith("blob:" + self.server.origin + "/"):
            route.continue_()
        else:
            self.external_requests.append(url)
            route.abort()

    def capture_response(self, response):
        if urlsplit(response.url).path.startswith("/api/") and response.request.method == "GET":
            try:
                self.responses.append(response.text())
            except Exception:
                pass  # A page close may interrupt a poll; it cannot expose a body.

    def screenshot(self, name):
        directory = os.environ.get("CGK_TEST_SCREENSHOTS")
        if directory:
            target = Path(directory)
            target.mkdir(mode=0o700, parents=True, exist_ok=True)
            self.page.screenshot(path=str(target / (name + ".png")), full_page=True)

    def idle(self):
        self.expect(self.page.locator("#busy")).to_be_hidden()

    def login(self):
        self.page.goto(self.server.origin)
        self.expect(self.page.locator("#login")).to_be_visible()
        self.page.get_by_label("一次性登录码", exact=True).fill(self.bootstrap_code)
        self.page.get_by_role("button", name="进入管理台", exact=True).click()
        self.expect(self.page.locator("#shell")).to_be_visible()
        self.idle()
        self.expect(self.page.locator("#login-code")).to_have_value("")
        self.assertEqual(self.server.bootstrap_code, "")
        cookie = next(item for item in self.context.cookies() if item["name"] == "cgk_admin")
        self.assertTrue(cookie["httpOnly"])
        self.assertEqual(cookie["sameSite"], "Strict")

    def navigate(self, label):
        self.page.locator("#navigation").get_by_role("button", name=label, exact=True).click()
        self.idle()

    def action_form(self, title):
        return self.page.locator("#extension-actions form").filter(has=self.page.get_by_role("heading", name=title, exact=True))

    def preview_form(self, title):
        self.action_form(title).get_by_role("button", name="查看范围与预览", exact=True).click()
        self.expect(self.page.locator("#dialog")).to_be_visible()
        self.expect(self.page.locator("#dialog-cancel")).to_be_focused()

    def confirm(self):
        self.page.locator("#dialog-confirm").click()
        self.expect(self.page.locator("#dialog")).to_be_hidden()
        self.idle()

    def cancel(self):
        self.page.locator("#dialog-cancel").click()
        self.expect(self.page.locator("#dialog")).to_be_hidden()
        self.idle()

    def select_user(self):
        self.navigate("用户与额度")
        self.page.locator('[data-username="alice"]').click()

    def quota_preview(self, amount):
        self.page.get_by_role("button", name="调整额度", exact=True).click()
        self.page.locator("#dialog").get_by_label("每日 token 限额", exact=True).fill(str(amount))
        self.page.locator("#dialog-confirm").click()
        self.expect(self.page.locator("#dialog-title")).to_have_text("确认用户修改")
        self.expect(self.page.locator("#dialog-cancel")).to_be_focused()

    def assert_private(self):
        rendered = self.page.locator("body").inner_text()
        outputs = "\n".join(self.responses)
        for secret in (PASSWORD, CALLER_KEY, self.bootstrap_code, "server-private-signature", "opaque-restore-proof"):
            self.assertNotIn(secret, rendered)
            self.assertNotIn(secret, outputs)
        self.assertEqual(self.page.evaluate("Object.keys(localStorage).length + Object.keys(sessionStorage).length"), 0)
        self.assertEqual(self.errors, [])
        self.assertEqual(self.external_requests, [])

    def assert_fits(self):
        size = self.page.evaluate("({viewport: innerWidth, content: document.documentElement.scrollWidth})")
        self.assertLessEqual(size["content"], size["viewport"] + 1, size)
        overflow = self.page.evaluate("""Array.from(document.querySelectorAll('dialog[open], .card'))
            .filter(e=>e.getBoundingClientRect().width>0 && e.scrollWidth>e.clientWidth+1)
            .map(e=>({tag:e.tagName,width:e.clientWidth,content:e.scrollWidth}))""")
        self.assertEqual(overflow, [])

    def test_desktop_operator_flow_and_update_write_barrier(self):
        # The normal browser-download path is exercised with Chromium itself.
        self.context.add_init_script("Object.defineProperty(window,'showSaveFilePicker',{value:undefined,configurable:true})")
        self.login()
        self.expect(self.page.locator("#connection-state")).to_have_text("尚未检查")
        self.page.get_by_role("button", name="检查是否能用", exact=True).click()
        self.idle()
        self.expect(self.page.locator("#connection-state")).to_have_text("检查通过")
        self.expect(self.page.locator("#connection-checked-at")).to_contain_text("2026")
        self.expect(self.page.locator("#connection-checked-at")).to_contain_text("仅代表该时间点")
        self.assertEqual(self.backend.calls.count("check"), 1)
        self.screenshot("desktop-overview")

        self.select_user()
        self.quota_preview(350000)
        self.expect(self.page.locator("#dialog-body")).to_contain_text("350000")
        self.assertEqual(self.backend.user["limits"]["daily_tokens"], 200000)
        self.screenshot("desktop-limit-preview")
        # Keep a genuine, unconsumed preview to verify the post-update server barrier.
        prior_ticket = next(key for key, value in self.server.app.tickets.items() if value["kind"] == "user")
        self.cancel()
        self.assertNotIn("user_apply", self.backend.calls)
        self.quota_preview(350000)
        self.confirm()
        self.assertEqual(self.backend.user["limits"]["daily_tokens"], 350000)
        self.expect(self.page.locator("#connection-state")).to_have_text("需要重新检查")
        self.expect(self.page.locator("#user-details")).to_contain_text("350000")
        self.page.get_by_role("button", name="查看用量", exact=True).click()
        self.page.locator("#dialog").get_by_label("查询时段", exact=True).select_option("7d")
        self.confirm()
        self.expect(self.page.locator("#usage-result")).to_contain_text("不能视为零成本")
        self.assertIn("usage:7d", self.backend.calls)
        with self.page.expect_download() as download_info:
            self.page.get_by_role("button", name="下载连接文件", exact=True).click()
        download = download_info.value
        downloaded = self.root / "downloaded.connection.json"
        download.save_as(downloaded)
        self.idle()
        self.assertEqual(download.suggested_filename, "alice.connection.json")
        self.assertEqual(json.loads(downloaded.read_text())["key"], CALLER_KEY)
        self.assertEqual(self.backend.calls.count("export"), 1)
        self.screenshot("desktop-users")

        # A refreshed empty registry must also remove the old selection and
        # usage, so no actions remain attached to a user absent from the list.
        self.backend.users_visible = False
        self.page.get_by_role("button", name="刷新列表", exact=True).click()
        self.idle()
        self.expect(self.page.locator("#user-details")).to_contain_text("尚无可显示用户")
        self.expect(self.page.locator("#user-details button")).to_have_count(0)
        self.expect(self.page.locator("#usage-card")).to_be_hidden()
        self.expect(self.page.locator("#usage-result")).to_be_empty()
        self.backend.users_visible = True

        self.navigate("备份与恢复")
        self.preview_form("创建完整加密备份")
        self.expect(self.page.locator("#dialog-body")).to_contain_text("安装收据")
        self.page.locator("#dialog").get_by_label("备份密码（至少 16 字符）", exact=True).fill(PASSWORD)
        self.page.locator("#dialog").get_by_label("再次输入备份密码", exact=True).fill(PASSWORD + "mismatch")
        self.confirm()
        self.expect(self.page.locator("#message")).to_contain_text("两次备份密码不一致")
        self.assertNotIn("backup_create", self.backend.calls)
        self.preview_form("创建完整加密备份")
        self.page.locator("#dialog").get_by_label("备份密码（至少 16 字符）", exact=True).fill(PASSWORD)
        self.page.locator("#dialog").get_by_label("再次输入备份密码", exact=True).fill(PASSWORD)
        self.confirm()
        self.assertEqual(self.backend.calls.count("backup_create"), 1)
        self.expect(self.page.locator("#extension-status")).to_contain_text("b-browser-fixture.tar.gz.gpg")
        with self.page.expect_download() as backup_info:
            self.page.locator("#extension-downloads").get_by_role("button").click()
        backup = backup_info.value
        target = self.root / "downloaded-backup.gpg"
        backup.save_as(target)
        self.idle()
        self.assertEqual(target.read_bytes(), self.backend.backup_bytes)
        self.assertEqual(backup.suggested_filename, "b-browser-fixture.tar.gz.gpg")
        self.screenshot("desktop-backups")

        # Change live data, then verify the restore adapter receives the original
        # opaque preview and a second fresh password entry before state changes.
        self.select_user()
        self.quota_preview(490000)
        self.confirm()
        self.navigate("备份与恢复")
        restore_form = self.action_form("预览并恢复备份")
        restore_form.get_by_label("备份密码（至少 16 字符）", exact=True).fill(PASSWORD)
        self.preview_form("预览并恢复备份")
        self.expect(restore_form.get_by_label("备份密码（至少 16 字符）", exact=True)).to_have_value("")
        self.expect(self.page.locator("#dialog").get_by_label("备份密码（至少 16 字符）", exact=True)).to_have_value("")
        self.assertNotIn("restore_apply", self.backend.calls)
        self.cancel()
        self.assertEqual(self.backend.user["limits"]["daily_tokens"], 490000)
        restore_form.get_by_label("备份密码（至少 16 字符）", exact=True).fill(PASSWORD)
        self.preview_form("预览并恢复备份")
        self.screenshot("desktop-restore-preview")
        self.page.locator("#dialog").get_by_label("备份密码（至少 16 字符）", exact=True).fill(PASSWORD)
        self.confirm()
        self.assertEqual(self.backend.calls.count("restore_preview"), 2)
        self.assertEqual(self.backend.calls.count("restore_apply"), 1)
        self.assertEqual(self.backend.user["limits"]["daily_tokens"], 350000)
        self.expect(self.page.locator("#extension-status")).to_contain_text("服务保持停止")
        self.assertNotIn("restore_activate", self.backend.calls)
        self.navigate("总览与检查")
        self.expect(self.page.locator("#connection-state")).to_have_text("需要重新检查")
        self.expect(self.page.locator("#check-result")).to_be_hidden()
        self.navigate("备份与恢复")
        self.preview_form("仅启动管理服务进行复核")
        self.assertNotIn("restore_review", self.backend.calls)
        self.confirm()
        self.assertEqual(self.backend.calls.count("restore_review"), 1)
        self.expect(self.page.locator("#extension-status")).to_contain_text("对外入口继续停止")
        self.select_user()
        self.quota_preview(390000)
        self.confirm()
        self.assertEqual(self.backend.user["limits"]["daily_tokens"], 390000)
        self.assertEqual(self.backend.restore_state["status"], "review_ready")
        self.navigate("备份与恢复")
        self.preview_form("核对旧 Key 后启动验收")
        self.expect(self.page.locator("#dialog-body")).to_contain_text("旧 Key")
        self.confirm()
        self.assertEqual(self.backend.calls.count("restore_activate"), 1)

        self.navigate("工具包签名更新")
        self.expect(self.page.locator("#extension-status")).to_contain_text("尚未设置可信发布者")
        configure_form = self.action_form("设置可信发布者")
        configure_form.get_by_label("发布者公钥（PUBLIC KEY BLOCK）", exact=True).fill(PUBLIC_KEY)
        configure_form.get_by_label("从发布者独立核对的完整指纹", exact=True).fill(FINGERPRINT)
        configure_form.get_by_label("HTTPS 发布清单地址（可留空）", exact=True).fill("https://releases.example.test/stable.json")
        self.preview_form("设置可信发布者")
        self.assertFalse(self.backend.configured)
        self.confirm()
        self.assertTrue(self.backend.configured)
        self.preview_form("检查并更新工具包")
        self.expect(self.page.locator("#dialog-body")).to_contain_text("4.5.1")
        self.assertNotIn("release_apply", self.backend.calls)
        self.confirm()
        self.expect(self.page.locator("#restart")).to_be_visible()
        self.assertEqual(self.backend.calls.count("release_apply"), 1)
        for control in self.page.locator("#extension-actions .mutating").all():
            self.expect(control).to_be_disabled()
        self.screenshot("desktop-updated-read-only")
        self.select_user()
        self.expect(self.page.get_by_role("button", name="调整额度", exact=True)).to_be_disabled()
        self.expect(self.page.get_by_role("button", name="下载连接文件", exact=True)).to_be_disabled()
        self.expect(self.page.get_by_role("button", name="查看用量", exact=True)).to_be_enabled()
        before = self.backend.calls.count("user_apply")
        blocked = self.page.evaluate("""async ticket => {
            const preparation=await fetch('/api/job-intents',{method:'POST',headers:{'Content-Type':'application/json','X-CGK-CSRF':csrf},
                body:JSON.stringify({operation:'user_apply'})});
            const prepared=await preparation.json();if(!preparation.ok)return prepared;
            const start=await fetch('/api/jobs',{method:'POST',headers:{'Content-Type':'application/json','X-CGK-CSRF':csrf},
                body:JSON.stringify({operation:'user_apply',intent_id:prepared.job_id,arguments:{confirmation_id:ticket}})});
            const value=await start.json();
            if(!start.ok)return value;
            for(let n=0;n<50;n++){const r=await fetch('/api/jobs/'+value.job_id);const result=await r.json();
                if(result.state==='failed'||result.state==='complete')return result;
                await new Promise(resolve=>setTimeout(resolve,20));}
            throw new Error('barrier task did not finish');
        }""", prior_ticket)
        self.assertEqual(blocked["error"]["reason"], "restart_required")
        self.assertEqual(self.backend.calls.count("user_apply"), before)
        self.page.reload()
        self.idle()
        self.expect(self.page.locator("#restart")).to_be_visible()
        self.select_user()
        self.expect(self.page.get_by_role("button", name="调整额度", exact=True)).to_be_disabled()
        self.assert_fits()
        self.assert_private()
        self.page.get_by_role("button", name="退出登录", exact=True).click()
        self.expect(self.page.locator("#login")).to_be_visible()
        self.expect(self.page.locator("#login-error")).to_contain_text("重新启动")

    def test_lost_reply_retry_and_page_refresh_follow_original_mutation(self):
        self.login()
        self.select_user()
        affected, polls, posts = [], [], []

        def execution_reply_lost(route):
            request = route.request
            body = request.post_data_json if request.method == "POST" else None
            if isinstance(body, dict) and body.get("operation") == "user_apply" and not affected:
                affected.append(body["intent_id"])
                posts.append(body["intent_id"])
                response = route.fetch()
                self.assertEqual(response.status, 202)
                route.abort("failed")
            else:
                if isinstance(body, dict) and body.get("operation") == "user_apply":
                    posts.append(body.get("intent_id"))
                route.continue_()

        def first_poll_lost(route):
            if affected and route.request.url.endswith("/api/jobs/" + affected[0]) and not polls:
                polls.append(affected[0])
                route.abort("failed")
            else:
                route.continue_()

        self.page.route("**/api/jobs", execution_reply_lost)
        self.page.route("**/api/jobs/*", first_poll_lost)
        self.quota_preview(310000)
        self.confirm()
        self.assertEqual(len(posts), 1)
        self.assertEqual(polls, affected)
        self.assertEqual(self.backend.calls.count("user_apply"), 1)
        self.assertEqual(self.backend.user["limits"]["daily_tokens"], 310000)
        self.expect(self.page.locator("#activity-card")).to_be_visible()
        self.page.unroute("**/api/jobs", execution_reply_lost)
        self.page.unroute("**/api/jobs/*", first_poll_lost)

        entered, release = threading.Event(), threading.Event()

        def delayed_apply(record, ticket):
            entered.set()
            if not release.wait(8):
                raise AssertionError("browser fixture was not released")
            return self.backend.apply_change(record, ticket)

        with mock.patch.object(easy_admin, "apply_change", side_effect=delayed_apply):
            try:
                self.quota_preview(320000)
                self.page.locator("#dialog-confirm").click()
                # Keep Playwright's event loop running: every browser request
                # passes through a route callback. Blocking this thread with
                # Event.wait() can prevent the submission from reaching HTTP.
                self.expect(self.page.locator("#busy")).to_contain_text("正在执行")
                self.assertTrue(entered.is_set())
                running = next(job["id"] for job in self.server.app.jobs.values() if job["state"] == "running")
                self.page.reload()
                self.expect(self.page.locator("#activity-list")).to_contain_text(running[:8])
                self.expect(self.page.locator("#busy")).to_be_visible()
            finally:
                release.set()
            self.idle()
        self.assertEqual(self.backend.calls.count("user_apply"), 2)
        self.assertEqual(self.backend.user["limits"]["daily_tokens"], 320000)
        self.expect(self.page.locator("#connection-state")).to_have_text("需要重新检查")
        self.assert_private()

    def test_narrow_layout_and_file_picker_cancel_stream_and_size_boundary(self):
        self.page.set_viewport_size({"width": 360, "height": 800})
        # Headless Chromium cannot show the OS file picker. Stub only that OS
        # boundary; the app's user gesture, fetch and pipeTo remain real.
        self.context.add_init_script("""
            window.__saveMode='cancel'; window.__saveBytes=[]; window.__saveClosed=false; window.__saveGestures=[];
            Object.defineProperty(window,'showSaveFilePicker',{configurable:true,writable:true,value:async()=>{
                window.__saveGestures.push(navigator.userActivation.isActive);
                if(window.__saveMode==='cancel')throw new DOMException('Cancelled','AbortError');
                return {createWritable:async()=>new WritableStream({
                    write(chunk){window.__saveBytes.push(...chunk)},close(){window.__saveClosed=true}
                })};
            }});
        """)
        self.login()
        self.assert_fits()
        self.screenshot("mobile-overview")
        self.select_user()
        self.assert_fits()
        self.quota_preview(380000)
        self.assert_fits()
        self.screenshot("mobile-limit-preview")
        self.cancel()
        self.navigate("备份与恢复")
        self.preview_form("创建完整加密备份")
        self.page.locator("#dialog").get_by_label("备份密码（至少 16 字符）", exact=True).fill(PASSWORD)
        self.page.locator("#dialog").get_by_label("再次输入备份密码", exact=True).fill(PASSWORD)
        self.confirm()
        self.assert_fits()
        self.screenshot("mobile-backups")
        download_button = self.page.locator("#extension-downloads").get_by_role("button").first
        download_button.click()
        self.idle()
        self.assertFalse(any(call.startswith("backup_download:") for call in self.backend.calls))
        self.assertEqual(self.page.evaluate("window.__saveGestures"), [True])
        self.page.evaluate("window.__saveMode='save'")
        download_button.click()
        self.idle()
        self.assertTrue(self.page.evaluate("window.__saveClosed"))
        self.assertEqual(bytes(self.page.evaluate("window.__saveBytes")), self.backend.backup_bytes)
        self.assertEqual(self.page.evaluate("window.__saveGestures"), [True, True])
        self.expect(self.page.locator("#message")).to_contain_text("已下载加密备份")

        # Exercise the actual >50 MiB response and body cancellation, using a
        # sparse private fixture, not a mocked HTTP response or a RAM blob.
        large = self.root / "b-large-fixture.tar.gz.gpg"
        with large.open("wb") as stream:
            stream.seek(50 * 1024**2)
            stream.write(b"\0")
        large.chmod(0o600)
        self.backend.backups.append({"backup_id": "b-large-fixture", "filename": large.name,
                                     "bytes": large.stat().st_size, "created_at": "2026-11-14T13:00:00Z"})
        self.navigate("总览与检查")
        self.navigate("备份与恢复")
        self.page.evaluate("window.showSaveFilePicker=undefined")
        self.page.locator("#extension-downloads").get_by_role("button", name="下载 " + large.name, exact=True).click()
        self.idle()
        self.expect(self.page.locator("#message")).to_contain_text("不支持大文件流式保存")
        self.assertEqual(self.backend.calls.count("backup_download:b-large-fixture"), 1)
        self.assert_fits()
        self.assert_private()


if __name__ == "__main__":
    unittest.main()

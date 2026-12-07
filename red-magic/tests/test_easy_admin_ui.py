"""Administrative interaction boundaries, with no account or service writes."""
import contextlib
import io
from pathlib import Path
import unittest
from unittest import mock

import easy
from provisioning import easy_admin, easy_add_user, easy_admin_ui as ui


class AdminInteractionTests(unittest.TestCase):
    def setUp(self):
        self.record = {"target": {"gateway_root": "/fixture/gateway"}}
        self.row = {"name": "alice", "key_id": "stable-alice", "status": "active",
                    "account": "provider/owned-account", "models": ["provider/*"],
                    "limits": dict(ui.DEFAULT_LIMITS)}
        self.ticket = {"user": {"name": "alice"}, "action": "disable",
                       "before": self.row, "after": {**self.row, "status": "disabled"}}
        self.plan = {"name": "bob", "operation_id": "prepared-operation", "limits": dict(ui.DEFAULT_LIMITS)}
        self.stream = io.StringIO()
        capture = contextlib.redirect_stdout(self.stream)
        capture.__enter__()
        self.addCleanup(capture.__exit__, None, None, None)
        self.kwargs = {"choose": easy.choose, "visible": easy.visible}

    def test_confirmation_defaults_to_cancel_and_never_mutates(self):
        with mock.patch.object(easy_admin, "preview_change", return_value=self.ticket), \
                mock.patch.object(easy_admin, "apply_change") as apply, \
                mock.patch("builtins.input", side_effect=[""]):
            self.assertIsNone(ui.change_user(self.record, "alice", "disable", **self.kwargs))
        apply.assert_not_called()
        self.assertIn("启用 → 停用", self.stream.getvalue())

    def test_limits_cancel_before_preview(self):
        with mock.patch("builtins.input", side_effect=["q"]), \
                mock.patch.object(easy_admin, "preview_change") as preview, \
                mock.patch.object(easy_admin, "apply_change") as apply:
            self.assertIsNone(ui.change_user(self.record, "alice", "limits", current=self.row, **self.kwargs))
        preview.assert_not_called()
        apply.assert_not_called()

    def test_limits_require_finite_positive_bounded_values(self):
        with mock.patch("builtins.input", side_effect=["-1", "0", "1000", "NaN", "0.00", "7.25", "101", "2", "60001", "15"]):
            actual = ui.limits_form(ui.DEFAULT_LIMITS)
        self.assertEqual(actual, {"daily_tokens": 1000, "monthly_cost": "7.25", "max_concurrency": 2, "rpm": 15})

    def test_rotation_succeeds_even_if_followup_export_fails_without_echoing_error(self):
        ticket = {**self.ticket, "action": "rotate", "after": self.row}
        result = {"status": "complete", "user": self.row, "connection_export_required": True}
        with mock.patch.object(easy_admin, "preview_change", return_value=ticket), \
                mock.patch.object(easy_admin, "apply_change", return_value=result) as apply, \
                mock.patch.object(easy_admin, "export_connection", side_effect=RuntimeError("SECRET_SENTINEL")), \
                mock.patch("builtins.input", side_effect=["1"]):
            self.assertEqual(ui.change_user(self.record, "alice", "rotate", **self.kwargs), result)
        apply.assert_called_once_with(self.record, ticket)
        output = self.stream.getvalue()
        self.assertIn("操作已完成", output)
        self.assertIn("连接文件尚未生成", output)
        self.assertNotIn("SECRET_SENTINEL", output)

    def test_changed_stable_identity_cannot_use_selection_with_same_name(self):
        with mock.patch.object(easy_admin, "list_users", return_value=[{**self.row, "key_id": "replaced-id"}]), \
                mock.patch.object(easy_admin, "preview_change") as preview, \
                mock.patch("builtins.input") as ask:
            ui.user_menu(self.record, self.row, **self.kwargs)
        ask.assert_not_called()
        preview.assert_not_called()
        self.assertIn("稳定身份已变化", self.stream.getvalue())

    def test_revoked_user_has_only_usage_and_return(self):
        row = {**self.row, "status": "revoked"}
        choose = mock.Mock(return_value="0")
        with mock.patch.object(easy_admin, "list_users", return_value=[row]):
            ui.user_menu(self.record, row, choose=choose, visible=easy.visible)
        self.assertEqual([key for key, _ in choose.call_args.args[1]], ["1", "0"])

    def test_new_user_cancel_does_not_prepare_task_or_read_secret(self):
        with mock.patch("builtins.input", side_effect=["bob", "", "", "", "", ""]), \
                mock.patch.object(easy_add_user, "prepare") as prepare, \
                mock.patch.object(ui.oneclick, "credential") as credential:
            self.assertIsNone(ui.add_user(self.record, **self.kwargs))
        prepare.assert_not_called()
        credential.assert_not_called()

    def test_new_user_secret_only_goes_to_authorized_apply_and_not_display(self):
        secret = "sk-ant-api-SECRET_SENTINEL"
        with mock.patch("builtins.input", side_effect=["bob", "", "", "", "", "1"]), \
                mock.patch.object(easy_add_user, "prepare", return_value=self.plan) as prepare, \
                mock.patch.object(easy_add_user, "needs_credential", return_value=True), \
                mock.patch.object(ui.oneclick, "credential", return_value=secret), \
                mock.patch.object(easy_add_user, "apply", return_value={"status": "completed"}) as apply, \
                mock.patch.object(easy_admin, "export_connection", return_value=Path("/fixture/exports/bob.connection.json")) as export:
            result = ui.add_user(self.record, **self.kwargs)
        self.assertEqual(result["status"], "completed")
        prepare.assert_called_once_with(self.record, "bob", ui.DEFAULT_LIMITS)
        apply.assert_called_once_with(self.record, self.plan, secret)
        export.assert_called_once_with(self.record, "bob")
        self.assertNotIn(secret, self.stream.getvalue())

    def test_hidden_secret_cancel_keeps_plan_but_never_calls_apply(self):
        with mock.patch.object(easy_add_user, "needs_credential", return_value=True), \
                mock.patch.object(ui.oneclick, "credential", return_value="q"), \
                mock.patch.object(easy_add_user, "apply") as apply:
            self.assertIsNone(ui._apply_new_user(self.record, self.plan, visible=easy.visible))
        apply.assert_not_called()

    def test_resume_uses_original_limits_without_reading_or_replaying_key(self):
        plan = {**self.plan, "limits": {**ui.DEFAULT_LIMITS, "rpm": 7}}
        result = {"status": "action_required", "message": "原身份需要人工核验。"}
        with mock.patch.object(easy_add_user, "list_operations", return_value=[{"name": "bob", "plan": plan}]), \
                mock.patch("builtins.input", side_effect=["1", "1"]), \
                mock.patch.object(easy_add_user, "needs_credential", return_value=False), \
                mock.patch.object(ui.oneclick, "credential") as credential, \
                mock.patch.object(easy_add_user, "apply", return_value=result) as apply, \
                mock.patch.object(easy_admin, "export_connection") as export:
            self.assertEqual(ui.resume_new_user(self.record, **self.kwargs), result)
        apply.assert_called_once_with(self.record, plan, None)
        credential.assert_not_called()
        export.assert_not_called()
        self.assertNotIn("用户已创建", self.stream.getvalue())

    def test_unknown_usage_cost_is_not_reported_as_free_or_remaining_budget(self):
        report = {"requests": 2, "successful_requests": 1, "failures": 1, "canceled_requests": 0,
                  "retried_requests": 0, "total_recorded_tokens": 0,
                  "estimated_cost_usd": None, "unpriced_rows": 2}
        with mock.patch("builtins.input", side_effect=["3"]), \
                mock.patch.object(easy_admin, "usage", return_value=report) as usage:
            ui.show_usage(self.record, "alice", **self.kwargs)
        usage.assert_called_once_with(self.record, "alice", period="30d")
        output = self.stream.getvalue()
        self.assertIn("估计费用：未知", output)
        self.assertIn("不能据此推算精确剩余额度", output)
        self.assertNotIn("$0", output)

    def test_backend_unknown_failure_does_not_disclose_text_and_menu_can_return(self):
        with mock.patch.object(easy_admin, "list_users", return_value=[self.row]), \
                mock.patch.object(easy_admin, "preview_change", side_effect=RuntimeError("SECRET_SENTINEL")), \
                mock.patch("builtins.input", side_effect=["3", "0"]):
            ui.user_menu(self.record, self.row, **self.kwargs)
        self.assertNotIn("SECRET_SENTINEL", self.stream.getvalue())
        self.assertIn("请刷新用户状态后核验", self.stream.getvalue())

    def test_private_export_does_not_instruct_import_on_another_computer(self):
        record = {**self.record, "plan": {"mode": "private"}}
        with mock.patch.object(easy_admin, "export_connection", return_value=Path("/fixture/local.connection.json")):
            ui.export_connection(record, "alice", visible=easy.visible)
        output = self.stream.getvalue()
        self.assertIn("只适用于服务器本机", output)
        self.assertIn("远端接入尚未准备", output)
        self.assertNotIn("导入管理员发来的连接文件", output)


if __name__ == "__main__":
    unittest.main()

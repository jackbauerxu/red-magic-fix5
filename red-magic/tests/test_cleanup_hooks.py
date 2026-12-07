"""User-facing cleanup gates must precede credentials and runtime actions."""
import contextlib
import io
import os
from pathlib import Path
import unittest
from unittest import mock

import easy
import oneclick
from provisioning import local_gateway, personal_client, pre_use_cleanup
from provisioning.common import ActionRequired, InputCancelled


class CleanupHookTests(unittest.TestCase):
    def setUp(self):
        previous_umask = os.umask(0o077)
        os.umask(previous_umask)
        self.addCleanup(os.umask, previous_umask)
        for stream in ("stdout", "stderr"):
            manager = getattr(contextlib, "redirect_" + stream)(io.StringIO())
            manager.__enter__()
            self.addCleanup(manager.__exit__, None, None, None)

    def test_cleanup_role_dispatches_only_adapter(self):
        with mock.patch.object(pre_use_cleanup, "run", return_value=0) as cleanup, \
             mock.patch.object(pre_use_cleanup, "ensure_before_use") as gate, \
             mock.patch.object(oneclick, "load_connection") as connection, \
             mock.patch.object(oneclick, "collect_credentials") as credentials:
            self.assertEqual(oneclick.main(["cleanup", "--action", "audit", "--simple"]), 0)
        self.assertEqual(cleanup.call_args.args[0].action, "audit")
        self.assertIs(cleanup.call_args.args[1], oneclick)
        gate.assert_not_called()
        connection.assert_not_called()
        credentials.assert_not_called()

    def test_personal_install_start_and_login_run_gate_before_client(self):
        for action in ("install", "start", "login"):
            events = []
            with self.subTest(action=action), \
                 mock.patch.object(pre_use_cleanup, "ensure_before_use", side_effect=lambda *args: events.append("cleanup")), \
                 mock.patch.object(personal_client, "run", side_effect=lambda *args: events.append("client") or 0):
                self.assertEqual(oneclick.main(["personal", "--action", action]), 0)
            self.assertEqual(events, ["cleanup", "client"])

    def test_personal_status_is_read_only(self):
        with mock.patch.object(pre_use_cleanup, "ensure_before_use") as gate, \
             mock.patch.object(personal_client, "run", return_value=0):
            self.assertEqual(oneclick.main(["personal", "--action", "status"]), 0)
        gate.assert_not_called()

    def test_local_status_and_web_do_not_clean(self):
        for action in ("status", "web"):
            with self.subTest(action=action), \
                 mock.patch.object(pre_use_cleanup, "ensure_before_use") as gate, \
                 mock.patch.object(local_gateway, "run", return_value=0):
                self.assertEqual(oneclick.main(["local-server", "--action", action]), 0)
            gate.assert_not_called()

    def test_cancelled_cleanup_stops_all_client_roles_before_credentials(self):
        for role in ("personal", "native-client", "client", "local-server"):
            with self.subTest(role=role), \
                 mock.patch.object(pre_use_cleanup, "ensure_before_use", side_effect=InputCancelled("已返回")), \
                 mock.patch.object(personal_client, "run") as personal, \
                 mock.patch.object(local_gateway, "run") as local, \
                 mock.patch.object(oneclick, "load_connection") as connection:
                self.assertEqual(oneclick.main([role]), 130)
            personal.assert_not_called()
            local.assert_not_called()
            connection.assert_not_called()

    def test_partial_cleanup_blocks_personal_runtime(self):
        with mock.patch.object(pre_use_cleanup, "ensure_before_use", side_effect=ActionRequired("上次清理未完整结束")), \
             mock.patch.object(personal_client, "run") as personal:
            self.assertEqual(oneclick.main(["personal", "--action", "start"]), 10)
        personal.assert_not_called()

    def test_skip_flag_is_passed_to_gate_without_claiming_completion(self):
        with mock.patch.object(pre_use_cleanup, "ensure_before_use", return_value={"status": "skipped_this_time"}) as gate, \
             mock.patch.object(personal_client, "run", return_value=0):
            self.assertEqual(oneclick.main(["personal", "--pre-use-cleanup", "skip"]), 0)
        self.assertEqual(gate.call_args.args[0].pre_use_cleanup, "skip")

    def test_main_and_personal_menu_use_the_same_cleanup_action(self):
        for entry, choices in ((easy.install_new, ["s", "5"]), (easy.personal_settings, ["5"])):
            with self.subTest(choices=choices), mock.patch.object(easy.os, "geteuid", return_value=1000), \
                 mock.patch("builtins.input", side_effect=choices), \
                 mock.patch.object(personal_client, "read_installation", return_value={"status": "complete"}), \
                 mock.patch.object(oneclick, "main", return_value=0) as run:
                self.assertEqual(entry(), 0)
            run.assert_called_once_with(["cleanup", "--simple"])

    def test_existing_native_start_does_not_spawn_after_cleanup_failure(self):
        record = {"status": "complete", "name": "alice", "target": {"profile_state": "/private/fixture"}}
        with mock.patch("builtins.input", return_value=str(Path.cwd())), \
             mock.patch.object(pre_use_cleanup, "ensure_before_use", side_effect=ActionRequired("先检查清理状态")), \
             mock.patch.object(easy.subprocess, "run") as spawn, self.assertRaises(ActionRequired):
            easy.start_native(record)
        spawn.assert_not_called()


if __name__ == "__main__":
    unittest.main()

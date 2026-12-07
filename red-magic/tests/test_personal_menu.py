"""Public menu contracts: personal use must not fall into gateway setup."""
import contextlib
import io
import os
import unittest
from unittest import mock

import easy
import oneclick
from provisioning import personal_client


class PersonalMenuTests(unittest.TestCase):
    def setUp(self):
        previous_umask = os.umask(0o077)
        os.umask(previous_umask)
        self.addCleanup(os.umask, previous_umask)
        self.output = io.StringIO()
        self.stdout = contextlib.redirect_stdout(self.output)
        self.stdout.__enter__()
        self.addCleanup(self.stdout.__exit__, None, None, None)
        self.user = mock.patch.object(easy.os, "geteuid", return_value=1000)
        self.user.start()
        self.addCleanup(self.user.stop)

    def test_enter_on_first_menu_starts_personal_without_gateway_inputs(self):
        with mock.patch("builtins.input", side_effect=[""]), \
             mock.patch.object(personal_client, "read_installation", return_value=None), \
             mock.patch.object(easy, "connection_arguments") as connection, \
             mock.patch.object(easy, "local_gateway_install") as local, \
             mock.patch.object(oneclick, "main", return_value=0) as run:
            self.assertEqual(easy.install_new(), 0)
        run.assert_called_once_with(["personal", "--simple", "--action", "use"])
        connection.assert_not_called()
        local.assert_not_called()
        self.assertNotIn("准备好：", self.output.getvalue())

    def test_existing_personal_install_defaults_to_start(self):
        with mock.patch("builtins.input", side_effect=["1"]) as prompt, \
             mock.patch.object(personal_client, "read_installation", return_value={"status": "complete"}), \
             mock.patch.object(oneclick, "main", return_value=0) as run:
            easy.install_new()
        run.assert_called_once_with(["personal", "--simple", "--action", "use"])
        self.assertEqual(prompt.call_count, 1)

    def test_interrupted_personal_install_defaults_to_resume(self):
        with mock.patch("builtins.input", side_effect=["1"]), \
             mock.patch.object(personal_client, "read_installation", return_value={"status": "action_required"}), \
             mock.patch.object(oneclick, "main", return_value=10) as run:
            self.assertEqual(easy.install_new(), 10)
        run.assert_called_once_with(["personal", "--simple", "--action", "use"])

    def test_personal_status_and_login_actions_are_explicit(self):
        for selected, action in (("3", "status"), ("4", "login")):
            with self.subTest(action=action), mock.patch("builtins.input", side_effect=["s", selected]), \
                 mock.patch.object(personal_client, "read_installation", return_value={"status": "complete"}), \
                 mock.patch.object(oneclick, "main", return_value=0) as run:
                easy.install_new()
            run.assert_called_once_with(["personal", "--simple", "--action", action])

    def test_all_submenus_can_return_without_provisioning(self):
        for choices in (["s", "0"], ["3", "0"], ["a", "0"]):
            with self.subTest(choices=choices), mock.patch("builtins.input", side_effect=choices), \
                 mock.patch.object(personal_client, "read_installation", return_value={"status": "complete"}), \
                 mock.patch.object(oneclick, "main") as run:
                self.assertEqual(easy.install_new(), 0)
            run.assert_not_called()

    def test_existing_gateway_does_not_replace_the_personal_default(self):
        with mock.patch.object(easy.sys.stdin, "isatty", return_value=True), \
             mock.patch.object(easy.platform, "system", return_value="Linux"), \
             mock.patch.object(easy.easy_state, "discover", return_value={"installations": [{"role": "native-client"}], "issues": []}), \
             mock.patch("builtins.input", side_effect=["", "0"]), \
             mock.patch.object(personal_client, "read_installation", return_value=None), \
             mock.patch.object(easy, "maintenance") as maintenance, \
             mock.patch.object(oneclick, "main", return_value=0) as run:
            self.assertEqual(easy.main([]), 0)
        run.assert_called_once_with(["personal", "--simple", "--action", "use"])
        maintenance.assert_not_called()
        self.assertIn("管理员功能", self.output.getvalue())

    def test_explicit_gateway_state_still_opens_its_maintenance(self):
        record = {"role": "native-client", "name": "alice", "state_dir": "/private/alice"}
        with mock.patch.object(easy.sys.stdin, "isatty", return_value=True), \
             mock.patch.object(easy.platform, "system", return_value="Linux"), \
             mock.patch.object(easy.easy_state, "discover", return_value={"installations": [record], "issues": []}), \
             mock.patch.object(easy, "prepare_menu_entry"), \
             mock.patch.object(easy, "install_new") as home, \
             mock.patch.object(easy, "maintenance", return_value="0") as maintenance:
            self.assertEqual(easy.main(["--state-dir", "/private/alice"]), 0)
        maintenance.assert_called_once_with(record)
        home.assert_not_called()


class PersonalDispatchTests(unittest.TestCase):
    def setUp(self):
        previous_umask = os.umask(0o077)
        os.umask(previous_umask)
        self.addCleanup(os.umask, previous_umask)

    def test_role_dispatch_does_not_collect_api_or_cloudflare_credentials(self):
        with mock.patch.object(personal_client, "run", return_value=10) as run, \
             mock.patch.object(oneclick, "collect_credentials") as credentials, \
             mock.patch.object(oneclick, "finalize_updates") as updates, \
             mock.patch.object(oneclick, "load_connection") as connection:
            self.assertEqual(oneclick.main(["personal", "--simple"]), 10)
        self.assertEqual(run.call_args.args[0].role, "personal")
        self.assertIs(run.call_args.args[1], oneclick)
        credentials.assert_not_called()
        updates.assert_not_called()
        connection.assert_not_called()

    def test_personal_parser_excludes_gateway_and_proxy_options(self):
        with contextlib.redirect_stderr(io.StringIO()):
            for flag in ("--updates", "--proxy-file", "--cloudflare", "--connection"):
                with self.subTest(flag=flag), self.assertRaises(SystemExit):
                    oneclick.parser().parse_args(["personal", flag, "anything"])


if __name__ == "__main__":
    unittest.main()

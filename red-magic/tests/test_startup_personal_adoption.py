"""A ready personal installation opens while optional source maintenance waits.

The official CLI is a local subprocess fixture, not a real account or model.
Toolkit copying and the scheduler's returned receipt are mocked; the actual
oneclick entry, personal journal, owned launcher replacement and CLI invocation
run against private temporary state. Root eligibility alone is mocked because
the test container is not an ordinary user's Mac/Linux desktop.
"""
from __future__ import annotations

import hashlib
from unittest import mock

import oneclick
from provisioning import claude_setup, personal_client, startup_jobs, startup_updates
from provisioning.common import SetupError, private_dir, write_private
from tests.test_personal_client import PersonalFixture


class PersonalStartupAdoptionTests(PersonalFixture):
    def _open_existing_with_background_result(self, result):
        self.installer.VERSION = "4.25.0"
        project = private_dir(self.root / "remembered-project")
        project_file = project / "work.txt"
        write_private(project_file, "Existing project content must be preserved.\n")
        self.assertEqual(self.run_action("use", "--project", str(project)), 0)
        previous = {
            "selection": (self.state / "application/selection.json").read_bytes(),
            "configuration": dict(self.journal()["plan"]),
            "login_fixture": self.scenario.read_bytes(),
            "binary": hashlib.sha256(self.cli.read_bytes()).hexdigest(),
            "project": project_file.read_bytes(),
            "launcher": (self.state / personal_client.LAUNCHER_NAME).read_bytes(),
        }
        before_calls = len(self.calls())
        next_toolkit = private_dir(self.root / "updated-toolkit")
        write_private(next_toolkit / "oneclick.py",
                      "import json,sys\nprint(json.dumps(sys.argv[1:]))\n# updated toolkit\n")
        request_options = ({"side_effect": result} if isinstance(result, Exception)
                           else {"return_value": result})
        with mock.patch.object(oneclick, "persist_source", return_value=str(next_toolkit)), \
                mock.patch.object(oneclick, "source_manifest", side_effect=self.source_manifest), \
                mock.patch.object(oneclick, "ask") as prompt, \
                mock.patch.object(startup_updates, "_attempted", False), \
                mock.patch.object(startup_updates, "_last_entry", None), \
                mock.patch.object(startup_updates, "should_run", return_value=True), \
                mock.patch.object(startup_jobs, "request", **request_options) as request, \
                mock.patch.object(startup_updates, "run", side_effect=AssertionError("foreground source sync")) as sync, \
                mock.patch.object(startup_updates, "status", side_effect=AssertionError("foreground archive scan")) as scan, \
                mock.patch.object(claude_setup, "_small", side_effect=AssertionError("upstream metadata fetch")) as fetch, \
                mock.patch.object(claude_setup, "_download_binary", side_effect=AssertionError("binary download")) as download, \
                mock.patch.object(claude_setup, "ensure_application", wraps=claude_setup.ensure_application) as ensure:
            self.assertEqual(oneclick.main([
                "personal", "--action", "use", "--state-dir", str(self.state), "--simple",
            ], startup=True), 0)
            request.assert_called_once_with("sources")
            sync.assert_not_called()
            scan.assert_not_called()
            fetch.assert_not_called()
            download.assert_not_called()
            prompt.assert_not_called()
            self.assertFalse(ensure.call_args.kwargs["install_missing"])

        launcher = (self.state / personal_client.LAUNCHER_NAME).read_bytes()
        self.assertNotEqual(previous["launcher"], launcher)
        self.assertIn(str(next_toolkit / "oneclick.py"), launcher.decode())
        self.assertEqual(self.journal()["toolkit_directory"], str(next_toolkit))
        self.assertEqual(self.journal()["toolkit_version"], oneclick.VERSION)
        self.assertEqual(previous["selection"], (self.state / "application/selection.json").read_bytes())
        self.assertEqual(previous["configuration"], self.journal()["plan"])
        self.assertEqual(previous["login_fixture"], self.scenario.read_bytes())
        self.assertEqual(previous["binary"], hashlib.sha256(self.cli.read_bytes()).hexdigest())
        self.assertEqual(previous["project"], project_file.read_bytes())
        self.assertEqual(self.journal()["last_project"], str(project))
        self.assertEqual(self.calls()[-1]["cwd"], str(project))
        # A new status check followed by the interactive fixture; no login or
        # model prompt is initiated by the adoption operation.
        self.assertEqual(self.actions()[before_calls:], [["auth", "status"], []])
        self.assertFalse(self.journal()["last_session"]["inference_verified"])

    def test_new_toolkit_adopts_existing_launcher_while_source_job_is_unfinished(self):
        self._open_existing_with_background_result({
            "status": "already_running", "blocking": False,
            "runtime_applied": False, "all_repositories_latest": False,
        })

    def test_background_scheduler_failure_does_not_reinstall_or_prevent_existing_session(self):
        self._open_existing_with_background_result(SetupError("Background maintenance unavailable"))

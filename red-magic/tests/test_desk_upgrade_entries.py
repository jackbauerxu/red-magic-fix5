"""Source upgrades are explicit and interrupted switches block actual starts."""
import contextlib
import io
from pathlib import Path
import tempfile
import types
import unittest
from unittest import mock

import oneclick
from integrations import cc_desk
from provisioning import desk_cli, desk_runtime, desk_source_upgrade, managed_services
from provisioning.common import ActionRequired, SetupError, lock
from tests import test_cc_desk as desk_fixture
from tests import test_desk_isolation_entries as binding_fixture


class DeskUpgradeEntryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state = self.root / "not-installed"
        self.output = io.StringIO()

    def args(self, action, *options):
        return oneclick.parser().parse_args(["desk", "--state-dir", str(self.state),
            "--action", action, "--no-prompt", *options])

    def test_missing_upgrade_status_is_read_only(self):
        with mock.patch.object(desk_runtime, "ensure_runtime") as runtime, \
                contextlib.redirect_stdout(self.output):
            self.assertEqual(desk_cli.run(self.args("upgrade-status"), object()), 0)
        runtime.assert_not_called()
        self.assertFalse(self.state.exists())
        self.assertIn('"status": "not_prepared"', self.output.getvalue())

    def test_explicit_upgrade_passes_fixed_archive_and_does_not_start_service(self):
        archive = self.root / "fixed archive.tar.gz"
        with mock.patch.object(desk_source_upgrade, "upgrade", return_value={"status":"upgraded"}) as upgrade, \
                mock.patch.object(managed_services, "start") as start, \
                mock.patch.object(managed_services, "install") as install, \
                mock.patch.object(desk_runtime, "ensure_runtime") as runtime, \
                contextlib.redirect_stdout(self.output):
            self.assertEqual(desk_cli.run(self.args("interface-upgrade", "--source-archive", str(archive)), object()), 0)
        upgrade.assert_called_once_with(self.state, source_archive=archive, no_prompt=True)
        start.assert_not_called(); install.assert_not_called(); runtime.assert_not_called()
        self.assertIn("没有自动启动或重发任务", self.output.getvalue())

    def test_rollback_or_unknown_upgrade_is_not_success(self):
        for status in ("rolled_back", "recovery_required", "state_invalid"):
            with self.subTest(status=status), \
                    mock.patch.object(desk_source_upgrade, "upgrade", return_value={"status":status}), \
                    contextlib.redirect_stdout(self.output), self.assertRaises(ActionRequired):
                desk_cli.run(self.args("interface-upgrade"), object())

    def test_upgrade_cannot_silently_change_customer_key_or_port(self):
        for options in (("--connection", "/private/customer.ingest.json"), ("--api-key-file", "/private/api.key"),
                        ("--port", "19000"), ("--public-origin", "https://other.example"),
                        ("--claude-path", "/bin/other")):
            with self.subTest(options=options), mock.patch.object(desk_source_upgrade, "upgrade") as upgrade, \
                    self.assertRaises(SetupError):
                desk_cli.run(self.args("interface-upgrade", *options), object())
            upgrade.assert_not_called()

    def test_status_rejects_ignored_archive_argument(self):
        with mock.patch.object(desk_source_upgrade, "check") as check, self.assertRaises(SetupError):
            desk_cli.run(self.args("upgrade-status", "--source-archive", "/private/archive.tar.gz"), object())
        check.assert_not_called()

    def test_pending_source_switch_blocks_cli_before_preparing_runtime(self):
        for action in ("use", "start", "build", "service-install"):
            with self.subTest(action=action), \
                    mock.patch.object(desk_source_upgrade, "assert_start_allowed", side_effect=SetupError("pending source switch")), \
                    mock.patch.object(desk_runtime, "ensure_runtime") as runtime, self.assertRaises(SetupError):
                desk_cli.run(self.args(action), object())
            runtime.assert_not_called()
        self.assertFalse(self.state.exists())


class SourceGuardBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.workspace = desk_fixture.DeskPreparedTests("runTest")
        self.addCleanup(self.workspace.doCleanups)
        self.workspace.setUp()

    def test_direct_build_and_start_without_installation_root_recheck_under_lock(self):
        for operation in (cc_desk.build, cc_desk.start):
            seen = []
            def pending(instance):
                with self.assertRaises(SetupError):
                    with lock(instance):
                        pass
                seen.append(instance)
                raise SetupError("pending source switch")
            with self.subTest(operation=operation.__name__), \
                    mock.patch.object(desk_source_upgrade, "assert_instance_start_allowed", side_effect=pending), \
                    mock.patch.object(cc_desk, "_runtime") as runtime, self.assertRaises(SetupError):
                operation(self.workspace.state)
            runtime.assert_not_called()
            self.assertEqual(seen, [self.workspace.state])


class SourceServiceGuardTests(unittest.TestCase):
    def setUp(self):
        self.fixture = binding_fixture.ServiceBindingTests("runTest")
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.service = self.fixture.service

    def test_source_switch_blocks_activation_but_not_stop_or_status(self):
        self.service.install("desk")
        self.service.manager.calls.clear()
        with mock.patch.object(desk_source_upgrade, "assert_start_allowed", side_effect=SetupError("pending source switch")):
            for operation in (lambda: self.service.install("desk"),
                              lambda: managed_services.start(self.service.state, "desk")):
                with self.assertRaises(SetupError):
                    operation()
                self.assertEqual(self.service.manager.calls, [])
            self.assertEqual(managed_services.status(self.service.state, "desk")["status"], "running")
            self.assertEqual(managed_services.stop(self.service.state, "desk")["status"], "stopped")


if __name__ == "__main__":
    unittest.main()

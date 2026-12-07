"""Darwin routing and continuity policy with controlled platform/syscall data.

Private files, acceptance records, locks and source/runtime transactions are
real Linux test operations. macOS sysctl, launchd health and renameatx_np are
explicit fixtures; these tests do not claim a real Mac reboot or deployment.
"""
import copy
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import types
import unittest
from unittest import mock

from provisioning import (desk_acceptance as acceptance, desk_recovery as recovery,
    desk_runtime, desk_source_upgrade as upgrade, managed_services, runtime_repair as repair)
from provisioning.common import ActionRequired, SetupError, read_private, write_json
from tests import test_desk_acceptance as acceptance_fixture
from tests import test_desk_source_upgrade as upgrade_fixture
from tests import test_runtime_repair as repair_fixture


BOOT_UUID = "58b68420-2451-479f-a31f-89dcd952603f"


class MacBootIdentityTests(unittest.TestCase):
    def setUp(self):
        patch = mock.patch.object(acceptance.platform, "system", return_value="Darwin")
        patch.start(); self.addCleanup(patch.stop)
        patch = mock.patch.object(acceptance.Path, "lstat", return_value=types.SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=0))
        self.metadata = patch.start(); self.addCleanup(patch.stop)
        patch = mock.patch.object(acceptance.subprocess, "run", return_value=types.SimpleNamespace(stdout=(BOOT_UUID.upper() + "\n").encode()))
        self.sysctl = patch.start(); self.addCleanup(patch.stop)

    def test_fixed_root_owned_sysctl_hashes_normalized_session_uuid(self):
        with mock.patch.dict(os.environ, {"PATH": "/attacker/bin", "BOOT_ID": "attacker", "LD_PRELOAD": "bad"}), \
                mock.patch("builtins.open", side_effect=AssertionError("must not read Linux boot_id")):
            result = acceptance._boot_identity()
        self.assertEqual(result, hashlib.sha256(("darwin-boot-session:" + BOOT_UUID).encode()).hexdigest())
        self.sysctl.assert_called_once_with(["/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=5, check=True,
            env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C", "LC_ALL": "C"})
        self.assertNotIn(BOOT_UUID, result)

    def test_changed_boot_uuid_changes_receipt_and_same_boot_is_stable(self):
        first = acceptance._boot_identity()
        self.assertEqual(acceptance._boot_identity(), first)
        self.sysctl.return_value.stdout = b"58b68420-2451-479f-a31f-89dcd9526040\n"
        self.assertNotEqual(acceptance._boot_identity(), first)

    def test_untrusted_sysctl_is_rejected_before_execution(self):
        for mode, uid in ((stat.S_IFREG | 0o755, 1000), (stat.S_IFREG | 0o775, 0),
                          (stat.S_IFREG | 0o757, 0), (stat.S_IFLNK | 0o777, 0), (stat.S_IFDIR | 0o755, 0)):
            with self.subTest(mode=oct(mode), uid=uid):
                self.metadata.return_value = types.SimpleNamespace(st_mode=mode, st_uid=uid)
                with self.assertRaises(ActionRequired):
                    acceptance._boot_identity()
        self.sysctl.assert_not_called()

    def test_invalid_or_unbounded_boot_output_never_falls_back_to_linux(self):
        values = (b"", b"\xff", b"not-a-uuid\n", (BOOT_UUID + "\nother").encode(), b"x" * 129,
                  (BOOT_UUID + "\x00").encode(), BOOT_UUID.replace("-", "").encode())
        with mock.patch("builtins.open", side_effect=AssertionError("Darwin must not fall back to procfs")):
            for value in values:
                with self.subTest(value=value):
                    self.sysctl.return_value.stdout = value
                    with self.assertRaises(ActionRequired):
                        acceptance._boot_identity()

    def test_command_failure_or_timeout_does_not_echo_sensitive_output(self):
        for failure in (OSError("PRIVATE_SENTINEL"), subprocess.TimeoutExpired("PRIVATE_SENTINEL", 5),
                        subprocess.CalledProcessError(1, ["sysctl"], output=b"PRIVATE_SENTINEL")):
            with self.subTest(failure=type(failure).__name__):
                self.sysctl.side_effect = failure
                with self.assertRaises(ActionRequired) as caught:
                    acceptance._boot_identity()
                self.assertNotIn("PRIVATE_SENTINEL", str(caught.exception))

    def test_linux_boot_identity_does_not_run_mac_tool(self):
        with mock.patch.object(acceptance.platform, "system", return_value="Linux"), \
                mock.patch("builtins.open", mock.mock_open(read_data=(BOOT_UUID + "\n").encode())) as opened:
            result = acceptance._boot_identity()
        self.assertEqual(result, hashlib.sha256(BOOT_UUID.encode()).hexdigest())
        opened.assert_called_once_with("/proc/sys/kernel/random/boot_id", "rb")
        self.sysctl.assert_not_called(); self.metadata.assert_not_called()


class MacServiceAcceptanceTests(unittest.TestCase):
    def running(self, backend="launchd-user"):
        return {"status": "running", "active": True, "enabled": True, "runtime_verified": True,
                "backend": backend, "service_name": "io.redmagic.desk.test", "startup": "user_login", "process_id": 111}

    def test_service_backend_must_match_actual_platform(self):
        for system, allowed, rejected in (("Darwin", "launchd-user", "systemd-user"),
                                          ("Linux", "systemd-user", "launchd-user")):
            with self.subTest(system=system), mock.patch.object(acceptance.platform, "system", return_value=system), \
                    mock.patch.object(managed_services, "status", return_value=self.running(allowed)) as service:
                self.assertEqual(acceptance._service(Path("/tmp/desk"))["backend"], allowed)
                service.return_value = self.running(rejected)
                with self.assertRaises(ActionRequired):
                    acceptance._service(Path("/tmp/desk"))

    def test_launchd_label_alone_does_not_prove_enabled_and_running(self):
        for changed in ({"status": "stopped"}, {"active": False}, {"enabled": False}, {"runtime_verified": False},
                        {"active": 1}, {"runtime_verified": "yes"}):
            with self.subTest(changed=changed), mock.patch.object(acceptance.platform, "system", return_value="Darwin"), \
                    mock.patch.object(managed_services, "status", return_value={**self.running(), **changed}), \
                    self.assertRaises(ActionRequired):
                acceptance._service(Path("/tmp/desk"))

    def fixture(self):
        fixture = acceptance_fixture.DeskAcceptanceTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        fixture.running = self.running()
        fixture.stopped = {**fixture.running, "status": "stopped", "active": False, "process_id": 0}
        fixture.service.return_value = copy.deepcopy(fixture.running)
        fixture.prior_steps()
        return fixture

    def test_mac_changed_boot_is_recorded_only_as_human_attestation(self):
        with mock.patch.object(acceptance.platform, "system", return_value="Darwin"):
            fixture = self.fixture()
            with mock.patch.object(acceptance, "_boot_identity", side_effect=["a" * 64, "b" * 64]), \
                    mock.patch.object(managed_services, "start") as start, \
                    mock.patch.object(managed_services, "stop") as stop:
                prepared = acceptance.prepare_reboot(fixture.desk, fixture.state)
                result = acceptance.record_reboot(fixture.desk, fixture.state, confirmed=True)
            self.assertEqual(prepared["reboot_preparation"]["service"]["backend"], "launchd-user")
            reboot = result["steps"]["reboot"]
            self.assertEqual(reboot["status"], "passed")
            self.assertEqual(reboot["evidence_type"], "user_attested")
            self.assertTrue(reboot["kernel_boot_change_observed"])
            self.assertFalse(reboot["automatic_service_start_independently_verified"])
            self.assertFalse(reboot["unattended_boot_verified"])
            for flag in acceptance.FALSE_FLAGS:
                self.assertIs(result[flag], False)
            start.assert_not_called(); stop.assert_not_called()
            self.assertEqual(acceptance.status(fixture.desk, fixture.state)["result"], "user_acceptance_recorded")

    def test_mac_unchanged_boot_cannot_pass_even_with_explicit_confirmation(self):
        with mock.patch.object(acceptance.platform, "system", return_value="Darwin"):
            fixture = self.fixture()
            with mock.patch.object(acceptance, "_boot_identity", return_value="a" * 64):
                acceptance.prepare_reboot(fixture.desk, fixture.state)
                before = fixture.read()
                with self.assertRaises(ActionRequired):
                    acceptance.record_reboot(fixture.desk, fixture.state, confirmed=True)
            self.assertEqual(fixture.read(), before)
            self.assertEqual(before["steps"]["reboot"]["status"], "not_run")

    def test_changed_launchd_identity_cannot_reuse_previous_boot_receipt(self):
        with mock.patch.object(acceptance.platform, "system", return_value="Darwin"):
            fixture = self.fixture()
            with mock.patch.object(acceptance, "_boot_identity", return_value="a" * 64):
                acceptance.prepare_reboot(fixture.desk, fixture.state)
            fixture.service.return_value = {**fixture.running, "service_name": "io.redmagic.different"}
            with mock.patch.object(acceptance, "_boot_identity", return_value="b" * 64), self.assertRaises(ActionRequired):
                acceptance.record_reboot(fixture.desk, fixture.state, confirmed=True)
            self.assertEqual(fixture.read()["steps"]["reboot"]["status"], "not_run")


class MacExclusiveHistoryPublicationTests(unittest.TestCase):
    def test_native_mac_function_uses_exclusive_flag_and_both_directory_descriptors(self):
        rename = mock.Mock(return_value=0)
        library = types.SimpleNamespace(renameatx_np=rename)
        with mock.patch.object(recovery.platform, "system", return_value="Darwin"), \
                mock.patch.object(recovery.ctypes, "CDLL", return_value=library) as load, \
                mock.patch.object(recovery.os, "replace") as replace, mock.patch.object(recovery.os, "rename") as plain:
            recovery._publish_directory(9, "staging", "history")
        load.assert_called_once_with(None, use_errno=True)
        rename.assert_called_once_with(9, b"staging", 9, b"history", 0x4)
        self.assertEqual(rename.argtypes, (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint))
        self.assertIs(rename.restype, ctypes.c_int)
        replace.assert_not_called(); plain.assert_not_called()

    def test_existing_history_is_not_replaced_when_exclusive_syscall_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source = root / "staging"; destination = root / "history"
            source.mkdir(); destination.mkdir()
            (source / "new.txt").write_text("incoming")
            (destination / "old.txt").write_text("keep existing history")
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                library = types.SimpleNamespace(renameatx_np=mock.Mock(return_value=-1))
                with mock.patch.object(recovery.platform, "system", return_value="Darwin"), \
                        mock.patch.object(recovery.ctypes, "CDLL", return_value=library), \
                        mock.patch.object(recovery.ctypes, "get_errno", return_value=errno.EEXIST), \
                        mock.patch.object(recovery.os, "replace") as replace, \
                        mock.patch.object(recovery.os, "rename") as plain, self.assertRaises(recovery.DeskRecoveryError) as caught:
                    recovery._publish_directory(fd, source.name, destination.name)
                self.assertEqual(caught.exception.reason, "output_exists")
                self.assertEqual((destination / "old.txt").read_text(), "keep existing history")
                self.assertEqual((source / "new.txt").read_text(), "incoming")
                replace.assert_not_called(); plain.assert_not_called()
            finally:
                os.close(fd)

    def test_absent_native_symbol_or_unsupported_host_never_uses_plain_rename(self):
        for system in ("Darwin", "Linux", "Windows"):
            with self.subTest(system=system), mock.patch.object(recovery.platform, "system", return_value=system), \
                    mock.patch.object(recovery.ctypes, "CDLL", return_value=types.SimpleNamespace()), \
                    mock.patch.object(recovery.os, "replace") as replace, \
                    mock.patch.object(recovery.os, "rename") as plain, self.assertRaises(recovery.DeskRecoveryError) as caught:
                recovery._publish_directory(9, "staging", "history")
            self.assertEqual(caught.exception.reason, "backup_failed")
            replace.assert_not_called(); plain.assert_not_called()

    def test_other_mac_syscall_error_is_not_accepted(self):
        library = types.SimpleNamespace(renameatx_np=mock.Mock(return_value=-1))
        with mock.patch.object(recovery.platform, "system", return_value="Darwin"), \
                mock.patch.object(recovery.ctypes, "CDLL", return_value=library), \
                mock.patch.object(recovery.ctypes, "get_errno", return_value=errno.EACCES), self.assertRaises(OSError) as caught:
            recovery._publish_directory(9, "staging", "history")
        self.assertEqual(caught.exception.errno, errno.EACCES)

    def test_linux_keeps_renameat2_noreplace_flag(self):
        rename = mock.Mock(return_value=0)
        with mock.patch.object(recovery.platform, "system", return_value="Linux"), \
                mock.patch.object(recovery.ctypes, "CDLL", return_value=types.SimpleNamespace(renameat2=rename)):
            recovery._publish_directory(9, "staging", "history")
        rename.assert_called_once_with(9, b"staging", 9, b"history", 1)


class MacCrossModuleGuardTests(unittest.TestCase):
    def test_darwin_source_upgrade_preserves_credentials_and_history_without_service_start(self):
        fixture = upgrade_fixture.DeskSourceUpgradeTests(); self.addCleanup(fixture.doCleanups); fixture.setUp()
        with mock.patch.object(upgrade.platform, "system", return_value="Darwin"), \
                mock.patch.object(managed_services, "start") as start:
            result = upgrade.upgrade(fixture.state, no_prompt=True)
        self.assertEqual(result["status"], "upgraded")
        fixture.preserved(); start.assert_not_called()
        self.assertNotEqual(fixture.source.stat().st_ino, fixture.original_inode)
        fixture.builder.assert_called_once()

    def test_darwin_runtime_repair_keeps_platform_pins_and_private_data(self):
        fixture = repair_fixture.RepairFixture(); fixture.role = "desk"
        self.addCleanup(fixture.doCleanups)
        with mock.patch.object(repair.platform, "system", return_value="Darwin"):
            fixture.setUp()
            original = fixture.make_runtime
            def make_runtime(root, *, good):
                original(root, good=good)
                write_json(root / "runtime.json", {"schema": 1, "version": desk_runtime.VERSION,
                    "platform": "darwin-x64", "sha256": desk_runtime.DARWIN_DIGESTS["x64"]})
            fixture.make_runtime = make_runtime
            fixture.make_runtime(fixture.target, good=False)
            with mock.patch.object(managed_services, "status", return_value={"status": "not_installed"}), \
                    mock.patch.object(managed_services, "start") as start:
                result = repair.repair(fixture.state, "desk", no_prompt=True)
            self.assertEqual(result["status"], "repaired")
            self.assertEqual(json.loads(read_private(fixture.target / "runtime.json"))["platform"], "darwin-x64")
            fixture.assert_preserved(); start.assert_not_called()

    def test_platform_expansion_does_not_allow_root_or_unsupported_hosts(self):
        for system, uid in (("Darwin", 0), ("Linux", 0), ("Windows", 1000)):
            with self.subTest(system=system, uid=uid), \
                    mock.patch.object(acceptance.platform, "system", return_value=system), \
                    mock.patch.object(acceptance.os, "geteuid", return_value=uid), \
                    mock.patch.object(upgrade, "_installation", return_value={}) as installation, \
                    mock.patch.object(upgrade, "check") as upgrade_check:
                with self.assertRaises(ActionRequired):
                    acceptance._paths("/tmp/desk", "/tmp/desk/acceptance")
                with self.assertRaises(recovery.DeskRecoveryError) as recovery_error:
                    recovery._instance("/tmp/desk")
                self.assertEqual(recovery_error.exception.reason, "invalid_state")
                with self.assertRaises(upgrade.DeskSourceUpgradeError) as upgrade_error:
                    upgrade.upgrade("/tmp/desk")
                self.assertEqual(upgrade_error.exception.reason, "state_invalid")
                installation.assert_not_called(); upgrade_check.assert_not_called()
                with mock.patch.object(repair, "_installation", return_value=True), \
                        mock.patch.object(repair, "check") as check, self.assertRaises(repair.RuntimeRepairError) as repair_error:
                    repair.repair("/tmp/desk", "desk")
                self.assertEqual(repair_error.exception.reason, "state_invalid")
                check.assert_not_called()


if __name__ == "__main__":
    unittest.main()

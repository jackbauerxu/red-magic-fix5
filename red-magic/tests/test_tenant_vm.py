"""Target checks do not impersonate a real KVM/guest/production acceptance."""
import os
import json
import platform
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from provisioning import tenant_vm as vm
from provisioning import tenant_boundary as boundary, tenant_resources
from provisioning.common import private_dir, write_json, lock


class VmTargetTests(unittest.TestCase):
    def test_missing_kvm_reports_target_required_without_starting_anything(self):
        with mock.patch.object(vm.platform, "system", return_value="Linux"), \
             mock.patch.object(vm.platform, "machine", return_value="x86_64"), \
             mock.patch.object(vm, "_kvm", side_effect=FileNotFoundError()), \
             mock.patch.object(subprocess, "Popen") as process:
            result = vm.inspect_target()
        process.assert_not_called()
        self.assertEqual(result["status"], "target_required")
        self.assertTrue(result["sdk_guest_adapter_implemented"])
        self.assertFalse(result["guest_booted"])
        self.assertFalse(result["vm_isolation_verified"])
        self.assertFalse(result["host_fallback_used"])

    def test_mac_cannot_claim_linux_vm_boundary(self):
        with mock.patch.object(vm.platform, "system", return_value="Darwin"), mock.patch.object(vm, "_kvm") as probe:
            result = vm.inspect_target()
        probe.assert_not_called()
        self.assertEqual(result["reason"], "native_linux_kvm_required")

    def test_kvm_and_hashes_are_insufficient_to_claim_sdk_or_production_acceptance(self):
        config = {name + suffix: ("/opt/redmagic/" + name if suffix == "_path" else "a" * 64)
                  for name in vm.ARTIFACTS for suffix in ("_path", "_sha256")}
        with mock.patch.object(vm.platform, "system", return_value="Linux"), \
             mock.patch.object(vm.platform, "machine", return_value="x86_64"), \
             mock.patch.object(vm, "_kvm", return_value={"device_accessible": True, "api_version": 12}), \
             mock.patch.object(vm, "_artifact", return_value={"executed": False}), \
             mock.patch.object(subprocess, "Popen") as process:
            result = vm.inspect_target(config)
        process.assert_not_called()
        self.assertEqual(result["status"], "target_required")
        self.assertEqual(result["reason"], "vm_runtime_resource_config_required")
        self.assertFalse(result["vm_created"])
        self.assertFalse(result["customer_code_executed"])
        self.assertFalse(result["production_acceptance_passed"])

    def test_malformed_or_unknown_artifact_fields_are_rejected(self):
        with mock.patch.object(vm.platform, "system", return_value="Linux"), \
             mock.patch.object(vm.platform, "machine", return_value="x86_64"), \
             mock.patch.object(vm, "_kvm", return_value={"api_version": 12}):
            for value in ([], {}, {"run": "anything"}):
                with self.subTest(value=value):
                    self.assertEqual(vm.inspect_target(value)["status"], "blocked")

    def test_user_owned_unreviewed_artifact_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "vmm"; file.write_bytes(b"\x7fELFfake"); file.chmod(0o700)
            with self.assertRaises((ValueError, OSError)):
                vm._artifact("vmm", str(file), "a" * 64)

    def test_paths_and_digests_are_validated_before_open(self):
        for file, digest in (("/root/../etc/shadow", "a" * 64), ("relative", "a" * 64),
                             ("/opt/vmm", "bad"), ("/opt/vmm\n", "a" * 64)):
            with self.subTest(file=file), mock.patch.object(vm.os, "open") as opened, self.assertRaises(ValueError):
                vm._artifact("vmm", file, digest)
            opened.assert_not_called()

    def test_runtime_config_binds_disk_and_cgroup_to_one_identity_and_rejects_extra_host_powers(self):
        identity = {"instance_dir": "/home/customer/instance", "uid": 1000, "customer_id": "tenant", "binding_id": "binding"}
        digest = tenant_resources.identity_digest(identity)
        config = {name + suffix: ("/opt/redmagic/" + name if suffix == "_path" else "a" * 64)
                  for name in vm.ARTIFACTS for suffix in ("_path", "_sha256")}
        config.update(data_disk_path="/var/lib/red-magic/vm-disks/" + digest[:32] + ".ext4", disk_mib=2048,
                      cgroup_path="/sys/fs/cgroup/red-magic/" + tenant_resources.cgroup_name(identity) + "-vm",
                      cpu_millis=1000, memory_mib=2048, pids=128, vcpu_count=1, cli_sha256="b" * 64)
        self.assertEqual(vm.validate_config(config, identity), config)
        for change in ({"network-interface": "eth0"}, {"host_mount": "/"}, {"shell": "sh"},
                       {"data_disk_path": "/etc/shadow"}, {"cgroup_path": "/sys/fs/cgroup/other/tenant"},
                       {"memory_mib": True}, {"vcpu_count": 129}):
            with self.subTest(change=change), self.assertRaises(vm.VmError):
                vm.validate_config({**config, **change}, identity)

    def test_sdk_never_runs_host_fallback_when_vm_policy_is_missing(self):
        rfd, wfd = os.pipe()
        try:
            with mock.patch.object(vm, "_read", return_value=(Path("/fixed/instance"), None)), \
                 mock.patch.object(vm.subprocess, "Popen") as execute:
                self.assertEqual(vm.executor_main("/fixed/instance", ["--sdk"], error_fd=wfd), 78)
            execute.assert_not_called()
            os.close(wfd); wfd = None
            self.assertIn(b"host fallback disabled", os.read(rfd, 4096))
        finally:
            os.close(rfd)
            if wfd is not None: os.close(wfd)

    def test_toolkit_inside_a_mirrored_tree_is_rejected_before_helpers_or_disk(self):
        for relative in ("home", "claude-config", "data/native/session"):
            with self.subTest(relative=relative), tempfile.TemporaryDirectory() as folder:
                state = private_dir(Path(folder) / "instance")
                write_json(state / "instance.json", {"schema": 1, "format": "red-magic-desk-instance-v1", "customer_id": "t", "binding_id": "b"})
                identity = {"instance_dir": str(state), "uid": os.geteuid(), "customer_id": "t", "binding_id": "b"}
                with mock.patch.object(vm, "__file__", str(state / relative / "kit/provisioning/tenant_vm.py")), \
                     mock.patch.object(vm, "_helpers") as helpers, mock.patch.object(vm, "_disk") as disk:
                    with self.assertRaisesRegex(vm.VmError, "vm_control_tree_overlap"):
                        vm.verify_policy({"identity": identity})
                    with self.assertRaisesRegex(vm.VmError, "vm_control_tree_overlap"):
                        vm.configure(state, config={})
                helpers.assert_not_called(); disk.assert_not_called()

    def test_namespace_upgrade_cannot_rewrite_a_vm_policy_or_drop_its_limits(self):
        with tempfile.TemporaryDirectory() as folder:
            state = private_dir(Path(folder) / "instance")
            write_json(state / "instance.json", {"schema": 1, "format": "red-magic-desk-instance-v1", "customer_id": "t", "binding_id": "b"})
            boundary_dir = private_dir(state / "tenant-boundary")
            write_json(boundary_dir / "policy.json", {"fixture": "VM policy bytes"})
            (boundary_dir / "executor").write_bytes(boundary._launcher(state)); (boundary_dir / "executor").chmod(0o700)
            raw = (boundary_dir / "policy.json").read_bytes()
            import hashlib
            with lock(state), mock.patch.object(boundary, "_policy_bytes", return_value={"mode": vm.MODE}), \
                 self.assertRaisesRegex(boundary.BoundaryError, "MicroVM"):
                boundary.preview_verified_policy(state, expected_policy_sha256=hashlib.sha256(raw).hexdigest())
            self.assertEqual((boundary_dir / "policy.json").read_bytes(), raw)

    def test_sdk_restart_with_pending_history_recovers_only_and_does_not_replay_arguments(self):
        with tempfile.TemporaryDirectory() as folder:
            state = private_dir(Path(folder) / "instance")
            private_dir(state / "tenant-boundary")
            with mock.patch.object(vm, "_read", return_value=(state, {"identity": {}})), \
                 mock.patch.object(vm, "verify_policy"), mock.patch.object(vm, "runtime_record", return_value={}), \
                 mock.patch.object(boundary, "_parent_death_guard"), \
                 mock.patch.object(boundary, "_native_work", return_value=state / "data/native/session"), \
                 mock.patch.object(vm, "_recover", return_value={"recovered_history_only": True}) as recovery, \
                 mock.patch.object(vm, "_connect") as connect, mock.patch.object(vm, "_roots") as roots:
                self.assertEqual(vm.executor_main(state, ["--sdk", "unknown-original-request"]), 78)
            recovery.assert_called_once(); connect.assert_not_called(); roots.assert_not_called()

    def test_guest_unstarted_claim_cannot_clear_host_executing_journal(self):
        channel = mock.Mock()
        channel.expect_json.return_value = {"run_id": "a" * 32, "unstarted": True}
        pending = {"run_id": "a" * 32, "session": "s", "phase": "executing"}
        with mock.patch.object(vm, "_journal", return_value=pending), mock.patch.object(vm, "_roots", return_value={}), \
             mock.patch.object(vm, "_connect", return_value=(mock.MagicMock(), channel)), \
             mock.patch.object(vm, "write_json") as write, self.assertRaisesRegex(vm.VmError, "vm_history_recovery_contradiction"):
            vm._recover(Path('/fixed/instance'), {}, {"socket": "/fixed/socket", "nonce": "b" * 32})
        write.assert_not_called()


if __name__ == "__main__": unittest.main()

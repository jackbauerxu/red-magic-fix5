"""Resource-policy downgrade, kernel-limit and volume-identity regressions.

Simulated cgroup files below test control logic only. They are never reported as
kernel quota acceptance; real namespace and resource probes remain separate.
"""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import types
import unittest
from unittest import mock

from provisioning import tenant_boundary as boundary
from provisioning import tenant_resources as resources
from provisioning.common import lock, write_json, write_private


class ResourcePolicyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="red-magic-resource-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.state = self.root / "instance"; self.state.mkdir(mode=0o700)
        self.cli = self.root / "claude"; shutil.copyfile("/usr/bin/true", self.cli); self.cli.chmod(0o700)
        write_json(self.state / "instance.json", {"schema": 1, "format": "red-magic-desk-instance-v1",
            "customer_id": "alice", "binding_id": "alice-one", "claude_path": str(self.cli)})
        self.identity = boundary._instance(self.state)[2]
        self.config = {"cgroup_path": "/sys/fs/cgroup/red-magic/" + resources.cgroup_name(self.identity),
            "disk_volume": "/var/lib/red-magic/tenant-volumes/alice-one", "cpu_millis": 1000,
            "memory_mib": 1024, "pids": 128, "disk_mib": 2048}

    def configure(self):
        return boundary.configure(self.state, resources=self.config)

    def test_missing_target_persists_intent_and_never_launches(self):
        result = self.configure()
        self.assertTrue(result["resource_policy_configured"])
        self.assertEqual(result["status"], "blocked")
        self.assertFalse(result["host_resource_quotas_enforced"])
        with mock.patch.object(boundary.subprocess, "Popen") as launch:
            with self.assertRaises(boundary.BoundaryError):
                with boundary.execution_environment(self.state, str(self.cli), {}):
                    self.fail("Missing volume downgraded execution")
            launch.assert_not_called()

    def test_reconfigure_cli_preserves_required_resource_binding(self):
        self.configure()
        before = json.loads((self.state / "tenant-boundary/policy.json").read_text())
        boundary.configure(self.state)
        after = json.loads((self.state / "tenant-boundary/policy.json").read_text())
        self.assertEqual(before["resources_sha256"], after["resources_sha256"])
        self.assertIsNotNone(after["resources_sha256"])

    def test_missing_changed_or_cross_tenant_resource_file_cannot_downgrade(self):
        self.configure()
        file = self.state / "tenant-boundary/resources.json"
        raw = file.read_bytes()
        for attack in ("delete", "changed_limit", "identity"):
            with self.subTest(attack=attack):
                write_private(file, raw)
                if attack == "delete": file.unlink()
                else:
                    value = json.loads(raw)
                    if attack == "changed_limit": value["config"]["memory_mib"] = 8192
                    else: value["identity"]["customer_id"] = "bob"
                    write_json(file, value)
                self.assertEqual(boundary.status(self.state)["reason"], "resource_policy_invalid")

    def test_orphan_policy_blocks_removal_of_reference(self):
        self.configure()
        file = self.state / "tenant-boundary/policy.json"
        value = json.loads(file.read_text()); value["resources_sha256"] = None; write_json(file, value)
        self.assertEqual(boundary.status(self.state)["reason"], "resource_policy_invalid")

    def test_resource_config_rejects_cross_tenant_root_parent_and_unbounded_values(self):
        for key, candidate in (("cgroup_path", "/sys/fs/cgroup"),
                ("cgroup_path", self.config["cgroup_path"] + "/../other"),
                ("cgroup_path", "/sys/fs/cgroup/red-magic/red-magic-" + "0" * 32),
                ("disk_volume", str(self.state.parent)), ("cpu_millis", True),
                ("memory_mib", 0), ("pids", 1000000), ("disk_mib", "unlimited")):
            value = {**self.config, key: candidate}
            with self.subTest(key=key, candidate=candidate), self.assertRaises(resources.ResourceError):
                resources.validate_config(value, self.identity)
        for extras in ({**self.config, "sudo": True}, {k:v for k,v in self.config.items() if k != "disk_volume"}):
            with self.assertRaises(resources.ResourceError): resources.validate_config(extras, self.identity)

    def test_invalid_config_leaves_existing_policy_bytes_unchanged(self):
        self.configure()
        files = [self.state / "tenant-boundary" / f for f in ("policy.json", "resources.json", "executor")]
        before = [f.read_bytes() for f in files]
        with self.assertRaises(boundary.BoundaryError):
            boundary.configure(self.state, resources={**self.config, "pids": -1})
        self.assertEqual(before, [f.read_bytes() for f in files])

    def test_legacy_helper_policy_can_be_explicitly_reregistered(self):
        boundary.configure(self.state)
        file = self.state / "tenant-boundary/policy.json"
        value = json.loads(file.read_text())
        value["helpers"].pop("tenant_resources.py"); value.pop("resources_sha256")
        write_json(file, value)
        self.assertEqual(boundary.status(self.state)["reason"], "helper_changed")
        boundary.configure(self.state, resources=self.config)
        self.assertTrue(boundary.status(self.state)["resource_policy_configured"])

    def test_resource_failure_blocks_probe_before_starting_namespace(self):
        self.configure()
        with mock.patch.object(boundary, "status", return_value={"status": "configured"}), \
             mock.patch.object(boundary, "_tools", return_value=(Path("/usr/bin/bwrap"), Path("/usr/bin/python3"))), \
             mock.patch.object(resources, "prepare", side_effect=resources.ResourceError("cgroup_busy")), \
             mock.patch.object(boundary.subprocess, "run") as process:
            result = boundary.probe(self.state)
        self.assertEqual(result["reason"], "cgroup_busy")
        self.assertFalse(result["runtime_verified"])
        process.assert_not_called()

    def test_exit_zero_without_private_membership_evidence_is_not_verified(self):
        self.configure()
        evidence = {"ns": {key: "different-namespace" for key in ("user", "pid", "net", "mnt")},
                    "nnp": "1", "caps": "0000000000000000", "control_visible": False}
        fixture = self.root / "membership-fixture"; fixture.write_text("")
        fd = os.open(fixture, os.O_RDWR)
        with mock.patch.object(boundary, "status", return_value={"status": "configured"}), \
             mock.patch.object(boundary, "_tools", return_value=(Path("/usr/bin/bwrap"), Path("/usr/bin/python3"))), \
             mock.patch.object(resources, "prepare", return_value=(fd, {"cgroup_path": "/test-tenant"})), \
             mock.patch.object(boundary.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, json.dumps(evidence).encode(), b"")):
            result = boundary.probe(self.state)
        self.assertFalse(result["runtime_verified"])
        self.assertEqual(result["reason"], "cgroup_limits_unavailable")

    def test_resource_plan_is_read_only_and_binds_exact_instance(self):
        before = sorted(str(p) for p in self.state.rglob("*"))
        plan = boundary.resource_requirements(self.state)
        self.assertEqual(plan["volume_marker"], resources.volume_marker(self.identity))
        self.assertEqual(plan["resource_config"]["cgroup_path"].split("/")[-1], resources.cgroup_name(self.identity))
        self.assertFalse(plan["host_modified"])
        self.assertTrue(plan["administrator_preparation_required"])
        self.assertEqual(before, sorted(str(p) for p in self.state.rglob("*")))

    def test_verified_policy_migration_requires_actual_instance_flock(self):
        self.configure()
        raw = (self.state / "tenant-boundary/policy.json").read_bytes()
        with self.assertRaises(boundary.BoundaryError) as error:
            boundary.migrate_verified_policy(self.state, expected_policy_sha256=hashlib.sha256(raw).hexdigest())
        self.assertEqual(error.exception.reason, "policy_migration_lock_required")
        self.assertEqual(raw, (self.state / "tenant-boundary/policy.json").read_bytes())

    def test_locked_migration_and_cas_rollback_preserve_resource_bytes(self):
        self.configure()
        folder = self.state / "tenant-boundary"
        original, launcher, resource = [(folder / name).read_bytes() for name in ("policy.json", "executor", "resources.json")]
        changed_helpers = {name: "0" * 64 for name in boundary.HELPERS}
        with lock(self.state), mock.patch.object(boundary, "_helpers", return_value=changed_helpers):
            plan = boundary.preview_verified_policy(self.state, expected_policy_sha256=hashlib.sha256(original).hexdigest())
            self.assertEqual(original, (folder / "policy.json").read_bytes())
            self.assertEqual(launcher, (folder / "executor").read_bytes())
            receipt = boundary.migrate_verified_policy(self.state, expected_policy_sha256=hashlib.sha256(original).hexdigest())
            self.assertEqual(plan["receipt"], receipt)
            self.assertEqual(plan["policy_bytes"], (folder / "policy.json").read_bytes())
            self.assertEqual(plan["launcher_bytes"], (folder / "executor").read_bytes())
            self.assertTrue(receipt["changed"])
            self.assertFalse(receipt["cli_executed"])
            self.assertEqual(resource, (folder / "resources.json").read_bytes())
            row = json.loads((folder / "policy.json").read_bytes())
            self.assertEqual(row["identity"], self.identity)
            self.assertEqual(row["resources_sha256"], json.loads(original)["resources_sha256"])
            again = boundary.migrate_verified_policy(self.state, expected_policy_sha256=receipt["candidate_policy_sha256"])
            self.assertFalse(again["changed"])
            result = boundary.restore_migrated_policy(self.state, expected_current_sha256=receipt["candidate_policy_sha256"],
                previous_policy_bytes=original, previous_launcher_bytes=launcher)
            self.assertTrue(result["restored"])
        self.assertEqual(original, (folder / "policy.json").read_bytes())
        self.assertEqual(launcher, (folder / "executor").read_bytes())
        self.assertEqual(resource, (folder / "resources.json").read_bytes())

    def test_migration_cas_cannot_overwrite_a_newer_policy(self):
        self.configure()
        folder = self.state / "tenant-boundary"
        original, launcher = [(folder / name).read_bytes() for name in ("policy.json", "executor")]
        with lock(self.state):
            with self.assertRaises(boundary.BoundaryError) as error:
                boundary.migrate_verified_policy(self.state, expected_policy_sha256="0" * 64)
            self.assertEqual(error.exception.reason, "policy_migration_conflict")
            with self.assertRaises(boundary.BoundaryError):
                boundary.restore_migrated_policy(self.state, expected_current_sha256="0" * 64,
                    previous_policy_bytes=original, previous_launcher_bytes=launcher)
        self.assertEqual(original, (folder / "policy.json").read_bytes())

    def test_rollback_cannot_drop_resources_or_accept_an_arbitrary_launcher(self):
        self.configure()
        folder = self.state / "tenant-boundary"
        original, launcher = [(folder / name).read_bytes() for name in ("policy.json", "executor")]
        dropped = json.loads(original); dropped["resources_sha256"] = None
        with lock(self.state):
            for policy_raw, launcher_raw in ((json.dumps(dropped).encode(), launcher), (original, launcher + b"print('unexpected')\n")):
                with self.subTest(policy=policy_raw), self.assertRaises(boundary.BoundaryError):
                    boundary.restore_migrated_policy(self.state, expected_current_sha256=hashlib.sha256(original).hexdigest(),
                        previous_policy_bytes=policy_raw, previous_launcher_bytes=launcher_raw)
        self.assertEqual(original, (folder / "policy.json").read_bytes())
        self.assertEqual(launcher, (folder / "executor").read_bytes())


class CgroupControlTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="red-magic-cgroup-fixture-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.identity = {"instance_dir": str(self.root / "instance"), "uid": os.geteuid(),
                         "customer_id": "alice", "binding_id": "one"}
        self.config = {"cgroup_path": "/sys/fs/cgroup/red-magic/" + resources.cgroup_name(self.identity),
                       "disk_volume": "/var/lib/red-magic/volumes/one", "cpu_millis": 1500,
                       "memory_mib": 512, "pids": 64, "disk_mib": 1024}
        self.policy = resources.policy(self.identity, self.config)
        self.values = {"cpu.max": "max 100000", "memory.max": "max", "pids.max": "max",
                       "memory.swap.max": "max", "memory.oom.group": "0",
                       "cgroup.events": "populated 0\nfrozen 0", "cgroup.procs": ""}
        (self.root / "cgroup.procs").write_text(""); (self.root / "cgroup.procs").chmod(0o600)

    @contextmanager
    def kernel_fixture(self):
        def handle(_): return os.open(self.root, os.O_DIRECTORY | os.O_RDONLY)
        with mock.patch.object(resources, "check_disk", return_value={"kernel_filesystem_capacity_verified": True}), \
             mock.patch.object(resources, "_cgroup_handle", side_effect=handle), \
             mock.patch.object(resources, "_read_at", side_effect=lambda fd,key: self.values[key]), \
             mock.patch.object(resources, "_write_at", side_effect=lambda fd,key,v: self.values.__setitem__(key,v)) as write:
            yield write

    def test_all_kernel_limits_applied_before_opening_membership(self):
        with self.kernel_fixture():
            fd, result = resources.prepare(self.policy)
            try:
                self.assertEqual(self.values["cpu.max"], "150000 100000")
                self.assertEqual(self.values["memory.max"], str(512 * 1024 * 1024))
                self.assertEqual(self.values["memory.swap.max"], "0")
                self.assertEqual(self.values["pids.max"], "64")
                self.assertEqual(self.values["memory.oom.group"], "1")
                self.assertTrue(result["kernel_limits_match"])
                self.assertFalse(result["process_membership_verified"])
            finally: os.close(fd)

    def test_live_tenant_limit_change_is_rejected_before_writes(self):
        self.values["cgroup.events"] = "populated 1\nfrozen 0"
        self.values["cgroup.procs"] = "123"
        with self.kernel_fixture() as write, self.assertRaises(resources.ResourceError) as exc:
            resources.prepare(self.policy)
        self.assertEqual(exc.exception.reason, "cgroup_busy"); write.assert_not_called()

    def test_existing_equal_limits_allow_parallel_children_without_limit_mutation(self):
        self.values.update(resources.expected_limits(self.config)); self.values["cgroup.procs"] = "123"
        with self.kernel_fixture() as write:
            fd, result = resources.prepare(self.policy); os.close(fd)
            write.assert_not_called()

    def test_partial_write_and_false_readback_never_return_membership(self):
        for attack in ("write_failure", "readback_drift"):
            with self.subTest(attack=attack):
                self.setUp()
                with self.kernel_fixture() as write:
                    if attack == "write_failure": write.side_effect = PermissionError()
                    else: write.side_effect = lambda *args: None
                    with self.assertRaises(resources.ResourceError) as exc:
                        resources.prepare(self.policy)
                    self.assertEqual(exc.exception.reason, "cgroup_limits_unavailable")

    def test_plain_directory_cannot_impersonate_kernel_cgroup(self):
        with mock.patch.object(resources, "_open_dir", side_effect=lambda _: os.open(self.root, os.O_DIRECTORY)), \
             self.assertRaises(resources.ResourceError) as exc:
            resources._cgroup_handle(self.root)
        self.assertEqual(exc.exception.reason, "cgroup_untrusted")

    def test_join_closes_descriptor_before_untrusted_exec(self):
        (self.root / "cgroup.procs").write_text(str(os.getpid()) + "\n")
        fd = os.open(self.root / "cgroup.procs", os.O_RDWR)
        with mock.patch.object(resources.os, "write", return_value=2), \
             mock.patch("builtins.open", mock.mock_open(read_data=b"0::/test-tenant\n")):
            result = resources.join_and_close(fd, "/test-tenant")
        self.assertEqual(result["pid"], os.getpid())
        self.assertTrue(result["pid_observed_in_cgroup_procs"])
        with self.assertRaises(OSError): os.fstat(fd)

    def test_failed_join_still_closes_descriptor(self):
        fd = os.open(self.root / "cgroup.procs", os.O_RDONLY)
        with self.assertRaises(OSError): resources.join_and_close(fd, "/test-tenant")
        with self.assertRaises(OSError): os.fstat(fd)

    def test_kernel_write_without_observed_membership_cannot_pass(self):
        (self.root / "cgroup.procs").write_text("1\n")
        fd = os.open(self.root / "cgroup.procs", os.O_RDWR)
        with mock.patch.object(resources.os, "write", return_value=2), self.assertRaises(resources.ResourceError):
            resources.join_and_close(fd, "/test-tenant")
        with self.assertRaises(OSError): os.fstat(fd)

    def test_wrong_proc_cgroup_path_cannot_pass_even_when_pid_is_visible(self):
        (self.root / "cgroup.procs").write_text(str(os.getpid()) + "\n")
        fd = os.open(self.root / "cgroup.procs", os.O_RDWR)
        with mock.patch.object(resources.os, "write", return_value=2), \
             mock.patch("builtins.open", mock.mock_open(read_data=b"0::/another-tenant\n")), \
             self.assertRaises(resources.ResourceError):
            resources.join_and_close(fd, "/test-tenant")
        with self.assertRaises(OSError): os.fstat(fd)

    def test_status_never_claims_process_membership_from_config_files(self):
        self.values.update(resources.expected_limits(self.config))
        with self.kernel_fixture(): result = resources.inspect(self.policy)
        self.assertTrue(result["kernel_limits_match"])
        self.assertFalse(result["host_resource_quotas_enforced"])
        self.assertFalse(result["process_membership_verified"])


class VolumeBoundaryTests(unittest.TestCase):
    @contextmanager
    def disk_fixture(self, *, capacity_mib=512, shared_control=False, wrong_tree=False, nested_mount=False):
        """Simulate root mount metadata, retaining real fd/inode/JSON checks."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); state = root / "instance"; volume = root / "volume"
            state.mkdir(mode=0o700); volume.mkdir(mode=0o700)
            wrong = root / "wrong"; wrong.mkdir(mode=0o700)
            identity = {"instance_dir": str(state), "uid": os.geteuid(), "customer_id": "alice", "binding_id": "one"}
            config = {"cgroup_path": "/sys/fs/cgroup/red-magic/" + resources.cgroup_name(identity),
                      "disk_volume": str(volume), "cpu_millis": 1000, "memory_mib": 512,
                      "pids": 64, "disk_mib": 1024}
            for name in resources.WRITABLE_TREES: (volume / name).mkdir(mode=0o700)
            marker = volume / ".red-magic-volume.json"
            marker.write_text(json.dumps(resources.volume_marker(identity))); marker.chmod(0o644)
            real_fstat, real_stat = os.fstat, Path.stat
            marker_inode = marker.stat().st_ino
            dev = volume.stat().st_dev
            rows = [{"mount": str(volume), "root": "/", "fstype": "ext4", "options": ["rw"],
                     "device": f"{os.major(dev)}:{os.minor(dev)}"}]
            if nested_mount: rows.append({"mount": str(state / "home/escape")})
            def open_dir(value, *, root_owned=False):
                selected = Path(value)
                if selected == volume:
                    self.assertTrue(root_owned)
                for name, target in resources.WRITABLE_TREES.items():
                    if selected == state / target: selected = wrong if wrong_tree else volume / name
                return os.open(selected, os.O_DIRECTORY | os.O_RDONLY)
            def fstat(fd):
                value = real_fstat(fd)
                if value.st_ino == marker_inode:
                    return types.SimpleNamespace(st_uid=0, st_mode=value.st_mode, st_nlink=value.st_nlink,
                        st_size=value.st_size, st_dev=value.st_dev, st_ino=value.st_ino)
                return value
            def stat_path(path, *args, **kwargs):
                value = real_stat(path, *args, **kwargs)
                if path == state and not shared_control: return types.SimpleNamespace(st_dev=dev + 1)
                return value
            with mock.patch.object(resources, "_open_dir", side_effect=open_dir), \
                 mock.patch.object(resources, "_mounts", return_value=rows), \
                 mock.patch.object(resources.os, "fstat", side_effect=fstat), \
                 mock.patch.object(resources.os, "fstatvfs", return_value=types.SimpleNamespace(f_blocks=capacity_mib*256, f_frsize=4096)), \
                 mock.patch.object(resources.Path, "stat", stat_path):
                yield resources.policy(identity, config)

    def test_verified_bind_trees_report_bounded_volume_not_a_directory_scan(self):
        with self.disk_fixture() as policy: result = resources.check_disk(policy)
        self.assertEqual(result["hard_capacity_bytes"], 512 * 1024 * 1024)
        self.assertTrue(result["control_filesystem_separate"])
        self.assertTrue(result["writable_trees_bound"])

    def test_oversized_filesystem_is_rejected_even_if_empty(self):
        with self.disk_fixture(capacity_mib=2048) as policy, self.assertRaises(resources.ResourceError) as exc:
            resources.check_disk(policy)
        self.assertEqual(exc.exception.reason, "disk_capacity_exceeded")

    def test_execution_cannot_fill_the_control_filesystem(self):
        with self.disk_fixture(shared_control=True) as policy, self.assertRaises(resources.ResourceError) as exc:
            resources.check_disk(policy)
        self.assertEqual(exc.exception.reason, "disk_identity_invalid")

    def test_different_inode_or_hidden_submount_cannot_escape_volume(self):
        for attack in ({"wrong_tree": True}, {"nested_mount": True}):
            with self.subTest(attack=attack), self.disk_fixture(**attack) as policy, self.assertRaises(resources.ResourceError) as exc:
                resources.check_disk(policy)
            self.assertEqual(exc.exception.reason, "disk_identity_invalid")

    def test_bind_fd_must_still_match_the_checked_volume_and_root_inode(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); another = root / "other"; another.mkdir()
            fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY)
            other = os.open(another, os.O_DIRECTORY | os.O_RDONLY)
            try:
                info = os.fstat(fd)
                checked = {"device": info.st_dev, "tree_identities": {"home": {"device": info.st_dev, "inode": info.st_ino}}}
                resources.verify_directory_fd(checked, "home", fd)
                with self.assertRaises(resources.ResourceError): resources.verify_directory_fd(checked, "home", other)
                with self.assertRaises(resources.ResourceError):
                    resources.verify_directory_fd({**checked, "device": info.st_dev + 1}, "native-session", fd)
            finally:
                os.close(fd); os.close(other)

    def test_marker_binds_absolute_instance_uid_customer_and_binding(self):
        identity = {"instance_dir": "/home/alice/state/instance", "uid": 1001,
                    "customer_id": "alice", "binding_id": "one"}
        marker = resources.volume_marker(identity)
        for key, changed in (("instance_dir", "/home/alice/other"), ("uid", 1002),
                             ("customer_id", "bob"), ("binding_id", "two")):
            self.assertNotEqual(marker, resources.volume_marker({**identity, key: changed}))

    def test_symlink_directory_is_never_followed(self):
        with tempfile.TemporaryDirectory() as temporary:
            link = Path(temporary) / "link"; link.symlink_to("/sys/fs/cgroup", target_is_directory=True)
            # The world-writable temporary ancestor or link itself must fail.
            with self.assertRaises((OSError, resources.ResourceError)):
                resources._open_dir(link)

    def test_fake_user_owned_marker_is_not_authoritative(self):
        identity = {"instance_dir": "/home/alice/instance", "uid": os.geteuid(),
                    "customer_id": "alice", "binding_id": "one"}
        config = {"cgroup_path": "/sys/fs/cgroup/red-magic/" + resources.cgroup_name(identity),
                  "disk_volume": "/var/lib/red-magic/volume/one", "cpu_millis": 1000,
                  "memory_mib": 512, "pids": 64, "disk_mib": 1024}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = root / ".red-magic-volume.json"; marker.write_text(json.dumps(resources.volume_marker(identity)))
            dev = root.stat().st_dev
            rows = [{"mount": config["disk_volume"], "root": "/", "fstype": "ext4", "options": ["rw"],
                     "device": f"{os.major(dev)}:{os.minor(dev)}"}]
            with mock.patch.object(resources, "_open_dir", side_effect=lambda *a,**k: os.open(root, os.O_DIRECTORY)), \
                 mock.patch.object(resources, "_mounts", return_value=rows), \
                 self.assertRaises(resources.ResourceError) as error:
                resources.check_disk(resources.policy(identity, config))
            self.assertEqual(error.exception.reason, "disk_identity_invalid")

    def test_mountinfo_escapes_are_decoded_without_treating_strings_as_shell(self):
        self.assertEqual(resources._decode_mount(r"/a\040b\134x"), "/a b\\x")
        self.assertEqual(resources._decode_mount("/volume/$(touch pwn)"), "/volume/$(touch pwn)")


if __name__ == "__main__":
    unittest.main()

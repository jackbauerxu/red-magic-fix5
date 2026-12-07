"""Real private files/locks and process races; never touches the user's home."""
import fcntl
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

from provisioning import desk_isolation as isolation
from provisioning.common import write_json


REAL_HOME = isolation._home
ORIGIN = "https://audit.example.com"


class DeskIsolationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="red-magic-isolation-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.home = self.base / "account"
        self.home.mkdir(mode=0o700)
        self.registry = self.home.joinpath(*isolation.REGISTRY_PARTS)
        self.patcher = mock.patch.object(isolation, "_home", return_value=self.home)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)

    def ensure(self, customer="alice", origin=ORIGIN):
        return isolation.ensure_binding(customer, audit_url=origin)

    def check(self, customer="alice", origin=ORIGIN):
        return isolation.check_binding(customer, audit_url=origin)

    def record(self):
        return self.registry / isolation.RECORD

    def assert_reason(self, reason, function, *args, **kwargs):
        with self.assertRaises(isolation.IsolationError) as error:
            function(*args, **kwargs)
        self.assertEqual(error.exception.reason, reason)

    def instance(self, name="instance", customer="alice", binding="alice-a", origin=ORIGIN):
        target = self.base / name
        write_json(target / "instance.json", {"format": "red-magic-desk-instance-v1", "schema": 1,
            "customer_id": customer, "binding_id": binding})
        write_json(target / "secrets/audit.json", {"customer_id": customer, "binding_id": binding,
            "audit_url": origin, "ingest_token": "never-save-this-ingest-secret"})
        return target

    def test_read_only_unbound_and_missing_instance_create_nothing(self):
        self.assertEqual(self.check()["status"], "unbound")
        self.assertEqual(isolation.assert_available("alice", audit_url=ORIGIN)["status"], "unbound")
        self.assertEqual(isolation.check_instance(self.base / "missing")["status"], "not_prepared")
        self.assertEqual(list(self.home.iterdir()), [])
        self.assertFalse((self.base / "missing").exists())

    def test_first_binding_private_durable_and_contains_no_credentials(self):
        result = self.ensure()
        self.assertEqual(result["status"], "bound")
        self.assertEqual(result["customer_id"], "alice")
        self.assertTrue(result["policy_guard_only"])
        self.assertFalse(result["os_sandbox_verified"])
        self.assertFalse(result["credentials_recorded"])
        self.assertTrue(result["same_uid_processes_trusted"])
        self.assertEqual(stat.S_IMODE(self.registry.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.record().stat().st_mode), 0o600)
        self.assertEqual(self.record().stat().st_nlink, 1)
        self.assertEqual(set(p.name for p in self.registry.iterdir()), {isolation.RECORD, isolation.LOCK})
        value = json.loads(self.record().read_bytes())
        self.assertEqual(set(value), {"schema", "format", "uid", "customer_id", "audit_origin_sha256"})
        self.assertNotIn(ORIGIN.encode(), self.record().read_bytes())

    def test_same_customer_is_idempotent_and_record_is_never_rewritten(self):
        self.ensure()
        before = self.record().stat()
        raw = self.record().read_bytes()
        self.assertEqual(self.ensure()["status"], "bound")
        after = self.record().stat()
        self.assertEqual((before.st_ino, before.st_mtime_ns, before.st_ctime_ns),
                         (after.st_ino, after.st_mtime_ns, after.st_ctime_ns))
        self.assertEqual(self.record().read_bytes(), raw)

    def test_second_customer_cannot_use_another_instance_directory(self):
        first = self.instance()
        second = self.instance("other-instance", customer="bob", binding="bob-a")
        isolation.assert_instance(first)
        raw = self.record().read_bytes()
        self.assertEqual(isolation.check_instance(second)["status"], "different_customer")
        self.assert_reason("different_customer", isolation.assert_instance, second)
        self.assertEqual(self.record().read_bytes(), raw)

    def test_same_customer_can_have_more_than_one_environment(self):
        first = self.instance()
        second = self.instance("other-instance", binding="alice-b")
        isolation.assert_instance(first)
        self.assertEqual(isolation.assert_instance(second)["status"], "bound")
        self.assertNotIn(b"alice-a", self.record().read_bytes())
        self.assertNotIn(b"never-save", self.record().read_bytes())

    def test_same_customer_name_at_another_record_center_is_different(self):
        self.ensure()
        self.assertEqual(self.check(origin="https://other.example.com")["status"], "different_customer")
        self.assert_reason("different_customer", self.ensure, origin="https://other.example.com")

    def test_origin_normalization_uses_default_port_case_and_trailing_slash(self):
        self.ensure(origin="https://AUDIT.EXAMPLE.com:443/")
        self.assertEqual(self.check()["status"], "bound")
        self.assertEqual(self.check(origin="https://audit.example.com:444")["status"], "different_customer")

    def test_numeric_loopback_origins_supported_but_not_remote_http(self):
        self.ensure(origin="http://[0:0:0:0:0:0:0:1]:17645/")
        self.assertEqual(self.check(origin="http://[::1]:17645")["status"], "bound")
        self.assert_reason("invalid_customer", self.check, origin="http://localhost:17645")
        self.assert_reason("invalid_customer", self.check, origin="http://example.com")

    def test_invalid_scopes_rejected_before_files_are_created(self):
        values = [("", ORIGIN), ("../other", ORIGIN), ("a" * 129, ORIGIN),
                  ("alice", "https://user:secret@example.com"), ("alice", "https://example.com/path"),
                  ("alice", "https://example.com?secret=x"), ("alice", "https://example.com#x"),
                  ("alice", "https://example.com:0"), ("alice", "https://example.com:70000"),
                  ("alice", "https://example.com\n"), ("alice", None), (True, ORIGIN)]
        for customer, origin in values:
            with self.subTest(customer=customer, origin=origin):
                self.assert_reason("invalid_customer", self.ensure, customer, origin)
        self.assertEqual(list(self.home.iterdir()), [])

    def test_home_and_xdg_environment_do_not_select_registry(self):
        foreign = self.base / "foreign"
        with mock.patch.object(isolation, "_home", side_effect=REAL_HOME), \
                mock.patch.object(isolation.pwd, "getpwuid", return_value=types.SimpleNamespace(pw_dir=str(self.home))), \
                mock.patch.dict(os.environ, {"HOME": str(foreign), "XDG_CONFIG_HOME": str(foreign)}):
            self.ensure()
        self.assertTrue(self.record().exists())
        self.assertFalse(foreign.exists())

    def test_no_fixed_account_home_fails_without_using_shell_home(self):
        with mock.patch.object(isolation, "_home", side_effect=REAL_HOME), \
                mock.patch.object(isolation.pwd, "getpwuid", side_effect=KeyError()), \
                mock.patch.dict(os.environ, {"HOME": str(self.home)}):
            self.assert_reason("identity_unavailable", self.ensure)
        self.assertEqual(list(self.home.iterdir()), [])

    def test_root_and_mixed_uid_are_refused_before_files(self):
        for real, effective in ((0, 0), (1000, 0), (1001, 1000)):
            with self.subTest(real=real, effective=effective), \
                    mock.patch.object(isolation.os, "getuid", return_value=real), \
                    mock.patch.object(isolation.os, "geteuid", return_value=effective):
                self.assert_reason("ordinary_user_required", self.ensure)
        self.assertEqual(list(self.home.iterdir()), [])

    def test_public_parent_is_allowed_but_writable_parent_is_not(self):
        (self.home / ".config").mkdir(mode=0o755)
        self.assertEqual(self.ensure()["status"], "bound")
        (self.home / ".config").chmod(0o775)
        self.assert_reason("unsafe_registry", self.check)

    def test_nonprivate_registry_is_refused_not_chmodded(self):
        self.registry.mkdir(parents=True, mode=0o755)
        self.assert_reason("unsafe_registry", self.ensure)
        self.assertEqual(stat.S_IMODE(self.registry.stat().st_mode), 0o755)

    def test_symbolic_registry_parent_is_never_followed(self):
        foreign = self.base / "foreign"
        foreign.mkdir(mode=0o700)
        (self.home / ".config").symlink_to(foreign, target_is_directory=True)
        with self.assertRaises(isolation.IsolationError):
            self.ensure()
        self.assertEqual(list(foreign.iterdir()), [])

    def test_linked_home_is_never_followed(self):
        linked = self.base / "home-link"
        linked.symlink_to(self.home, target_is_directory=True)
        with mock.patch.object(isolation, "_home", return_value=linked):
            self.assert_reason("unsafe_registry", self.ensure)
        self.assertEqual(list(self.home.iterdir()), [])

    def test_group_readable_record_is_refused(self):
        self.ensure()
        self.record().chmod(0o640)
        self.assert_reason("unsafe_registry", self.ensure)
        self.assert_reason("unsafe_registry", self.check)

    def test_hardlinked_record_is_refused(self):
        self.ensure()
        os.link(self.record(), self.base / "linked-record")
        self.assert_reason("unsafe_registry", self.check)

    def test_fifo_record_refused_without_blocking(self):
        self.ensure()
        self.record().unlink()
        os.mkfifo(self.record(), mode=0o600)
        self.assert_reason("unsafe_registry", self.check)

    def test_linked_lock_is_refused_without_touching_its_target(self):
        self.registry.mkdir(parents=True, mode=0o700)
        other = self.base / "other"
        other.write_text("must remain")
        other.chmod(0o600)
        (self.registry / isolation.LOCK).symlink_to(other)
        with self.assertRaises(isolation.IsolationError):
            self.ensure()
        self.assertEqual(other.read_text(), "must remain")

    def test_shared_lock_reports_busy_instead_of_unbound_or_rebinding(self):
        self.ensure()
        with (self.registry / isolation.LOCK).open("rb") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assert_reason("registry_busy", self.check)
            self.assert_reason("registry_busy", self.ensure, "bob")
        self.assertEqual(self.check()["status"], "bound")

    def test_duplicate_json_and_extra_fields_do_not_reset_existing_binding(self):
        self.ensure()
        original = self.record().read_bytes()
        for raw in (b'{"customer_id":"alice","customer_id":"bob"}',
                    json.dumps({**json.loads(original), "other": True}).encode()):
            with self.subTest(raw=raw):
                self.record().write_bytes(raw)
                self.assert_reason("registry_invalid", self.ensure, "bob")
                self.assertEqual(self.record().read_bytes(), raw)

    def test_wrong_schema_uid_and_types_fail_closed(self):
        self.ensure()
        original = json.loads(self.record().read_bytes())
        changes = ({"uid": os.geteuid() + 1}, {"uid": True}, {"schema": True}, {"schema": 2},
                   {"format": "foreign"}, {"audit_origin_sha256": "not-a-hash"}, {"customer_id": "../alice"})
        for change in changes:
            with self.subTest(change=change):
                self.record().write_text(json.dumps({**original, **change}))
                self.assert_reason("registry_invalid", self.check)

    def test_record_without_owned_lock_is_incomplete_not_adopted(self):
        self.ensure()
        (self.registry / isolation.LOCK).unlink()
        self.assert_reason("registry_incomplete", self.check)
        self.assert_reason("registry_incomplete", self.ensure)
        self.assertFalse((self.registry / isolation.LOCK).exists())

    def test_transfer_residue_is_preserved_and_blocks_any_customer(self):
        self.registry.mkdir(parents=True, mode=0o700)
        pending = self.registry / ".binding-left.partial"
        pending.write_bytes(b"incomplete private reservation")
        pending.chmod(0o600)
        self.assert_reason("registry_incomplete", self.ensure)
        self.assertEqual(pending.read_bytes(), b"incomplete private reservation")
        self.assertFalse(self.record().exists())

    def test_partial_write_is_never_adopted_or_deleted_automatically(self):
        self.registry.mkdir(parents=True, mode=0o700)
        with mock.patch.object(isolation.os, "fsync", side_effect=OSError("private error")):
            self.assert_reason("registry_incomplete", self.ensure)
        self.assertFalse(self.record().exists())
        self.assertTrue(any(p.name.endswith(".partial") for p in self.registry.iterdir()))
        self.assert_reason("registry_incomplete", self.ensure, "bob")

    def test_failure_after_link_keeps_unknown_binding_and_blocks_other_customer(self):
        self.registry.mkdir(parents=True, mode=0o700)
        actual = isolation.os.fsync
        def fail_directory(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError("private error")
            return actual(fd)
        with mock.patch.object(isolation.os, "fsync", side_effect=fail_directory):
            self.assert_reason("registry_incomplete", self.ensure)
        self.assertTrue(self.record().exists())
        self.assert_reason("registry_incomplete", self.check)
        self.assert_reason("registry_incomplete", self.ensure, "bob")

    def test_read_only_existing_instance_does_not_reserve_os_user(self):
        instance = self.instance()
        self.assertEqual(isolation.check_instance(instance)["status"], "unbound")
        self.assertEqual(list(self.home.iterdir()), [])
        self.assertEqual(isolation.assert_instance(instance)["status"], "bound")

    def test_published_record_is_not_reported_successful_when_directory_close_fails(self):
        self.registry.mkdir(parents=True, mode=0o700)
        actual = isolation.os.close
        failed = False
        def fail_one_directory(fd):
            nonlocal failed
            is_directory = stat.S_ISDIR(os.fstat(fd).st_mode)
            actual(fd)
            if is_directory and not failed:
                failed = True
                raise OSError("private close error")
        with mock.patch.object(isolation.os, "close", side_effect=fail_one_directory):
            self.assert_reason("registry_unavailable", self.ensure)
        # The durable immutable customer is retained. A retry cannot rebind it.
        self.assertEqual(self.check()["status"], "bound")
        self.assert_reason("different_customer", self.ensure, "bob")

    def test_instance_customer_or_environment_mismatch_rejected_without_binding(self):
        instance = self.instance()
        config = instance / "secrets/audit.json"
        value = json.loads(config.read_bytes())
        for change in ({"customer_id": "bob"}, {"binding_id": "another-env"}):
            write_json(config, {**value, **change})
            self.assert_reason("instance_invalid", isolation.assert_instance, instance)
        self.assertEqual(list(self.home.iterdir()), [])

    def test_check_existing_empty_instance_never_makes_files(self):
        instance = self.base / "empty-instance"
        instance.mkdir(mode=0o700)
        self.assertEqual(isolation.check_instance(instance)["status"], "not_prepared")
        self.assertEqual(list(instance.iterdir()), [])
        self.assertEqual(list(self.home.iterdir()), [])

    def test_read_only_no_scope_discloses_only_own_customer_and_guard_boundary(self):
        self.ensure()
        result = isolation.check_binding()
        self.assertEqual(result["status"], "bound")
        self.assertNotIn("audit_url", result)
        self.assertNotIn("audit_origin_sha256", result)
        self.assertNotIn("requested_customer_id", result)
        self.assertNotIn(str(self.home), json.dumps(result))

    def test_concurrent_different_customer_processes_publish_exactly_one_binding(self):
        # Real independent processes race on the same OS-user registry. Pipes
        # avoid requiring a daemon, Unix socket, network or multiprocessing IPC.
        source = Path(__file__).resolve().parents[1]
        script = """import json, os, sys
from pathlib import Path
from provisioning import desk_isolation as i
i._home = lambda: Path(sys.argv[1])
os.read(int(sys.argv[3]), 1)
try:
 result = i.ensure_binding(sys.argv[2], audit_url='https://audit.example.com')
 print(json.dumps({'customer':sys.argv[2], 'status':result['status']}))
except i.IsolationError as e:
 print(json.dumps({'customer':sys.argv[2], 'status':e.reason}))
"""
        read_fd, write_fd = os.pipe()
        processes = []
        try:
            for customer in ("alice", "bob"):
                processes.append(subprocess.Popen([sys.executable, "-E", "-s", "-c", script,
                    str(self.home), customer, str(read_fd)], cwd=source, pass_fds=(read_fd,),
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL))
            os.write(write_fd, b"xx")
            results = []
            for process in processes:
                output, _ = process.communicate(timeout=10)
                self.assertEqual(process.returncode, 0)
                results.append(json.loads(output))
        finally:
            os.close(read_fd)
            os.close(write_fd)
            for process in processes:
                if process.poll() is None:
                    process.kill()
                process.communicate()
        winners = [result for result in results if result["status"] == "bound"]
        self.assertEqual(len(winners), 1, results)
        loser = "bob" if winners[0]["customer"] == "alice" else "alice"
        self.assertIn(next(r["status"] for r in results if r["customer"] == loser),
                      {"registry_busy", "different_customer"})
        self.assertEqual(json.loads(self.record().read_bytes())["customer_id"], winners[0]["customer"])
        self.assert_reason("different_customer", self.ensure, loser)


if __name__ == "__main__":
    unittest.main()

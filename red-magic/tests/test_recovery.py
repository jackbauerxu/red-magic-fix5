"""Complete-server recovery invariants using private files and fake services."""
from __future__ import annotations

import contextlib
import copy
import gzip
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

import gateway
import multiuser
from provisioning import easy_state, recovery
from provisioning import update_sources
from provisioning.common import Journal, read_private, write_json, write_private
from test_easy_admin import user_record, native_record, KEY


PASSWORD = "Offline-test-password-123456"
SECRET = "PRIVATE_UPSTREAM_AND_RAW_OUTPUT"
REAL_CRYPT = recovery._crypt


class FakeGateway(gateway.Gateway):
    def __init__(self, root):
        super().__init__(root)
        self.running = ["magpie", "edge", "cloudflared"]
        self.events = []
        self.fail_render = False
        self.stop_fails = False
        self.container_id = "c" * 64
        self.network_id = "d" * 64
        self.service_names = gateway.service_set(self.c)
        self.inspect_change = None
        self.ps_override = None

    def running_services(self): return list(self.running)

    def compose(self, *args, **kwargs):
        if kwargs.get("capture") is not True: raise AssertionError("uncaptured process output")
        self.events.append(tuple(args))
        if args[0] == "stop" and not self.stop_fails: self.running = []
        elif args[0] == "start": self.running = list(args[1:])
        elif args[0] == "up" and "--no-start" not in args:
            self.running = sorted(set(self.running) | {args[-1]})
        if args[0] == "ps":
            if "--quiet" in args:
                return subprocess.CompletedProcess(args, 0, self.container_id.encode(), b"")
            if self.ps_override is not None: return self.ps_override
            if "--format" in args:
                values = [{"Service": name, "State": "running" if name in self.running else "exited"}
                          for name in sorted(set(self.service_names) | set(self.running))]
                return subprocess.CompletedProcess(args, 0, json.dumps(values).encode(), b"")
            return subprocess.CompletedProcess(args, 0, "\n".join(self.running).encode(), b"")
        return subprocess.CompletedProcess(args, 0, SECRET.encode(), SECRET.encode())

    def render(self):
        self.events.append(("render",))
        if self.fail_render:
            self.fail_render = False
            raise RuntimeError(SECRET)
        locks = json.loads((self.root / "images.lock.json").read_text())
        write_json(self.root / "compose.json", gateway.make_compose(self.root, self.c, locks))

    def repair_permissions(self):
        self.events.append(("repair_permissions",))

    def host_run(self, args, **kwargs):
        self.events.append(tuple(args))
        if args[:2] == ["docker", "version"]:
            return subprocess.CompletedProcess(args, 0, b"28.0.1\n", b"")
        if args[:2] != ["docker", "inspect"]:
            raise AssertionError("Unexpected host command in isolated review")
        kind = args[3]
        project = gateway.project_name(self.root)
        name = project + "_backend"
        ports = {"3430/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(self.c["admin_port"])}]}
        if kind == "container":
            value = {"Id": self.container_id, "State": {"Running": "magpie" in self.running,
                "Health": {"Status": "healthy"}},
                "Config": {"Labels": {"com.docker.compose.project": project, "com.docker.compose.service": "magpie"}},
                "HostConfig": {"NetworkMode": name, "PortBindings": ports, "Privileged": False, "PublishAllPorts": False},
                "NetworkSettings": {"Ports": {**ports, "3425/tcp": None}, "Networks": {name: {"NetworkID": self.network_id}}}}
        elif kind == "network":
            value = {"Id": self.network_id, "Name": name, "Driver": "bridge", "Scope": "local",
                "EnableIPv6": False, "Options": {}, "Containers": {},
                "Labels": {"com.docker.compose.project": project, "com.docker.compose.network": "backend"}}
        else: raise AssertionError("Unexpected inspect type")
        if self.inspect_change: self.inspect_change(kind, value)
        return subprocess.CompletedProcess(args, 0, json.dumps(value).encode(), b"")


def fake_crypt(g, source, destination, password, *, decrypt=False):
    if password != PASSWORD: raise recovery.RecoveryError("crypt_failed")
    shutil.copyfile(source, destination)
    destination.chmod(0o600)


class Fixture(unittest.TestCase):
    def setUp(self):
        mask = os.umask(0o077)
        self.addCleanup(os.umask, mask)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "gateway"
        self.root.mkdir(mode=0o700)
        self.installer = Path(str(self.root) + ".installer")
        self.config = {"schema": 1, "mode": "tunnel", "domain": "api.example.com", "email": "",
                       "admin_port": 3430, "local_port": 18080, "metrics_port": 12000,
                       "images": dict(gateway.DEFAULT_IMAGES)}
        write_private(self.root / ".gateway-kit", multiuser.MULTI_MARKER)
        write_json(self.root / "config.json", self.config)
        write_json(self.root / "images.lock.json", {name: image.rsplit(":", 1)[0]+"@sha256:"+"a"*64
                   for name,image in self.config["images"].items() if name in gateway.service_set(self.config)})
        write_json(self.root / "users/_policy.json", {"schema": 1, "enabled": True})
        self.native = self.root / "state/magpie/magpie/caller-keys.json"
        write_json(self.native, [])
        self.store_user(user_record())
        write_private(self.root / "state/magpie/usage.db", "ORIGINAL-LEDGER")
        write_private(self.root / "secrets/magpie_web_key", SECRET)
        write_private(self.root / "secrets/cloudflare_token", SECRET)
        (self.root / "devices").mkdir(mode=0o700)
        self.journal = Journal(self.installer, "server", str(self.root),
            {"schema": 1, "user": "alice", "root": str(self.root), "mode": "tunnel", "domain": "api.example.com",
             "model": "anthropic/claude-test", "network": True, "proxy_group": "PROXY", "route_release_sha": None,
             "installation_id": "a" * 32})
        self.journal.complete({})
        write_json(self.installer / "cloudflare.json", {"receipt": "owned-resource-id"})
        write_json(self.installer / "add-users/alice.json", {"operation": "original"})
        write_json(self.installer / "admin-audit/change.json", {"action": "limits"})
        write_json(self.installer / "exports/alice.connection.json", {"key": KEY})
        self.gateway = FakeGateway(self.root)
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(easy_state, "_is_root", return_value=True).start()
        mock.patch.object(easy_state.platform, "system", return_value="Linux").start()
        mock.patch.object(recovery.core, "Gateway", return_value=self.gateway).start()
        mock.patch.object(recovery.update_runtime, "_edge_connections", return_value=0).start()
        self.crypto = mock.patch.object(recovery, "_crypt", side_effect=fake_crypt).start()
        self.record = easy_state.read_installation(self.installer)
        self.stdout, self.stderr = io.StringIO(), io.StringIO()
        capture, errors = contextlib.redirect_stdout(self.stdout), contextlib.redirect_stderr(self.stderr)
        capture.__enter__(); errors.__enter__()
        self.addCleanup(capture.__exit__, None, None, None)
        self.addCleanup(errors.__exit__, None, None, None)

    def store_user(self, user):
        write_json(self.root / "users" / (user["name"] + ".json"), user)
        values = json.loads(self.native.read_text())
        values = [item for item in values if item["name"] != user["native_name"]]
        if user["status"] != "revoked": values.append(native_record(user))
        write_json(self.native, values)

    def backup(self): return recovery.create_backup(self.record, PASSWORD)

    def preview(self, backup): return recovery.preview_restore(self.record, backup["backup_id"], PASSWORD)

    def user(self): return json.loads((self.root / "users/alice.json").read_text())

    def error(self, reason, fn, *args, **kwargs):
        with self.assertRaises(recovery.RecoveryError) as error: fn(*args, **kwargs)
        self.assertEqual(error.exception.reason, reason)
        self.assertNotIn(SECRET, str(error.exception))
        return error.exception

    def repository(self): return Path(str(self.root) + ".recovery")

    def transaction(self): return recovery._transaction(self.repository())

    def prepare_review(self, outcome):
        with mock.patch.object(recovery.core, "run", side_effect=self.gateway.host_run):
            return recovery.prepare_review(self.record, expected_transaction_id=outcome["transaction_id"])


class RecoveryTests(Fixture):
    def test_program_switch_after_initial_context_check_blocks_backup_before_repository_write(self):
        guarded = {**self.record, "_expected_toolkit_directory": self.record.get("toolkit_directory")}
        original = recovery.lock
        switched = False
        @contextlib.contextmanager
        def switch_then_lock(directory):
            nonlocal switched
            if Path(directory) == self.installer and not switched:
                switched = True
                with original(directory):
                    target = self.base / "new-toolkit"
                    target.mkdir(mode=0o700)
                    self.journal.data["toolkit_directory"] = str(target)
                    self.journal.save()
            with original(directory): yield
        with mock.patch.object(recovery, "lock", side_effect=switch_then_lock):
            self.error("restart_required", recovery.create_backup, guarded, PASSWORD)
        self.assertFalse(self.gateway.events)
        self.assertFalse(self.repository().exists())

    def test_old_program_cannot_start_review_or_activation_after_restore(self):
        outcome = recovery.apply_restore(self.record, self.preview(self.backup()), PASSWORD)
        guarded = {**self.record, "_expected_toolkit_directory": self.record.get("toolkit_directory")}
        target = self.base / "new-toolkit"
        target.mkdir(mode=0o700)
        self.journal.data["toolkit_directory"] = str(target)
        self.journal.save()
        self.gateway.events.clear()
        self.error("restart_required", recovery.prepare_review, guarded,
                   expected_transaction_id=outcome["transaction_id"])
        self.error("restart_required", recovery.activate_restored, guarded,
                   expected_transaction_id=outcome["transaction_id"], acknowledge_old_credentials=True)
        self.assertFalse(self.gateway.events)
        self.assertEqual(self.transaction()["phase"], "restored_stopped")

    def test_emergency_resume_does_not_bypass_program_guard(self):
        outcome = recovery.apply_restore(self.record, self.preview(self.backup()), PASSWORD)
        guarded = {**self.record, "_expected_toolkit_directory": self.record.get("toolkit_directory")}
        tx = self.transaction()
        tx["phase"] = "review_preparing"
        recovery._save_transaction(self.repository(), tx)
        target = self.base / "new-toolkit"
        target.mkdir(mode=0o700)
        self.journal.data["toolkit_directory"] = str(target)
        self.journal.save()
        (self.root / "config.json").rename(self.root / "temporarily-unavailable.json")
        self.gateway.events.clear()
        self.error("restart_required", recovery._emergency_context, guarded)
        with mock.patch.object(recovery, "_context", side_effect=recovery.RecoveryError("installation_changed")):
            self.error("restart_required", recovery.resume, guarded,
                       expected_transaction_id=outcome["transaction_id"])
        self.assertFalse(self.gateway.events)
        self.assertEqual(self.transaction()["phase"], "review_preparing")

    def test_prepare_is_read_only_and_scope_includes_installer_records(self):
        before = sorted(str(p.relative_to(self.base)) for p in self.base.rglob("*"))
        result = recovery.prepare_backup(self.record)
        self.assertEqual(result["status"], "ready")
        self.assertTrue(result["service_pause_required"])
        self.assertGreater(result["files"], 10)
        self.assertEqual(before, sorted(str(p.relative_to(self.base)) for p in self.base.rglob("*")))
        self.assertFalse(self.gateway.events)

    def test_complete_backup_requires_an_installation_identity(self):
        self.journal.data["plan"].pop("installation_id")
        self.journal.save()
        self.error("installation_changed", recovery.prepare_backup, self.record)
        self.assertFalse(self.gateway.events)

    def test_complete_backup_has_two_roots_and_excludes_locks_cache_and_recursion(self):
        write_private(self.root / "backups/recursive.gpg", "OMIT")
        write_private(self.installer / "updates/sources/code.tar.gz", "OMIT")
        write_private(self.installer / "updates/sources/current.json", '{"metadata":true}')
        backup = self.backup()
        file = recovery.get_backup_file(self.record, backup["backup_id"])
        with tarfile.open(file, "r:gz") as archive:
            names = archive.getnames()
            self.assertIn("installer/installer.json", names)
            self.assertIn("installer/cloudflare.json", names)
            self.assertIn("installer/add-users/alice.json", names)
            self.assertIn("installer/admin-audit/change.json", names)
            self.assertIn("installer/exports/alice.connection.json", names)
            self.assertIn("installer/updates/sources/current.json", names)
            self.assertIn("gateway/state/magpie/usage.db", names)
            self.assertFalse(any(n.endswith(".lock") or "recursive" in n or "code.tar.gz" in n for n in names))
        self.assertEqual(file.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.gateway.running, ["magpie", "edge", "cloudflared"])
        self.assertEqual(recovery.list_backups(self.record)[0]["backup_id"], backup["backup_id"])
        self.assertNotIn(KEY, json.dumps(backup))

    def test_invalid_passphrase_never_stops_services(self):
        for password in ("short", "bad\n"+"x"*40, None, "x"*1025):
            with self.subTest(password_type=type(password).__name__):
                self.error("passphrase_invalid", recovery.create_backup, self.record, password)
        self.assertFalse(self.gateway.events)

    def test_active_or_unknown_connections_block_before_stop(self):
        for value, reason in [(1, "active_connections"), (RuntimeError(SECRET), "activity_unknown")]:
            with self.subTest(reason=reason), mock.patch.object(recovery.update_runtime, "_edge_connections") as check:
                if isinstance(value, Exception): check.side_effect = value
                else: check.return_value = value
                self.error(reason, recovery.create_backup, self.record, PASSWORD)
        self.assertFalse(self.gateway.events)

    def test_disk_failure_never_stops_services(self):
        with mock.patch.object(recovery.shutil, "disk_usage", return_value=shutil._ntuple_diskusage(1, 1, 0)):
            self.error("insufficient_disk", recovery.create_backup, self.record, PASSWORD)
        self.assertFalse(self.gateway.events)

    def test_unknown_disk_space_has_explicit_error_before_services_stop(self):
        with mock.patch.object(recovery.shutil, "disk_usage", side_effect=OSError(SECRET)):
            self.error("disk_space_unknown", recovery.create_backup, self.record, PASSWORD)
        self.assertFalse(self.gateway.events)

    def test_preview_checks_decryption_budget_before_gpg_and_cleans_temporary_directory(self):
        backup = self.backup()
        self.gateway.events.clear()
        self.crypto.side_effect = REAL_CRYPT
        with mock.patch.object(recovery.shutil, "disk_usage",
                               return_value=shutil._ntuple_diskusage(1, 1, recovery.DISK_RESERVE)), \
                mock.patch.object(recovery.shutil, "which", return_value="/usr/bin/gpg"), \
                mock.patch.object(recovery.core, "run") as run:
            self.error("insufficient_disk", recovery.preview_restore, self.record, backup["backup_id"], PASSWORD)
        run.assert_not_called()
        self.assertFalse(self.gateway.events)
        self.assertFalse(list(self.repository().glob("restore-*")))
        self.assertEqual(recovery.list_backups(self.record)[0]["backup_id"], backup["backup_id"])

    def test_decryption_rejects_unknown_or_nonpositive_budget_before_subprocess(self):
        source, target = self.base / "encrypted", self.base / "restored"
        write_private(source, "not-read-at-preflight")
        for free, reason in [(0, "insufficient_disk"), (recovery.DISK_RESERVE, "insufficient_disk"),
                             (-1, "disk_space_unknown"), (True, "disk_space_unknown"),
                             ("unknown", "disk_space_unknown")]:
            with self.subTest(free=free), mock.patch.object(recovery.shutil, "disk_usage",
                    return_value=shutil._ntuple_diskusage(1, 1, free)), \
                    mock.patch.object(recovery.shutil, "which", return_value="/usr/bin/gpg"), \
                    mock.patch.object(recovery.core, "run") as run:
                self.error(reason, REAL_CRYPT, self.gateway, source, target, PASSWORD, decrypt=True)
                run.assert_not_called()
                self.assertFalse(target.exists())

    def test_backup_capacity_is_checked_before_inventory_stop_encrypt_or_import_read(self):
        with mock.patch.object(recovery, "MAX_BACKUPS", 2):
            existing = [self.backup(), self.backup()]
            self.assertEqual(len(recovery.list_backups(self.record)), 2)
            self.gateway.events.clear()
            self.crypto.reset_mock()
            with mock.patch.object(recovery, "_inventory") as inventory, \
                    mock.patch.object(recovery, "_hash_file") as hashed:
                self.error("backup_capacity_reached", recovery.prepare_backup, self.record)
                self.error("backup_capacity_reached", recovery.create_backup, self.record, PASSWORD)
                self.error("backup_capacity_reached", recovery.import_backup, self.record, self.base / "not-read")
            inventory.assert_not_called()
            hashed.assert_not_called()
            self.crypto.assert_not_called()
            self.assertFalse(self.gateway.events)
            self.assertEqual({item["backup_id"] for item in recovery.list_backups(self.record)},
                             {item["backup_id"] for item in existing})

    def test_final_registration_rechecks_capacity_under_repository_lock(self):
        with mock.patch.object(recovery, "MAX_BACKUPS", 1):
            self.backup()
            with recovery._locked(self.record) as (_, _, _, repo), \
                    mock.patch.object(recovery, "_hash_file") as hashed:
                backup_id = recovery._new_id()
                self.error("backup_capacity_reached", recovery._register, repo,
                           repo / "backups" / (backup_id + ".tar.gz.gpg"), backup_id, recovery._now())
                hashed.assert_not_called()
            self.assertEqual(len(recovery.list_backups(self.record)), 1)

    def test_import_registration_failure_removes_only_new_copy(self):
        backup = self.backup()
        source = recovery.get_backup_file(self.record, backup["backup_id"])
        before = sorted(item.name for item in source.parent.iterdir())
        original = source.read_bytes()
        with mock.patch.object(recovery, "_register", side_effect=recovery.RecoveryError("backup_capacity_reached")):
            self.error("backup_capacity_reached", recovery.import_backup, self.record, source)
        self.assertEqual(sorted(item.name for item in source.parent.iterdir()), before)
        self.assertEqual(source.read_bytes(), original)
        self.assertEqual(recovery.list_backups(self.record)[0]["backup_id"], backup["backup_id"])

    def test_registration_fsync_failure_after_atomic_commit_preserves_valid_pair(self):
        original = self.backup()
        source = recovery.get_backup_file(self.record, original["backup_id"])
        source_bytes = source.read_bytes()
        for operation in ("create", "import"):
            with self.subTest(operation=operation):
                backup_id = recovery._new_id()
                index = source.parent / (backup_id + ".json")
                ciphertext = source.parent / (backup_id + ".tar.gz.gpg")
                before = {item["backup_id"] for item in recovery.list_backups(self.record)}
                real_fsync, faulted = os.fsync, []
                def fail_after_commit(fd):
                    info = os.fstat(fd)
                    parent = index.parent.stat()
                    if (not faulted and index.exists() and stat.S_ISDIR(info.st_mode)
                            and (info.st_dev, info.st_ino) == (parent.st_dev, parent.st_ino)):
                        faulted.append(True)
                        raise OSError("injected directory fsync failure after metadata replace")
                    return real_fsync(fd)
                with mock.patch.object(recovery, "_new_id", return_value=backup_id), \
                        mock.patch.object(recovery.os, "fsync", side_effect=fail_after_commit):
                    if operation == "create":
                        self.error("backup_registration_uncertain", recovery.create_backup, self.record, PASSWORD)
                    else:
                        self.error("backup_registration_uncertain", recovery.import_backup, self.record, source)
                self.assertEqual(faulted, [True])
                self.assertTrue(index.is_file())
                self.assertTrue(ciphertext.is_file())
                self.assertEqual(recovery.get_backup_file(self.record, backup_id), ciphertext)
                self.assertEqual({item["backup_id"] for item in recovery.list_backups(self.record)}, before | {backup_id})
                self.assertEqual(source.read_bytes(), source_bytes)

    def test_registration_failure_before_metadata_replace_removes_only_new_output(self):
        original = self.backup()
        source = recovery.get_backup_file(self.record, original["backup_id"])
        source_bytes = source.read_bytes()
        for operation in ("create", "import"):
            with self.subTest(operation=operation):
                backup_id = recovery._new_id()
                index = source.parent / (backup_id + ".json")
                ciphertext = source.parent / (backup_id + ".tar.gz.gpg")
                before = sorted(item.name for item in source.parent.iterdir())
                real_replace, faulted = os.replace, []
                def fail_before_commit(src, dst):
                    if Path(dst) == index:
                        faulted.append(True)
                        raise OSError("injected failure before metadata replace")
                    return real_replace(src, dst)
                with mock.patch.object(recovery, "_new_id", return_value=backup_id), \
                        mock.patch.object(recovery.os, "replace", side_effect=fail_before_commit):
                    if operation == "create":
                        self.error("operation_failed", recovery.create_backup, self.record, PASSWORD)
                    else:
                        self.error("operation_failed", recovery.import_backup, self.record, source)
                self.assertEqual(faulted, [True])
                self.assertFalse(index.exists())
                self.assertFalse(ciphertext.exists())
                self.assertEqual(sorted(item.name for item in source.parent.iterdir()), before)
                self.assertEqual(source.read_bytes(), source_bytes)

    def test_registration_error_never_deletes_external_index_or_replaced_ciphertext(self):
        original = self.backup()
        source = recovery.get_backup_file(self.record, original["backup_id"])
        source_bytes = source.read_bytes()
        for operation in ("create", "import"):
            for change in ("index", "ciphertext"):
                with self.subTest(operation=operation, change=change):
                    backup_id = recovery._new_id()
                    index = source.parent / (backup_id + ".json")
                    ciphertext = source.parent / (backup_id + ".tar.gz.gpg")
                    changed = index if change == "index" else ciphertext
                    other_content = b"external-change-must-be-preserved"
                    def fail_with_changed_path(*args):
                        write_private(changed, other_content)
                        raise OSError("observed external path change")
                    with mock.patch.object(recovery, "_new_id", return_value=backup_id), \
                            mock.patch.object(recovery, "_register", side_effect=fail_with_changed_path):
                        if operation == "create":
                            self.error("backup_registration_uncertain", recovery.create_backup, self.record, PASSWORD)
                        else:
                            self.error("backup_registration_uncertain", recovery.import_backup, self.record, source)
                    self.assertEqual(changed.read_bytes(), other_content)
                    self.assertTrue(ciphertext.is_file())
                    self.assertEqual(source.read_bytes(), source_bytes)
                    self.assertEqual(recovery.get_backup_file(self.record, original["backup_id"]), source)

    def test_legacy_over_capacity_index_reports_explicitly_and_keeps_direct_access(self):
        first, second = self.backup(), self.backup()
        with mock.patch.object(recovery, "MAX_BACKUPS", 1):
            self.error("backup_capacity_reached", recovery.list_backups, self.record)
            self.assertTrue(recovery.get_backup_file(self.record, first["backup_id"]).is_file())
            self.assertTrue(recovery.get_backup_file(self.record, second["backup_id"]).is_file())

    def test_incomplete_image_transaction_cannot_become_a_restorable_backup(self):
        write_json(self.installer / "updates/runtime/images/transaction.json", {"phase": "checkpointed"})
        self.error("unfinished_updates", recovery.prepare_backup, self.record)
        self.error("unfinished_updates", recovery.create_backup, self.record, PASSWORD)
        self.assertFalse(self.gateway.events)
        _, _, binding = recovery._context(self.record)
        archive, stage = self.base / "historical.tar.gz", self.base / "historical-stage"
        stage.mkdir(mode=0o700)
        recovery._make_archive(archive, {"gateway": self.root, "installer": self.installer}, binding)
        self.error("archive_invalid", recovery._unpack, archive, stage, binding)

    def test_links_hardlinks_and_special_files_are_not_backed_up(self):
        file = self.installer / "cloudflare.json"
        link = self.installer / "link.json"
        link.symlink_to(file)
        self.error("inventory_unsupported", recovery.prepare_backup, self.record)
        link.unlink()
        os.link(file, link)
        self.error("state_not_private", recovery.prepare_backup, self.record)
        link.unlink()
        os.mkfifo(link)
        self.error("inventory_unsupported", recovery.prepare_backup, self.record)

    def test_snapshot_failure_restarts_only_previously_running_services(self):
        self.gateway.running = ["magpie"]
        with mock.patch.object(recovery, "_make_archive", side_effect=RuntimeError(SECRET)):
            self.error("operation_failed", recovery.create_backup, self.record, PASSWORD)
        self.assertEqual(self.gateway.running, ["magpie"])
        self.assertEqual(recovery.list_backups(self.record), [])

    def test_archive_failure_does_not_claim_backup_and_keeps_service_state(self):
        self.crypto.side_effect = recovery.RecoveryError("crypt_failed")
        self.error("crypt_failed", recovery.create_backup, self.record, PASSWORD)
        self.assertTrue(self.gateway.running)
        self.assertEqual(recovery.list_backups(self.record), [])

    def test_registered_backup_tampering_is_refused(self):
        backup = self.backup()
        file = recovery.get_backup_file(self.record, backup["backup_id"])
        file.write_bytes(file.read_bytes() + b"changed")
        self.error("backup_changed", recovery.get_backup_file, self.record, backup["backup_id"])
        self.error("backup_changed", recovery.preview_restore, self.record, backup["backup_id"], PASSWORD)

    def test_preview_shows_changed_key_limits_and_status_without_tokens(self):
        backup = self.backup()
        self.store_user({**self.user(), "token": "cg_"+"Z"*48, "status": "disabled", "rpm": 3})
        events = list(self.gateway.events)
        result = self.preview(backup)
        changed = result["summary"]["user_changes"][0]
        self.assertTrue(changed["key_changed"])
        self.assertTrue(changed["limits_changed"])
        self.assertEqual(changed["current_status"], "disabled")
        self.assertEqual(changed["backup_status"], "active")
        self.assertEqual(result["summary"]["user_counts"]["current"]["disabled"], 1)
        self.assertEqual(result["summary"]["user_counts"]["backup"]["active"], 1)
        self.assertEqual(self.gateway.events, events)
        self.assertNotIn(KEY, json.dumps(result))
        self.assertNotIn(PASSWORD, json.dumps(result))

    def test_changed_or_expired_confirmation_cannot_restore(self):
        backup = self.backup(); ticket = self.preview(backup)
        changed = copy.deepcopy(ticket); changed["backup_id"] = "b-20000101T000000Z-"+"a"*12
        self.error("confirmation_invalid", recovery.apply_restore, self.record, changed, PASSWORD)
        with mock.patch.object(recovery.time, "time", return_value=ticket["expires_at"]+1):
            self.error("confirmation_expired", recovery.apply_restore, self.record, ticket, PASSWORD)
        self.store_user({**self.user(), "rpm": 4})
        self.error("current_changed", recovery.apply_restore, self.record, ticket, PASSWORD)

    def test_restore_replaces_both_roots_but_keeps_services_stopped(self):
        backup = self.backup()
        self.store_user({**self.user(), "token": "cg_"+"Q"*48, "rpm": 9})
        write_private(self.root / "state/magpie/usage.db", "NEW-LEDGER")
        write_json(self.installer / "add-users/alice.json", {"operation": "new"})
        write_json(self.installer / "admin-audit/new.json", {"new": True})
        ticket = self.preview(backup)
        outcome = recovery.apply_restore(self.record, ticket, PASSWORD)
        self.assertEqual(outcome["status"], "restored_stopped")
        self.assertEqual(self.gateway.running, [])
        self.assertEqual(self.user()["token"], KEY)
        self.assertEqual((self.root / "state/magpie/usage.db").read_text(), "ORIGINAL-LEDGER")
        self.assertEqual(json.loads((self.installer / "add-users/alice.json").read_text()), {"operation": "original"})
        self.assertFalse((self.installer / "admin-audit/new.json").exists())
        self.assertEqual(recovery.status(self.record)["status"], "restored_stopped")

    def test_restore_failure_rolls_back_both_roots_and_stays_stopped(self):
        backup = self.backup()
        write_private(self.root / "state/magpie/usage.db", "CURRENT-LEDGER")
        write_json(self.installer / "add-users/alice.json", {"operation": "current"})
        ticket = self.preview(backup)
        self.gateway.fail_render = True
        self.error("restore_failed", recovery.apply_restore, self.record, ticket, PASSWORD)
        self.assertEqual((self.root / "state/magpie/usage.db").read_text(), "CURRENT-LEDGER")
        self.assertEqual(json.loads((self.installer / "add-users/alice.json").read_text()), {"operation": "current"})
        self.assertEqual(self.gateway.running, [])
        self.assertEqual(recovery.status(self.record)["status"], "rolled_back_stopped")

    def test_restore_pauses_update_policy_preserves_lock_inode_and_current_program(self):
        old_program, new_program = self.base / "old-program", self.base / "new-program"
        old_program.mkdir(mode=0o700); new_program.mkdir(mode=0o700)
        self.journal.data["toolkit_directory"] = str(old_program)
        self.journal.save()
        policy = {"schema": 1, "format": recovery.updates.FORMAT, "role": "server", "identity": str(self.root),
                  "target": self.record["target"], "toolkit_directory": str(old_program), "mode": "auto",
                  "hour": 3, "minute": 30, "network": True, "proxy_group": "PROXY",
                  "components": list(update_sources.DEFAULT_COMPONENTS), "kit_version": "4.4.0",
                  "created_utc": recovery._now(), "updated_utc": recovery._now()}
        write_json(self.installer / "updates/policy.json", policy)
        backup = self.backup()
        lockfile = self.installer / "updates/.installer.lock"
        before = lockfile.stat().st_ino
        self.journal.data["toolkit_directory"] = str(new_program)
        self.journal.save()
        policy["toolkit_directory"] = str(new_program)
        policy["kit_version"] = "4.5.0"
        write_json(self.installer / "updates/policy.json", policy)
        recovery.apply_restore(self.record, self.preview(backup), PASSWORD)
        restored = recovery.updates.load_policy(self.installer / "updates")
        self.assertEqual(restored["mode"], "off")
        self.assertEqual(restored["toolkit_directory"], str(new_program))
        self.assertEqual(restored["kit_version"], "4.5.0")
        self.assertEqual(json.loads((self.installer / "installer.json").read_text())["toolkit_directory"], str(new_program))
        self.assertEqual(lockfile.stat().st_ino, before)

    def test_backup_id_collision_does_not_overwrite_previous_archive(self):
        backup = self.backup()
        existing = recovery.get_backup_file(self.record, backup["backup_id"])
        before = existing.read_bytes()
        with mock.patch.object(recovery, "_new_id", return_value=backup["backup_id"]):
            self.error("backup_changed", recovery.create_backup, self.record, PASSWORD)
        self.assertEqual(existing.read_bytes(), before)

    def test_business_restore_never_rolls_back_signing_trust_or_highest_sequence(self):
        backup = self.backup()
        policy = self.installer / "toolkit-updates/policy.json"
        candidate = self.installer / "toolkit-updates/candidates/latest.json"
        registration = self.installer / "updates/toolkit-registration.json"
        write_json(policy, {"highest_sequence": 99, "highest_version": "9.0.0", "publisher": "current-trust",
                            "installation_id": "stable-rollout-id", "blocked": ["old-release"]})
        write_json(candidate, {"verified": True, "sequence": 100})
        write_json(registration, {"installation_id": "fixed-batch-id", "registration": "current"})
        before = policy.read_bytes(), candidate.read_bytes(), registration.read_bytes()
        new_backup = self.backup()
        with tarfile.open(recovery.get_backup_file(self.record, new_backup["backup_id"]), "r:gz") as archive:
            self.assertFalse(any(name.startswith("installer/toolkit-updates") for name in archive.getnames()))
            self.assertNotIn("installer/updates/toolkit-registration.json", archive.getnames())
        recovery.apply_restore(self.record, self.preview(backup), PASSWORD)
        self.assertEqual((policy.read_bytes(), candidate.read_bytes(), registration.read_bytes()), before)

    def test_import_id_collision_preserves_registered_archive(self):
        backup = self.backup()
        original = recovery.get_backup_file(self.record, backup["backup_id"])
        before = original.read_bytes()
        with mock.patch.object(recovery, "_new_id", return_value=backup["backup_id"]):
            self.error("backup_changed", recovery.import_backup, self.record, original)
        self.assertEqual(original.read_bytes(), before)

    def test_bad_restore_password_does_not_leave_untracked_plaintext_stage(self):
        ticket = self.preview(self.backup())
        self.error("crypt_failed", recovery.apply_restore, self.record, ticket, PASSWORD+"wrong")
        transactions = self.repository() / "transactions"
        self.assertEqual(list(transactions.iterdir()), [])
        self.assertEqual(recovery.status(self.record)["status"], "idle")

    def test_activation_needs_current_transaction_and_explicit_old_key_ack(self):
        outcome = recovery.apply_restore(self.record, self.preview(self.backup()), PASSWORD)
        self.error("acknowledgement_required", recovery.activate_restored, self.record,
                   expected_transaction_id=outcome["transaction_id"])
        self.error("current_changed", recovery.activate_restored, self.record,
                   acknowledge_old_credentials=True, expected_transaction_id="r-"+"0"*24)
        self.assertEqual(self.gateway.running, [])

    def test_review_requires_current_transaction_and_status_preview_has_no_side_effects(self):
        outcome = recovery.apply_restore(self.record, self.preview(self.backup()), PASSWORD)
        before = list(self.gateway.events)
        result = recovery.status(self.record)
        self.assertEqual(result["transaction_id"], outcome["transaction_id"])
        self.error("current_changed", recovery.prepare_review, self.record)
        self.error("current_changed", recovery.prepare_review, self.record, expected_transaction_id="r-"+"0"*24)
        self.assertEqual(self.gateway.events, before)

    def test_review_starts_only_magpie_after_checking_actual_bindings_and_network(self):
        outcome = recovery.apply_restore(self.record, self.preview(self.backup()), PASSWORD)
        self.gateway.events.clear()
        result = self.prepare_review(outcome)
        self.assertEqual(result["status"], "review_ready")
        self.assertTrue(result["ingress_closed"])
        self.assertEqual(self.gateway.running, ["magpie"])
        ups = [event for event in self.gateway.events if event[0] == "up"]
        self.assertEqual(len(ups), 2)
        self.assertTrue(all(event[-1] == "magpie" and "--no-deps" in event for event in ups))
        started = self.gateway.events.index(ups[1])
        inspections = [i for i,event in enumerate(self.gateway.events) if event[:2] == ("docker", "inspect")]
        self.assertTrue(any(i < started for i in inspections))
        self.assertTrue(any(i > started for i in inspections))
        self.error("acknowledgement_required", recovery.activate_restored, self.record,
                   expected_transaction_id=result["transaction_id"])
        self.assertEqual(self.gateway.running, ["magpie"])

    def test_review_rejects_public_port_host_network_and_routed_network_before_start(self):
        outcome = recovery.apply_restore(self.record, self.preview(self.backup()), PASSWORD)
        def mutate(field):
            def change(kind, value):
                if kind == "container" and field == "public_port":
                    value["HostConfig"]["PortBindings"]["3430/tcp"][0]["HostIp"] = "0.0.0.0"
                elif kind == "container" and field == "host_network":
                    value["HostConfig"]["NetworkMode"] = "host"
                elif kind == "network" and field == "routed":
                    value["Options"]["com.docker.network.bridge.gateway_mode_ipv4"] = "routed"
                elif kind == "network" and field == "unprotected":
                    value["Options"]["com.docker.network.bridge.gateway_mode_ipv4"] = "nat-unprotected"
                elif kind == "network" and field == "external":
                    value["Labels"]["com.docker.compose.project"] = "some-other-project"
                elif kind == "network" and field == "other_container":
                    value["Containers"]["e"*64] = {"Name": "unrelated"}
            return change
        for field in ("public_port", "host_network", "routed", "unprotected", "external", "other_container"):
            with self.subTest(field=field):
                self.gateway.events.clear()
                self.gateway.inspect_change = mutate(field)
                self.error("review_failed", self.prepare_review, outcome)
                self.assertEqual(self.gateway.running, [])
                self.assertTrue(recovery.status(self.record)["ingress_closed"])
                self.assertEqual(recovery.status(self.record)["status"], "review_failed")
                self.assertFalse(any(event[0] == "up" and "--no-start" not in event for event in self.gateway.events))

    def test_review_rechecks_runtime_bindings_and_closes_on_poststart_drift(self):
        outcome = recovery.apply_restore(self.record, self.preview(self.backup()), PASSWORD)
        def drift(kind, value):
            if kind == "container" and "magpie" in self.gateway.running:
                value["NetworkSettings"]["Ports"]["3425/tcp"] = [{"HostIp": "0.0.0.0", "HostPort": "3425"}]
        self.gateway.inspect_change = drift
        self.error("review_failed", self.prepare_review, outcome)
        self.assertEqual(self.gateway.running, [])
        self.assertEqual(recovery.status(self.record)["status"], "review_failed")

    def test_review_rejects_changed_compose_before_creating_any_container(self):
        outcome = recovery.apply_restore(self.record, self.preview(self.backup()), PASSWORD)
        original = self.gateway.render
        def changed():
            original()
            compose = json.loads((self.root / "compose.json").read_text())
            compose["services"]["magpie"]["ports"] = ["3430:3430", "3425:3425"]
            write_json(self.root / "compose.json", compose)
        self.gateway.events.clear()
        with mock.patch.object(self.gateway, "render", side_effect=changed):
            self.error("review_failed", self.prepare_review, outcome)
        self.assertFalse(any(event[0] == "up" for event in self.gateway.events))
        self.assertEqual(self.gateway.running, [])

    def test_review_failure_never_claims_closed_when_status_is_unknown(self):
        outcome = recovery.apply_restore(self.record, self.preview(self.backup()), PASSWORD)
        self.gateway.ps_override = subprocess.CompletedProcess([], 1, b"", SECRET.encode())
        self.error("review_failed", self.prepare_review, outcome)
        result = recovery.status(self.record)
        self.assertEqual(result["status"], "review_failed")
        self.assertFalse(result["ingress_closed"])
        self.assertNotIn(SECRET, json.dumps(result))

    def test_review_never_starts_with_old_docker_or_unstoppable_public_ingress(self):
        outcome = recovery.apply_restore(self.record, self.preview(self.backup()), PASSWORD)
        self.gateway.events.clear()
        with mock.patch.object(recovery.core, "run", return_value=subprocess.CompletedProcess([], 0, b"27.5.0\n", b"")):
            self.error("review_failed", recovery.prepare_review, self.record,
                       expected_transaction_id=outcome["transaction_id"])
        self.assertFalse(any(event[0] == "up" for event in self.gateway.events))
        self.gateway.running = ["edge", "cloudflared"]
        self.gateway.stop_fails = True
        self.gateway.events.clear()
        self.error("review_failed", self.prepare_review, outcome)
        self.assertFalse(recovery.status(self.record)["ingress_closed"])
        self.assertEqual(self.gateway.running, ["edge", "cloudflared"])
        self.assertFalse(any(event[0] == "up" for event in self.gateway.events))

    def test_review_closes_if_an_ingress_service_appears_after_start(self):
        outcome = recovery.apply_restore(self.record, self.preview(self.backup()), PASSWORD)
        def unexpected_service(kind, value):
            if kind == "container" and "magpie" in self.gateway.running:
                self.gateway.running.append("cloudflared")
        self.gateway.inspect_change = unexpected_service
        self.error("review_failed", self.prepare_review, outcome)
        self.assertEqual(self.gateway.running, [])

    def test_resume_after_review_or_activation_interruption_keeps_corrected_keys_and_ledger(self):
        outcome = recovery.apply_restore(self.record, self.preview(self.backup()), PASSWORD)
        self.prepare_review(outcome)
        self.store_user({**self.user(), "token": "cg_"+"Z"*48, "status": "disabled"})
        write_private(self.root / "state/magpie/usage.db", "REVIEW-LEDGER")
        for phase, expected in (("review_preparing", "review_failed"), ("activating", "activation_failed")):
            with self.subTest(phase=phase):
                tx = self.transaction()
                tx["phase"] = phase
                recovery._save_transaction(self.repository(), tx)
                result = recovery.resume(self.record, expected_transaction_id=outcome["transaction_id"])
                self.assertEqual(result["status"], expected)
                self.assertEqual(self.user()["token"], "cg_"+"Z"*48)
                self.assertEqual(self.user()["status"], "disabled")
                self.assertEqual((self.root / "state/magpie/usage.db").read_text(), "REVIEW-LEDGER")
                self.assertEqual(self.gateway.running, [])

    def test_activation_validates_policy_and_local_health_before_connectors(self):
        outcome = recovery.apply_restore(self.record, self.preview(self.backup()), PASSWORD)
        self.prepare_review(outcome)
        order = []
        with mock.patch.object(recovery.update_runtime, "_start_candidate", side_effect=lambda g,p: order.append("local")), \
             mock.patch.object(recovery.update_runtime, "_publish_connectors", side_effect=lambda g: order.append("connectors")), \
             mock.patch.object(recovery.core, "security_probe", side_effect=lambda url: order.append("external")), \
             mock.patch.object(recovery.core, "http_request", return_value=(200,b'{"data":[{"id":"anthropic/claude-test"}]}',{})) as request:
            result = recovery.activate_restored(self.record, acknowledge_old_credentials=True,
                                                expected_transaction_id=outcome["transaction_id"])
        self.assertEqual(order, ["local", "connectors", "external"])
        self.assertEqual(result["status"], "activated")
        self.assertIs(result["ingress_closed"], False)
        self.assertEqual(request.call_args.kwargs["token"], KEY)

    def test_failed_activation_closes_all_services_and_is_not_success(self):
        outcome = recovery.apply_restore(self.record, self.preview(self.backup()), PASSWORD)
        def fail(g, policy):
            self.gateway.running = ["magpie", "edge"]
            raise RuntimeError(SECRET)
        with mock.patch.object(recovery.update_runtime, "_start_candidate", side_effect=fail), \
             mock.patch.object(recovery.update_runtime, "_publish_connectors") as publish:
            self.error("activation_failed", recovery.activate_restored, self.record,
                       acknowledge_old_credentials=True, expected_transaction_id=outcome["transaction_id"])
        publish.assert_not_called()
        self.assertEqual(self.gateway.running, [])
        self.assertTrue(recovery.status(self.record)["ingress_closed"])

    def test_import_requires_private_regular_file_and_never_takes_paths_as_commands(self):
        original = recovery.get_backup_file(self.record, self.backup()["backup_id"])
        candidate = self.base / "$(touch SHOULD_NOT_EXIST).gpg"
        shutil.copyfile(original, candidate); candidate.chmod(0o644)
        self.error("state_not_private", recovery.import_backup, self.record, candidate)
        candidate.chmod(0o600)
        imported = recovery.import_backup(self.record, candidate)
        self.assertEqual(self.preview(imported)["binding"]["gateway_root"], str(self.root))
        self.assertFalse((self.base / "SHOULD_NOT_EXIST").exists())

    def test_wrong_installation_archive_cannot_restore(self):
        backup = self.backup()
        source = recovery.get_backup_file(self.record, backup["backup_id"])
        unpacked = self.base / "unpacked"
        unpacked.mkdir(mode=0o700)
        binding = {**self.preview(backup)["binding"], "installation_id": "b"*32}
        self.error("wrong_target", recovery._unpack, source, unpacked, binding)

    def test_output_does_not_disclose_credentials_or_raw_errors(self):
        backup = self.backup(); self.preview(backup)
        self.assertNotIn(KEY, self.stdout.getvalue()+self.stderr.getvalue())
        self.assertNotIn(SECRET, self.stdout.getvalue()+self.stderr.getvalue())
        self.assertNotIn(PASSWORD, self.stdout.getvalue()+self.stderr.getvalue())

    def test_interrupted_directory_swap_can_be_observed_and_rolled_back(self):
        backup = self.backup()
        write_private(self.root / "state/magpie/usage.db", "CURRENT-LEDGER")
        ticket = self.preview(backup)
        real_apply = recovery._apply_item
        def interrupt(folder, binding, item):
            if item["path"] == "gateway/users":
                old = folder / "old/gateway/users"
                old.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                os.replace(self.root / "users", old)
                raise SystemExit("simulated abrupt termination")
            real_apply(folder, binding, item)
        with mock.patch.object(recovery, "_apply_item", side_effect=interrupt), \
             mock.patch.object(recovery, "_rollback", side_effect=SystemExit("skip in-process recovery")), \
             self.assertRaises(SystemExit):
            recovery.apply_restore(self.record, ticket, PASSWORD)
        self.assertFalse((self.root / "users").exists())
        info = recovery.status(self.record)
        self.assertEqual(info["status"], "interrupted")
        self.error("current_changed", recovery.resume, self.record, expected_transaction_id="r-"+"0"*24)
        result = recovery.resume(self.record, expected_transaction_id=info["transaction_id"])
        self.assertEqual(result["status"], "rolled_back_stopped")
        self.assertEqual(self.user()["token"], KEY)
        self.assertEqual((self.root / "state/magpie/usage.db").read_text(), "CURRENT-LEDGER")
        self.assertEqual(self.gateway.running, [])

    def test_resume_preserves_changes_made_after_interruption_for_manual_recovery(self):
        backup = self.backup()
        write_private(self.root / "state/magpie/usage.db", "CURRENT-LEDGER")
        ticket = self.preview(backup)
        real_apply = recovery._apply_item
        def interrupt(folder, binding, item):
            real_apply(folder, binding, item)
            if item["path"] == "gateway/state": raise SystemExit("simulated process termination")
        with mock.patch.object(recovery, "_apply_item", side_effect=interrupt), \
             mock.patch.object(recovery, "_rollback", side_effect=SystemExit("skip in-process recovery")), \
             self.assertRaises(SystemExit):
            recovery.apply_restore(self.record, ticket, PASSWORD)
        write_private(self.root / "state/magpie/usage.db", "POST-INTERRUPTION-CHANGES")
        info = recovery.status(self.record)
        self.error("rollback_failed", recovery.resume, self.record, expected_transaction_id=info["transaction_id"])
        self.assertEqual((self.root / "state/magpie/usage.db").read_text(), "POST-INTERRUPTION-CHANGES")
        self.assertEqual(recovery.status(self.record)["status"], "rollback_failed")
        checkpoint = self.repository() / "transactions" / info["transaction_id"] / "old/gateway/state/magpie/usage.db"
        self.assertEqual(checkpoint.read_text(), "CURRENT-LEDGER")
        self.assertEqual(self.gateway.running, [])

    def test_external_update_state_is_rejected_without_claiming_complete_scope(self):
        value = self.journal.data
        value["summary"] = {"updates": {"state_dir": str(self.base / "elsewhere")}}
        self.journal.save()
        fresh = easy_state.read_installation(self.installer)
        self.error("external_update_state", recovery.prepare_backup, fresh)

    def test_real_gpg_roundtrip_and_wrong_password_use_stdin_only(self):
        if not shutil.which("gpg") or not shutil.which("gpgconf"):
            self.skipTest("GnuPG is required for real encrypted-backup checks")
        plain, encrypted, restored = self.base / "plain", self.base / "encrypted", self.base / "restored"
        write_private(plain, SECRET)
        original_run = gateway.run
        calls = []
        def observed(argv, **kwargs):
            calls.append((argv, kwargs.get("data")))
            return original_run(argv, **kwargs)
        with mock.patch.object(recovery.core, "run", side_effect=observed), \
                mock.patch.object(recovery.shutil, "disk_usage", return_value=shutil._ntuple_diskusage(
                    1, 1, recovery.DISK_RESERVE + recovery.MAX_ENCRYPTED + 1024)):
            REAL_CRYPT(self.gateway, plain, encrypted, PASSWORD)
            self.assertNotIn(SECRET.encode(), encrypted.read_bytes())
            REAL_CRYPT(self.gateway, encrypted, restored, PASSWORD, decrypt=True)
            self.assertEqual(restored.read_bytes(), plain.read_bytes())
            self.error("crypt_failed", REAL_CRYPT, self.gateway, encrypted, restored,
                       PASSWORD+"wrong", decrypt=True)
        self.assertFalse(restored.exists())
        for argv, data in calls:
            self.assertNotIn(PASSWORD, repr(argv))
            if "--passphrase-fd" in argv: self.assertTrue(data.startswith(PASSWORD.encode()))
            if "--decrypt" in argv:
                self.assertEqual(int(argv[argv.index("--max-output") + 1]), recovery.MAX_ENCRYPTED)
        self.assertEqual(encrypted.stat().st_mode & 0o777, 0o600)

    def test_real_gpg_stops_at_disk_budget_and_removes_partial_plaintext(self):
        if not shutil.which("gpg") or not shutil.which("gpgconf"):
            self.skipTest("GnuPG is required for real encrypted-backup checks")
        plain, encrypted, restored = self.base / "large-plain", self.base / "encrypted", self.base / "restored"
        write_private(plain, b"binary-backup-data\0" * 4096)
        REAL_CRYPT(self.gateway, plain, encrypted, PASSWORD)
        original_run = gateway.run
        observations = []
        def observed(argv, **kwargs):
            result = original_run(argv, **kwargs)
            if "--decrypt" in argv:
                observations.append({"maximum": int(argv[argv.index("--max-output") + 1]),
                    "size": restored.stat().st_size if restored.exists() else 0,
                    "returncode": result.returncode})
            return result
        with mock.patch.object(recovery.shutil, "disk_usage",
                               return_value=shutil._ntuple_diskusage(1, 1, recovery.DISK_RESERVE + 1024)), \
                mock.patch.object(recovery.core, "run", side_effect=observed):
            self.error("decrypt_output_limit", REAL_CRYPT, self.gateway, encrypted, restored, PASSWORD, decrypt=True)
        self.assertEqual(len(observations), 1)
        self.assertEqual(observations[0]["maximum"], 1024)
        self.assertLessEqual(observations[0]["size"], 1024)
        self.assertNotEqual(observations[0]["returncode"], 0)
        self.assertFalse(restored.exists())
        self.assertFalse(list(self.base.glob("gpg-*")))
        self.assertTrue(encrypted.is_file())

    def test_real_gpg_wrong_password_is_not_reported_as_disk_limit(self):
        if not shutil.which("gpg") or not shutil.which("gpgconf"):
            self.skipTest("GnuPG is required for real encrypted-backup checks")
        plain, encrypted, restored = self.base / "plain", self.base / "encrypted", self.base / "restored"
        write_private(plain, b"binary-backup-data\0" * 4096)
        REAL_CRYPT(self.gateway, plain, encrypted, PASSWORD)
        with mock.patch.object(recovery.shutil, "disk_usage",
                               return_value=shutil._ntuple_diskusage(1, 1, recovery.DISK_RESERVE + 1024)):
            self.error("crypt_failed", REAL_CRYPT, self.gateway, encrypted, restored, PASSWORD+"wrong", decrypt=True)
        self.assertFalse(restored.exists())

    def test_gpg_localized_error_text_is_not_trusted_as_output_limit(self):
        self.assertFalse(recovery._declared_output_exceeds(
            b"gpg: exceeded --max-output limit\n" + SECRET.encode(), 1024))
        self.assertFalse(recovery._declared_output_exceeds(
            b"[GNUPG:] PLAINTEXT 74 0 text\n[GNUPG:] PLAINTEXT_LENGTH 2048\n", 1024))
        self.assertFalse(recovery._declared_output_exceeds(
            b"[GNUPG:] PLAINTEXT 62 0 binary\n[GNUPG:] PLAINTEXT_LENGTH invalid\n", 1024))


class ArchiveBoundaryTests(Fixture):
    def crafted(self, member, payload=b""):
        original = recovery.get_backup_file(self.record, self.backup()["backup_id"])
        contents = []
        with tarfile.open(original, "r:gz") as archive:
            for item in archive:
                contents.append((item, archive.extractfile(item).read() if item.isfile() else None))
        target = self.base / "bad.tar.gz"
        with tarfile.open(target, "w:gz", format=tarfile.USTAR_FORMAT) as archive:
            for item, data in contents: archive.addfile(item, io.BytesIO(data) if data is not None else None)
            archive.addfile(member, io.BytesIO(payload) if payload else None)
        return target, self.preview(recovery.list_backups(self.record)[0])["binding"]

    def test_traversal_symlink_hardlink_duplicate_and_extra_file_rejected(self):
        for name, kind in [("installer/../escape", tarfile.REGTYPE), ("installer/link", tarfile.SYMTYPE),
                           ("installer/hard", tarfile.LNKTYPE), ("installer/installer.json", tarfile.REGTYPE),
                           ("installer/unknown.json", tarfile.REGTYPE)]:
            with self.subTest(name=name, kind=kind):
                item = tarfile.TarInfo(name); item.type = kind; item.linkname = "../../escape"
                target, binding = self.crafted(item)
                with tempfile.TemporaryDirectory(dir=self.base) as directory:
                    self.error("archive_invalid", recovery._unpack, target, Path(directory), binding)
        self.assertFalse((self.base / "escape").exists())

    def test_large_extension_header_is_rejected_before_allocating_body(self):
        item = tarfile.TarInfo("oversized-pax"); item.type = tarfile.XHDTYPE; item.size = 4 * 1024**3
        target = self.base / "huge-pax.tar.gz"
        with gzip.open(target, "wb") as output: output.write(item.tobuf(format=tarfile.USTAR_FORMAT))
        with tempfile.TemporaryDirectory(dir=self.base) as directory:
            self.error("archive_invalid", recovery._unpack, target, Path(directory), {})


if __name__ == "__main__":
    unittest.main()

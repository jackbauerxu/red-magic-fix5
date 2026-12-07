"""Real private state plus a stateful Manager double; never touch a service."""
from __future__ import annotations

import contextlib
import copy
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

import gateway
import multiuser
from provisioning import easy_admin as admin, easy_state
from provisioning.common import Journal, SetupError, lock, read_private, write_json, write_private
from usage_report import SAFE_CSV_COLUMNS


RAW = "REMOTE_RAW_MUST_NOT_APPEAR"
KEY = "cg_" + "A" * 48
MODEL = "anthropic/claude-test"


def user_record(name="alice", **changes):
    user = {"schema": 1, "name": name, "native_name": "u-" + name + "-deadbeef",
            "key_id": "key_" + name, "token": KEY if name == "alice" else "cg_" + "B" * 48,
            "account": "anthropic/" + name + "@example.com", "provider": "anthropic",
            "resolved_account": "anthropic/stable-" + name, "models": ["anthropic/*"],
            "daily_tokens": 200000, "monthly_cost": "20.00", "max_concurrency": 2,
            "rpm": 30, "status": "active", "created_utc": "2026-11-14T00:00:00+00:00"}
    user.update(changes)
    return user


def native_record(user):
    return {"id": user["key_id"], "name": user["native_name"], "secret": user["token"],
            "accounts": [user["resolved_account"]], "models": list(user["models"]),
            "readOnly": user["status"] == "disabled", "mcp": ["-"], "admin": "",
            "quotas": False, "issues": False, "off": False, "enabled": True,
            "limit": {"period": "day", "tokens": user["daily_tokens"], "cacheReads": True,
                      "since": "2026-11-14T00:00:00Z"},
            "moreLimits": [{"period": "month", "cost": float(user["monthly_cost"]),
                            "cacheReads": True, "since": "2026-11-01T00:00:00Z"}]}


class LocalGateway(gateway.Gateway):
    def __init__(self, root):
        super().__init__(root)
        self.events = []
        self.locked = False
        self.on_lock = None
        self.on_mutate = None
        self.fail_after = False
        self.fail_contain = False
        self.csv = ""

    @contextlib.contextmanager
    def lock(self):
        with super().lock():
            self.locked = True
            try:
                if self.on_lock:
                    self.on_lock()
                yield
            finally:
                self.locked = False

    def compose(self, *args, **kwargs):
        self.events.append(("compose", args, kwargs))
        if kwargs.get("capture") is not True:
            raise AssertionError("child process output was not captured")
        return subprocess.CompletedProcess(args, 0, RAW.encode(), RAW.encode())

    def magpie(self, *args, **kwargs):
        if args[:2] != ("usage", "--csv"):
            raise AssertionError("unexpected native service invocation")
        self.events.append(("usage", args))
        print(RAW + KEY)
        print(RAW + KEY, file=sys.stderr)
        return self.csv

    def checkpoint(self, *args, **kwargs):
        raise AssertionError("a console preview must not create a checkpoint")


class LocalManager(multiuser.Manager):
    """Mutations stay in temp JSON; identity/policy verification stays real."""

    def _save_with_native(self, user):
        if not self.g.locked:
            raise AssertionError("mutation outside controller lock")
        prepared = list(Path(str(self.g.root) + ".installer").glob("admin-audit/*.json"))
        if not any(json.loads(file.read_text())["phase"] == "prepared" for file in prepared):
            raise AssertionError("mutation preceded audit preparation")
        self.save(user)
        native_file = self.g.root / "state/magpie/magpie/caller-keys.json"
        values = json.loads(native_file.read_text())
        values = [value for value in values if value["name"] != user["native_name"]]
        values.append(native_record(user))
        gateway.write_json(native_file, values)

    def _mutate(self, name, action, changes=None):
        user = self.record(name)
        self.g.events.append((action, name))
        print(RAW + user["token"])
        print(RAW + user["token"], file=sys.stderr)
        self.g.compose("fake-command", capture=False)
        if self.g.on_mutate:
            self.g.on_mutate(user)
        if action == "limits":
            user.update(changes)
        elif action == "disable":
            user["status"] = "disabled"
        elif action == "enable":
            user["status"] = "active"
        elif action == "rotate":
            user["token"] = "cg_" + "R" * 48
        self._save_with_native(user)
        if self.g.fail_after:
            raise RuntimeError(RAW + user["token"])

    def limits(self, args):
        self._mutate(args.name, "limits", {field: getattr(args, field) for field in admin.LIMIT_FIELDS
                                            if getattr(args, field) is not None})

    def disable(self, name):
        self._mutate(name, "disable")

    def activate(self, name):
        self._mutate(name, "enable")

    def rotate(self, name):
        self._mutate(name, "rotate")

    def contain_failure(self, user):
        self.g.events.append(("contain", user["name"]))
        if self.g.fail_contain:
            raise RuntimeError(RAW + KEY)
        user["status"] = "disabled"
        self._save_with_native(user)


class AdminFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "gateway"
        self.root.mkdir(mode=0o700)
        (self.root / "users").mkdir(mode=0o700)
        write_private(self.root / ".gateway-kit", multiuser.MULTI_MARKER)
        write_json(self.root / "users" / multiuser.POLICY_NAME, {"schema": 1, "enabled": True})
        self.config = {"schema": 1, "mode": "tunnel", "domain": "api.example.com", "email": "",
                       "admin_port": 3430, "local_port": 18080, "metrics_port": 12000,
                       "images": dict(gateway.DEFAULT_IMAGES)}
        write_json(self.root / "config.json", self.config)
        self.native_file = self.root / "state/magpie/magpie/caller-keys.json"
        write_json(self.native_file, [])
        self.store_user(user_record())
        self.store_user(user_record("bob"))
        self.journal = Journal(Path(str(self.root) + ".installer"), "server", str(self.root),
            {"schema": 1, "user": "alice", "root": str(self.root), "mode": "tunnel",
             "domain": "api.example.com", "model": MODEL, "network": True,
             "proxy_group": "PROXY", "route_release_sha": None})
        self.journal.complete({})
        self.root_mode = mock.patch.object(easy_state, "_is_root", return_value=True).start()
        mock.patch.object(easy_state.platform, "system", return_value="Linux").start()
        self.record = easy_state.read_installation(self.journal.directory)
        self.gateway = LocalGateway(self.root)
        mock.patch.object(admin.core, "Gateway", return_value=self.gateway).start()
        mock.patch.object(admin.multiuser, "Manager", LocalManager).start()
        self.security = mock.patch.object(admin.core, "security_probe", return_value=[]).start()
        self.http = mock.patch.object(admin.core, "http_request", return_value=(200,
            json.dumps({"data": [{"id": MODEL}]}).encode(), {})).start()
        self.addCleanup(mock.patch.stopall)

    def store_user(self, user):
        write_json(self.root / "users" / (user["name"] + ".json"), user)
        values = json.loads(self.native_file.read_text())
        values = [value for value in values if value["name"].split("-")[1] != user["name"]]
        if user["status"] != "revoked":
            values.append(native_record(user))
        write_json(self.native_file, values)

    def user(self, name="alice"):
        return json.loads((self.root / "users" / (name + ".json")).read_text())

    def mutate_user(self, **changes):
        user = self.user()
        user.update(changes)
        self.store_user(user)

    def mutate_native(self, **changes):
        values = json.loads(self.native_file.read_text())
        for native in values:
            if native["id"] == "key_alice":
                native.update(changes)
        write_json(self.native_file, values)

    def error(self, reason, function, *args, **kwargs):
        with self.assertRaises(admin.EasyAdminError) as error:
            function(*args, **kwargs)
        self.assertEqual(error.exception.reason, reason)
        self.assertNotIn(RAW, str(error.exception))
        self.assertNotIn(KEY, str(error.exception))
        self.assertTrue(error.exception.__suppress_context__)
        return error.exception

    def audits(self):
        return [json.loads(file.read_text()) for file in self.journal.directory.glob("admin-audit/*.json")]

    def mutations(self):
        return [event for event in self.gateway.events if event[0] in {"limits", "disable", "enable", "rotate"}]

    def filesystem(self):
        return {str(item): (stat.S_IMODE(item.stat().st_mode), item.read_bytes() if item.is_file() else None)
                for item in self.base.rglob("*")}


class PreviewTests(AdminFixture):
    def test_listing_and_preview_are_nonsecret_and_do_not_write_any_state(self):
        before = self.filesystem()
        rows = admin.list_users(self.record)
        ticket = admin.preview_change(self.record, "alice", "limits", {"monthly_cost": "30"})
        self.assertEqual(self.filesystem(), before)
        self.assertEqual([row["name"] for row in rows], ["alice", "bob"])
        self.assertEqual(ticket["before"]["limits"]["monthly_cost"], "20.00")
        self.assertEqual(ticket["after"]["limits"]["monthly_cost"], "30.00")
        self.assertEqual(ticket["user"]["key_generation"], hashlib.sha256(KEY.encode()).hexdigest())
        self.assertNotIn(KEY, json.dumps([rows, ticket]))
        self.assertNotIn("token", rows[0])
        self.assertFalse(self.gateway.events)
        self.security.assert_not_called()
        self.http.assert_not_called()

    def test_invalid_actions_values_and_noops_never_mutate(self):
        for action in ("remove", "revoke", "__dict__"):
            self.error("action_not_supported", admin.preview_change, self.record, "alice", action)
        for values in ({}, {"rpm": True}, {"rpm": 0}, {"rpm": 60001}, {"max_concurrency": 101},
                       {"daily_tokens": "100"}, {"monthly_cost": "1.001"}, {"account": "other"}):
            with self.subTest(values=values):
                self.error("invalid_limits", admin.preview_change, self.record, "alice", "limits", values)
        self.error("change_not_needed", admin.preview_change, self.record, "alice", "enable")
        self.error("change_not_needed", admin.preview_change, self.record, "alice", "limits", {"rpm": 30})
        self.assertFalse(self.mutations())
        self.assertFalse(self.audits())

    def test_native_secret_or_permissions_must_match_even_for_enable(self):
        self.mutate_user(status="disabled")
        self.mutate_native(secret="cg_" + "X" * 48)
        self.error("native_policy_mismatch", admin.preview_change, self.record, "alice", "enable")
        self.assertFalse(self.mutations())

    def test_bad_private_user_file_is_not_adopted(self):
        (self.root / "users/alice.json").chmod(0o644)
        self.error("user_state_invalid", admin.list_users, self.record)
        self.assertFalse(self.mutations())


class ChangeTests(AdminFixture):
    def test_guarded_user_write_and_export_report_busy_when_installer_lock_is_taken(self):
        guarded = {**self.record, "_expected_toolkit_directory": self.record.get("toolkit_directory")}
        ticket = admin.preview_change(guarded, "alice", "disable")
        with lock(self.journal.directory):
            self.error("operation_busy", admin.apply_change, guarded, ticket)
            self.error("operation_busy", admin.export_connection, guarded, "alice")
        self.assertEqual(self.mutations(), [])
        self.assertEqual(self.audits(), [])

    def test_guarded_user_write_holds_installer_lock_until_mutation_finishes(self):
        guarded = {**self.record, "_expected_toolkit_directory": self.record.get("toolkit_directory")}
        ticket = admin.preview_change(guarded, "alice", "disable")
        observed = []
        def attempt_switch():
            try:
                with lock(self.journal.directory): observed.append("acquired")
            except SetupError: observed.append("busy")
        def check(user):
            worker = threading.Thread(target=attempt_switch)
            worker.start(); worker.join(timeout=3)
            self.assertFalse(worker.is_alive())
            self.assertEqual(observed, ["busy"])
        self.gateway.on_mutate = check
        result = admin.apply_change(guarded, ticket)
        self.assertEqual(result["status"], "complete")
        with lock(self.journal.directory): pass

    def test_program_switch_after_context_check_before_lock_rejects_old_user_ticket(self):
        guarded = {**self.record, "_expected_toolkit_directory": self.record.get("toolkit_directory")}
        ticket = admin.preview_change(guarded, "alice", "disable")
        original = easy_state.installer_guard
        @contextlib.contextmanager
        def switch_then_lock(record):
            target = self.base / "new-toolkit"
            target.mkdir(mode=0o700)
            self.journal.data["toolkit_directory"] = str(target)
            self.journal.save()
            with original(record) as current: yield current
        with mock.patch.object(easy_state, "installer_guard", side_effect=switch_then_lock):
            self.error("restart_required", admin.apply_change, guarded, ticket)
        self.assertEqual(self.user()["status"], "active")
        self.assertEqual(self.mutations(), [])
        self.assertEqual(self.audits(), [])

    def test_supported_lifecycle_has_readback_private_audit_and_no_secret_output(self):
        output, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            for action, values in (("limits", {"rpm": 41, "monthly_cost": "31"}),
                                   ("disable", None), ("enable", None), ("rotate", None)):
                ticket = admin.preview_change(self.record, "alice", action, values)
                result = admin.apply_change(self.record, ticket)
                self.assertEqual(result["status"], "complete")
                self.assertEqual(result["user"]["key_id"], "key_alice")
                self.assertEqual(stat.S_IMODE(Path(result["audit_file"]).stat().st_mode), 0o600)
        self.assertEqual(output.getvalue() + errors.getvalue(), "")
        self.assertEqual(self.user()["rpm"], 41)
        self.assertEqual(self.user()["monthly_cost"], "31.00")
        self.assertEqual(self.user()["status"], "active")
        self.assertNotEqual(self.user()["token"], KEY)
        self.assertEqual([event[0] for event in self.mutations()], ["limits", "disable", "enable", "rotate"])
        self.assertTrue(result["connection_export_required"])
        self.assertEqual({audit["phase"] for audit in self.audits()}, {"complete"})
        serialized = json.dumps(self.audits())
        self.assertNotIn(KEY, serialized)
        self.assertNotIn(self.user()["token"], serialized)
        self.assertNotIn(RAW, serialized)

    def test_concurrent_limits_status_key_and_identity_changes_cannot_be_overwritten(self):
        changes = ({"rpm": 46}, {"status": "disabled"}, {"token": "cg_" + "C" * 48},
                   {"key_id": "replacement_id", "native_name": "u-alice-cafebabe"})
        for change in changes:
            with self.subTest(change=change):
                self.store_user(user_record())
                ticket = admin.preview_change(self.record, "alice", "limits", {"rpm": 99})
                self.mutate_user(**change)
                before = self.user()
                self.error("user_changed_refresh", admin.apply_change, self.record, ticket)
                self.assertEqual(self.user(), before)
        self.assertFalse(self.mutations())
        self.assertFalse(self.audits())

    def test_native_only_permission_change_is_not_repaired_to_old_preview(self):
        ticket = admin.preview_change(self.record, "alice", "disable")
        self.mutate_native(accounts=["anthropic/other-account"])
        native = self.native_file.read_bytes()
        self.error("user_changed_refresh", admin.apply_change, self.record, ticket)
        self.assertEqual(self.native_file.read_bytes(), native)
        self.assertFalse(self.mutations())

    def test_endpoint_change_after_preview_invalidates_ticket(self):
        ticket = admin.preview_change(self.record, "alice", "disable")
        write_json(self.root / "config.json", {**self.config, "local_port": 18081})
        self.error("user_changed_refresh", admin.apply_change, self.record, ticket)
        self.assertFalse(self.mutations())

    def test_identity_is_reread_after_taking_controller_lock(self):
        ticket = admin.preview_change(self.record, "alice", "disable")
        def alter_installation():
            self.journal.data["identity"] = str(self.base / "other")
            self.journal.save()
        self.gateway.on_lock = alter_installation
        self.error("installation_selection_changed", admin.apply_change, self.record, ticket)
        self.assertFalse(self.mutations())
        self.assertFalse(self.audits())

    def test_tampered_restarted_and_expired_tickets_do_not_start_a_change(self):
        with mock.patch.object(admin.time, "time", return_value=1000):
            original = admin.preview_change(self.record, "alice", "limits", {"rpm": 50})
        tampered = copy.deepcopy(original)
        tampered["values"]["rpm"] = 500
        self.error("confirmation_invalid", admin.apply_change, self.record, tampered)
        with mock.patch.object(admin.time, "time", return_value=1600):
            self.error("confirmation_expired", admin.apply_change, self.record, original)
        with mock.patch.object(admin, "_TICKET_KEY", b"new process key"):
            self.error("confirmation_invalid", admin.apply_change, self.record, original)
        self.assertFalse(self.mutations())
        self.assertFalse((self.root / ".controller.lock").exists())

    def test_audit_must_be_private_and_writable_before_a_mutation(self):
        ticket = admin.preview_change(self.record, "alice", "disable")
        (self.journal.directory / "admin-audit").mkdir(mode=0o755)
        self.error("audit_unavailable", admin.apply_change, self.record, ticket)
        self.assertEqual(self.user()["status"], "active")
        self.assertFalse(self.mutations())

    def test_failure_contains_latest_record_without_restoring_obsolete_limits(self):
        ticket = admin.preview_change(self.record, "alice", "limits", {"rpm": 77})
        self.gateway.fail_after = True
        self.error("operation_failed", admin.apply_change, self.record, ticket)
        self.assertEqual(self.user()["status"], "disabled")
        self.assertEqual(self.user()["rpm"], 77)
        self.assertIn(("contain", "alice"), self.gateway.events)
        self.assertEqual(self.audits()[0]["phase"], "failed")
        self.assertNotIn(RAW, json.dumps(self.audits()))

    def test_failed_containment_attempts_to_close_ingress_without_printing_output(self):
        ticket = admin.preview_change(self.record, "alice", "rotate")
        self.gateway.fail_after = self.gateway.fail_contain = True
        self.error("operation_failed", admin.apply_change, self.record, ticket)
        stops = [event for event in self.gateway.events if event[0] == "compose" and event[1][0] == "stop"]
        self.assertEqual(len(stops), 1)
        self.assertIs(stops[0][2]["capture"], True)

    def test_reported_containment_success_still_requires_native_readback(self):
        ticket = admin.preview_change(self.record, "alice", "rotate")
        self.gateway.fail_after = True
        with mock.patch.object(LocalManager, "contain_failure", return_value=None):
            self.error("operation_failed", admin.apply_change, self.record, ticket)
        stops = [event for event in self.gateway.events if event[0] == "compose" and event[1][0] == "stop"]
        self.assertEqual(len(stops), 1)

    def test_lost_audit_completion_does_not_falsely_undo_a_successful_action(self):
        ticket = admin.preview_change(self.record, "alice", "limits", {"rpm": 78})
        with mock.patch.object(admin, "write_json", side_effect=OSError(RAW + KEY)):
            self.error("audit_incomplete", admin.apply_change, self.record, ticket)
        self.assertEqual(self.user()["rpm"], 78)
        self.assertEqual(self.user()["status"], "active")
        self.assertEqual(self.audits()[0]["phase"], "prepared")
        self.assertNotIn(("contain", "alice"), self.gateway.events)


class ExportTests(AdminFixture):
    def test_guarded_connection_export_holds_installer_lock_during_probes_and_rejects_old_program(self):
        guarded = {**self.record, "_expected_toolkit_directory": self.record.get("toolkit_directory")}
        observed = []
        def attempt_switch():
            try:
                with lock(self.journal.directory): observed.append("acquired")
            except SetupError: observed.append("busy")
        def probe(url):
            worker = threading.Thread(target=attempt_switch)
            worker.start(); worker.join(timeout=3)
            self.assertFalse(worker.is_alive())
            self.assertEqual(observed, ["busy"])
        self.security.side_effect = probe
        target = admin.export_connection(guarded, "alice")
        self.assertTrue(target.is_file())
        with lock(self.journal.directory):
            program = self.base / "new-toolkit"
            program.mkdir(mode=0o700)
            self.journal.data["toolkit_directory"] = str(program)
            self.journal.save()
        self.error("restart_required", admin.export_connection, guarded, "alice")
        self.assertEqual(observed, ["busy"])

    def test_export_queries_actual_user_then_writes_unique_private_original_schema(self):
        first = admin.export_connection(self.record, "alice")
        second = admin.export_connection(self.record, "alice")
        self.assertIsInstance(first, Path)
        self.assertNotEqual(first, second)
        self.assertEqual(first.parent, self.journal.directory / "exports")
        self.assertEqual(stat.S_IMODE(first.stat().st_mode), 0o600)
        bundle = json.loads(read_private(first))
        self.assertEqual(set(bundle), {"schema", "kind", "name", "url", "model", "key"})
        self.assertEqual(bundle, {"schema": 1, "kind": "claude-gateway-connection", "name": "alice",
                                 "url": "https://api.example.com", "model": MODEL, "key": KEY})
        self.security.assert_called_with("https://api.example.com")
        self.http.assert_called_with("https://api.example.com/v1/models", token=KEY)
        self.assertNotIn(KEY, json.dumps(self.audits()))
        self.assertEqual({audit["action"] for audit in self.audits()}, {"export"})

    def test_disabled_or_revoked_users_never_run_export_probes(self):
        for status in ("disabled", "revoked"):
            self.store_user(user_record(status=status, token="" if status == "revoked" else KEY))
            self.error("user_not_manageable", admin.export_connection, self.record, "alice")
        self.security.assert_not_called()
        self.http.assert_not_called()
        self.assertFalse((self.journal.directory / "exports").exists())

    def test_requested_and_returned_models_must_match_local_authorization(self):
        self.mutate_user(models=[MODEL])
        self.http.return_value = (200, json.dumps({"data": [{"id": MODEL},
            {"id": "anthropic/not-allowed"}, {"id": "other/claude"}]}).encode(), {})
        self.error("model_not_authorized", admin.export_connection, self.record, "alice", "anthropic/not-allowed")
        self.error("model_not_authorized", admin.export_connection, self.record, "alice", "other/claude")
        output = admin.export_connection(self.record, "alice", "claude-test")
        self.assertEqual(json.loads(output.read_text())["model"], MODEL)
        self.http.return_value = (200, b'{"data":[{"id":"other/claude"}]}', {})
        self.error("authentication_failed", admin.export_connection, self.record, "alice")

    def test_failed_auth_or_malformed_models_do_not_publish_an_export(self):
        for response in ((401, (RAW + KEY).encode(), {}), (200, b"not json", {}),
                         (200, b'{"data":[]}', {}), (200, b"x" * 2_000_001, {})):
            self.http.return_value = response
            self.error("authentication_failed", admin.export_connection, self.record, "alice")
        self.assertFalse(self.audits())
        self.assertFalse((self.journal.directory / "exports").exists())

    def test_a_key_changed_during_probe_does_not_get_exported(self):
        def response(*args, **kwargs):
            self.mutate_user(token="cg_" + "N" * 48)
            return 200, json.dumps({"data": [{"id": MODEL}]}).encode(), {}
        self.http.side_effect = response
        self.error("user_changed_refresh", admin.export_connection, self.record, "alice")
        self.assertFalse(self.audits())
        self.assertFalse((self.journal.directory / "exports").exists())

    def test_export_never_overwrites_an_existing_same_name_file(self):
        folder = self.journal.directory / "exports"
        existing = folder / ("alice-" + "f" * 24 + ".connection.json")
        write_private(existing, "EXISTING PRIVATE FILE")
        with mock.patch.object(admin.secrets, "token_hex", return_value="f" * 24):
            self.error("export_failed", admin.export_connection, self.record, "alice")
        self.assertEqual(existing.read_text(), "EXISTING PRIVATE FILE")
        self.assertEqual(list(folder.iterdir()), [existing])

    def test_export_rejects_symlink_directory(self):
        outside = self.base / "outside"
        outside.mkdir(mode=0o700)
        (self.journal.directory / "exports").symlink_to(outside, target_is_directory=True)
        self.error("export_failed", admin.export_connection, self.record, "alice")
        self.assertEqual(list(outside.iterdir()), [])


class UsageTests(AdminFixture):
    def csv_rows(self, rows):
        stream = io.StringIO(newline="")
        writer = csv.DictWriter(stream, fieldnames=SAFE_CSV_COLUMNS)
        writer.writeheader()
        for changes in rows:
            row = dict.fromkeys(SAFE_CSV_COLUMNS, "")
            row.update({"time": "2026-11-14T10:00:00Z", "provider": "anthropic", "model": "claude-test",
                "requested_model": MODEL, "served_model": "claude-test", "input_tokens": "10",
                "output_tokens": "20", "cache_write_tokens": "0", "cache_read_tokens": "0",
                "reasoning_tokens": "0", "cost_usd": "0.100000", "duration_ms": "100", "status": "200",
                "error": "false", "rejected": "false", "handed_on": "false", "tries": "1",
                "caller_key_id": "key_alice", "caller_key_name": "old-display-name"})
            row.update(changes)
            writer.writerow(row)
        self.gateway.csv = stream.getvalue()

    def test_usage_filters_stable_id_not_name_and_keeps_rotated_history(self):
        self.csv_rows([{}, {"caller_key_id": "key_bob", "caller_key_name": "alice", "input_tokens": "999"}])
        before = admin.usage(self.record, "alice", "all")
        admin.apply_change(self.record, admin.preview_change(self.record, "alice", "rotate"))
        after = admin.usage(self.record, "alice", "all")
        self.assertEqual(before, after)
        self.assertEqual(after["caller_key_id"], "key_alice")
        self.assertEqual(after["requests"], 1)
        self.assertEqual(after["input_tokens"], 10)
        self.assertNotIn("key_bob", json.dumps(after))

    def test_revoked_user_can_read_historical_usage_without_a_live_key(self):
        self.csv_rows([{}])
        self.store_user(user_record(status="revoked", token=""))
        report = admin.usage(self.record, "alice")
        self.assertEqual(report["requests"], 1)
        self.assertEqual(report["caller_key_id"], "key_alice")
        self.security.assert_not_called()
        self.http.assert_not_called()

    def test_csv_errors_and_credential_echoes_never_reach_menu_or_diagnostics(self):
        self.csv_rows([{"model": KEY, "provider": "anthropic"}])
        output, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            report = admin.usage(self.record, "alice")
        self.assertNotIn(KEY, json.dumps(report))
        self.assertEqual(output.getvalue() + errors.getvalue(), "")
        self.gateway.csv = RAW + KEY
        self.error("usage_unavailable", admin.usage, self.record, "alice")
        self.error("usage_unavailable", admin.usage, self.record, "alice", "yesterday")


if __name__ == "__main__":
    unittest.main()

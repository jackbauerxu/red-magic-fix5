"""Add-user failures and recovery against real files and stateful API doubles.

No service, cloud account, package install, or model inference is performed.
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import stat
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest import mock

import gateway
import multiuser
from provisioning import common, easy_add_user as add, easy_state, upstream_account
import test_multiuser as native_fixtures
import test_upstream_account as account_fixtures


KEY = account_fixtures.KEY
OTHER_KEY = account_fixtures.OTHER_KEY
REAL_GATEWAY = gateway.Gateway


class GatewayDouble(native_fixtures.NativeGatewayDouble):
    def lock(self):
        return REAL_GATEWAY.lock(self)


class AddFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "gateway"
        self.root.mkdir(mode=0o700)
        (self.root / "users").mkdir(mode=0o700)
        (self.root / "secrets").mkdir(mode=0o700)
        self.g = GatewayDouble(self.root)
        self.g.c["admin_port"] = 3430
        self.first, native, _ = native_fixtures.install_managed_user(self.root)
        self.g.keys[self.first["key_id"]] = native
        self.g.usage[self.first["key_id"]] = 91
        self.g.persist()
        common.write_private(self.root / ".gateway-kit", multiuser.MULTI_MARKER)
        self.state = Path(str(self.root) + ".installer")
        plan = {"schema": 1, "root": str(self.root), "mode": "private", "domain": "", "user": "alice",
                "model": None, "network": False, "proxy_group": "PROXY", "route_release_sha": None}
        installer = common.Journal(self.state, "server", str(self.root), plan)
        installer.complete({"private": "not returned"})
        for target, name, replacement in ((easy_state, "_is_root", lambda: True),
                                           (easy_state.platform, "system", lambda: "Linux"),
                                           (gateway, "Gateway", lambda root: self.g)):
            patcher = mock.patch.object(target, name, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.record = easy_state.read_installation(self.state)
        self.api = account_fixtures.FakeAdmin(self.g)
        self.api.after_write = lambda: self.g.account_ids.update(
            p["id"] + "/" + hashlib.sha256(p["key"].encode()).hexdigest()[:10] for p in self.api.native())
        patcher = mock.patch.object(upstream_account, "LocalAdmin", lambda g: self.api)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.before_first_user = (self.root / "users/alice.json").read_bytes()
        self.before_installer = (self.state / "installer.json").read_bytes()

    def prepare(self, name="bob", limits=None):
        return add.prepare(self.record, name, dict(add.DEFAULT_LIMITS) if limits is None else limits)

    def journal_path(self, name="bob"):
        return self.state / "add-users" / (name + ".json")

    def journal(self, name="bob"):
        return common.json_object(common.read_private(self.journal_path(name)))

    def caller(self, name="bob"):
        return multiuser.Manager(self.g, gateway).record(name)

    def caller_commands(self):
        return [event for event in self.g.events if event[0] == "magpie"]

    def post_count(self):
        return sum(call[0] == "POST" for call in self.api.calls)

    def complete(self, name="bob"):
        plan = self.prepare(name)
        result = add.apply(self.record, plan, KEY)
        self.assertEqual(result["status"], "completed", result)
        return plan, result

    def assert_unrelated_unchanged(self):
        self.assertEqual((self.root / "users/alice.json").read_bytes(), self.before_first_user)
        self.assertEqual((self.state / "installer.json").read_bytes(), self.before_installer)
        self.assertEqual(self.g.usage[self.first["key_id"]], 91)


class PreparationTests(AddFixture):
    def test_program_switch_between_initial_read_and_lock_blocks_add_plan(self):
        guarded = {**self.record, "_expected_toolkit_directory": self.record.get("toolkit_directory")}
        original = easy_state.installer_guard
        @contextlib.contextmanager
        def switch_then_lock(record):
            installed = common.json_object(common.read_private(self.state / "installer.json"))
            target = self.base / "new-toolkit"
            target.mkdir(mode=0o700)
            installed["toolkit_directory"] = str(target)
            common.write_json(self.state / "installer.json", installed)
            with original(record) as current: yield current
        with mock.patch.object(easy_state, "installer_guard", side_effect=switch_then_lock):
            with self.assertRaises(add.EasyAddUserError) as caught:
                add.prepare(guarded, "bob", dict(add.DEFAULT_LIMITS))
        self.assertEqual(caught.exception.reason, "restart_required")
        self.assertFalse(self.journal_path().exists())
        self.assertEqual(self.api.calls, [])

    def test_prepare_is_private_and_durable_without_account_or_user_mutations(self):
        plan = self.prepare()
        self.assertEqual(plan, self.prepare())
        self.assertEqual(self.api.calls, [])
        self.assertEqual(self.caller_commands(), [])
        self.assertFalse((self.root / "users/bob.json").exists())
        self.assertEqual(stat.S_IMODE(self.journal_path().stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.journal_path().parent.stat().st_mode), 0o700)
        self.assertEqual(self.journal()["owner"], "easyadd-" + plan["operation_id"])
        self.assertTrue(add.needs_credential(self.record, plan))
        self.assertEqual(add.list_operations(self.record), [{"name": "bob", "status": "prepared",
            "reason": "credential_required", "plan": plan}])
        self.assert_unrelated_unchanged()

    def test_credentials_are_requested_without_marking_write_attempted(self):
        plan = self.prepare()
        result = add.apply(self.record, plan)
        self.assertEqual(result["reason"], "credential_required")
        self.assertEqual(result["status"], "action_required")
        self.assertFalse(self.journal()["account_started"])
        self.assertTrue(add.needs_credential(self.record, plan))
        self.assertEqual(self.post_count(), 0)
        self.assertEqual(add.apply(self.record, plan, KEY)["status"], "completed")

    def test_invalid_names_limits_oauth_and_shell_content_never_write(self):
        for name in ("../bob", "Bob", "bob;id", "b" * 33, ""):
            with self.subTest(name=name), self.assertRaises(add.EasyAddUserError):
                self.prepare(name)
        for field, value in (("rpm", True), ("rpm", 0), ("daily_tokens", "3"),
                             ("max_concurrency", 101), ("monthly_cost", 20),
                             ("monthly_cost", "1.001"), ("monthly_cost", "0")):
            with self.subTest(field=field, value=value), self.assertRaises(add.EasyAddUserError):
                self.prepare(limits={**add.DEFAULT_LIMITS, field: value})
        plan = self.prepare()
        for credential in ("sk-ant-oat01-" + "x" * 64, "sk-" + "x" * 90, KEY + "\n", "$(id)", 123):
            with self.subTest(credential=str(credential)[:12]), self.assertRaises(add.EasyAddUserError) as caught:
                add.apply(self.record, plan, credential)
            self.assertEqual(caught.exception.reason, "console_api_key_required")
        self.assertFalse(self.journal()["account_started"])
        self.assertEqual(self.api.calls, [])

    def test_existing_user_and_modified_plan_are_not_adopted(self):
        with self.assertRaises(add.EasyAddUserError) as caught:
            self.prepare("alice")
        self.assertEqual(caught.exception.reason, "name_unavailable")
        plan = self.prepare()
        with self.assertRaises(add.EasyAddUserError):
            self.prepare(limits={**add.DEFAULT_LIMITS, "rpm": 99})
        for field, value in (("operation_id", "f" * 32), ("endpoint", "http://evil.invalid"),
                             ("limits", {**add.DEFAULT_LIMITS, "daily_tokens": 1})):
            with self.subTest(field=field), self.assertRaises(add.EasyAddUserError):
                add.apply(self.record, {**plan, field: value}, KEY)
        self.assertEqual(self.api.calls, [])
        self.assert_unrelated_unchanged()

    def test_foreign_installation_unready_and_changed_endpoint_fail_closed(self):
        plan = self.prepare()
        for record in ({**self.record, "identity": "/opt/other"}, {**self.record, "role": "client"}):
            with self.assertRaises(add.EasyAddUserError):
                add.apply(record, plan, KEY)
        installer = common.json_object(common.read_private(self.state / "installer.json"))
        installer["status"] = "running"
        common.write_json(self.state / "installer.json", installer)
        with self.assertRaises(add.EasyAddUserError):
            add.apply(self.record, plan, KEY)
        installer["status"] = "complete"
        common.write_json(self.state / "installer.json", installer)
        self.g.c.update(mode="tunnel", domain="changed.example.com")
        with self.assertRaises(add.EasyAddUserError):
            add.apply(self.record, plan, KEY)
        self.assertEqual(self.post_count(), 0)

    def test_strict_gateway_marker_and_policy_are_required(self):
        common.write_private(self.root / ".gateway-kit", gateway.MARKER)
        with self.assertRaises(add.EasyAddUserError):
            self.prepare()
        common.write_private(self.root / ".gateway-kit", multiuser.MULTI_MARKER)
        common.write_json(self.root / "users/_policy.json", {"schema": 1, "enabled": False})
        with self.assertRaises(add.EasyAddUserError):
            self.prepare()
        self.assertEqual(self.api.calls, [])

    def test_private_state_symlinks_duplicate_json_and_foreign_owner_rejected(self):
        plan = self.prepare()
        original = self.journal_path().read_bytes()
        self.journal_path().chmod(0o644)
        with self.assertRaises(add.EasyAddUserError):
            add.apply(self.record, plan, KEY)
        self.journal_path().chmod(0o600)
        self.journal_path().write_text('{"schema":1,"schema":1}')
        with self.assertRaises(add.EasyAddUserError):
            add.apply(self.record, plan, KEY)
        self.journal_path().write_bytes(original)
        altered = self.journal()
        altered["owner"] = "easyadd-" + "f" * 32
        common.write_json(self.journal_path(), altered)
        with self.assertRaises(add.EasyAddUserError):
            add.apply(self.record, plan, KEY)
        self.journal_path().unlink()
        other = self.base / "other.json"
        common.write_private(other, original)
        self.journal_path().symlink_to(other)
        with self.assertRaises(add.EasyAddUserError):
            add.apply(self.record, plan, KEY)
        self.assertEqual(self.post_count(), 0)

    def test_controller_and_operation_locks_block_mutation(self):
        plan = self.prepare()
        with self.g.lock(), self.assertRaises(add.EasyAddUserError):
            add.apply(self.record, plan, KEY)
        with common.lock(self.state / "add-users"), self.assertRaises(add.EasyAddUserError):
            add.apply(self.record, plan, KEY)
        self.assertEqual(self.api.calls, [])


class CreationRecoveryTests(AddFixture):
    def test_guarded_creation_holds_installer_lock_through_provider_and_user_writes(self):
        guarded = {**self.record, "_expected_toolkit_directory": self.record.get("toolkit_directory")}
        plan = add.prepare(guarded, "bob", dict(add.DEFAULT_LIMITS))
        observed = []
        def attempt_switch():
            try:
                with common.lock(self.state): observed.append("acquired")
            except common.SetupError: observed.append("busy")
        def check():
            worker = threading.Thread(target=attempt_switch)
            worker.start(); worker.join(timeout=3)
            self.assertFalse(worker.is_alive())
            self.assertEqual(observed[-1:], ["busy"])
        previous = self.api.after_write
        def after_provider_write():
            check()
            previous()
        self.api.after_write = after_provider_write
        self.g.after = lambda args: check()
        result = add.apply(guarded, plan, KEY)
        self.assertEqual(result["status"], "completed")
        self.assertGreaterEqual(len(observed), 2)
        self.assertEqual(set(observed), {"busy"})
        with common.lock(self.state): pass

    def test_guarded_creation_refuses_old_program_without_writing_operation(self):
        guarded = {**self.record, "_expected_toolkit_directory": self.record.get("toolkit_directory")}
        plan = add.prepare(guarded, "bob", dict(add.DEFAULT_LIMITS))
        before = self.journal_path().read_bytes()
        installed = common.json_object(common.read_private(self.state / "installer.json"))
        target = self.base / "new-toolkit"
        target.mkdir(mode=0o700)
        installed["toolkit_directory"] = str(target)
        common.write_json(self.state / "installer.json", installed)
        with self.assertRaises(add.EasyAddUserError) as caught:
            add.apply(guarded, plan, KEY)
        self.assertEqual(caught.exception.reason, "restart_required")
        self.assertEqual(self.journal_path().read_bytes(), before)
        self.assertEqual(self.api.calls, [])

    def test_completed_creation_has_fixed_binding_limits_and_no_credential_output(self):
        output, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            plan, result = self.complete()
        user = self.caller()
        self.assertEqual(user["account"], result["account"])
        self.assertEqual(user["resolved_account"], result["account"])
        self.assertEqual(user["models"], [result["provider_id"] + "/*"])
        self.assertEqual(result["limits"], add.DEFAULT_LIMITS)
        self.assertTrue(self.g.can_call(user["token"]))
        self.assertFalse(result["inference_tested"])
        self.assertEqual(output.getvalue() + errors.getvalue(), "")
        for text in (repr(result), repr(plan), self.journal_path().read_text()):
            self.assertNotIn(KEY, text)
            self.assertNotIn(user["token"], text)
        self.assertFalse(add.needs_credential(self.record, plan))
        self.assertEqual(add.list_operations(self.record), [])
        self.assertEqual(self.post_count(), 1)
        self.assert_unrelated_unchanged()

    def test_durable_owner_receipt_and_user_identity_precede_native_creation(self):
        observed = []
        def before(args):
            if args[:2] == ("gateway-key", "add"):
                journal = self.journal()
                self.assertTrue(journal["user_started"])
                self.assertEqual(journal["user_identity"]["native_name"], args[2])
                self.assertEqual(journal["account"], self.caller()["account"])
                receipt = self.root / "secrets/upstream-provisioning" / (journal["owner"] + ".json")
                self.assertEqual(common.json_object(common.read_private(receipt))["status"], "complete")
                observed.append(True)
        self.g.before = before
        self.complete()
        self.assertEqual(observed, [True])

    def test_provider_receipt_is_durable_before_the_only_post(self):
        request = self.api.request
        observed = []
        def inspect(method, endpoint, body=None):
            if method == "POST":
                journal = self.journal()
                self.assertTrue(journal["account_started"])
                filename = self.root / "secrets/upstream-provisioning" / (journal["owner"] + ".json")
                receipt = common.json_object(common.read_private(filename))
                self.assertEqual(receipt["status"], "submitted")
                self.assertEqual(receipt["provider_id"], body["id"])
                self.assertEqual(receipt["key_sha256"], hashlib.sha256(KEY.encode()).hexdigest())
                self.assertEqual(stat.S_IMODE(filename.stat().st_mode), 0o600)
                observed.append(True)
            return request(method, endpoint, body)
        with mock.patch.object(self.api, "request", side_effect=inspect):
            self.complete()
        self.assertEqual(observed, [True])

    def test_repeated_completion_reads_current_policy_without_mutation(self):
        plan, original = self.complete()
        before = len(self.caller_commands())
        user_bytes = (self.root / "users/bob.json").read_bytes()
        result = add.apply(self.record, plan)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["account"], original["account"])
        self.assertEqual(len(self.caller_commands()), before)
        self.assertEqual((self.root / "users/bob.json").read_bytes(), user_bytes)
        self.assertEqual(self.post_count(), 1)

    def test_later_rotation_and_changed_limits_survive_completed_or_unfinished_journal(self):
        plan, _ = self.complete()
        manager = multiuser.Manager(self.g, gateway)
        with contextlib.redirect_stdout(io.StringIO()):
            manager.rotate("bob")
            manager.limits(SimpleNamespace(name="bob", daily_tokens=34567, monthly_cost="8.50", max_concurrency=3, rpm=14))
        expected = self.caller()
        self.g.usage[expected["key_id"]] = 987
        for completed in (True, False):
            document = self.journal()
            document.update(completed=completed, status="completed" if completed else "running")
            common.write_json(self.journal_path(), document)
            before = len(self.caller_commands())
            result = add.apply(self.record, plan)
            self.assertEqual(result["status"], "completed")
            self.assertEqual(result["limits"], {field: expected[field] for field in add.DEFAULT_LIMITS})
            self.assertEqual(self.caller(), expected)
            self.assertEqual(self.g.usage[expected["key_id"]], 987)
            self.assertEqual(len(self.caller_commands()), before)

    def test_disabled_and_revoked_users_are_never_implicitly_reenabled(self):
        plan, _ = self.complete()
        manager = multiuser.Manager(self.g, gateway)
        with contextlib.redirect_stdout(io.StringIO()):
            manager.disable("bob")
        for state, reason in (("disabled", "user_disabled"), ("revoked", "user_revoked")):
            if state == "revoked":
                with contextlib.redirect_stdout(io.StringIO()):
                    manager.remove("bob")
            before = len(self.caller_commands())
            user = self.caller()
            result = add.apply(self.record, plan)
            self.assertEqual(result["status"], "action_required")
            self.assertEqual(result["reason"], reason)
            self.assertEqual(result["user_status"], state)
            self.assertEqual(self.caller(), user)
            self.assertEqual(len(self.caller_commands()), before)
        self.assert_unrelated_unchanged()

    def test_lost_provider_response_is_read_back_once(self):
        self.api.fail_after_write = True
        plan, _ = self.complete()
        self.assertEqual(add.apply(self.record, plan)["status"], "completed")
        self.assertEqual(self.post_count(), 1)

    def test_unknown_provider_submission_is_not_replayed(self):
        plan = self.prepare()
        self.api.fail_before_write = True
        result = add.apply(self.record, plan, KEY)
        self.assertEqual(result["status"], "action_required")
        self.assertEqual(result["reason"], "upstream_creation_unknown")
        self.api.fail_before_write = False
        for credential in (None, KEY):
            result = add.apply(self.record, plan, credential)
            self.assertEqual(result["status"], "action_required")
            self.assertNotIn(KEY, repr(result))
        self.assertEqual(self.post_count(), 1)
        self.assertEqual(self.caller_commands(), [])
        self.assertFalse(add.needs_credential(self.record, plan))
        self.assertEqual(len(add.list_operations(self.record)), 1)

    def test_missing_or_prepared_receipt_after_attempt_is_manual_only(self):
        plan = self.prepare()
        document = self.journal()
        document.update(account_started=True, status="running")
        common.write_json(self.journal_path(), document)
        self.assertEqual(add.apply(self.record, plan, KEY)["reason"], "upstream_creation_unknown")
        self.assertEqual(self.api.calls, [])
        provider = "kit-anthropic-" + "d" * 24
        receipt = {"schema": 1, "username": document["owner"], "provider_id": provider,
                   "provider_name": "GatewayKit " + document["owner"] + " " + provider[-8:],
                   "key_sha256": hashlib.sha256(KEY.encode()).hexdigest(), "status": "prepared",
                   "source_commit": upstream_account.SOURCE_COMMIT}
        common.write_json(self.root / "secrets/upstream-provisioning" / (document["owner"] + ".json"), receipt)
        self.assertEqual(add.apply(self.record, plan, KEY)["reason"], "upstream_creation_unknown")
        self.assertEqual(self.api.calls, [])

    def test_ambiguous_native_add_remains_pending_and_is_never_recreated(self):
        plan = self.prepare()
        def after(args):
            if args[:2] == ("gateway-key", "add"):
                print(KEY)
                raise OSError(KEY)
        self.g.after = after
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = add.apply(self.record, plan, KEY)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(result["status"], "action_required")
        self.assertNotIn(KEY, repr(result))
        self.assertEqual(self.caller()["status"], "pending")
        self.assertTrue(all(key["readOnly"] for key in self.g.keys.values() if key["name"].startswith("u-bob-")))
        self.g.after = None
        before = len(self.caller_commands())
        result = add.apply(self.record, plan)
        self.assertEqual(result["reason"], "user_creation_incomplete")
        self.assertEqual(len(self.caller_commands()), before)
        self.assertEqual(sum(event[1][1] == "add" for event in self.caller_commands()), 1)
        self.assert_unrelated_unchanged()

    def test_failure_after_activation_is_contained_and_resume_preserves_disable(self):
        plan = self.prepare()
        def after(args):
            if args[1] == "access" and args[-1] == "full":
                raise OSError(KEY)
        self.g.after = after
        result = add.apply(self.record, plan, KEY)
        self.assertEqual(result["status"], "action_required")
        self.assertEqual(self.caller()["status"], "disabled")
        self.assertFalse(self.g.can_call(self.caller()["token"]))
        self.g.after = None
        before = len(self.caller_commands())
        self.assertEqual(add.apply(self.record, plan)["reason"], "user_disabled")
        self.assertEqual(len(self.caller_commands()), before)

    def test_completion_write_failure_recovers_read_only_without_reset(self):
        plan = self.prepare()
        real_write = add.write_json
        def fail_completed(filename, value):
            if filename == self.journal_path() and value["status"] == "completed":
                raise OSError(KEY)
            return real_write(filename, value)
        with mock.patch.object(add, "write_json", side_effect=fail_completed):
            with self.assertRaises(add.EasyAddUserError) as caught:
                add.apply(self.record, plan, KEY)
        self.assertNotIn(KEY, str(caught.exception))
        self.assertEqual(self.caller()["status"], "active")
        before = len(self.caller_commands())
        self.assertEqual(add.apply(self.record, plan)["status"], "completed")
        self.assertEqual(len(self.caller_commands()), before)
        self.assertEqual(self.post_count(), 1)

    def test_crash_before_user_record_does_not_create_a_second_identity(self):
        plan = self.prepare()
        original_save = multiuser.Manager.save
        def fail_user_save(manager, value):
            if value["name"] == "bob":
                raise OSError(KEY)
            return original_save(manager, value)
        with mock.patch.object(multiuser.Manager, "save", new=fail_user_save):
            result = add.apply(self.record, plan, KEY)
        self.assertEqual(result["reason"], "user_creation_unknown")
        self.assertTrue(self.journal()["user_started"])
        self.assertFalse((self.root / "users/bob.json").exists())
        self.assertEqual(add.apply(self.record, plan)["reason"], "user_creation_unknown")
        self.assertEqual(self.post_count(), 1)
        self.assertEqual(self.caller_commands(), [])

    def test_successful_provider_can_resume_before_user_creation_was_started(self):
        plan = self.prepare()
        with mock.patch.object(add, "_create_user", side_effect=OSError(KEY)):
            result = add.apply(self.record, plan, KEY)
        self.assertEqual(result["status"], "action_required")
        self.assertFalse(self.journal()["user_started"])
        self.assertEqual(self.post_count(), 1)
        self.assertEqual(add.apply(self.record, plan)["status"], "completed")
        self.assertEqual(self.post_count(), 1)
        self.assertEqual(sum(event[1][1] == "add" for event in self.caller_commands()), 1)

    def test_existing_provider_or_local_user_is_not_claimed_during_first_apply(self):
        plan = self.prepare()
        receipt_owner = self.journal()["owner"]
        provider = "kit-anthropic-" + "e" * 24
        receipt = {"schema": 1, "username": receipt_owner, "provider_id": provider,
            "provider_name": "GatewayKit " + receipt_owner + " " + provider[-8:],
            "key_sha256": hashlib.sha256(KEY.encode()).hexdigest(), "status": "complete",
            "source_commit": upstream_account.SOURCE_COMMIT}
        common.write_json(self.root / "secrets/upstream-provisioning" / (receipt_owner + ".json"), receipt)
        result = add.apply(self.record, plan, KEY)
        self.assertEqual(result["reason"], "upstream_identity_changed")
        self.assertFalse(self.journal()["account_started"])
        self.assertIsNone(self.journal()["provider_id"])
        self.assertEqual(self.api.calls, [])
        user = native_fixtures.fixture_user("bob", key_id="key_bob", resolved_account="anthropic/key-stable-b")
        common.write_json(self.root / "users/bob.json", user)
        self.assertEqual(add.apply(self.record, plan, KEY)["reason"], "name_unavailable")
        self.assertEqual(self.caller(), user)
        self.assertEqual(self.api.calls, [])

    def test_foreign_native_key_is_not_used_as_a_containment_target(self):
        plan = self.prepare()
        with mock.patch.object(self.g, "find_key_id", return_value=self.first["key_id"]):
            result = add.apply(self.record, plan, KEY)
        self.assertEqual(result["status"], "action_required")
        self.assertFalse(any(event[1][1] != "add" for event in self.caller_commands()))
        self.assertFalse(self.g.keys[self.first["key_id"]]["readOnly"])
        self.assert_unrelated_unchanged()

    def test_missing_owned_user_or_upstream_is_not_recreated(self):
        plan, _ = self.complete()
        before = len(self.caller_commands())
        saved = (self.root / "users/bob.json").read_bytes()
        (self.root / "users/bob.json").unlink()
        self.assertEqual(add.apply(self.record, plan)["status"], "action_required")
        self.assertFalse((self.root / "users/bob.json").exists())
        common.write_private(self.root / "users/bob.json", saved)
        self.api.write([])
        self.assertEqual(add.apply(self.record, plan)["status"], "action_required")
        self.assertEqual(self.post_count(), 1)
        self.assertEqual(len(self.caller_commands()), before)

    def test_current_account_key_and_native_identity_drift_are_never_repaired(self):
        plan, _ = self.complete()
        original = copy.deepcopy(self.g.keys)
        before = len(self.caller_commands())
        user = self.caller()
        for field, value in (("secret", "cg_" + "x" * 48), ("name", "u-other-deadbeef"),
                             ("accounts", [self.first["resolved_account"]]), ("readOnly", True)):
            self.g.keys = copy.deepcopy(original)
            self.g.keys[user["key_id"]][field] = value
            self.g.persist()
            result = add.apply(self.record, plan)
            self.assertEqual(result["status"], "action_required")
            self.assertEqual(len(self.caller_commands()), before)
        self.g.keys = original
        self.g.persist()
        providers = self.api.native()
        providers[0]["key"] = OTHER_KEY
        self.api.write(providers)
        self.assertEqual(add.apply(self.record, plan)["reason"], "upstream_identity_changed")
        self.assertEqual(self.post_count(), 1)
        self.assertEqual(len(self.caller_commands()), before)
        self.assert_unrelated_unchanged()


if __name__ == "__main__":
    unittest.main()

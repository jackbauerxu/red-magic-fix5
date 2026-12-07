"""Multi-user lifecycle/security tests against a stateful native-CLI double.

The fake models Magpie's consequential behavior: a plain limit command can
replace a sole limit's window; rotation keeps identity/usage; account aliases
resolve to stable IDs; commands may fail before or after a native mutation.
Files, atomic persistence, validation, and the manager itself are real.
"""
from __future__ import annotations

import argparse
import copy
import datetime as dt
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tarfile
import tempfile
import types
import unittest
from unittest import mock

import gateway
import multiuser


def fixture_user(name="alice", **changes):
    record = {
        "schema": 1, "name": name, "native_name": f"u-{name}-deadbeef",
        "key_id": "key_" + name, "token": "cg_" + ("A" if name == "alice" else "B") * 48,
        "account": "anthropic/alice@example.com", "provider": "anthropic",
        "resolved_account": "anthropic/key-stable-a", "models": ["anthropic/*"],
        "daily_tokens": 200000, "monthly_cost": "20.00", "max_concurrency": 2,
        "rpm": 30, "status": "active", "created_utc": "2026-11-14T00:00:00+00:00",
    }
    record.update(changes)
    return record


def new_user_args(**changes):
    values = dict(name="alice", account="anthropic/alice@example.com", models=None,
                  daily_tokens=200000, monthly_cost="20.00", max_concurrency=2, rpm=30)
    values.update(changes)
    return argparse.Namespace(**values)


def limits_args(**changes):
    values = dict(name="alice", daily_tokens=None, monthly_cost=None, max_concurrency=None, rpm=None)
    values.update(changes)
    return argparse.Namespace(**values)


def install_managed_user(root):
    """Install matching control/native records for real archive checks."""
    record = fixture_user()
    users = root / "users"
    users.mkdir(exist_ok=True)
    gateway.write_json(users / multiuser.POLICY_NAME, {"schema": 1, "enabled": True})
    gateway.write_json(users / "alice.json", record)
    gateway.atomic_write(users / "alice.key", record["token"] + "\n")
    native = {
        "id": record["key_id"], "name": record["native_name"], "secret": record["token"],
        "accounts": [record["resolved_account"]], "models": record["models"], "readOnly": False,
        "mcp": ["-"], "admin": "", "quotas": False, "issues": False,
        "limit": {"period": "day", "tokens": record["daily_tokens"], "cacheReads": True},
        "moreLimits": [{"period": "month", "cost": float(record["monthly_cost"]), "cacheReads": True}],
    }
    path = root / "state/magpie/magpie/caller-keys.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    gateway.write_json(path, [native])
    return record, native, path


class NativeGatewayDouble:
    def __init__(self, root):
        self.root = root
        self.c = {"mode": "private", "local_port": 18080, "domain": ""}
        self.events = []
        self.keys = {}
        self.usage = {}
        self.aliases = {"anthropic/alice@example.com": "anthropic/key-stable-a"}
        self.account_ids = {"anthropic/key-stable-a", "anthropic/key-stable-b"}
        self.before = None
        self.after = None
        self.compose_failure = None
        self.status_override = None
        self.edge_running = True
        self.published = set()
        self.native_file = root / "state/magpie/magpie/caller-keys.json"
        self.native_file.parent.mkdir(parents=True)
        self.persist()

    def persist(self):
        gateway.write_json(self.native_file, list(self.keys.values()))

    @staticmethod
    def limits(state):
        return ([state["limit"]] if state.get("limit") else []) + list(state.get("moreLimits", []))

    @staticmethod
    def set_limits(state, limits):
        state["limit"] = limits[0] if limits else None
        state["moreLimits"] = limits[1:]

    def require_initialized(self):
        self.events.append(("initialized",))

    def find_key_id(self, name):
        matches = [key["id"] for key in self.keys.values() if key["name"] == name]
        if len(matches) != 1:
            raise ValueError("native key lookup was not unique")
        return matches[0]

    def magpie(self, *args, **kwargs):
        self.events.append(("magpie", args, dict(kwargs)))
        if self.before:
            self.before(args)
        if args[0] != "gateway-key":
            raise AssertionError("Unexpected model/usage call in lifecycle test")
        command = args[1]
        if command == "add":
            identity = "key_" + str(len(self.keys) + 1)
            self.keys[identity] = {
                "id": identity, "name": args[2], "secret": kwargs["data"].decode().strip(),
                "enabled": True, "readOnly": "--read-only" in args,
                "accounts": [], "models": [], "mcp": [], "admin": "", "quotas": False,
                "issues": False, "limit": None, "moreLimits": [],
            }
            self.usage[identity] = 0
        else:
            identity = args[2]
            if identity not in self.keys:
                raise ValueError("native key missing")
            key, tail = self.keys[identity], list(args[3:])
            if command == "remove":
                del self.keys[identity]
            elif command == "rotate":
                if not key["readOnly"]:
                    raise AssertionError("rotation must run while key is read-only")
                key["secret"] = kwargs["data"].decode().strip()
            elif command == "accounts":
                if tail:
                    scope = self.aliases.get(tail[0], tail[0])
                    if scope not in self.account_ids:
                        raise ValueError("native account does not exist")
                    key["accounts"] = [scope]
            elif command == "models":
                if tail:
                    key["models"] = tail
            elif command == "access":
                if tail:
                    key["readOnly"] = tail[0] == "read-only"
            elif command == "admin":
                key["admin"] = "" if tail[0] == "off" else tail[0]
            elif command == "mcp":
                key["mcp"] = ["-"] if tail == ["none"] else tail
            elif command == "quotas":
                key["quotas"] = tail[0] == "on"
            elif command == "issuer":
                key["issues"] = tail[0] == "on"
            elif command == "concurrency":
                key["maxConcurrency"] = int(tail[0])
            elif command == "limit":
                if tail == ["list"]:
                    return json.dumps(self.limits(key))
                if "reset" in tail or "off" in tail or "remove" in tail:
                    raise AssertionError("lifecycle must not reset existing usage windows")
                add = tail[0] == "add"
                if add:
                    tail.pop(0)
                period = tail.pop(0)
                limits = copy.deepcopy(self.limits(key))
                matches = [i for i, item in enumerate(limits) if item["period"] == period and not item.get("models")]
                if add:
                    if matches:
                        raise ValueError("native duplicate period")
                    index = len(limits)
                elif matches:
                    index = matches[0]
                elif len(limits) <= 1:
                    # This replacement is the actual upstream CLI trap the
                    # interrupted-create recovery test must detect.
                    index = 0
                else:
                    raise ValueError("native missing period; add required")
                old = limits[index] if index < len(limits) else None
                limit = {"period": period, "tokens": 0, "cost": 0,
                         "cacheReads": "--cache-reads" in tail}
                if "--tokens" in tail:
                    limit["tokens"] = int(tail[tail.index("--tokens") + 1])
                if "--cost" in tail:
                    limit["cost"] = float(tail[tail.index("--cost") + 1])
                if old and old["period"] == period and old.get("since"):
                    limit["since"] = old["since"]
                if index == len(limits):
                    limits.append(limit)
                else:
                    limits[index] = limit
                self.set_limits(key, limits)
            else:
                raise AssertionError("Unsupported native test command: " + command)
        self.persist()
        if self.after:
            self.after(args)
        return ""

    def write_ingress(self):
        self.events.append(("write_ingress",))
        self.published = {row["token"] for row in multiuser.load_users(self.root) if row["status"] == "active"}

    def render(self):
        self.events.append(("render",))
        self.write_ingress()

    def compose(self, *args, **kwargs):
        self.events.append(("compose", args, dict(kwargs)))
        if self.compose_failure and self.compose_failure(args):
            raise RuntimeError("simulated container boundary failure")
        if args[0] == "stop" and "edge" in args:
            self.edge_running = False
        if args[0] == "up" and "edge" in args:
            self.edge_running = True
        if args[0] == "ps":
            if self.status_override is not None:
                return self.status_override
            values = [{"Service": "magpie", "State": "running"},
                      {"Service": "edge", "State": "running" if self.edge_running else "exited"}]
            return subprocess.CompletedProcess(args, 0, json.dumps(values).encode(), b"")
        return subprocess.CompletedProcess(args, 0, b"", b"")

    def can_call(self, token):
        return self.edge_running and token in self.published and any(
            row["secret"] == token and not row["readOnly"] for row in self.keys.values())


class ManagerFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "deployment"
        self.root.mkdir()
        self.users = self.root / "users"
        self.users.mkdir(mode=0o700)
        self.core = types.SimpleNamespace(
            write_json=gateway.write_json, atomic_write=gateway.atomic_write,
            private_dir=gateway.private_dir, no_symlink=gateway.no_symlink,
            info=mock.Mock(), redact=gateway.redact, public_url=gateway.public_url,
            security_probe=mock.Mock(), dt=dt,
        )
        self.g = NativeGatewayDouble(self.root)
        self.manager = multiuser.Manager(self.g, self.core)
        gateway.write_json(self.users / multiuser.POLICY_NAME, {"schema": 1, "enabled": True})
        (self.root / "compose.json").write_text("{}")

    def add_user(self, **changes):
        self.manager.add(new_user_args(**changes))
        return self.manager.record(changes.get("name", "alice"))

    def native(self, record):
        return self.g.keys[record["key_id"]]

    def native_events(self):
        return [event[1] for event in self.g.events if event[0] == "magpie"]


class UserValidationTests(unittest.TestCase):
    def test_account_must_be_a_single_positive_explicit_identity(self):
        for account in ("all", "anthropic/all", "anthropic/none", "anthropic/*", "@team",
                        "anthropic/!alice@example.com", "anthropic/a,anthropic/b", "anthropic/a\nadmin"):
            with self.subTest(account=account), self.assertRaises(ValueError):
                multiuser.binding(account)
        self.assertEqual(multiuser.binding("anthropic/alice@example.com"), ("anthropic", ["anthropic/*"]))

    def test_models_cannot_escape_bound_provider(self):
        for models in (["openai/*"], ["anthropic/*", "openai/*"], ["group/fallback"], ["anthropic2/*"],
                       ["anthropic/../openai"], ["anthropic//model"], ["all"], []):
            with self.subTest(models=models), self.assertRaises(ValueError):
                multiuser.binding("anthropic/key-1", models)

    def test_user_record_refuses_unknown_fields_invalid_types_and_provider_mismatch(self):
        invalid = [dict(fixture_user(), provider="openai"), dict(fixture_user(), extra="untrusted"),
                   dict(fixture_user(), max_concurrency=True), dict(fixture_user(), rpm=0),
                   dict(fixture_user(), daily_tokens=0), dict(fixture_user(), monthly_cost="NaN"),
                   dict(fixture_user(), status="revoked"), dict(fixture_user(), key_id=None)]
        for record in invalid:
            with self.subTest(record=record), self.assertRaises(ValueError):
                multiuser.validate_user(record)

    def test_resolved_scope_cannot_be_changed_to_other_provider_or_wildcard(self):
        for scope in ("openai/key-1", "anthropic/*", "@group", "anthropic/all"):
            with self.subTest(scope=scope), self.assertRaises(ValueError):
                multiuser.validate_user(fixture_user(resolved_account=scope))


class UserPersistenceTests(ManagerFixture):
    def test_enable_replaces_v1_marker_so_legacy_controller_refuses_the_root(self):
        marker = self.root / ".gateway-kit"
        marker.write_text("claude-gateway-kit-v1\n")
        (self.users / multiuser.POLICY_NAME).unlink()
        self.manager.enable()
        self.assertEqual(marker.read_text(), multiuser.MULTI_MARKER)
        # The v1 controller's exact gate was equality with this literal.
        # Its old, permissive ingress renderer must never get past that gate.
        legacy_accepts = marker.is_file() and marker.read_text() == "claude-gateway-kit-v1\n"
        self.assertFalse(legacy_accepts)
        gateway.Gateway(self.root).require_initialized()

    def test_multiuser_marker_prevents_fallback_after_entire_users_directory_is_lost(self):
        marker = self.root / ".gateway-kit"
        marker.write_text(multiuser.MULTI_MARKER)
        shutil.rmtree(self.users)
        with self.assertRaises(ValueError):
            multiuser.enabled(self.root)
        # Recreating an empty directory also cannot erase the deployment's
        # durable choice of the strict authorization mode.
        self.users.mkdir()
        with self.assertRaises(ValueError):
            multiuser.enabled(self.root)

    def test_missing_policy_with_existing_user_never_falls_back_to_legacy(self):
        gateway.write_json(self.users / "alice.json", fixture_user())
        (self.users / multiuser.POLICY_NAME).unlink()
        with self.assertRaisesRegex(ValueError, "回退"):
            multiuser.enabled(self.root)

    def test_false_or_unrecognized_policy_never_switches_to_legacy(self):
        for policy in ({"schema": 1, "enabled": False}, {"schema": 2, "enabled": True}, {}):
            gateway.write_json(self.users / multiuser.POLICY_NAME, policy)
            with self.subTest(policy=policy), self.assertRaises(ValueError):
                multiuser.enabled(self.root)

    def test_duplicate_native_identity_or_credential_is_rejected(self):
        for change in ({"key_id": "key_alice"}, {"token": fixture_user()["token"]}):
            gateway.write_json(self.users / "alice.json", fixture_user())
            gateway.write_json(self.users / "bob.json", fixture_user("bob", **change))
            with self.subTest(change=change), self.assertRaises(ValueError):
                multiuser.load_users(self.root)

    def test_symlink_user_cannot_import_an_external_record(self):
        elsewhere = self.root / "external.json"
        gateway.write_json(elsewhere, fixture_user())
        (self.users / "alice.json").symlink_to(elsewhere)
        with self.assertRaises(ValueError):
            multiuser.load_users(self.root)

    def test_filename_must_match_identity_in_backed_up_record(self):
        gateway.write_json(self.users / "bob.json", fixture_user())
        with self.assertRaises(ValueError):
            multiuser.load_users(self.root)


class UserLifecycleTests(ManagerFixture):
    def test_creation_stays_read_only_until_account_models_and_both_limits_are_set(self):
        record = self.add_user()
        commands = self.native_events()
        self.assertIn("--read-only", commands[0])
        full = commands.index(("gateway-key", "access", record["key_id"], "full"))
        before_full = commands[:full]
        self.assertTrue(any(command[1] == "accounts" for command in before_full))
        self.assertTrue(any(command[1] == "models" for command in before_full))
        self.assertTrue(any(command[1] == "limit" and "day" in command for command in before_full))
        self.assertTrue(any(command[1] == "limit" and "month" in command for command in before_full))
        self.assertEqual(self.native(record)["accounts"], ["anthropic/key-stable-a"])
        self.assertEqual(record["resolved_account"], "anthropic/key-stable-a")
        self.assertEqual(self.native(record)["models"], ["anthropic/*"])
        self.assertTrue(self.g.can_call(record["token"]))
        self.assertEqual(stat.S_IMODE((self.users / "alice.key").stat().st_mode), 0o600)
        self.assertNotIn(record["token"], " ".join(" ".join(command) for command in commands))

    def test_failed_permission_setup_never_publishes_a_usable_key(self):
        def fail_accounts(args):
            if args[1] == "accounts":
                raise RuntimeError("account unavailable")
        self.g.before = fail_accounts
        with self.assertRaises(RuntimeError):
            self.manager.add(new_user_args())
        record = self.manager.record("alice")
        self.assertEqual(record["status"], "disabled")
        self.assertTrue(self.native(record)["readOnly"])
        self.assertFalse(self.g.can_call(record["token"]))
        self.assertFalse((self.users / "alice.key").exists())
        self.assertFalse(any(command[1:] == ("access", record["key_id"], "full") for command in self.native_events()))

    def test_interrupted_create_with_only_daily_limit_recovers_both_windows(self):
        def fail_month(args):
            if args[1] == "limit" and "month" in args:
                raise RuntimeError("interrupted monthly setup")
        self.g.before = fail_month
        with self.assertRaises(RuntimeError):
            self.manager.add(new_user_args())
        record = self.manager.record("alice")
        self.assertEqual([row["period"] for row in self.g.limits(self.native(record))], ["day"])
        self.g.before = None
        self.manager.activate("alice")
        limits = {row["period"]: row for row in self.g.limits(self.native(record))}
        self.assertEqual(set(limits), {"day", "month"})
        self.assertEqual(limits["day"]["tokens"], 200000)
        self.assertEqual(limits["month"]["cost"], 20)
        self.assertTrue(limits["day"]["cacheReads"])

    def test_rotation_preserves_native_identity_history_and_window_boundaries(self):
        original = self.add_user()
        state = self.native(original)
        self.g.usage[original["key_id"]] = 123456
        for limit in self.g.limits(state):
            limit["since"] = "2026-11-01T00:00:00Z"
        self.g.persist()
        self.manager.rotate("alice")
        rotated = self.manager.record("alice")
        self.assertEqual(rotated["key_id"], original["key_id"])
        self.assertNotEqual(rotated["token"], original["token"])
        self.assertEqual(self.native(rotated)["secret"], rotated["token"])
        self.assertEqual(self.g.usage[rotated["key_id"]], 123456)
        self.assertTrue(all(limit["since"] == "2026-11-01T00:00:00Z" for limit in self.g.limits(self.native(rotated))))
        self.assertFalse(self.g.can_call(original["token"]))
        self.assertTrue(self.g.can_call(rotated["token"]))

    def test_rotation_failure_before_native_mutation_can_be_reconciled(self):
        original = self.add_user()
        def fail_rotate(args):
            if args[1] == "rotate":
                raise RuntimeError("connection lost before rotate")
        self.g.before = fail_rotate
        with self.assertRaises(RuntimeError):
            self.manager.rotate("alice")
        interrupted = self.manager.record("alice")
        self.assertEqual(interrupted["status"], "disabled")
        self.assertFalse(self.g.can_call(original["token"]))
        self.g.before = None
        self.manager.activate("alice")
        recovered = self.manager.record("alice")
        self.assertEqual(self.native(recovered)["secret"], recovered["token"])
        self.assertTrue(self.g.can_call(recovered["token"]))

    def test_rotation_unknown_result_after_native_mutation_does_not_reset_history(self):
        original = self.add_user()
        self.g.usage[original["key_id"]] = 100
        def fail_after_rotate(args):
            if args[1] == "rotate":
                raise RuntimeError("connection lost after rotate")
        self.g.after = fail_after_rotate
        with self.assertRaises(RuntimeError):
            self.manager.rotate("alice")
        interrupted = self.manager.record("alice")
        self.assertEqual(self.native(interrupted)["secret"], interrupted["token"])
        self.assertFalse(self.g.can_call(interrupted["token"]))
        self.g.after = None
        self.manager.activate("alice")
        self.assertEqual(self.g.usage[original["key_id"]], 100)
        self.assertTrue(self.g.can_call(self.manager.record("alice")["token"]))

    def test_sync_uses_persisted_stable_account_not_reassigned_display_alias(self):
        original = self.add_user()
        self.g.aliases["anthropic/alice@example.com"] = "anthropic/key-stable-b"
        self.manager.sync()
        self.assertEqual(self.native(original)["accounts"], ["anthropic/key-stable-a"])
        self.assertEqual(self.manager.record("alice")["resolved_account"], "anthropic/key-stable-a")

    def test_deleted_bound_account_fails_closed_instead_of_rebinding_alias(self):
        original = self.add_user()
        self.g.account_ids.remove("anthropic/key-stable-a")
        self.g.aliases["anthropic/alice@example.com"] = "anthropic/key-stable-b"
        with self.assertRaises(ValueError):
            self.manager.sync()
        self.assertFalse(self.g.edge_running)
        self.assertTrue(self.native(original)["readOnly"])

    def test_limits_failure_leaves_user_disabled_and_preserves_usage(self):
        original = self.add_user()
        self.g.usage[original["key_id"]] = 180000
        def fail_month(args):
            if args[1] == "limit" and "month" in args:
                raise RuntimeError("new quota rejected")
        self.g.before = fail_month
        with self.assertRaises(RuntimeError):
            self.manager.limits(limits_args(daily_tokens=100000, monthly_cost="10.00"))
        self.assertEqual(self.manager.record("alice")["status"], "disabled")
        self.assertTrue(self.native(original)["readOnly"])
        self.assertFalse(self.g.can_call(original["token"]))
        self.assertEqual(self.g.usage[original["key_id"]], 180000)

    def test_disable_then_activate_keeps_binding_and_hides_key_when_disabled(self):
        original = self.add_user()
        self.manager.disable("alice")
        self.assertFalse(self.g.can_call(original["token"]))
        self.assertFalse((self.users / "alice.key").exists())
        with self.assertRaises(ValueError):
            self.manager.show("alice")
        self.manager.activate("alice")
        self.assertTrue(self.g.can_call(original["token"]))
        self.assertEqual(self.native(original)["accounts"], [original["resolved_account"]])

    def test_remove_preserves_audit_identity_and_does_not_reuse_username(self):
        original = self.add_user()
        self.g.usage[original["key_id"]] = 55
        self.manager.remove("alice")
        removed = self.manager.record("alice")
        self.assertEqual(removed["status"], "revoked")
        self.assertEqual(removed["token"], "")
        self.assertEqual(removed["key_id"], original["key_id"])
        self.assertEqual(self.g.usage[original["key_id"]], 55)
        self.assertFalse(self.g.can_call(original["token"]))
        with self.assertRaises(ValueError):
            self.manager.add(new_user_args())

    def test_ingress_validation_failure_stops_edge_and_keeps_policy(self):
        self.g.compose_failure = lambda args: args[:5] == ("exec", "-T", "edge", "nginx", "-c") and "-t" in args
        with self.assertRaises(RuntimeError):
            self.manager.refresh_ingress()
        self.assertFalse(self.g.edge_running)
        self.assertTrue(multiuser.enabled(self.root))

    def test_user_corrections_work_with_ingress_stopped_and_never_start_it(self):
        original = self.add_user()
        self.g.edge_running = False
        self.g.events.clear()
        self.manager.disable("alice")
        self.assertTrue(self.native(original)["readOnly"])
        self.manager.rotate("alice")
        changed = self.manager.record("alice")
        self.assertNotEqual(original["token"], changed["token"])
        self.assertEqual(changed["status"], "disabled")
        self.assertEqual(self.native(changed)["secret"], changed["token"])
        self.manager.activate("alice")
        self.assertEqual(self.manager.record("alice")["status"], "active")
        self.assertFalse(self.g.can_call(changed["token"]))
        self.manager.remove("alice")
        self.assertNotIn(original["key_id"], self.g.keys)
        self.assertFalse(self.g.edge_running)
        commands = [event[1] for event in self.g.events if event[0] == "compose"]
        self.assertTrue(commands)
        self.assertTrue(all(command[0] == "ps" for command in commands))

    def test_unknown_or_failed_status_is_not_mistaken_for_stopped_ingress(self):
        for code, stdout in [(1, b""), (0, b"unknown\n"), (0, b"magpie\nmagpie\n"),
                             (0, b"magpie\n \n"), (0, b"\xff"), (0, "")]:
            with self.subTest(code=code, output_type=type(stdout).__name__):
                self.g.edge_running = True
                self.g.status_override = subprocess.CompletedProcess([], code, stdout, b"")
                with self.assertRaises(ValueError): self.manager.refresh_ingress()
                self.assertFalse(self.g.edge_running)
        self.g.status_override = None
        self.g.edge_running = True
        self.g.compose_failure = lambda args: args[0] == "ps"
        with self.assertRaises(RuntimeError): self.manager.refresh_ingress()
        self.assertFalse(self.g.edge_running)

    def test_paused_or_restarting_edge_is_not_mistaken_for_stopped(self):
        for state in ("paused", "restarting", "dead", "removing"):
            with self.subTest(state=state):
                self.g.edge_running = True
                raw = json.dumps([{"Service": "edge", "State": state}]).encode()
                self.g.status_override = subprocess.CompletedProcess([], 0, raw, b"")
                with self.assertRaises(ValueError): self.manager.refresh_ingress()
                self.assertFalse(self.g.edge_running)
        # Compose also supports NDJSON; stopped is explicit in this result.
        self.g.status_override = subprocess.CompletedProcess([], 0,
            b'{"Service":"magpie","State":"running"}\n{"Service":"edge","State":"exited"}\n', b"")
        self.manager.refresh_ingress()
        self.assertFalse(self.g.edge_running)

    def test_running_ingress_still_validates_and_reloads_and_bootstrap_still_starts(self):
        self.manager.refresh_ingress()
        commands = [event[1] for event in self.g.events if event[0] == "compose"]
        self.assertTrue(any(command[-1] == "-t" for command in commands))
        self.assertTrue(any(command[-2:] == ("-s", "reload") for command in commands))
        self.g.edge_running = False
        self.g.events.clear()
        self.manager.refresh_ingress(bootstrap=True)
        commands = [event[1] for event in self.g.events if event[0] == "compose"]
        self.assertTrue(self.g.edge_running)
        self.assertTrue(any(command[0] == "up" for command in commands))
        self.assertTrue(any(command[-2:] == ("-s", "reload") for command in commands))

    def test_enable_security_probe_failure_stops_edge_and_never_reverts_policy(self):
        (self.users / multiuser.POLICY_NAME).unlink()
        self.core.security_probe.side_effect = RuntimeError("anonymous call was accepted")
        with self.assertRaises(RuntimeError):
            self.manager.enable()
        self.assertFalse(self.g.edge_running)
        self.assertTrue(multiuser.enabled(self.root))

    def test_native_state_identity_mismatch_is_not_accepted_by_local_record(self):
        original = self.add_user()
        self.native(original)["name"] = "unrelated-key"
        self.g.persist()
        before = copy.deepcopy(self.native(original))
        with self.assertRaises(ValueError):
            self.manager.activate("alice")
        self.assertEqual(self.native(original), before)

    def test_remove_never_deletes_native_key_before_checking_its_identity(self):
        original = self.add_user()
        self.native(original)["name"] = "unrelated-key"
        self.g.persist()
        before = copy.deepcopy(self.native(original))
        with self.assertRaises(ValueError):
            self.manager.remove("alice")
        self.assertEqual(self.native(original), before)
        self.assertEqual(self.manager.record("alice")["status"], "active")

    def test_native_state_symlink_is_rejected(self):
        original = self.add_user()
        target = self.root / "outside.json"
        self.g.native_file.rename(target)
        self.g.native_file.symlink_to(target)
        with self.assertRaises(ValueError):
            self.manager.native_state(original)


class MultiuserBackupTests(unittest.TestCase):
    def test_failed_restore_restores_the_original_marker_with_the_old_state(self):
        from test_gateway import initialized_root
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            current = initialized_root(root / "current", "private")
            source = initialized_root(root / "source", "private")
            install_managed_user(source.root)
            archive = root / "multiuser.tar.gz"
            gateway.create_tar(archive, source.root)
            staged = root / "stage"
            staged.mkdir()
            gateway.safe_extract(archive, staged)
            marker = current.root / ".gateway-kit"
            original_marker = marker.read_bytes()
            original_state = (current.root / "state/magpie/record").read_bytes()

            def fail_render_after_marker_upgrade():
                self.assertEqual(marker.read_text(), multiuser.MULTI_MARKER)
                raise RuntimeError("restore image rendering failed")

            with mock.patch.object(gateway.os, "chown"), mock.patch.object(current, "compose"), mock.patch.object(current, "render", side_effect=fail_render_after_marker_upgrade):
                with self.assertRaisesRegex(RuntimeError, "rendering failed"):
                    current.replace_state(staged, reason="restore")
            self.assertEqual(marker.read_bytes(), original_marker)
            self.assertEqual((current.root / "state/magpie/record").read_bytes(), original_state)
            self.assertFalse(multiuser.enabled(current.root))
            current.require_initialized()

    def test_managed_snapshot_keeps_users_and_validates_restored_binding(self):
        # Import the existing real archive fixture instead of inventing a
        # second backup format. Only ownership calls need a sandbox mock.
        from test_gateway import initialized_root
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            controller = initialized_root(root / "deployment", "private")
            install_managed_user(controller.root)
            archive = root / "valid.tar.gz"
            gateway.create_tar(archive, controller.root)
            with tarfile.open(archive) as saved:
                self.assertIn("users/alice.json", saved.getnames())
                self.assertIn("users/" + multiuser.POLICY_NAME, saved.getnames())
            target = root / "restored"
            target.mkdir()
            gateway.safe_extract(archive, target)
            self.assertTrue(multiuser.enabled(target))
            self.assertEqual(multiuser.load_users(target)[0]["resolved_account"], "anthropic/key-stable-a")

    def test_corrupt_backed_up_user_cannot_restore_with_broadened_model_scope(self):
        from test_gateway import initialized_root
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            controller = initialized_root(root / "deployment", "private")
            users = controller.root / "users"
            users.mkdir()
            gateway.write_json(users / multiuser.POLICY_NAME, {"schema": 1, "enabled": True})
            gateway.write_json(users / "alice.json", fixture_user(models=["openai/*"]))
            archive = root / "invalid.tar.gz"
            gateway.create_tar(archive, controller.root)
            target = root / "restored"
            target.mkdir()
            with self.assertRaises((ValueError, gateway.DeployError)):
                gateway.safe_extract(archive, target)

    def test_drifted_native_scope_is_refused_before_restore_or_ingress_publication(self):
        from test_gateway import initialized_root
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            controller = initialized_root(root / "deployment", "private")
            _, native, native_path = install_managed_user(controller.root)
            # The control record says one account, while the native key was
            # widened to every account. Merely validating users/*.json fails
            # to catch this mismatch in a restore or ordinary restart.
            native["accounts"] = []
            gateway.write_json(native_path, [native])
            archive = root / "drifted.tar.gz"
            gateway.create_tar(archive, controller.root)
            restored = root / "restore-stage"
            restored.mkdir()
            with self.assertRaises(ValueError):
                gateway.safe_extract(archive, restored)

            ingress = controller.root / "generated/nginx.conf"
            ingress.write_text("last validated configuration\n")
            with mock.patch.object(gateway.os, "chown"), mock.patch.object(controller, "ensure_engine"), mock.patch.object(controller, "compose") as compose:
                with self.assertRaises(ValueError):
                    controller.up()
            self.assertEqual(ingress.read_text(), "last validated configuration\n")
            self.assertTrue(any(call.args[0] == "stop" and "edge" in call.args for call in compose.call_args_list))
            self.assertFalse(any(call.args[0] == "up" for call in compose.call_args_list))

    def test_v1_restore_cannot_downgrade_multiuser_or_move_current_state(self):
        from test_gateway import archive_bytes, configuration, initialized_root
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            controller = initialized_root(root / "deployment", "private")
            install_managed_user(controller.root)
            (controller.root / "compose.json").write_text("{}")
            old_archive = root / "legacy.tar.gz"
            old_archive.write_bytes(archive_bytes(config=configuration("private")))
            stage = root / "legacy-stage"
            stage.mkdir()
            gateway.safe_extract(old_archive, stage)
            self.assertFalse(multiuser.enabled(stage))
            before = {str(path.relative_to(controller.root)): path.read_bytes()
                      for path in controller.root.rglob("*") if path.is_file()}
            with mock.patch.object(controller, "compose") as compose, mock.patch.object(controller, "running_services") as running, mock.patch.object(gateway.os, "replace") as move:
                with self.assertRaisesRegex(Exception, "旧版备份"):
                    controller.replace_state(stage, reason="restore")
            move.assert_not_called()
            compose.assert_not_called()
            running.assert_not_called()
            after = {str(path.relative_to(controller.root)): path.read_bytes()
                     for path in controller.root.rglob("*") if path.is_file()}
            self.assertEqual(after, before)
            self.assertTrue(multiuser.enabled(controller.root))
            self.assertTrue((stage / "state/magpie/record").exists())


if __name__ == "__main__":
    unittest.main()

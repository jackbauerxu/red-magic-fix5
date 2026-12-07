"""Managed-role schedules plus real, inert source-cache transactions.

Only GitHub transport and the OS scheduler are replaced with deterministic
doubles. No host task is installed, no remote repository is executed, and no
provider or runtime credential is needed by this maintenance path.
"""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import plistlib
import tempfile
import unittest
from unittest import mock

from provisioning import managed_maintenance as maintenance
from provisioning import update_schedule as schedule
from provisioning import update_sources as sources
from provisioning.common import SetupError, lock, private_dir, write_json
from tests import test_update_schedule as scheduler_fixtures
from tests import test_update_sources as source_fixtures


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="red-magic-maintenance-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.state = private_dir(self.root / "audit state %u $TOKEN")
        self.toolkit = private_dir(self.root / 'release space "quoted" %h $HOME 中文')
        for name in ("oneclick.py", "gateway.py", "install.sh", "bootstrap.sh"):
            (self.toolkit / name).write_text("# fixed offline coordinator fixture\n")
        private_dir(self.toolkit / "provisioning")
        (self.toolkit / "provisioning/managed_maintenance.py").write_text("# imported module fixture\n")
        self.manifest()
        self.units = self.root / "units"
        self.backend = "systemd-user"
        self.scheduler = scheduler_fixtures.Scheduler(self.units)
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(mock.patch.object(schedule, "_unit_directory", return_value=self.units))
        self.stack.enter_context(mock.patch.object(schedule, "_managed_home", return_value=str(self.root / "home")))
        self.stack.enter_context(mock.patch.object(schedule, "_host", side_effect=lambda role: (self.backend, os.geteuid())))
        self.stack.enter_context(mock.patch.object(schedule, "_tool", side_effect=lambda name: "/fake/" + name))
        self.stack.enter_context(mock.patch.object(schedule, "_python", return_value="/private/python path/bin/python3"))
        self.stack.enter_context(mock.patch.object(schedule, "_run", side_effect=self.scheduler))
        self.installation("audit")

    def manifest(self):
        files = sorted(item for item in self.toolkit.rglob("*") if item.is_file() and item.name != "SHA256SUMS")
        (self.toolkit / "SHA256SUMS").write_text("".join(hashlib.sha256(item.read_bytes()).hexdigest() + "  "
            + item.relative_to(self.toolkit).as_posix() + "\n" for item in files))

    def installation(self, role):
        if role == "audit":
            write_json(self.state / "installation.json", {"schema": 1, "kind": "red-magic-audit-installation-v1",
                       "state_dir": str(self.state), "status": "prepared"})
        else:
            private_dir(self.state / "instance")
            write_json(self.state / "instance/instance.json", {"schema": 1, "format": "red-magic-desk-instance-v1",
                       "build_complete": True})

    def configure(self, role="audit", **kwargs):
        return maintenance.configure(self.state, self.toolkit, role, **kwargs)

    def policy(self):
        return json.loads((self.state / "maintenance/policy.json").read_text())

    def discovered(self, component, commit):
        return {"component": component, "repository": sources.CATALOG[component]["repository"],
                "channel": sources.CATALOG[component]["channel"], "ref": "main", "tag": None,
                "commit": commit, "checked_at": "2026-11-22T00:00:00+00:00",
                "runtime_applied": False, "publisher_signature_verified": False}

    def download(self, target, repository, commit):
        content = source_fixtures.tar_bytes(repository, commit)
        target.write_bytes(content)
        target.chmod(0o600)
        return len(content), hashlib.sha256(content).hexdigest()

    def check(self, role="audit", commit=source_fixtures.FIRST):
        with mock.patch.object(sources, "_discover", side_effect=lambda component, _: self.discovered(component, commit)), \
             mock.patch.object(sources, "_download_archive", side_effect=self.download) as download:
            result = maintenance.run(self.state, role)
        return result, download


class ScheduleTests(Fixture):
    def test_audit_schedule_uses_persistent_role_entry_and_no_secret_parameters(self):
        result = self.configure()
        self.assertEqual(result["status"], "enabled")
        self.assertTrue(result["enabled"])
        self.assertTrue(result["scheduler_active"])
        self.assertFalse(result["runtime_applied"])
        self.assertFalse(result["automatic_runtime_updates"])
        self.assertEqual(result["schedule"]["command"], ["/fake/env", "-i", "HOME=" + str(self.root / "home"),
            "PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C.UTF-8", "/private/python path/bin/python3", "-E", "-s",
            str(self.toolkit / "oneclick.py"), "audit", "--state-dir", str(self.state),
            "--action", "update-check", "--no-prompt"])
        self.assertEqual(self.policy()["components"], list(sources.CATALOG))
        self.assertEqual(len(self.policy()["components"]), 17)
        service = next(self.units.glob("*.service")).read_text()
        self.assertIn("Description=Red Magic", service)
        self.assertIn("StandardOutput=null", service)
        self.assertIn("StandardError=null", service)
        self.assertIn("UnsetEnvironment=LD_PRELOAD LD_LIBRARY_PATH", service)
        self.assertIn("%%h", service)
        self.assertIn("$$HOME", service)
        self.assertIn('\\"quoted\\"', service)
        self.assertTrue(result["schedule"]["job_name"].startswith("red-magic-updates-audit-"))
        timer = next(self.units.glob("*.timer")).read_text()
        self.assertIn("OnCalendar=*-*-* 03:30:00", timer)
        self.assertIn("Persistent=true", timer)
        self.assertIn("RandomizedDelaySec=30min", timer)
        self.assertIsNone(maintenance.status(self.state, "audit")["last_check"])

    def test_desk_has_distinct_role_and_requires_completed_build(self):
        self.installation("desk")
        result = self.configure("desk")
        self.assertEqual(result["schedule"]["command"][9], "desk")
        self.assertTrue(result["schedule"]["job_name"].startswith("red-magic-updates-desk-"))
        self.assertEqual(result["status"], "enabled")

    def test_no_manager_retains_manual_check_policy_without_claiming_enabled(self):
        self.scheduler.available = False
        result = self.configure()
        self.assertEqual(result["status"], "action_required")
        self.assertFalse(result["enabled"])
        self.assertFalse(result["scheduler_active"])
        self.assertEqual(result["schedule"]["reason"], "systemd_user_manager_unavailable")
        self.assertFalse(self.units.exists())
        report, downloaded = self.check()
        self.assertEqual(report["status"], "synced")
        self.assertEqual(downloaded.call_count, 17)
        current = maintenance.status(self.state, "audit")
        self.assertEqual(current["status"], "action_required")
        self.assertEqual(current["last_check"]["status"], "synced")
        self.scheduler.available = True
        self.assertEqual(self.configure()["status"], "enabled")

    def test_false_manager_success_does_not_claim_schedule_ready(self):
        self.scheduler.lie_active = True
        result = self.configure()
        self.assertEqual(result["status"], "action_required")
        self.assertFalse(result["scheduler_active"])
        self.assertEqual(result["schedule"]["reason"], "scheduler_activation_failed")

    def test_second_configure_preserves_explicit_time(self):
        self.configure(hour=6, minute=12)
        before = self.policy()
        result = self.configure()
        self.assertEqual((result["schedule"]["hour"], result["schedule"]["minute"]), (6, 12))
        self.assertEqual(self.policy(), before)

    def test_status_and_disable_do_not_require_healthy_runtime(self):
        self.configure()
        (self.state / "installation.json").unlink()
        self.assertEqual(maintenance.status(self.state, "audit")["status"], "enabled")
        result = maintenance.disable(self.state, "audit")
        self.assertEqual(result["status"], "disabled")
        self.assertFalse(result["scheduler_active"])
        self.assertTrue((self.state / "maintenance/policy.json").exists())

    def test_disable_does_not_interrupt_a_running_check(self):
        self.configure()
        with lock(self.state / "maintenance"):
            result = maintenance.disable(self.state, "audit")
        self.assertEqual(result["status"], "disabled")
        self.assertFalse(result["schedule"]["running_update_interrupted"])
        self.assertFalse(any("stop" in call for call in self.scheduler.calls))

    def test_manual_check_still_allowed_with_disabled_timer(self):
        self.configure()
        maintenance.disable(self.state, "audit")
        result, _ = self.check()
        self.assertEqual(result["status"], "synced")
        self.assertEqual(maintenance.status(self.state, "audit")["status"], "disabled")

    def test_disable_without_manager_does_not_report_disabled(self):
        self.configure()
        self.scheduler.available = False
        self.assertEqual(maintenance.disable(self.state, "audit")["status"], "action_required")

    def test_modified_unit_is_not_replaced_or_disabled(self):
        self.configure()
        target = next(self.units.glob("*.service"))
        target.write_text("# operator modified\n")
        for operation in (self.configure, lambda: maintenance.status(self.state, "audit"),
                          lambda: maintenance.disable(self.state, "audit")):
            with self.assertRaises(SetupError):
                operation()
        self.assertEqual(target.read_text(), "# operator modified\n")

    def test_mac_audit_schedule_has_null_logs_and_exact_arguments(self):
        self.backend = "launchd-user"
        result = self.configure()
        value = plistlib.loads(next(self.units.glob("*.plist")).read_bytes())
        self.assertEqual(value["ProgramArguments"], result["schedule"]["command"])
        self.assertEqual(value["StandardOutPath"], "/dev/null")
        self.assertEqual(value["StandardErrorPath"], "/dev/null")
        self.assertEqual(value["EnvironmentVariables"]["DYLD_INSERT_LIBRARIES"], "")
        self.assertEqual(value["ProgramArguments"][:2], ["/fake/env", "-i"])
        self.assertTrue(result["schedule"]["requires_logged_in_gui_session"])
        self.assertFalse(result["schedule"]["persistent_across_logout"])
        self.assertFalse((self.state / "scheduler/stdout.log").exists())


class CacheTests(Fixture):
    def test_all_seventeen_archives_are_checked_but_runtime_and_private_files_untouched(self):
        self.configure()
        engine = self.state / "live-engine"
        engine.write_bytes(b"RUNNING_ENGINE_MUST_STAY")
        credential = self.state / "provider-secret.key"
        credential.write_bytes(b"DO_NOT_READ_OR_REPORT")
        result, download = self.check()
        self.assertEqual(result["status"], "synced")
        self.assertTrue(result["completion_verified"])
        self.assertEqual(download.call_count, 17)
        self.assertEqual([item["component"] for item in result["results"]], list(maintenance.COMPONENTS))
        self.assertFalse(result["runtime_applied"])
        self.assertFalse(result["archive_extracted"])
        self.assertFalse(result["publisher_signature_verified"])
        self.assertEqual(engine.read_bytes(), b"RUNNING_ENGINE_MUST_STAY")
        self.assertEqual(credential.read_bytes(), b"DO_NOT_READ_OR_REPORT")
        self.assertNotIn("DO_NOT_READ", json.dumps(result))
        self.assertFalse(list((self.state / "maintenance/sources").rglob("README.md")))
        archives = list((self.state / "maintenance/sources").rglob("source.tar.gz"))
        self.assertEqual(len(archives), 17)
        self.assertTrue(all(item.stat().st_mode & 0o777 == 0o600 for item in archives))
        current = maintenance.status(self.state, "audit")
        self.assertEqual(current["last_check"]["status"], "synced")
        self.assertFalse(current["remote_checked"])
        self.assertTrue(all("source_archive" not in item for item in current["source_cache"]))

    def test_unchanged_sources_do_not_redownload(self):
        self.configure()
        self.check()
        result, download = self.check()
        self.assertEqual(download.call_count, 0)
        self.assertTrue(all(item["status"] == "unchanged" for item in result["results"]))

    def test_updates_retain_two_generations_without_live_application(self):
        self.configure()
        self.check()
        self.check(commit=source_fixtures.SECOND)
        result, _ = self.check(commit=source_fixtures.THIRD)
        self.assertTrue(all(item["previous_commit"] == source_fixtures.SECOND for item in result["results"]))
        self.assertEqual(len(list((self.state / "maintenance/sources").rglob("source.tar.gz"))), 34)
        self.assertFalse(result["runtime_applied"])

    def test_partial_network_failure_is_not_up_to_date_and_preserves_old_cache(self):
        self.configure()
        self.check()
        def discover(component, _):
            if component == "cc_desk":
                raise sources.SourceUpdateError("source_network_unavailable")
            return self.discovered(component, source_fixtures.SECOND)
        with mock.patch.object(sources, "_discover", side_effect=discover), \
             mock.patch.object(sources, "_download_archive", side_effect=self.download):
            result = maintenance.run(self.state, "audit")
        self.assertEqual(result["status"], "partial")
        self.assertEqual(next(row for row in result["results"] if row["component"] == "cc_desk")["status"], "error")
        self.assertEqual(next(row for row in result["results"] if row["component"] == "cc_desk")["reason"], "source_network_unavailable")
        pointer = json.loads((self.state / "maintenance/sources/repositories/cc_desk/current.json").read_text())
        self.assertEqual(pointer["current"], source_fixtures.FIRST)
        self.assertEqual(maintenance.status(self.state, "audit")["last_check"]["status"], "partial")

    def test_top_level_failure_journal_contains_no_exception_text(self):
        self.configure()
        with mock.patch.object(sources, "sync_sources", side_effect=OSError("PRIVATE_PROVIDER_TOKEN_VALUE")):
            result = maintenance.run(self.state, "audit")
        self.assertEqual(result["status"], "failed")
        self.assertNotIn("PRIVATE_PROVIDER_TOKEN_VALUE", json.dumps(result))
        self.assertNotIn("PRIVATE_PROVIDER_TOKEN_VALUE", (self.state / "maintenance/last-check.json").read_text())
        self.assertEqual(len(result["results"]), 17)
        self.assertTrue(all(item["previous_cache_preserved"] for item in result["results"]))

    def test_incomplete_or_runtime_mutating_result_is_not_accepted(self):
        self.configure()
        for bad in ({"status": "synced", "runtime_applied": True, "results": []},
                    {"status": "synced", "runtime_applied": False, "results": []}):
            with self.subTest(report=bad), mock.patch.object(sources, "sync_sources", return_value=bad):
                self.assertEqual(maintenance.run(self.state, "audit")["status"], "failed")

    def test_role_wrong_repository_result_is_not_accepted(self):
        self.configure()
        report, _ = self.check()
        report["results"][0]["repository"] = "someone/foreign"
        with mock.patch.object(sources, "sync_sources", return_value=report):
            result = maintenance.run(self.state, "audit")
        self.assertEqual(result["status"], "failed")
        self.assertNotIn("someone/foreign", json.dumps(result))

    def test_read_only_status_has_no_network_check(self):
        self.configure()
        self.check()
        with mock.patch.object(sources, "_open", side_effect=AssertionError("network not allowed")):
            result = maintenance.status(self.state, "audit")
        self.assertFalse(result["remote_checked"])
        self.assertEqual(result["last_check"]["status"], "synced")

    def test_interrupted_check_never_reported_completed(self):
        self.configure()
        with mock.patch.object(sources, "sync_sources", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            maintenance.run(self.state, "audit")
        result = maintenance.status(self.state, "audit")["last_check"]
        self.assertEqual(result["status"], "running")
        self.assertIsNone(result["finished_at"])
        self.assertFalse(result["completion_verified"])
        report, _ = self.check()
        self.assertEqual(report["status"], "synced")

    def test_concurrent_run_refused_before_network(self):
        self.configure()
        with lock(self.state / "maintenance"), \
             mock.patch.object(sources, "sync_sources") as check, self.assertRaises(SetupError):
            maintenance.run(self.state, "audit")
        check.assert_not_called()

    def test_private_cache_symlink_cannot_write_outside_installation(self):
        self.configure()
        outside = private_dir(self.root / "unrelated")
        (self.state / "maintenance/sources").symlink_to(outside, target_is_directory=True)
        report = maintenance.run(self.state, "audit")
        self.assertEqual(report["status"], "failed")
        self.assertEqual(list(outside.iterdir()), [])


class InputTests(Fixture):
    def test_missing_status_and_disable_are_no_write(self):
        missing = self.root / "does-not-exist"
        with mock.patch.object(sources, "sync_sources") as check:
            self.assertEqual(maintenance.status(missing, "audit")["status"], "not_configured")
            self.assertEqual(maintenance.disable(missing, "audit")["status"], "not_configured")
        check.assert_not_called()
        self.assertFalse(missing.exists())
        self.assertFalse(self.units.exists())

    def test_run_without_policy_does_not_create_it(self):
        with mock.patch.object(sources, "sync_sources") as check, self.assertRaises(SetupError):
            maintenance.run(self.state, "audit")
        check.assert_not_called()
        self.assertFalse((self.state / "maintenance").exists())

    def test_invalid_role_rejected_without_mutation(self):
        for role in (None, "server", "desktop", [], True):
            with self.subTest(role=role), self.assertRaises(SetupError):
                self.configure(role)
        self.assertFalse((self.state / "maintenance").exists())

    def test_unprepared_installation_refuses_configuration_before_mutation(self):
        write_json(self.state / "installation.json", {"schema": 1, "kind": "red-magic-audit-installation-v1",
                   "state_dir": str(self.state), "status": "restored_stopped"})
        with self.assertRaises(SetupError):
            self.configure()
        self.assertFalse((self.state / "maintenance").exists())
        self.assertFalse(self.scheduler.calls)

    def test_unbuilt_desk_refuses_schedule(self):
        self.installation("desk")
        write_json(self.state / "instance/instance.json", {"schema": 1, "format": "red-magic-desk-instance-v1",
                   "build_complete": False})
        with self.assertRaises(SetupError):
            self.configure("desk")
        self.assertFalse((self.state / "maintenance").exists())

    def test_mismatched_installation_root_is_not_adopted(self):
        write_json(self.state / "installation.json", {"schema": 1, "kind": "red-magic-audit-installation-v1",
                   "state_dir": "/another/private/installation", "status": "prepared"})
        with self.assertRaises(SetupError):
            self.configure()
        self.assertFalse((self.state / "maintenance").exists())

    def test_missing_or_writable_coordinator_rejected_before_policy(self):
        (self.toolkit / "oneclick.py").chmod(0o666)
        with self.assertRaises(SetupError):
            self.configure()
        (self.toolkit / "oneclick.py").unlink()
        with self.assertRaises(SetupError):
            self.configure()
        self.assertFalse((self.state / "maintenance").exists())

    def test_modified_imported_source_is_rejected_before_policy(self):
        (self.toolkit / "provisioning/managed_maintenance.py").write_text("# modified imported code\n")
        with self.assertRaises(SetupError):
            self.configure()
        self.assertFalse((self.state / "maintenance").exists())
        self.assertFalse(self.scheduler.calls)

    def test_missing_manifest_is_rejected_before_policy(self):
        (self.toolkit / "SHA256SUMS").unlink()
        with self.assertRaises(SetupError):
            self.configure()
        self.assertFalse((self.state / "maintenance").exists())

    def test_imported_code_parent_cannot_be_group_writable(self):
        (self.toolkit / "provisioning").chmod(0o777)
        with self.assertRaises(SetupError):
            self.configure()
        self.assertFalse((self.state / "maintenance").exists())

    def test_generated_worker_never_inherits_or_embeds_caller_secrets(self):
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "private-provider-secret",
                                         "LD_PRELOAD": "private-loader-option", "HTTPS_PROXY": "private-proxy-password"}):
            result = self.configure()
        service = next(self.units.glob("*.service")).read_text()
        self.assertIn('"/fake/env" "-i"', service)
        for value in ("private-provider-secret", "private-loader-option", "private-proxy-password"):
            self.assertNotIn(value, service)
            self.assertNotIn(value, json.dumps(result))

    def test_invalid_time_is_rejected_before_policy(self):
        for hour, minute in ((True, 3), (24, 5), (3, -1), (4, "1")):
            with self.subTest(hour=hour, minute=minute), self.assertRaises(SetupError):
                self.configure(hour=hour, minute=minute)
        self.assertFalse((self.state / "maintenance").exists())

    def test_foreign_maintenance_directory_not_adopted(self):
        private_dir(self.state / "maintenance")
        (self.state / "maintenance/unrelated.txt").write_text("must remain")
        with self.assertRaises(SetupError):
            self.configure()
        self.assertEqual((self.state / "maintenance/unrelated.txt").read_text(), "must remain")
        self.assertFalse((self.state / "maintenance/policy.json").exists())

    def test_policy_binding_and_fixed_components_cannot_be_modified(self):
        self.configure()
        original = self.policy()
        for field, value in (("role", "desk"), ("state_dir", "/other"),
                             ("components", ["cc_desk"]), ("mode", "auto-deploy"), ("created_at", True)):
            with self.subTest(field=field):
                write_json(self.state / "maintenance/policy.json", {**original, field: value})
                for action in (self.configure, lambda: maintenance.run(self.state, "audit"),
                               lambda: maintenance.status(self.state, "audit"), lambda: maintenance.disable(self.state, "audit")):
                    with self.assertRaises(SetupError):
                        action()

    def test_different_role_cannot_manage_existing_policy(self):
        self.configure()
        self.installation("desk")
        for action in (lambda: self.configure("desk"), lambda: maintenance.status(self.state, "desk"),
                       lambda: maintenance.disable(self.state, "desk"), lambda: maintenance.run(self.state, "desk")):
            with self.assertRaises(SetupError):
                action()

    def test_foreign_scheduler_receipt_not_accepted_by_policy(self):
        self.configure()
        file = self.state / "scheduler/schedule.json"
        value = json.loads(file.read_text())
        value["active"]["role"] = "client"
        write_json(file, value)
        for action in (self.configure, lambda: maintenance.status(self.state, "audit"),
                       lambda: maintenance.disable(self.state, "audit")):
            with self.assertRaises(SetupError):
                action()

    def test_corrupt_worker_environment_binding_is_rejected_safely(self):
        self.configure()
        file = self.state / "scheduler/schedule.json"
        original = json.loads(file.read_text())
        for field, value in (("home", "/different/user"), ("env", "relative/env"),
                             ("role", []), ("backend", [])):
            with self.subTest(field=field):
                record = json.loads(json.dumps(original))
                record["active"][field] = value
                write_json(file, record)
                with self.assertRaises(SetupError):
                    maintenance.status(self.state, "audit")

    def test_nonprivate_root_is_rejected_without_repairing_permissions(self):
        self.state.chmod(0o755)
        with self.assertRaises(SetupError):
            self.configure()
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o755)
        self.assertFalse((self.state / "maintenance").exists())

    def test_corrupt_last_check_is_not_represented_as_success(self):
        self.configure()
        self.check()
        file = self.state / "maintenance/last-check.json"
        receipt = json.loads(file.read_text())
        receipt["runtime_applied"] = True
        write_json(file, receipt)
        with self.assertRaises(SetupError):
            maintenance.status(self.state, "audit")

    def test_real_host_checks_for_new_roles(self):
        self.stack.close()
        with mock.patch.object(schedule.platform, "system", return_value="Linux"), \
             mock.patch.object(schedule.os, "geteuid", return_value=0):
            self.assertEqual(schedule._host("audit"), ("systemd-system", 0))
            with self.assertRaises(schedule.ScheduleError):
                schedule._host("desk")
        with mock.patch.object(schedule.platform, "system", return_value="Linux"), \
             mock.patch.object(schedule.os, "geteuid", return_value=1000):
            self.assertEqual(schedule._host("desk"), ("systemd-user", 1000))
            self.assertEqual(schedule._host("audit"), ("systemd-user", 1000))
        with mock.patch.object(schedule.platform, "system", return_value="Darwin"), \
             mock.patch.object(schedule.os, "geteuid", return_value=1000):
            self.assertEqual(schedule._host("audit"), ("launchd-user", 1000))
            self.assertEqual(schedule._host("desk"), ("launchd-user", 1000))


if __name__ == "__main__":
    unittest.main()

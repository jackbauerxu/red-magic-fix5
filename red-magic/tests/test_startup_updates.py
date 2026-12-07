"""Startup synchronization with real private cache/files and fake transport."""
import argparse
import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest import mock

import easy
import oneclick
from provisioning import startup_updates as startup, update_sources as sources
from provisioning.common import SetupError, read_private, write_json


class StartupTests(unittest.TestCase):
    def setUp(self):
        # Executable entrypoints deliberately tighten process umask. Restore
        # the test process baseline so later permission-rejection fixtures can
        # still create deliberately public directories and exercise refusal.
        previous_umask = os.umask(0o022)
        os.umask(previous_umask)
        self.addCleanup(os.umask, previous_umask)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state = self.root / "startup"
        self.commits = {name: hashlib.sha1(name.encode()).hexdigest() for name in startup.COMPONENTS}
        startup._attempted = False
        startup._last_entry = None
        startup._runtime_attempted.clear()
        self.addCleanup(setattr, startup, "_attempted", False)
        self.addCleanup(setattr, startup, "_last_entry", None)
        self.discovered = []
        self.downloaded = []
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(mock.patch.object(sources, "_discover", side_effect=self.discover))
        self.stack.enter_context(mock.patch.object(sources, "_download_archive", side_effect=self.download))

    def discover(self, component, directory, channel=None):
        self.discovered.append(component)
        return {"component": component, "repository": sources.CATALOG[component]["repository"],
                "channel": sources.CATALOG[component]["channel"], "commit": self.commits[component],
                "checked_at": "2026-11-23T00:00:00+00:00", "runtime_applied": False,
                "publisher_signature_verified": False}

    def download(self, target, repository, commit):
        self.downloaded.append((repository, commit))
        root = repository.replace("/", "-") + "-" + commit[:7]
        content = ("fixture " + repository + " " + commit).encode()
        with tarfile.open(target, "w:gz") as archive:
            directory = tarfile.TarInfo(root)
            directory.type = tarfile.DIRTYPE
            archive.addfile(directory)
            entry = tarfile.TarInfo(root + "/README.md")
            entry.size = len(content)
            archive.addfile(entry, io.BytesIO(content))
        target.chmod(0o600)
        raw = target.read_bytes()
        return len(raw), hashlib.sha256(raw).hexdigest()

    def test_explicit_sync_revalidates_every_repository_and_only_downloads_new_commits(self):
        first = startup.run(self.state)
        self.assertFalse(first["every_process_start"])
        self.assertEqual(first["auto_schedule"], "background_with_persistent_cooldown")
        self.assertEqual(tuple(first["components"]), tuple(sources.CATALOG))
        self.assertEqual(len(self.discovered), len(sources.CATALOG))
        self.assertEqual(len(self.downloaded), len(sources.CATALOG))
        self.assertTrue(first["all_repositories_latest"])
        self.assertFalse(first["runtime_all_latest"])
        second = startup.run(self.state)
        self.assertEqual(len(self.discovered), len(sources.CATALOG) * 2)
        self.assertEqual(len(self.downloaded), len(sources.CATALOG))
        self.assertTrue(all(row["status"] == "unchanged" for row in second["results"]))
        self.commits["cc_desk"] = "9" * 40
        third = startup.run(self.state)
        changed = [row for row in third["results"] if row["status"] == "updated"]
        self.assertEqual([row["component"] for row in changed], ["cc_desk"])
        self.assertEqual(changed[0]["commit"], "9" * 40)
        self.assertEqual(len(self.downloaded), len(sources.CATALOG) + 1)
        self.assertFalse(third["upstream_code_executed"])

    def test_failure_is_partial_and_preserves_previous_archive_with_no_false_latest(self):
        startup.run(self.state)
        original = sources.status(self.state / "sources")
        self.commits["cc_desk"] = "8" * 40
        old = self.discover
        def unavailable(component, directory, channel=None):
            if component == "cc_desk":
                raise sources.SourceUpdateError("source_network_unavailable")
            return old(component, directory, channel)
        with mock.patch.object(sources, "_discover", side_effect=unavailable):
            result = startup.run(self.state)
        self.assertEqual(result["status"], "partial")
        self.assertFalse(result["all_repositories_latest"])
        row = next(row for row in result["results"] if row["component"] == "cc_desk")
        self.assertFalse(row["latest_verified"])
        now = sources.status(self.state / "sources")
        self.assertEqual(next(row for row in original["results"] if row["component"] == "cc_desk"),
                         next(row for row in now["results"] if row["component"] == "cc_desk"))

    def test_rate_limit_is_persistent_and_never_claims_latest(self):
        with mock.patch.object(sources, "_discover", side_effect=sources.SourceUpdateError("github_rate_limited", retry_after=2**32)) as discovery:
            first = startup.run(self.state)
            second = startup.run(self.state)
        self.assertEqual(discovery.call_count, 1)
        self.assertEqual(first["status"], "failed")
        self.assertEqual(second["status"], "failed")
        self.assertEqual(len(second["results"]), len(sources.CATALOG))

    def test_missing_or_wrong_repository_receipt_cannot_mark_all_current(self):
        for rows in ([], [{"component": "fake", "repository": "attacker/other", "runtime_applied": False}] * len(sources.CATALOG)):
            with self.subTest(rows=len(rows)), mock.patch.object(sources, "sync_sources", return_value={"runtime_applied": False, "results": rows}):
                result = startup.run(self.state)
                self.assertEqual(result["status"], "failed")
                self.assertFalse(result["all_repositories_latest"])

    def test_status_does_not_create_or_contact_network_and_qualifies_historical_freshness(self):
        missing = self.root / "missing"
        self.assertEqual(startup.status(missing)["status"], "not_run")
        self.assertFalse(missing.exists())
        startup.run(self.state)
        before = len(self.discovered)
        result = startup.status(self.state)
        self.assertEqual(len(self.discovered), before)
        self.assertFalse(result["remote_checked_now"])
        self.assertFalse(result["all_repositories_latest"])
        self.assertTrue(result["all_repositories_latest_at_last_check"])

    def test_corrupt_archive_invalidates_historical_green_status(self):
        startup.run(self.state)
        current = sources.status(self.state / "sources")["results"][0]
        Path(current["source_archive"]).write_bytes(b"corrupt")
        result = startup.status(self.state)
        self.assertFalse(result["cached_archives_intact"])
        self.assertFalse(result["all_repositories_latest_at_last_check"])

    def test_incomplete_running_receipt_is_not_success(self):
        startup.run(self.state)
        report = json.loads(read_private(self.state / "last-run.json"))
        report.update(status="running", all_repositories_latest=False, results=[], finished_at=None)
        report.pop("latest_verified_count")
        report.pop("total_repositories")
        write_json(self.state / "last-run.json", report)
        self.assertFalse(startup.status(self.state)["all_repositories_latest_at_last_check"])

    def test_completed_status_requires_every_unique_repository_receipt(self):
        original = startup.run(self.state)
        rows = original["results"]
        for replacement in ([], rows[:-1], [rows[0]] * len(rows), list(reversed(rows)),
                            rows[:-1] + [None]):
            with self.subTest(rows=len(replacement)):
                changed = copy.deepcopy(original)
                changed["results"] = copy.deepcopy(replacement)
                write_json(self.state / "last-run.json", changed)
                with self.assertRaises(SetupError):
                    startup.status(self.state)

    def test_completed_status_rejects_wrong_identity_channel_or_execution_claim(self):
        original = startup.run(self.state)
        edits = (("component", "unknown"), ("repository", "untrusted/other"),
                 ("channel", "untrusted-channel"), ("runtime_applied", True),
                 ("runtime_applied", 0), ("latest_verified", False), ("latest_verified", 1))
        for key, value in edits:
            with self.subTest(field=key, value=value):
                changed = copy.deepcopy(original)
                changed["results"][0][key] = value
                write_json(self.state / "last-run.json", changed)
                with self.assertRaises(SetupError):
                    startup.status(self.state)

    def test_completed_status_recomputes_counts_and_flags(self):
        original = startup.run(self.state)
        edits = (("status", "partial"), ("status", "failed"), ("status", []),
                 ("latest_verified_count", 0), ("latest_verified_count", True),
                 ("total_repositories", len(startup.COMPONENTS) - 1),
                 ("all_repositories_latest", False), ("all_repositories_latest", 1),
                 ("schema", True), ("runtime_all_latest", True),
                 ("upstream_code_executed", True), ("publisher_signature_verified", True),
                 ("every_process_start", True), ("auto_schedule", "foreground"))
        for key, value in edits:
            with self.subTest(field=key, value=value):
                changed = copy.deepcopy(original)
                changed[key] = value
                write_json(self.state / "last-run.json", changed)
                with self.assertRaises(SetupError):
                    startup.status(self.state)

    def test_completed_status_requires_well_formed_commit_digest_and_size(self):
        original = startup.run(self.state)
        edits = (("status", []), ("commit", "z" * 40), ("commit", None),
                 ("archive_sha256", "not-a-hash"), ("archive_sha256", None),
                 ("archive_bytes", True), ("archive_bytes", "123"),
                 ("archive_bytes", 0), ("archive_bytes", sources.MAX_ARCHIVE + 1))
        for key, value in edits:
            with self.subTest(field=key, value=value):
                changed = copy.deepcopy(original)
                changed["results"][0][key] = value
                write_json(self.state / "last-run.json", changed)
                with self.assertRaises(SetupError):
                    startup.status(self.state)

    def test_same_commit_with_different_archive_digest_or_size_is_not_success(self):
        original = startup.run(self.state)
        for key, value in (("archive_sha256", "0" * 64),
                           ("archive_bytes", original["results"][0]["archive_bytes"] + 1)):
            with self.subTest(field=key):
                changed = copy.deepcopy(original)
                changed["results"][0][key] = value
                write_json(self.state / "last-run.json", changed)
                result = startup.status(self.state)
                self.assertFalse(result["cached_archives_intact"])
                self.assertFalse(result["all_repositories_latest_at_last_check"])
                self.assertFalse(result["all_repositories_latest"])

    def test_incomplete_duplicate_or_foreign_cache_inventory_is_not_success(self):
        startup.run(self.state)
        original = sources.status(self.state / "sources")
        rows = original["results"]
        foreign = copy.deepcopy(rows)
        foreign[0]["repository"] = "untrusted/other"
        for replacement in ([], rows[:-1], rows + [rows[0]], [rows[0]] * len(rows), foreign):
            with self.subTest(rows=len(replacement)):
                changed = copy.deepcopy(original)
                changed["results"] = copy.deepcopy(replacement)
                with mock.patch.object(sources, "status", return_value=changed):
                    result = startup.status(self.state)
                self.assertFalse(result["cached_archives_intact"])
                self.assertFalse(result["all_repositories_latest_at_last_check"])

    def test_forged_cache_inventory_does_not_replace_reading_actual_archive(self):
        startup.run(self.state)
        forged = sources.status(self.state / "sources")
        Path(forged["results"][0]["source_archive"]).unlink()
        with mock.patch.object(sources, "status", return_value=forged):
            result = startup.status(self.state)
        self.assertFalse(result["cached_archives_intact"])
        self.assertFalse(result["all_repositories_latest_at_last_check"])

    def test_cache_rotation_invalidates_old_completed_receipt(self):
        startup.run(self.state)
        first = startup.COMPONENTS[0]
        self.commits[first] = "f" * 40
        sources.sync_sources(self.state / "sources", [first])
        result = startup.status(self.state)
        self.assertFalse(result["cached_archives_intact"])
        self.assertFalse(result["all_repositories_latest_at_last_check"])

    def test_intact_cache_without_remote_check_receipt_is_not_historical_success(self):
        startup.run(self.state)
        (self.state / "sources/last-run.json").unlink()
        result = startup.status(self.state)
        self.assertTrue(result["cached_archives_intact"])
        self.assertFalse(result["all_repositories_latest_at_last_check"])
        self.assertFalse(result["all_repositories_latest"])

    def test_historical_success_requires_matching_complete_source_check(self):
        startup.run(self.state)
        original = json.loads(read_private(self.state / "sources/last-run.json"))
        edits = (("schema", True), ("status", "failed"), ("runtime_applied", True),
                 ("checked_at", "2020-01-01T00:00:00+00:00"),
                 ("checked_at", "2099-01-01T00:00:00+00:00"),
                 ("checked_at", None), ("results", []),
                 ("results", original["results"][:-1]),
                 ("results", [original["results"][0]] * len(startup.COMPONENTS)))
        candidates = [{**copy.deepcopy(original), key: value} for key, value in edits]
        for key, value in (("repository", "untrusted/other"), ("channel", "untrusted"),
                           ("archive_sha256", "0" * 64),
                           ("archive_bytes", original["results"][0]["archive_bytes"] + 1),
                           ("status", "unchanged"), ("latest_verified", False)):
            changed = copy.deepcopy(original)
            changed["results"][0][key] = value
            candidates.append(changed)
        for index, changed in enumerate(candidates):
            with self.subTest(candidate=index):
                write_json(self.state / "sources/last-run.json", changed)
                result = startup.status(self.state)
                self.assertTrue(result["cached_archives_intact"])
                self.assertFalse(result["all_repositories_latest_at_last_check"])
                self.assertFalse(result["all_repositories_latest"])

    def test_replayed_success_after_newer_failed_source_check_is_not_green(self):
        historical = startup.run(self.state)
        with mock.patch.object(sources, "_discover", side_effect=sources.SourceUpdateError("source_network_unavailable")):
            failed = sources.sync_sources(self.state / "sources", startup.COMPONENTS)
        self.assertEqual(failed["status"], "failed")
        write_json(self.state / "last-run.json", historical)
        result = startup.status(self.state)
        self.assertTrue(result["cached_archives_intact"])
        self.assertFalse(result["all_repositories_latest_at_last_check"])
        self.assertFalse(result["all_repositories_latest"])

    def test_partial_and_failed_receipts_remain_historical_failures(self):
        normal = self.discover
        def partial(component, directory, channel=None):
            if component == startup.COMPONENTS[0]:
                raise sources.SourceUpdateError("source_network_unavailable")
            return normal(component, directory, channel)
        for effect, expected in ((partial, "partial"),
                                 (sources.SourceUpdateError("source_network_unavailable"), "failed")):
            with self.subTest(status=expected), mock.patch.object(sources, "_discover", side_effect=effect):
                report = startup.run(self.state)
            self.assertEqual(report["status"], expected)
            actual = startup.status(self.state)
            self.assertFalse(actual["all_repositories_latest_at_last_check"])
            self.assertFalse(actual["remote_checked_now"])
            changed = copy.deepcopy(report)
            changed["results"][0]["latest_verified"] = True
            write_json(self.state / "last-run.json", changed)
            with self.assertRaises(SetupError):
                startup.status(self.state)

    def test_error_receipt_rejects_success_fields_and_invalid_reason(self):
        with mock.patch.object(sources, "_discover", side_effect=sources.SourceUpdateError("source_network_unavailable")):
            original = startup.run(self.state)
        for key, value in (("commit", "a" * 40), ("reason", "unsafe reason"),
                           ("retry_after", True), ("retry_after", -1)):
            with self.subTest(field=key):
                changed = copy.deepcopy(original)
                changed["results"][0][key] = value
                write_json(self.state / "last-run.json", changed)
                with self.assertRaises(SetupError):
                    startup.status(self.state)

    def test_running_receipt_has_no_completed_checks_or_finished_time(self):
        original = startup.run(self.state)
        valid = {**startup._base(), "status": "running", "started_at": original["started_at"],
                 "finished_at": None, "results": [], "all_repositories_latest": False}
        write_json(self.state / "last-run.json", valid)
        current = startup.status(self.state)
        self.assertEqual(current["latest_verified_count"], 0)
        self.assertEqual(current["total_repositories"], len(startup.COMPONENTS))
        self.assertFalse(current["all_repositories_latest_at_last_check"])
        for key, value in (("results", original["results"]), ("finished_at", original["finished_at"]),
                           ("latest_verified_count", len(startup.COMPONENTS)),
                           ("all_repositories_latest", True)):
            with self.subTest(field=key):
                changed = copy.deepcopy(valid)
                changed[key] = value
                write_json(self.state / "last-run.json", changed)
                with self.assertRaises(SetupError):
                    startup.status(self.state)

    def test_report_time_order_and_timezone_are_validated(self):
        original = startup.run(self.state)
        for key, value in (("started_at", None), ("started_at", "not-a-time"),
                           ("started_at", "2026-11-23T00:00:00"),
                           ("finished_at", "2020-01-01T00:00:00+00:00")):
            with self.subTest(field=key):
                changed = copy.deepcopy(original)
                changed[key] = value
                write_json(self.state / "last-run.json", changed)
                with self.assertRaises(SetupError):
                    startup.status(self.state)

    def test_invalid_report_is_rejected_without_writes_or_transport(self):
        original = startup.run(self.state)
        changed = copy.deepcopy(original)
        changed["results"] = []
        write_json(self.state / "last-run.json", changed)
        before = {str(p.relative_to(self.state)): p.read_bytes() for p in self.state.rglob("*") if p.is_file()}
        with mock.patch.object(startup, "write_json") as write, \
                mock.patch.object(sources, "_discover") as discover, \
                mock.patch.object(sources, "_download_archive") as download:
            with self.assertRaises(SetupError):
                startup.status(self.state)
        after = {str(p.relative_to(self.state)): p.read_bytes() for p in self.state.rglob("*") if p.is_file()}
        self.assertEqual(before, after)
        write.assert_not_called()
        discover.assert_not_called()
        download.assert_not_called()

    def test_raw_sync_receipt_rejects_conflicting_summary_and_channel(self):
        startup.run(self.state)
        original = sources.sync_sources(self.state / "sources")
        changed_channel = copy.deepcopy(original)
        changed_channel["results"][0]["channel"] = "untrusted-channel"
        changed_flag = copy.deepcopy(original)
        changed_flag["results"][0]["latest_verified"] = False
        cases = [changed_channel, changed_flag]
        for key, value in (("status", "failed"), ("schema", True)):
            row = copy.deepcopy(original)
            row[key] = value
            cases.append(row)
        for raw in cases:
            with self.subTest(status=raw.get("status")), mock.patch.object(sources, "sync_sources", return_value=raw):
                result = startup.run(self.state)
            self.assertEqual(result["status"], "failed")
            self.assertFalse(result["all_repositories_latest"])

    def test_private_owner_and_existing_unowned_directory_are_enforced(self):
        self.state.mkdir(mode=0o700)
        (self.state / "do-not-touch").write_text("owned elsewhere")
        with self.assertRaises(SetupError):
            startup.run(self.state)
        self.assertEqual((self.state / "do-not-touch").read_text(), "owned elsewhere")
        self.assertEqual(self.discovered, [])

    def test_unsafe_symlink_is_rejected_before_network(self):
        target = self.root / "actual"
        target.mkdir(mode=0o700)
        self.state.symlink_to(target, target_is_directory=True)
        with self.assertRaises(SetupError):
            startup.run(self.state)
        self.assertEqual(self.discovered, [])

    def test_default_path_uses_os_account_not_environment_home(self):
        with mock.patch.object(startup.pwd, "getpwuid", return_value=argparse.Namespace(pw_dir=str(self.root))), mock.patch.dict(os.environ, {"HOME": "/unrelated", "XDG_CONFIG_HOME": "/unrelated"}):
            self.assertEqual(startup.default_state(), self.root / ".config/red-magic/startup-updates")

    def test_entry_schedules_once_per_process_without_sync_or_archive_status(self):
        receipt = {"status": "scheduled", "kind": "sources", "blocking": False,
                   "runtime_applied": False, "all_repositories_latest": False}
        args = argparse.Namespace(command="menu", startup_updates="auto")
        with mock.patch("provisioning.startup_jobs.request", return_value=receipt) as request, \
                mock.patch.object(startup, "run") as run, mock.patch.object(startup, "status") as status:
            self.assertEqual(startup.prepare_entry(args, progress=lambda message: None), receipt)
            self.assertEqual(startup.prepare_entry(args, progress=lambda message: None), receipt)
        request.assert_called_once_with("sources")
        run.assert_not_called()
        status.assert_not_called()
        self.assertEqual(self.discovered, [])
        self.assertEqual(self.downloaded, [])

    def test_queries_backups_and_explicit_offline_never_run(self):
        cases = [argparse.Namespace(command="status"), argparse.Namespace(command="backup"),
                 argparse.Namespace(command="menu", startup_updates="off"),
                 argparse.Namespace(role="desk", action="doctor", offline=True),
                 argparse.Namespace(role="desk", action="outbox-backup"),
                 argparse.Namespace(role="desk", action="transcript-status"),
                 argparse.Namespace(role="audit", action="notification-status"),
                 argparse.Namespace(role="audit", action="semantic-review-status"),
                 argparse.Namespace(role="operations", action="status")]
        with mock.patch("provisioning.startup_jobs.request") as request, mock.patch.object(startup, "run") as run:
            for args in cases:
                self.assertEqual(startup.prepare_entry(args, progress=lambda message: None)["status"], "not_requested")
            run.assert_not_called()
            request.assert_not_called()

    def test_ordinary_start_actions_and_root_rejection(self):
        with mock.patch.object(startup.os, "geteuid", return_value=1000):
            for role, action in (("desk", "start"), ("desk", "use"), ("audit", "serve"),
                                 ("personal", "use"), ("workspace", "connect"), ("channels", "menu")):
                self.assertTrue(startup.should_run(argparse.Namespace(role=role, action=action)))
        with mock.patch.object(startup.os, "geteuid", return_value=0):
            self.assertFalse(startup.should_run(argparse.Namespace(role="desk", action="start")))

    def test_all_auto_entries_only_schedule_without_foreground_update_or_daemon_thread(self):
        cases = [argparse.Namespace(command="menu"), argparse.Namespace(command="web")]
        cases.extend(argparse.Namespace(role=role, action=action) for role, action in (
            ("personal", "use"), ("personal", "install"), ("desk", "use"), ("desk", "start"),
            ("audit", "serve"), ("workspace", "connect"), ("channels", "start"),
            ("workspace-host", "attach"), ("operations", "serve"), ("server", None),
            ("native-client", None), ("client", None), ("local-server", None)))
        receipt = {"status": "scheduled", "blocking": False, "runtime_applied": False,
                   "all_repositories_latest": False}
        with mock.patch.object(startup.os, "geteuid", return_value=1000), \
                mock.patch.object(startup.platform, "system", return_value="Linux"), \
                mock.patch("provisioning.startup_jobs.request", return_value=receipt) as request, \
                mock.patch.object(startup.threading, "Thread") as thread, \
                mock.patch.object(startup, "run") as run, mock.patch.object(startup, "status") as status:
            for args in cases:
                with self.subTest(args=args):
                    startup._attempted = False
                    self.assertEqual(startup.prepare_entry(args, progress=lambda _: None), receipt)
            self.assertEqual(request.call_count, len(cases))
            self.assertTrue(all(call == mock.call("sources") for call in request.call_args_list))
            thread.assert_not_called()
            run.assert_not_called()
            status.assert_not_called()

    def test_scheduler_failure_never_falls_back_to_synchronous_refresh(self):
        with mock.patch("provisioning.startup_jobs.request", side_effect=SetupError("unavailable")), \
                mock.patch.object(startup, "run") as run:
            result = startup.prepare_entry(argparse.Namespace(command="menu"), progress=lambda _: None)
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["blocking"])
        self.assertFalse(result["all_repositories_latest"])
        run.assert_not_called()

    def test_real_oneclick_entry_dispatches_startup_before_role(self):
        from provisioning import audit_cli
        calls = []
        with mock.patch.object(startup, "prepare_entry", side_effect=lambda args: calls.append("startup")), \
             mock.patch.object(audit_cli, "run", side_effect=lambda args, installer: calls.append("role") or 0):
            self.assertEqual(oneclick.main(["audit", "--action", "setup"], startup=True), 0)
        self.assertEqual(calls, ["startup", "role"])

    def test_real_easy_entry_runs_startup_once_before_menu(self):
        calls = []
        with mock.patch.object(easy.sys.stdin, "isatty", return_value=True), \
             mock.patch.object(startup, "prepare_entry", side_effect=lambda args: calls.append("startup")), \
             mock.patch.object(easy.easy_state, "discover", return_value={"installations": [], "issues": []}), \
             mock.patch.object(easy, "install_new", side_effect=lambda **kwargs: calls.append("menu") or None), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(easy.main([], startup=True), 0)
        self.assertEqual(calls, ["startup", "menu"])

    def test_selected_auto_policy_queues_check_without_applying_update_or_restarting(self):
        from provisioning import easy_state
        import updates
        record = {"state_dir": str(self.root / "install"), "status": "complete", "role": "native-client",
                  "identity": "alice", "target": {"profile_name": "alice"}, "updates_state_dir": str(self.root / "updates")}
        write_json(self.root / "updates/policy.json", {"fixture": True})
        policy = {**record, "mode": "auto"}
        receipt = {"status": "scheduled", "kind": "installation_check", "blocking": False,
                   "runtime_applied": False}
        with mock.patch.object(easy_state, "_fresh", return_value=record), \
             mock.patch.object(updates, "load_policy", return_value=policy), \
             mock.patch("provisioning.startup_jobs.request", return_value=receipt) as request, \
             mock.patch.object(updates, "run_updates") as update:
            refreshed = startup.refresh_selected_installation(record, progress=lambda text: None)
            self.assertEqual(refreshed["status"], "scheduled")
            self.assertFalse(refreshed["restart_required"])
            self.assertFalse(refreshed["runtime_applied"])
            self.assertFalse(refreshed["runtime_all_latest"])
            self.assertEqual(startup.refresh_selected_installation(record, progress=lambda text: None)["status"], "already_attempted_this_process")
            request.assert_called_once_with("installation_check", target=self.root / "updates")
            update.assert_not_called()

    def test_selected_check_off_and_missing_policy_do_not_mutate_runtime(self):
        from provisioning import easy_state
        import updates
        record = {"status": "complete", "role": "native-client", "identity": "alice",
                  "target": {"profile_name": "alice"}, "updates_state_dir": str(self.root / "updates")}
        with mock.patch.object(easy_state, "_fresh", return_value=record), \
                mock.patch("provisioning.startup_jobs.request") as request, mock.patch.object(updates, "run_updates") as update:
            self.assertEqual(startup.refresh_selected_installation(record, progress=lambda text: None)["status"], "not_configured")
            write_json(self.root / "updates/policy.json", {"fixture": True})
            for mode in ("check", "off"):
                with mock.patch.object(updates, "load_policy", return_value={**record, "mode": mode}):
                    self.assertEqual(startup.refresh_selected_installation(record, progress=lambda text: None)["status"], "disabled_by_existing_policy")
            update.assert_not_called()
            request.assert_not_called()

    def test_wrong_selected_runtime_identity_is_refused(self):
        from provisioning import easy_state
        import updates
        record = {"status": "complete", "role": "native-client", "identity": "alice",
                  "target": {"profile_name": "alice"}, "updates_state_dir": str(self.root / "updates")}
        write_json(self.root / "updates/policy.json", {"fixture": True})
        with mock.patch.object(easy_state, "_fresh", return_value=record), \
             mock.patch.object(updates, "load_policy", return_value={**record, "identity": "bob", "mode": "auto"}), \
             mock.patch("provisioning.startup_jobs.request") as request, \
             mock.patch.object(updates, "run_updates") as update:
            self.assertEqual(startup.refresh_selected_installation(record, progress=lambda text: None)["status"], "failed")
            update.assert_not_called()
            request.assert_not_called()

    def test_incomplete_installation_never_queues_or_claims_readiness(self):
        from provisioning import easy_state
        with mock.patch.object(easy_state, "_fresh", return_value={"status": "preparing"}), \
                mock.patch("provisioning.startup_jobs.request") as request:
            result = startup.refresh_selected_installation({}, progress=lambda _: None)
        self.assertEqual(result["status"], "not_ready")
        self.assertFalse(result["runtime_all_latest"])
        request.assert_not_called()

    def test_audit_managed_python_reentry_does_not_repeat_or_reenable_startup(self):
        from provisioning import audit_cli, audit_runtime
        for mode in ("auto", "off"):
            args = oneclick.parser().parse_args(["audit", "--action", "serve", "--startup-updates", mode])
            with self.subTest(mode=mode), \
                 mock.patch.object(audit_runtime, "runtime_python", return_value=Path("/trusted/python")), \
                 mock.patch.object(audit_cli.subprocess, "run", return_value=argparse.Namespace(returncode=0)) as child:
                self.assertEqual(audit_cli._reexecute(args, self.root / "audit"), 0)
                command = child.call_args.args[0]
                self.assertEqual(command[command.index("--startup-updates") + 1], "off")


if __name__ == "__main__":
    unittest.main()

"""Pre-use cleanup with synthetic homes; never touches real Claude state."""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
import types
import unittest
from unittest import mock

from provisioning import pre_use_cleanup as cleanup
from provisioning.common import ActionRequired, InputCancelled, SetupError


REAL_UPSTREAM = cleanup._upstream
REAL_HOME = cleanup._home


class Terminal(io.StringIO):
    def isatty(self):
        return True


class CleanupFixture(unittest.TestCase):
    def setUp(self):
        previous = os.umask(0o022)
        os.umask(previous)
        self.addCleanup(os.umask, previous)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name) / "home"
        self.home.mkdir(mode=0o700)
        self.output = Terminal()
        self.out = contextlib.redirect_stdout(self.output)
        self.out.__enter__()
        self.addCleanup(self.out.__exit__, None, None, None)
        self._patch(cleanup.platform, "system", return_value="Darwin")
        self._patch(cleanup.Path, "home", return_value=self.home)
        # Synthetic homes may belong to root in packaging CI. Production root
        # refusal remains covered separately; no real HOME is ever inspected.
        self._patch(cleanup, "_home", return_value=self.home)
        self._patch(cleanup.sys, "stdin", Terminal())
        self.process = self._patch(cleanup, "_process_state", return_value={"active_count": 0, "under_claude": False})
        self.upstream = REAL_UPSTREAM()
        self._patch(cleanup, "_upstream", return_value=self.upstream)
        self.args = types.SimpleNamespace(action="clean", no_prompt=False, pre_use_cleanup="auto", simple=True)

    def _patch(self, target, attribute, *args, **kwargs):
        patcher = mock.patch.object(target, attribute, *args, **kwargs)
        result = patcher.start()
        self.addCleanup(patcher.stop)
        return result

    def write(self, relative, text="fixture"):
        target = self.home / relative
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        target.write_text(text)
        return target

    def seed(self):
        self.write(".claude/cache/item", "cache")
        self.write(".claude/projects/project/history.jsonl", "HISTORY_SENTINEL")
        self.write(".claude/skills/test/SKILL.md", "SKILL_SENTINEL")
        self.write(".claude/settings.json", json.dumps({"env": {"DO_NOT_TRACK": "1", "API_TEST": "PRIVATE_SENTINEL"}}))
        self.write(".claude.json", '{"userID":"ORIGINAL_ID","oauthAccount":{"email":"PRIVATE_SENTINEL"}}')
        self.write(".config/red-magic/personal/claude-config/cache/keep", "PERSONAL_SENTINEL")
        self.write("Library/Application Support/Claude/scratch-workspaces/keep", "DESKTOP_SENTINEL")
        self.write("Library/Logs/Claude/old.log", "log")

    def receipt(self):
        return json.loads((self.home / cleanup.STATE_RELATIVE / "receipt.json").read_text())

    def clean(self, answer="CONFIRM", *, once=False):
        with mock.patch("builtins.input", return_value=answer):
            return cleanup.ensure_before_use(self.args, None) if once else cleanup.run(self.args, None)

    def assert_no_cleanup_writes(self):
        self.assertFalse((self.home / "ClaudeBackups").exists())
        self.assertFalse((self.home / ".Trash").exists())
        self.assertFalse((self.home / cleanup.STATE_RELATIVE).exists())


class CleanupExecutionTests(CleanupFixture):
    def test_safe_cleanup_uses_real_upstream_backup_and_trash_and_preserves_protected_content(self):
        self.seed()
        protected = {p: p.read_bytes() for p in (self.home / ".claude/settings.json", self.home / ".claude.json",
            self.home / ".claude/projects/project/history.jsonl", self.home / ".claude/skills/test/SKILL.md",
            self.home / "Library/Application Support/Claude/scratch-workspaces/keep",
            self.home / ".config/red-magic/personal/claude-config/cache/keep")}
        with mock.patch.object(self.upstream, "rotate_identity") as rotate, \
             mock.patch.object(self.upstream, "probe") as probe, \
             mock.patch.object(self.upstream, "measure_report") as measure:
            self.assertEqual(self.clean(), 0)
        record = self.receipt()
        self.assertEqual(record["status"], "completed")
        self.assertEqual(len(record["moved"]), 2)
        self.assertTrue(record["backup_content_verified"])
        self.assertFalse(record["inference_tested"])
        self.assertFalse(record["risk_operations_enabled"])
        for target, expected in protected.items():
            self.assertEqual(target.read_bytes(), expected)
        backup = Path(record["backup"])
        self.assertEqual((backup / "dot-claude/cache/item").read_text(), "cache")
        self.assertEqual((backup / "claude.json").read_bytes(), protected[self.home / ".claude.json"])
        for moved in record["moved"]:
            self.assertFalse(Path(moved["source"]).exists())
            self.assertTrue(Path(moved["destination"]).exists())
        self.assertNotIn("PRIVATE_SENTINEL", self.output.getvalue())
        self.assertNotIn("PRIVATE_SENTINEL", json.dumps(record))
        rotate.assert_not_called()
        probe.assert_not_called()
        measure.assert_not_called()

    def test_backup_and_receipts_are_private_even_with_public_caller_umask(self):
        self.seed()
        os.umask(0o022)
        self.clean()
        record = self.receipt()
        for root in (Path(record["backup"]), self.home / cleanup.STATE_RELATIVE):
            for target in (root, *root.rglob("*")):
                if target.is_symlink():
                    continue
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700 if target.is_dir() else 0o600)
        self.assertEqual(stat.S_IMODE(Path(record["trash_batch"]).stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((self.home / "ClaudeBackups").stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((self.home / ".Trash").stat().st_mode), 0o700)
        for moved in record["moved"]:
            destination = Path(moved["destination"])
            for target in (destination, *destination.rglob("*")):
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700 if target.is_dir() else 0o600)
        previous = os.umask(0o077)
        self.assertEqual(previous, 0o022)

    def test_protected_symlink_is_copied_as_link_without_copying_external_content(self):
        self.seed()
        external = Path(self.temp.name) / "external"
        external.mkdir()
        (external / "private").write_text("DO_NOT_COPY")
        link = self.home / ".claude/commands"
        link.symlink_to(external, target_is_directory=True)
        self.clean()
        copied = Path(self.receipt()["backup"]) / "dot-claude/commands"
        self.assertTrue(copied.is_symlink())
        self.assertEqual(os.readlink(copied), str(external))
        self.assertEqual((external / "private").read_text(), "DO_NOT_COPY")
        self.assertTrue(link.is_symlink())

    def test_one_explicit_confirm_is_the_only_input_and_backup_precedes_moves(self):
        self.seed()
        events = []
        backup, move = self.upstream.create_backup, self.upstream.move_to_trash
        def make_backup(home):
            self.assert_no_cleanup_writes()
            events.append("backup")
            return backup(home)
        def move_target(*args):
            self.assertEqual(events[0], "backup")
            events.append("move")
            return move(*args)
        with mock.patch("builtins.input", return_value="CONFIRM") as answer, \
             mock.patch.object(self.upstream, "create_backup", side_effect=make_backup), \
             mock.patch.object(self.upstream, "move_to_trash", side_effect=move_target):
            cleanup.run(self.args, None)
        answer.assert_called_once()
        self.assertEqual(events, ["backup", "move", "move"])

    def test_confirmation_cancel_eof_and_interrupt_do_not_modify_anything(self):
        self.seed()
        for value in ("0", "q", "confirm", "", EOFError, KeyboardInterrupt):
            with self.subTest(value=value):
                options = {"side_effect": value} if isinstance(value, type) else {"return_value": value}
                with mock.patch("builtins.input", **options), self.assertRaises(InputCancelled):
                    cleanup.run(self.args, None)
                self.assert_no_cleanup_writes()
                self.assertTrue((self.home / ".claude/cache/item").exists())

    def test_skip_is_recorded_without_backup_or_cache_changes(self):
        self.seed()
        result = self.clean("SKIP", once=True)
        self.assertEqual(result["status"], "skipped_by_user")
        self.assertEqual(self.receipt()["moved"], [])
        self.assertFalse((self.home / "ClaudeBackups").exists())
        self.assertFalse((self.home / ".Trash").exists())
        with mock.patch("builtins.input") as answer, mock.patch.object(cleanup, "_audit") as audit:
            reused = cleanup.ensure_before_use(self.args, None)
        self.assertTrue(reused["reused_previous_decision"])
        audit.assert_not_called()
        answer.assert_not_called()
        self.assertTrue((self.home / ".claude/cache/item").exists())

    def test_successful_first_use_is_not_repeated_but_explicit_clean_rescans(self):
        self.seed()
        self.clean(once=True)
        self.write(".claude/cache/new", "new")
        with mock.patch("builtins.input") as answer:
            result = cleanup.ensure_before_use(self.args, None)
        self.assertTrue(result["reused_previous_decision"])
        answer.assert_not_called()
        self.assertTrue((self.home / ".claude/cache/new").exists())
        self.clean()
        self.assertEqual(self.receipt()["status"], "completed")
        self.assertFalse((self.home / ".claude/cache").exists())

    def test_skip_flag_only_skips_this_attempt_without_saving_a_decision(self):
        self.seed()
        self.args.pre_use_cleanup = "skip"
        self.assertEqual(cleanup.ensure_before_use(self.args, None)["status"], "skipped_this_time")
        self.assert_no_cleanup_writes()

    def test_missing_old_cli_environment_records_not_needed_and_leaves_desktop_data(self):
        desktop = self.write("Library/Application Support/Claude/keep", "desktop")
        with mock.patch("builtins.input") as answer:
            result = cleanup.ensure_before_use(self.args, None)
        self.assertEqual(result["status"], "not_needed")
        self.assertEqual(result["reason"], "no_legacy_cli_directory")
        self.assertEqual(desktop.read_text(), "desktop")
        self.assertFalse((self.home / ".claude").exists())
        answer.assert_not_called()

    def test_no_safe_targets_do_not_create_a_backup_or_request_confirmation(self):
        self.write(".claude/projects/keep", "history")
        with mock.patch("builtins.input") as answer:
            self.clean()
        self.assertEqual(self.receipt()["reason"], "no_targets")
        self.assertFalse((self.home / "ClaudeBackups").exists())
        answer.assert_not_called()

    def test_audit_is_read_only_and_status_does_not_load_upstream_or_probe(self):
        self.seed()
        self.args.action = "audit"
        self.assertEqual(cleanup.run(self.args, None), 0)
        self.assert_no_cleanup_writes()
        self.args.action = "status"
        with mock.patch.object(cleanup, "_upstream") as source, mock.patch.object(cleanup, "_process_state") as processes:
            cleanup.run(self.args, None)
        source.assert_not_called()
        processes.assert_not_called()
        self.assert_no_cleanup_writes()


class CleanupBoundaryTests(CleanupFixture):
    def test_non_macos_does_not_read_home_or_load_cleanup_code(self):
        with mock.patch.object(cleanup.platform, "system", return_value="Linux"), \
             mock.patch.object(cleanup, "_home") as home, mock.patch.object(cleanup, "_upstream") as source:
            self.assertEqual(cleanup.ensure_before_use(self.args, None)["status"], "not_applicable")
        home.assert_not_called()
        source.assert_not_called()

    def test_root_is_refused_before_audit_or_writes(self):
        with mock.patch.object(cleanup.os, "geteuid", return_value=0), self.assertRaises(ActionRequired):
            REAL_HOME()
        self.assert_no_cleanup_writes()

    def test_no_prompt_or_missing_terminal_never_prompts_or_creates_backup(self):
        self.seed()
        for no_prompt in (True, False):
            self.args.no_prompt = no_prompt
            with self.subTest(no_prompt=no_prompt), mock.patch.object(cleanup.sys, "stdin", io.StringIO()), \
                 mock.patch("builtins.input") as answer, self.assertRaises(ActionRequired):
                cleanup.run(self.args, None)
            answer.assert_not_called()
            self.assert_no_cleanup_writes()

    def test_running_claude_blocks_cleanup_and_self_execution_remains_audit_only(self):
        self.seed()
        for under in (False, True):
            self.process.return_value = {"active_count": 1, "under_claude": under}
            with self.subTest(under=under), mock.patch("builtins.input") as answer, self.assertRaises(ActionRequired):
                cleanup.run(self.args, None)
            answer.assert_not_called()
            self.assert_no_cleanup_writes()
        self.args.action = "audit"
        self.assertEqual(cleanup.run(self.args, None), 0)
        self.assert_no_cleanup_writes()

    def test_symlink_target_and_linked_ancestor_are_rejected(self):
        self.seed()
        cache = self.home / ".claude/cache"
        shutil.rmtree(cache)
        cache.symlink_to(self.home / ".claude/projects", target_is_directory=True)
        with self.assertRaises(SetupError):
            self.clean()
        self.assert_no_cleanup_writes()
        cache.unlink()
        self.write(".claude/cache/data", "cache")
        logs = self.home / "Library/Logs"
        shutil.rmtree(logs)
        logs.symlink_to(self.home / ".claude/projects", target_is_directory=True)
        self.write(".claude/projects/Claude/file", "protected")
        with self.assertRaises(SetupError):
            self.clean()
        self.assert_no_cleanup_writes()

    def test_hardlinks_and_special_files_fail_without_cleanup(self):
        self.seed()
        os.link(self.home / ".claude/settings.json", self.home / ".claude/stats-cache.json")
        with self.assertRaises(SetupError):
            self.clean()
        (self.home / ".claude/stats-cache.json").unlink()
        fifo = self.home / ".claude/projects/pipe"
        os.mkfifo(fifo)
        with self.assertRaises(SetupError):
            self.clean()
        self.assert_no_cleanup_writes()

    def test_backup_and_trash_ancestors_cannot_be_links(self):
        self.seed()
        outside = Path(self.temp.name) / "outside"
        outside.mkdir()
        for name in ("ClaudeBackups", ".Trash"):
            link = self.home / name
            link.symlink_to(outside, target_is_directory=True)
            with self.subTest(name=name), self.assertRaises(SetupError):
                self.clean()
            self.assertFalse(list(outside.iterdir()))
            link.unlink()
        self.assert_no_cleanup_writes()

    def test_glob_parent_link_is_rejected_before_upstream_discovery(self):
        self.seed()
        outside = Path(self.temp.name) / "external"
        outside.mkdir()
        (self.home / "Library/Caches").symlink_to(outside, target_is_directory=True)
        with mock.patch.object(self.upstream, "discover") as discover, self.assertRaises(SetupError):
            self.clean()
        discover.assert_not_called()
        self.assert_no_cleanup_writes()

    def test_changed_targets_during_confirmation_require_a_fresh_plan(self):
        self.seed()
        def answer(_):
            self.write(".claude/usage.jsonl", "new target")
            return "CONFIRM"
        with mock.patch("builtins.input", side_effect=answer), self.assertRaises(ActionRequired):
            cleanup.run(self.args, None)
        self.assert_no_cleanup_writes()

    def test_tampered_source_is_rejected_before_execution(self):
        fake = self.write("script.py", "raise RuntimeError('MUST_NOT_EXECUTE')")
        with mock.patch.object(cleanup, "SCRIPT", fake), self.assertRaisesRegex(SetupError, "固定版本"):
            REAL_UPSTREAM()

    def test_invalid_or_foreign_receipt_cannot_bypass_preparation(self):
        self.seed()
        state = self.home / cleanup.STATE_RELATIVE
        state.mkdir(mode=0o700, parents=True)
        target = state / "receipt.json"
        for value in ({"schema": 1, "kind": cleanup.FORMAT, "status": "completed", "home": "/someone-else"},
                      {"schema": 1, "kind": cleanup.FORMAT, "status": [], "home": str(self.home)}):
            target.write_text(json.dumps(value))
            target.chmod(0o600)
            with self.subTest(value=value), self.assertRaises(SetupError):
                cleanup.ensure_before_use(self.args, None)
        self.assertFalse((self.home / "ClaudeBackups").exists())


class CleanupRecoveryTests(CleanupFixture):
    def test_equal_size_backup_corruption_is_detected_before_any_move(self):
        self.seed()
        real = self.upstream.create_backup
        def corrupted(home):
            result = real(home)
            file = result / "dot-claude/cache/item"
            file.write_text("other")
            return result
        with mock.patch.object(self.upstream, "create_backup", side_effect=corrupted), self.assertRaises(ActionRequired):
            self.clean()
        self.assertTrue((self.home / ".claude/cache/item").exists())
        self.assertEqual(self.receipt()["status"], "partial")
        self.assertEqual(self.receipt()["moved"], [])
        self.assertFalse((self.home / ".Trash").exists())

    def test_source_changed_during_backup_is_not_cleaned(self):
        self.seed()
        real = self.upstream.create_backup
        def changed(home):
            result = real(home)
            (home / ".claude/projects/project/history.jsonl").write_text("new history")
            return result
        with mock.patch.object(self.upstream, "create_backup", side_effect=changed), self.assertRaises(ActionRequired):
            self.clean()
        self.assertTrue((self.home / ".claude/cache/item").exists())
        self.assertEqual(self.receipt()["moved"], [])

    def test_process_started_after_backup_stops_before_moving(self):
        self.seed()
        idle = {"active_count": 0, "under_claude": False}
        self.process.side_effect = [idle, idle, idle, {"active_count": 1, "under_claude": False}]
        with self.assertRaises(ActionRequired):
            self.clean()
        self.assertEqual(self.receipt()["status"], "partial")
        self.assertEqual(self.receipt()["moved"], [])
        self.assertTrue((self.home / ".claude/cache/item").exists())

    def test_partial_move_retains_exact_receipt_and_blocks_automatic_start(self):
        self.seed()
        real = self.upstream.move_to_trash
        calls = []
        def interrupted(*args):
            calls.append(args[0])
            if len(calls) == 2:
                raise OSError("PRIVATE_SENTINEL")
            return real(*args)
        with mock.patch.object(self.upstream, "move_to_trash", side_effect=interrupted), self.assertRaises(ActionRequired):
            self.clean()
        partial = self.receipt()
        self.assertEqual(partial["status"], "partial")
        self.assertEqual(len(partial["moved"]), 1)
        self.assertEqual(partial["pending_source"], str(calls[1]))
        self.assertTrue(Path(partial["backup"]).is_dir())
        self.assertTrue(Path(partial["moved"][0]["destination"]).exists())
        with mock.patch.object(cleanup, "_upstream") as source, self.assertRaises(ActionRequired):
            cleanup.ensure_before_use(self.args, None)
        source.assert_not_called()
        self.assertNotIn("PRIVATE_SENTINEL", self.output.getvalue())
        self.assertNotIn("PRIVATE_SENTINEL", json.dumps(partial))
        self.clean()
        self.assertEqual(self.receipt()["status"], "completed")
        self.assertTrue(Path(partial["backup"]).is_dir())
        self.assertTrue(Path(partial["moved"][0]["destination"]).exists())

    def test_move_completed_then_raised_is_reconciled_as_actual_moved(self):
        self.seed()
        real = self.upstream.move_to_trash
        def lost_response(*args):
            real(*args)
            raise OSError("PRIVATE_SENTINEL")
        with mock.patch.object(self.upstream, "move_to_trash", side_effect=lost_response), self.assertRaises(ActionRequired):
            self.clean()
        partial = self.receipt()
        self.assertEqual(partial["status"], "partial")
        self.assertEqual(len(partial["moved"]), 1)
        self.assertIsNone(partial["pending_source"])
        self.assertIsNone(partial["pending_destination"])
        self.assertTrue(Path(partial["moved"][0]["destination"]).exists())
        self.assertFalse(Path(partial["moved"][0]["source"]).exists())

    def test_explicit_skip_retains_partial_and_automatic_retry_still_stops(self):
        self.seed()
        with mock.patch.object(self.upstream, "create_backup", side_effect=OSError), self.assertRaises(ActionRequired):
            self.clean()
        before = self.receipt()
        self.args.pre_use_cleanup = "skip"
        self.assertEqual(cleanup.ensure_before_use(self.args, None)["status"], "skipped_this_time")
        self.assertEqual(self.receipt(), before)
        self.args.pre_use_cleanup = "auto"
        with self.assertRaises(ActionRequired):
            cleanup.ensure_before_use(self.args, None)

    def test_partial_with_no_remaining_targets_requires_personal_review_and_skip(self):
        self.seed()
        real = self.upstream.move_to_trash
        count = 0
        def modified_protected_content(*args):
            nonlocal count
            destination = real(*args)
            count += 1
            if count == 2:
                (self.home / ".claude/projects/project/history.jsonl").write_text("CHANGED_PROTECTED_PROJECT")
            return destination
        with mock.patch.object(self.upstream, "move_to_trash", side_effect=modified_protected_content), self.assertRaises(ActionRequired):
            self.clean()
        previous = self.receipt()
        self.assertEqual(previous["status"], "partial")
        self.assertEqual(len(previous["moved"]), 2)
        for choice in ("CONFIRM", "0", "q", "", EOFError, KeyboardInterrupt):
            options = {"side_effect": choice} if isinstance(choice, type) else {"return_value": choice}
            with self.subTest(choice=choice), mock.patch("builtins.input", **options), self.assertRaises(InputCancelled):
                cleanup.run(self.args, None)
            self.assertEqual(self.receipt(), previous)
        for no_prompt in (True, False):
            self.args.no_prompt = no_prompt
            with self.subTest(no_prompt=no_prompt), mock.patch.object(cleanup.sys, "stdin", io.StringIO()), \
                 mock.patch("builtins.input") as answer, self.assertRaises(ActionRequired):
                cleanup.run(self.args, None)
            answer.assert_not_called()
            self.assertEqual(self.receipt(), previous)
        self.args.no_prompt = False
        with self.assertRaises(ActionRequired):
            cleanup.ensure_before_use(self.args, None)
        with mock.patch("builtins.input", return_value="SKIP") as answer:
            self.assertEqual(cleanup.run(self.args, None), 0)
        answer.assert_called_once()
        reviewed = self.receipt()
        self.assertEqual(reviewed["status"], "skipped_by_user")
        self.assertEqual(reviewed["reason"], "explicit_partial_review")
        for field in ("backup", "trash_batch", "moved"):
            self.assertEqual(reviewed[field], previous[field])
        self.assertTrue(cleanup.ensure_before_use(self.args, None)["reused_previous_decision"])
        history = self.home / cleanup.STATE_RELATIVE / "history"
        self.assertTrue(any(json.loads(item.read_text()) == previous for item in history.iterdir()))
        self.assertTrue(Path(previous["backup"]).exists())

    def test_interrupted_backup_preserves_partial_evidence_without_claiming_success(self):
        self.seed()
        def failed(home):
            folder = home / "ClaudeBackups/claude-cleanup-incomplete.partial"
            folder.mkdir(parents=True)
            (folder / "partial").write_text("partial")
            raise OSError("PRIVATE_SENTINEL")
        with mock.patch.object(self.upstream, "create_backup", side_effect=failed), self.assertRaises(ActionRequired):
            self.clean()
        self.assertEqual(self.receipt()["status"], "partial")
        self.assertIsNone(self.receipt()["backup"])
        self.assertEqual(self.receipt()["moved"], [])
        self.assertTrue((self.home / "ClaudeBackups/claude-cleanup-incomplete.partial").is_dir())
        self.assertTrue((self.home / ".claude/cache/item").exists())


class ProcessInspectionTests(unittest.TestCase):
    def test_process_query_failure_or_missing_current_process_is_not_idle(self):
        cases = [(1, "PRIVATE_SENTINEL"), (0, ""), (0, "1 0 init init"), (0, "garbled")]
        for code, output in cases:
            with self.subTest(code=code, output=output), \
                 mock.patch.object(cleanup.subprocess, "run", return_value=types.SimpleNamespace(returncode=code, stdout=output)), \
                 self.assertRaises(ActionRequired) as raised:
                cleanup._process_state()
            self.assertNotIn("PRIVATE_SENTINEL", str(raised.exception))

    def test_checked_table_detects_parent_claude_and_does_not_return_raw_arguments(self):
        commands = "1 0 init\n999 1 /usr/local/bin/claude\n1000 999 python\n"
        arguments = "1 init\n999 claude PRIVATE_SENTINEL\n1000 python cleanup\n"
        with mock.patch.object(cleanup.subprocess, "run", side_effect=[types.SimpleNamespace(returncode=0, stdout=text)
                              for text in (commands, arguments)]) as run, \
             mock.patch.object(cleanup.os, "getpid", return_value=1000), mock.patch.object(cleanup.os, "getppid", return_value=999):
            result = cleanup._process_state()
        self.assertEqual(result, {"active_count": 1, "under_claude": True})
        self.assertNotIn("PRIVATE_SENTINEL", repr(result))
        self.assertEqual(run.call_args_list[0].args[0], ["/bin/ps", "-ww", "-axo", "pid=,ppid=,comm="])
        self.assertEqual(run.call_args_list[1].args[0], ["/bin/ps", "-ww", "-axo", "pid=,args="])
        self.assertNotIn("shell", run.call_args.kwargs)

    def test_paths_with_multiple_spaces_and_node_launchers_are_detected(self):
        for command, argv in (("/Volumes/My Data Drive/Alice/.local/bin/claude", "/Volumes/My Data Drive/Alice/.local/bin/claude --resume"),
                              ("/Volumes/My Data Drive/bin/node", "node /Volumes/My Data Drive/lib/@anthropic-ai/claude-code/cli.js")):
            commands = f"1 0 init\n100 1 shell\n200 100 python\n300 100 {command}\n"
            arguments = f"1 init\n100 shell\n200 python cleanup\n300 {argv}\n"
            with self.subTest(command=command), \
                 mock.patch.object(cleanup.subprocess, "run", side_effect=[types.SimpleNamespace(returncode=0, stdout=text)
                                  for text in (commands, arguments)]), \
                 mock.patch.object(cleanup.os, "getpid", return_value=200), mock.patch.object(cleanup.os, "getppid", return_value=100):
                self.assertEqual(cleanup._process_state(), {"active_count": 1, "under_claude": False})

    def test_argument_query_failure_or_missing_node_is_not_treated_as_idle(self):
        commands = "1 0 init\n100 1 shell\n200 100 python\n300 100 node\n"
        for code, arguments in ((1, "PRIVATE_SENTINEL"), (0, ""), (0, "200 python cleanup\n"), (0, "broken")):
            with self.subTest(code=code, arguments=arguments), \
                 mock.patch.object(cleanup.subprocess, "run", side_effect=[types.SimpleNamespace(returncode=0, stdout=commands),
                                  types.SimpleNamespace(returncode=code, stdout=arguments)]), \
                 mock.patch.object(cleanup.os, "getpid", return_value=200), mock.patch.object(cleanup.os, "getppid", return_value=100), \
                 self.assertRaises(ActionRequired):
                cleanup._process_state()


if __name__ == "__main__":
    unittest.main()

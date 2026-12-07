"""Exercise beginner proxy replacement and node selection with durable state.

Only the Cage process/network boundary and terminal replies are replaced.
Journals, input files, private copies, and revision persistence are real.
"""
import argparse
import contextlib
import copy
import io
import json
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import oneclick
from provisioning import cage_setup, local_gateway, setup_inputs
from provisioning.common import (ActionRequired, InputCancelled, Journal,
                                 read_private, write_json, write_private)


OLD_PROXY = "proxies: [{name: Old, type: socks5, server: 192.0.2.10, port: 443}]\n"
NEW_PROXY = "proxies: [{name: New, type: socks5, server: 192.0.2.20, port: 443}]\n"
PASSWORD = "private-local-vault-password"
OLD_REVISION = "0123456789abcdef"
STAGE = "Cage 工作台准备与出口检查"


class BeginnerProxyFlowTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.output = io.StringIO()
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(contextlib.redirect_stdout(self.output))
        stack.enter_context(contextlib.redirect_stderr(self.output))
        stack.enter_context(mock.patch.object(oneclick.sys.stdin, "isatty", return_value=True))
        stack.enter_context(mock.patch("subprocess.run", side_effect=AssertionError("No external process allowed")))
        stack.enter_context(mock.patch("subprocess.Popen", side_effect=AssertionError("No external process allowed")))
        self.profile = stack.enter_context(mock.patch.object(cage_setup, "prepare_profile"))
        self.journal, self.args, self.proxy = self.installation("primary")
        self.application = {"binary": str(self.root / "cage-boundary-stub")}
        self.new_source = self.root / "new nodes.yaml"
        write_private(self.new_source, NEW_PROXY)

    def installation(self, name, *, draft=False):
        state = self.root / name
        plan = {"schema": 1, "user": "alice", "domain": "api.makerworks.dev",
                "cloudflare": "api", "config": str(state / "cage" / "config.json"),
                "new_profile": True, "vault_username": "rm_fixture_alice"}
        journal = Journal(state, "local-server", str(state), plan)
        directory = state / "setup" / "secrets" if draft else state / "secrets"
        target = directory / "proxy-nodes.yaml"
        if draft:
            write_json(state / "setup" / "draft.json", {"fixture": "existing wizard draft"})
        write_private(target, OLD_PROXY)
        write_private(state / "secrets" / "cage-vault-password", PASSWORD)
        journal.data.update(proxy_input_saved=True, selected_node_id="old-node",
                            proxy_revision=OLD_REVISION, proxy_change_pending=False)
        journal.save()
        arguments = argparse.Namespace(no_prompt=False, cage_password_file=None,
            proxy_file=target, node_name="Old", resume_workspace=False, wait_seconds=10)
        return journal, arguments, target

    def saved(self, journal=None):
        return json.loads((journal or self.journal).file.read_text())

    def pending_change(self):
        self.journal.data["proxy_change_pending"] = True
        self.journal.save()
        self.args.node_name = None

    def ready(self):
        return {"status": "ready", "binary": self.application["binary"],
                "config": self.journal.plan["config"]}

    def nodes(self, *, hostile=False):
        label = "Office\x1b[31m\nInjected\u202ehidden\x07" if hostile else "Office"
        return {"status": "action_required", "reason": "cage_proxy_node_selection_required",
                "nodes": [{"id": "node-a", "name": label},
                          {"id": "node-b", "name": "Home\tLaptop" if hostile else "Home"}]}

    def test_replacement_uses_fresh_staging_then_commits_private_file_and_revision(self):
        for use_draft in (False, True):
            with self.subTest(wizard_draft=use_draft):
                journal, original_args, target = self.installation("replace-" + str(use_draft), draft=use_draft)
                original_plan = copy.deepcopy(journal.plan)
                pending = target.parent / ".import-proxy-nodes.yaml"
                # A stale staging copy must not trigger collect_proxy's automatic
                # reuse branch and bypass the user's new selection.
                write_private(pending, "proxies: [stale pending import]\n")
                answers = iter(["1", str(self.new_source)])
                def ask(*_, **__):
                    self.assertEqual(read_private(target).decode(), OLD_PROXY)
                    return next(answers)
                installer = SimpleNamespace(ask=mock.Mock(side_effect=ask))
                real_collect = setup_inputs.collect_proxy
                def collect(destination, **kwargs):
                    self.assertEqual(destination, pending)
                    self.assertNotEqual(destination, target)
                    self.assertFalse(destination.exists())
                    selected = real_collect(destination, **kwargs)
                    self.assertEqual(read_private(selected).decode(), NEW_PROXY)
                    self.assertEqual(read_private(target).decode(), OLD_PROXY)
                    return selected
                with mock.patch.object(local_gateway.setup_inputs, "collect_proxy", side_effect=collect) as collector:
                    updated = local_gateway._replace_proxy(original_args, journal, installer)
                collector.assert_called_once()
                self.assertEqual(installer.ask.call_count, 2)
                self.assertEqual(updated.proxy_file, target)
                self.assertEqual(read_private(target).decode(), NEW_PROXY)
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
                self.assertFalse(pending.exists())
                self.assertIsNone(updated.node_name)
                self.assertEqual(original_args.node_name, "Old")
                saved = self.saved(journal)
                self.assertEqual(saved["plan"], original_plan)
                self.assertNotIn("selected_node_id", saved)
                self.assertRegex(saved["proxy_revision"], r"^[a-f0-9]{16}$")
                self.assertNotEqual(saved["proxy_revision"], OLD_REVISION)
                self.assertIs(saved["proxy_change_pending"], True)
                self.assertEqual(read_private(journal.directory / "secrets/cage-vault-password").decode(), PASSWORD)
        self.profile.assert_not_called()

    def test_cancel_eof_and_interrupt_during_replacement_keep_original_file_and_revision(self):
        for response in ("0", "q", EOFError(), KeyboardInterrupt()):
            with self.subTest(response=type(response).__name__ if isinstance(response, BaseException) else response):
                before = self.journal.file.read_bytes()
                ask = mock.Mock(side_effect=[response])
                with self.assertRaises(InputCancelled):
                    local_gateway._replace_proxy(self.args, self.journal, SimpleNamespace(ask=ask))
                self.assertEqual(read_private(self.proxy).decode(), OLD_PROXY)
                self.assertEqual(self.journal.file.read_bytes(), before)
                self.assertEqual(self.saved()["proxy_revision"], OLD_REVISION)
                self.assertIs(self.saved()["proxy_change_pending"], False)
                self.assertEqual(self.saved()["selected_node_id"], "old-node")
                self.assertFalse((self.proxy.parent / ".import-proxy-nodes.yaml").exists())

    def test_cancel_after_partial_import_removes_staging_but_keeps_committed_input(self):
        before = self.journal.file.read_bytes()
        def cancelled_import(destination, **_):
            write_private(destination, NEW_PROXY)
            raise InputCancelled("Cancelled after staging")
        with mock.patch.object(local_gateway.setup_inputs, "collect_proxy", side_effect=cancelled_import), self.assertRaises(InputCancelled):
            local_gateway._replace_proxy(self.args, self.journal, SimpleNamespace(ask=mock.Mock()))
        self.assertEqual(read_private(self.proxy).decode(), OLD_PROXY)
        self.assertEqual(self.journal.file.read_bytes(), before)
        self.assertFalse((self.proxy.parent / ".import-proxy-nodes.yaml").exists())

    def test_invalid_node_numbers_retry_and_revision_is_forwarded_until_ready(self):
        self.pending_change()
        pending_seen = []
        calls = []
        def prepare(*_, **kwargs):
            calls.append(kwargs)
            pending_seen.append(self.saved()["proxy_change_pending"])
            return self.nodes() if len(calls) == 1 else self.ready()
        self.profile.side_effect = prepare
        with mock.patch.object(oneclick, "ask", side_effect=["", "no", "99", "-1", "2"]) as ask:
            returned = local_gateway._prepare_workspace(self.args, self.journal, self.application, oneclick)
        self.assertIs(returned, self.args)
        self.assertEqual(ask.call_count, 5)
        self.assertEqual(self.profile.call_count, 2)
        self.assertEqual(pending_seen, [True, True])
        for kwargs in calls:
            self.assertEqual(kwargs["proxy_revision"], OLD_REVISION)
            self.assertIs(kwargs["force_node_selection"], True)
        self.assertEqual(calls[1]["selected_node_id"], "node-b")
        self.assertIsNone(calls[1]["selected_node_name"])
        saved = self.saved()
        self.assertEqual(saved["selected_node_id"], "node-b")
        self.assertEqual(saved["proxy_revision"], OLD_REVISION)
        self.assertIs(saved["proxy_change_pending"], False)
        self.assertEqual(saved["stages"][STAGE], "verified")
        self.assertNotIn(PASSWORD, self.output.getvalue())

    def test_node_labels_cannot_inject_terminal_controls_or_extra_output_lines(self):
        self.pending_change()
        self.profile.side_effect = [self.nodes(hostile=True), self.ready()]
        with mock.patch.object(oneclick, "ask", return_value="1"):
            local_gateway._prepare_workspace(self.args, self.journal, self.application, oneclick)
        text = self.output.getvalue()
        for control in ("\x1b", "\x07", "\r", "\t", "\u202e"):
            self.assertNotIn(control, text)
        self.assertNotIn("[31m\nInjected", text)
        self.assertIn("Office", text)
        self.assertIn("Injected", text)
        self.assertEqual(self.saved()["selected_node_id"], "node-a")

    def test_node_cancel_eof_and_interrupt_escape_workspace_without_retry_menu(self):
        for index, response in enumerate(("0", EOFError(), KeyboardInterrupt())):
            with self.subTest(response=type(response).__name__ if isinstance(response, BaseException) else response):
                journal, arguments, _ = self.installation("cancel-node-" + str(index))
                journal.data["proxy_change_pending"] = True
                journal.save()
                arguments.node_name = None
                self.profile.reset_mock(side_effect=True)
                self.profile.return_value = self.nodes()
                with mock.patch.object(oneclick, "ask", side_effect=[response]) as ask:
                    with self.assertRaises(InputCancelled):
                        local_gateway._prepare_workspace(arguments, journal, self.application, oneclick)
                # A swallowed InputCancelled would display the workspace retry
                # menu and ask a second question (or repeat Cage preparation).
                ask.assert_called_once()
                self.profile.assert_called_once()
                saved = self.saved(journal)
                self.assertIs(saved["proxy_change_pending"], True)
                self.assertEqual(saved["proxy_revision"], OLD_REVISION)
                self.assertEqual(saved["selected_node_id"], "old-node")
                self.assertEqual(saved["error_type"], "InputCancelled")

    def test_workspace_failure_keeps_pending_revision_when_user_exits(self):
        self.pending_change()
        self.profile.side_effect = ActionRequired("Fixture network is not ready")
        with mock.patch.object(oneclick, "ask", return_value="0") as ask:
            with self.assertRaises(InputCancelled):
                local_gateway._prepare_workspace(self.args, self.journal, self.application, oneclick)
        ask.assert_called_once()
        self.profile.assert_called_once()
        self.assertIs(self.saved()["proxy_change_pending"], True)
        self.assertEqual(self.saved()["proxy_revision"], OLD_REVISION)
        self.assertEqual(read_private(self.proxy).decode(), OLD_PROXY)

    def test_workspace_retry_keeps_revision_and_clears_pending_only_after_ready(self):
        self.pending_change()
        records = []
        def prepare(*_, **kwargs):
            records.append((self.saved()["proxy_change_pending"], kwargs["proxy_revision"], kwargs["force_node_selection"]))
            if len(records) == 1:
                raise ActionRequired("Fixture network needs another attempt")
            return self.ready()
        self.profile.side_effect = prepare
        with mock.patch.object(oneclick, "ask", return_value="1") as ask:
            returned = local_gateway._prepare_workspace(self.args, self.journal, self.application, oneclick)
        ask.assert_called_once()
        self.assertIs(returned, self.args)
        self.assertEqual(records, [(True, OLD_REVISION, True), (True, OLD_REVISION, True)])
        self.assertIs(self.saved()["proxy_change_pending"], False)
        self.assertEqual(self.saved()["proxy_revision"], OLD_REVISION)
        self.assertEqual(self.saved()["stages"][STAGE], "verified")

    def test_workspace_reimport_retries_with_new_proxy_revision_and_fresh_node_choice(self):
        original_plan = copy.deepcopy(self.journal.plan)
        calls, flags = [], []
        def prepare(*_, **kwargs):
            calls.append(kwargs)
            flags.append(self.saved()["proxy_change_pending"])
            if len(calls) == 1:
                raise ActionRequired("Fixture requires a new proxy configuration")
            if len(calls) == 2:
                return self.nodes()
            return self.ready()
        self.profile.side_effect = prepare
        # Retry menu -> import a file -> choose file -> select the second node.
        with mock.patch.object(oneclick, "ask", side_effect=["2", "1", str(self.new_source), "2"]) as ask:
            updated = local_gateway._prepare_workspace(self.args, self.journal, self.application, oneclick)
        self.assertEqual(ask.call_count, 4)
        self.assertEqual(flags, [False, True, True])
        self.assertEqual(calls[0]["proxy"]["content"], OLD_PROXY)
        self.assertIs(calls[0]["force_node_selection"], False)
        new_revision = calls[1]["proxy_revision"]
        self.assertNotEqual(new_revision, OLD_REVISION)
        self.assertIsNone(calls[1]["selected_node_id"])
        self.assertIsNone(calls[1]["selected_node_name"])
        for kwargs in calls[1:]:
            self.assertEqual(kwargs["proxy"]["content"], NEW_PROXY)
            self.assertEqual(kwargs["proxy_revision"], new_revision)
            self.assertIs(kwargs["force_node_selection"], True)
        self.assertEqual(calls[2]["selected_node_id"], "node-b")
        self.assertIsNone(updated.node_name)
        self.assertEqual(self.args.node_name, "Old")
        self.assertEqual(read_private(updated.proxy_file).decode(), NEW_PROXY)
        # Reload through the production Journal instead of trusting memory.
        resumed = Journal(self.journal.directory, "local-server", str(self.journal.directory))
        self.assertEqual(resumed.plan, original_plan)
        self.assertEqual(resumed.data["proxy_revision"], new_revision)
        self.assertIs(resumed.data["proxy_change_pending"], False)
        self.assertEqual(resumed.data["selected_node_id"], "node-b")
        self.assertEqual(resumed.data["stages"][STAGE], "verified")


if __name__ == "__main__":
    unittest.main()

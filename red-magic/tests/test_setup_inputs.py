"""Security and real-terminal regression tests for the beginner input wizard."""
from __future__ import annotations

import contextlib
import hashlib
import io
import os
from pathlib import Path
import pty
import select
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
import termios
import time
import unittest
from unittest import mock

from provisioning import setup_inputs as inputs
from provisioning.common import ActionRequired, InputCancelled, SetupError


ROOT = Path(__file__).resolve().parents[1]


class FileInputTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / "我的 节点.yaml"
        self.source.write_bytes(b"proxies: []\n")
        self.source.chmod(0o644)
        self.target = self.root / "setup" / "secrets" / "proxy-nodes.yaml"

    def test_quoted_escaped_and_literal_spaced_path(self):
        for selected in (str(self.source), shlex.quote(str(self.source)),
                         str(self.source).replace(" ", "\\ ")):
            with self.subTest(selected=selected):
                self.assertEqual(inputs.normalize_dropped_path(selected), self.source)

    def test_multiple_paths_commands_variables_and_urls_are_rejected(self):
        for selected in ("one.yaml two.yaml", "one.yaml; cat secret", "one.yaml | cat",
                         "$(cat secret)", "`cat secret`", "$HOME/nodes.yaml",
                         "one.yaml\ntwo.yaml", "https://private.invalid/secret",
                         "'https://private.invalid/secret'", "bad\x00name", "'unterminated"):
            with self.subTest(selected=selected), self.assertRaises(SetupError) as error:
                inputs.normalize_dropped_path(selected)
            self.assertNotIn("private.invalid", str(error.exception))
            self.assertNotIn("cat secret", str(error.exception))

    def test_copy_is_private_and_original_permissions_unchanged(self):
        before = self.source.stat()
        result = inputs.import_selected_file(self.source, self.target)
        self.assertEqual(result, "proxies: []\n")
        self.assertEqual(self.target.read_text(), result)
        self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.target.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.target.parent.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.source.stat().st_mode), 0o644)
        self.assertEqual(self.source.stat().st_ino, before.st_ino)

    def test_bom_and_windows_newlines_are_normalized(self):
        self.source.write_bytes(b"\xef\xbb\xbfproxies:\r\n  []\r")
        self.assertEqual(inputs.import_selected_file(self.source, self.target), "proxies:\n  []\n")

    def test_secret_file_uses_same_private_copy_without_source_chmod(self):
        self.source.write_bytes(b"\xef\xbb\xbfsk-ant-example-only\r\n")
        text = inputs.import_selected_file(self.source, self.target, maximum=1024, kind="secret")
        self.assertEqual(text, "sk-ant-example-only")
        self.assertEqual(self.target.read_text(), text)
        self.assertEqual(stat.S_IMODE(self.source.stat().st_mode), 0o644)

    def test_bad_text_errors_do_not_include_private_content(self):
        for raw in (b"", b"\xffsecret", b"proxies: \x00private-node",
                    b"# subscription\nhttps://private.invalid/supersecret\n",
                    b"<!DOCTYPE html><html>private-token</html>"):
            self.source.write_bytes(raw)
            with self.subTest(raw=raw), self.assertRaises(SetupError) as error:
                inputs.import_selected_file(self.source, self.target)
            self.assertNotIn("private", str(error.exception))
            self.assertFalse(self.target.exists())

    def test_multiline_or_spaced_secret_rejected(self):
        for raw in (b"secret-one\nsecret-two", b"secret with-space"):
            self.source.write_bytes(raw)
            with self.subTest(raw=raw), self.assertRaises(SetupError):
                inputs.import_selected_file(self.source, self.target, kind="secret")

    def test_real_yaml_url_values_are_not_treated_as_subscription(self):
        raw = "proxy-providers:\n  provider:\n    url: https://private.invalid/subscription\n"
        self.source.write_text(raw)
        self.assertEqual(inputs.import_selected_file(self.source, self.target), raw)

    def test_exact_size_and_oversize(self):
        self.source.write_bytes(b"proxies: []\n")
        inputs.import_selected_file(self.source, self.target, maximum=12)
        with self.assertRaises(SetupError):
            inputs.import_selected_file(self.source, self.target, maximum=11)

    def test_nonowner_rejected(self):
        with mock.patch.object(inputs.os, "geteuid", return_value=os.geteuid() + 1):
            with self.assertRaises(SetupError):
                inputs.import_selected_file(self.source, self.target)
        self.assertFalse(self.target.exists())

    def test_hardlink_rejected(self):
        os.link(self.source, self.root / "second.yaml")
        with self.assertRaises(SetupError):
            inputs.import_selected_file(self.source, self.target)

    def test_symlink_and_symlink_parent_rejected(self):
        link = self.root / "link.yaml"
        link.symlink_to(self.source)
        directory_link = self.root / "alias"
        directory_link.symlink_to(self.root, target_is_directory=True)
        for item in (link, directory_link / self.source.name):
            with self.subTest(item=item), self.assertRaises(SetupError):
                inputs.import_selected_file(item, self.target)

    def test_fifo_directory_and_device_rejected_without_opening_them(self):
        fifo = self.root / "nodes.pipe"
        os.mkfifo(fifo)
        for item in (fifo, self.root, Path("/dev/null")):
            with self.subTest(item=item), self.assertRaises(SetupError):
                inputs.import_selected_file(item, self.target)

    def test_source_cannot_be_destination(self):
        with self.assertRaises(SetupError):
            inputs.import_selected_file(self.source, self.source)
        self.assertEqual(stat.S_IMODE(self.source.stat().st_mode), 0o644)

    def test_broad_destination_and_link_destination_rejected(self):
        self.target.parent.mkdir(parents=True, mode=0o700)
        self.target.write_text("existing")
        self.target.chmod(0o644)
        with self.assertRaises(SetupError):
            inputs.import_selected_file(self.source, self.target)
        self.assertEqual(self.target.read_text(), "existing")
        self.target.unlink()
        self.target.symlink_to(self.source)
        with self.assertRaises(SetupError):
            inputs.import_selected_file(self.source, self.target)

    def test_replaced_source_between_lstat_and_open_rejected(self):
        real_open = os.open
        replacement = self.root / "replacement.yaml"
        replacement.write_text("private replacement")
        changed = False

        def racing_open(name, flags, *args, **kwargs):
            nonlocal changed
            if name == self.source.name and not changed:
                changed = True
                os.replace(replacement, self.source)
            return real_open(name, flags, *args, **kwargs)

        with mock.patch.object(inputs.os, "open", side_effect=racing_open):
            with self.assertRaises(SetupError):
                inputs.import_selected_file(self.source, self.target)
        self.assertTrue(changed)
        self.assertFalse(self.target.exists())

    def test_changed_source_while_reading_rejected(self):
        real_read = os.read
        changed = False

        def racing_read(fd, maximum):
            nonlocal changed
            result = real_read(fd, maximum)
            if not changed:
                changed = True
                self.source.write_text("changed private contents\n")
            return result

        with mock.patch.object(inputs.os, "read", side_effect=racing_read):
            with self.assertRaises(SetupError):
                inputs.import_selected_file(self.source, self.target)
        self.assertFalse(self.target.exists())

    def test_source_parent_replaced_with_symlink_before_open_rejected(self):
        folder = self.root / "original"
        folder.mkdir()
        selected = folder / "nodes.yaml"
        selected.write_text("proxies: []\n")
        real_open = os.open
        changed = False

        def racing_open(name, flags, *args, **kwargs):
            nonlocal changed
            if name == "original" and not changed:
                changed = True
                folder.rename(self.root / "moved")
                folder.symlink_to(self.root / "moved", target_is_directory=True)
            return real_open(name, flags, *args, **kwargs)

        with mock.patch.object(inputs.os, "open", side_effect=racing_open):
            with self.assertRaises(SetupError):
                inputs.import_selected_file(selected, self.target)
        self.assertTrue(changed)


class MenuTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.target = self.root / "setup" / "secrets" / "proxy-nodes.yaml"
        self.source = self.root / "nodes.yaml"
        self.source.write_text("proxies: []\n")

    def test_invalid_input_and_help_can_retry_then_import(self):
        replies = mock.Mock(side_effect=["3", "invalid", "1", "missing.yaml", "1", str(self.source)])
        with contextlib.redirect_stdout(io.StringIO()) as output:
            result = inputs.collect_proxy(self.target, ask=replies)
        self.assertEqual(result, self.target)
        self.assertIn("导出", output.getvalue())
        self.assertEqual(replies.call_count, 6)

    def test_quit_is_not_retried(self):
        for answers in (["q"], ["0"], ["1", "0"]):
            replies = mock.Mock(side_effect=answers)
            with self.subTest(answers=answers), contextlib.redirect_stdout(io.StringIO()), \
                    self.assertRaises(InputCancelled):
                inputs.collect_proxy(self.target, ask=replies)
            self.assertEqual(replies.call_count, len(answers))
            self.assertFalse(self.target.exists())

    def test_no_prompt_and_supplied_file(self):
        ask = mock.Mock(side_effect=AssertionError("must not prompt"))
        with self.assertRaises(ActionRequired):
            inputs.collect_proxy(self.target, ask=ask, no_prompt=True)
        self.assertEqual(inputs.collect_proxy(self.target, ask=ask, no_prompt=True,
                                             supplied_path=self.source), self.target)
        self.assertEqual(inputs.collect_proxy(self.target, ask=ask, no_prompt=True), self.target)
        ask.assert_not_called()

    def test_multiline_paste_is_saved_privately(self):
        with contextlib.redirect_stdout(io.StringIO()), \
                mock.patch.object(inputs, "read_hidden_multiline", return_value="proxies: []\n"):
            result = inputs.collect_proxy(self.target, ask=mock.Mock(return_value="2"))
        self.assertEqual(result.read_text(), "proxies: []\n")
        self.assertEqual(stat.S_IMODE(result.stat().st_mode), 0o600)

    def test_hidden_paste_refuses_non_tty(self):
        with mock.patch.object(inputs.sys, "stdin", io.StringIO("secret\nEND\n")):
            with self.assertRaises(ActionRequired):
                inputs.read_hidden_multiline()


@unittest.skipUnless(hasattr(termios, "tcgetattr"), "requires a POSIX terminal")
class RealTerminalTests(unittest.TestCase):
    """No mocked getpass/termios: inspect bytes sent through an actual PTY."""

    def terminal_paste(self, payload, *, maximum=65536, cancel=False):
        master, slave = pty.openpty()
        script = (
            "import hashlib, sys, termios\n"
            "from provisioning.setup_inputs import read_hidden_multiline\n"
            "saved = termios.tcgetattr(0)\n"
            "try:\n"
            f"    result = read_hidden_multiline('READY', maximum={maximum})\n"
            "    print('RESULT_SHA=' + hashlib.sha256(result.encode()).hexdigest(), flush=True)\n"
            "except BaseException as error:\n"
            "    print('RESULT_TYPE=' + type(error).__name__, flush=True)\n"
            "print('RESTORED=' + str(int(termios.tcgetattr(0) == saved)), flush=True)\n"
        )

        def terminal_owner():
            import fcntl
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        process = subprocess.Popen([sys.executable, "-u", "-c", script], cwd=ROOT,
                                   stdin=slave, stdout=slave, stderr=slave,
                                   preexec_fn=terminal_owner)
        os.close(slave)
        output = bytearray()
        deadline = time.monotonic() + 8

        def receive_until(predicate):
            while not predicate(bytes(output)):
                if time.monotonic() >= deadline:
                    raise AssertionError("terminal interaction timed out")
                ready, _, _ = select.select([master], [], [], 0.1)
                if ready:
                    try:
                        chunk = os.read(master, 65536)
                    except OSError:
                        break
                    if not chunk:
                        break
                    output.extend(chunk)

        try:
            receive_until(lambda data: b"Ctrl+C" in data)
            self.assertIn(b"Ctrl+C", output)
            # The ready prompt is emitted after echo has been disabled.
            self.assertFalse(termios.tcgetattr(master)[3] & termios.ECHO)
            remaining = memoryview(payload)
            while remaining:
                written = os.write(master, remaining)
                remaining = remaining[written:]
            if cancel:
                # A real terminal Ctrl+C, not a mocked KeyboardInterrupt.
                os.write(master, b"\x03")
            receive_until(lambda data: b"RESTORED=" in data)
            process.wait(timeout=3)
            self.assertEqual(process.returncode, 0)
            self.assertIn(b"RESTORED=1", output)
            self.assertTrue(termios.tcgetattr(master)[3] & termios.ECHO)
            return bytes(output)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=3)
            os.close(master)

    def test_complete_paste_is_hidden_and_echo_restored(self):
        secret = b"proxies:\n  - name: SECRET-never-echo\n"
        output = self.terminal_paste(secret + b"END\nTAIL-MUST-BE-DISCARDED\n")
        self.assertIn(hashlib.sha256(secret).hexdigest().encode(), output)
        self.assertNotIn(b"SECRET-never-echo", output)
        self.assertNotIn(b"TAIL-MUST-BE-DISCARDED", output)

    def test_long_line_is_not_truncated_at_canonical_buffer_limit(self):
        secret = b"name: " + b"X" * 7000 + b"\n"
        output = self.terminal_paste(secret + b"END\n")
        self.assertIn(hashlib.sha256(secret).hexdigest().encode(), output)
        self.assertNotIn(b"XXXX", output)

    def test_exact_limit_does_not_count_end_marker(self):
        secret = b"proxies: []\n"
        output = self.terminal_paste(secret + b"END\n", maximum=len(secret))
        self.assertIn(hashlib.sha256(secret).hexdigest().encode(), output)

    def test_oversize_paste_drains_without_echoing_the_remaining_lines(self):
        secret = b"PRIVATE-LONG-LINE" * 30 + b"\nprivate-tail\nEND\nAFTER-END\n"
        output = self.terminal_paste(secret, maximum=32)
        self.assertIn(b"RESULT_TYPE=SetupError", output)
        for value in (b"PRIVATE-LONG-LINE", b"private-tail", b"AFTER-END"):
            self.assertNotIn(value, output)

    def test_ctrl_c_restores_terminal(self):
        output = self.terminal_paste(b"PRIVATE-INCOMPLETE-PASTE\n", cancel=True)
        self.assertIn(b"RESULT_TYPE=KeyboardInterrupt", output)
        self.assertNotIn(b"PRIVATE-INCOMPLETE-PASTE", output)

    def test_ctrl_d_cancels_and_restores_terminal(self):
        output = self.terminal_paste(b"PRIVATE-INCOMPLETE-PASTE\x04")
        self.assertIn(b"RESULT_TYPE=InputCancelled", output)
        self.assertNotIn(b"PRIVATE-INCOMPLETE-PASTE", output)

    def test_crlf_and_bracketed_paste_markers(self):
        secret = b"proxies:\n  []\n"
        output = self.terminal_paste(b"\x1b[200~proxies:\r\n  []\r\n\x1b[201~END\r\n")
        self.assertIn(hashlib.sha256(secret).hexdigest().encode(), output)

    def test_decode_failure_restores_terminal_without_showing_text(self):
        output = self.terminal_paste(b"PRIVATE-INVALID-UTF8\xff\nEND\n")
        self.assertIn(b"RESULT_TYPE=SetupError", output)
        self.assertNotIn(b"PRIVATE-INVALID-UTF8", output)


if __name__ == "__main__":
    unittest.main()

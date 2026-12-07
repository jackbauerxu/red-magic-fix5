"""Real local sockets/files/processes; no result is a KVM or guest boot test.

The SDK subprocess below is a fixed test program. Guest mount, UID transition
and VMM start are not substituted into production acceptance evidence.
"""
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from provisioning import tenant_vm as vm
from provisioning import tenant_vm_guest as guest
from provisioning import tenant_vm_protocol as wire
from provisioning.common import private_dir, write_json


def select_ready(fd, timeout):
    return select.select([fd], [], [], timeout)[0]


class SocketFixture(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def pair(self):
        left, right = socket.socketpair()
        self.addCleanup(left.close); self.addCleanup(right.close)
        return wire.Channel(left, seconds=10), wire.Channel(right, seconds=10)

    def tree(self, name):
        return private_dir(self.root / name)

    def transfer(self, source, destination, *, expected=None):
        send, receive = self.pair()
        errors = []
        def sender():
            try:
                wire.send_tree(send, source, "work")
            except BaseException as exc:
                errors.append(exc)
        worker = threading.Thread(target=sender, daemon=True)
        worker.start()
        receipt = wire.receive_tree(receive, destination, "work", expected=expected or wire.snapshot(destination))
        worker.join(timeout=2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])
        return receipt


class ProtocolTests(SocketFixture):
    def test_actual_socket_tree_round_trip_preserves_bytes_and_removes_only_selected_old_tree(self):
        source, destination = self.tree("source"), self.tree("destination")
        private_dir(source / "nested")
        (source / "nested/data.bin").write_bytes(bytes(range(256)) * 600)
        (source / "run.sh").write_bytes(b"fixed example\n"); (source / "run.sh").chmod(0o700)
        (destination / "old.txt").write_bytes(b"old")
        unrelated = self.root / "secret.txt"; unrelated.write_bytes(b"not part of a transfer")
        result = self.transfer(source, destination)
        self.assertEqual(result["entries"], 3)
        self.assertEqual((destination / "nested/data.bin").read_bytes(), (source / "nested/data.bin").read_bytes())
        self.assertFalse((destination / "old.txt").exists())
        self.assertTrue((destination / "run.sh").stat().st_mode & 0o100)
        self.assertEqual(unrelated.read_bytes(), b"not part of a transfer")

    def test_history_ack_loss_can_idempotently_reapply_same_verified_tree(self):
        source, destination = self.tree("source"), self.tree("destination")
        (source / "message.jsonl").write_bytes(b'{"visible":"history"}\n')
        old = wire.snapshot(destination)
        self.transfer(source, destination, expected=old)
        before = destination.stat().st_ino
        self.transfer(source, destination, expected=old)
        self.assertEqual(destination.stat().st_ino, before)

    def test_concurrent_host_change_is_preserved_instead_of_replaced(self):
        source, destination = self.tree("source"), self.tree("destination")
        (source / "guest").write_bytes(b"candidate")
        old = wire.snapshot(destination)
        (destination / "admin").write_bytes(b"preserve")
        with self.assertRaisesRegex(wire.ProtocolError, "tree_changed"):
            self.transfer(source, destination, expected=old)
        self.assertEqual((destination / "admin").read_bytes(), b"preserve")
        self.assertFalse((destination / "guest").exists())

    def test_manifest_rejects_paths_duplicates_prefixes_and_guest_owner_fields(self):
        file = {"path": "a", "kind": "file", "bytes": 0, "sha256": hashlib.sha256(b"").hexdigest(), "executable": False}
        entries = [[{**file, "path": "../secrets/a"}], [{**file, "path": "/etc/passwd"}],
                   [{**file, "path": "a\\b"}], [{**file, "path": "a\nb"}], [file, file],
                   [file, {**file, "path": "a/b"}], [{**file, "uid": 0}], [{"path": "link", "kind": "symlink"}],
                   [{**file, "path": "missing/child"}]]
        for items in entries:
            with self.subTest(items=items), self.assertRaises(wire.ProtocolError):
                wire.manifest({"scope": "work", "entries": items, "bytes": 0}, "work")
        with self.assertRaises(wire.ProtocolError):
            wire.manifest({"scope": "secrets", "entries": [], "bytes": 0}, "work")

    def test_local_tree_symlinks_hardlinks_fifos_and_oversize_are_rejected(self):
        for kind in ("symlink", "hardlink", "fifo", "size"):
            with self.subTest(kind=kind):
                root = self.tree(kind)
                file = root / "file"
                if kind == "symlink": file.symlink_to("/etc/passwd")
                elif kind == "fifo": os.mkfifo(file)
                else:
                    file.write_bytes(b"actual")
                    if kind == "hardlink": os.link(file, root / "second")
                with mock.patch.object(wire, "MAX_FILE", 3 if kind == "size" else wire.MAX_FILE), self.assertRaises(wire.ProtocolError):
                    wire.snapshot(root)

    def test_bad_digest_leaves_previous_tree_and_no_staging_residue(self):
        destination = self.tree("destination")
        (destination / "old").write_bytes(b"previous")
        send, receive = self.pair()
        document = {"scope": "work", "entries": [{"path": "new", "kind": "file", "bytes": 1,
                    "sha256": "0" * 64, "executable": False}], "bytes": 1}
        send.send_json("tree", document); send.send("data", b"x")
        with self.assertRaisesRegex(wire.ProtocolError, "file_digest_mismatch"):
            wire.receive_tree(receive, destination, "work", expected=wire.snapshot(destination))
        self.assertEqual((destination / "old").read_bytes(), b"previous")
        self.assertFalse(list(self.root.glob(".vm-transfer-*")))

    def test_truncated_frame_and_huge_declared_size_are_rejected_before_allocation(self):
        for raw in (struct.pack("!BI", wire.TYPES["data"], wire.MAX_FRAME + 1), b"\x01\x00"):
            send, receive = self.pair()
            send.socket.sendall(raw); send.socket.shutdown(socket.SHUT_WR)
            with self.assertRaises(wire.ProtocolError):
                receive.receive()

    def test_json_duplicates_nonfinite_and_unknown_frames_fail_closed(self):
        for raw in (b'{"x":1,"x":2}', b'{"x":NaN}', b'[]'):
            with self.subTest(raw=raw), self.assertRaises(wire.ProtocolError):
                wire.document(raw)
        send, receive = self.pair()
        send.socket.sendall(struct.pack("!BI", 255, 0))
        with self.assertRaises(wire.ProtocolError): receive.receive()

    def test_tree_and_stream_limits_do_not_silently_truncate(self):
        root = self.tree("source"); (root / "file").write_bytes(b"1234")
        with mock.patch.object(wire, "MAX_TREE", 3), self.assertRaises(wire.ProtocolError): wire.snapshot(root)
        with mock.patch.object(wire, "MAX_FILES", 0), self.assertRaises(wire.ProtocolError): wire.snapshot(root)
        send, _ = self.pair()
        with self.assertRaises(wire.ProtocolError): send.send("stdout", b"x" * (wire.CHUNK + 1))

    def test_guest_paths_and_arguments_cannot_request_arbitrary_host_roots(self):
        for value in ("/etc", "/home/customer/../other", "/workspace/a\nb", "relative", "/srv/a//b"):
            with self.subTest(value=value), self.assertRaises(wire.ProtocolError): wire.instance_path(value)
        for value in ([], ["a\x00b"], ["a"] * 257, ["x" * 65537]):
            with self.subTest(value=value), self.assertRaises(wire.ProtocolError): wire.arguments(value)


class GuestIdentityTests(unittest.TestCase):
    def test_guest_data_root_cannot_be_customer_owned_or_group_writable(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(guest, "DATA", Path(folder)):
            if os.geteuid() == 0:
                Path(folder).chmod(0o777)
            with self.assertRaisesRegex(wire.ProtocolError, "guest_disk_root_untrusted"):
                guest._validate_data_root()

    def test_guest_process_cleanup_refuses_to_scan_or_signal_from_host_context(self):
        with mock.patch.object(guest.os, "getpid", return_value=1234), mock.patch.object(guest, "_customer_tasks") as tasks, \
             mock.patch.object(guest.os, "kill") as kill, self.assertRaisesRegex(wire.ProtocolError, "guest_boot_context_required"):
            guest._quiesce()
        tasks.assert_not_called(); kill.assert_not_called()

    @unittest.skipUnless(platform.system() == "Linux", "Linux nondumpable process identity")
    def test_nondumpable_customer_process_is_still_found_by_kernel_uid_fields(self):
        child = subprocess.Popen([sys.executable, "-I", "-c",
            "import ctypes,time;lib=ctypes.CDLL(None);assert lib.prctl(4,0,0,0,0)==0;print('ready',flush=True);time.sleep(30)"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            self.assertTrue(select_ready(child.stdout.fileno(), 3))
            self.assertEqual(child.stdout.readline(), b"ready\n")
            entry = Path('/proc') / str(child.pid)
            # Restrict enumeration to this one owned fixture, never other host tasks.
            with mock.patch.object(guest, "Path", return_value=mock.Mock(iterdir=lambda: [entry])), \
                 mock.patch.object(guest, "GUEST_UID", os.getuid()):
                self.assertEqual(guest._customer_tasks(child), [child.pid])
        finally:
            child.kill(); child.wait(timeout=3); child.stdout.close()

    @unittest.skipUnless(platform.system() == "Linux", "Linux no_new_privs test")
    def test_real_fixed_child_enables_irreversible_no_new_privs_without_host_privileges(self):
        script = ("import ctypes,json,os,sys;sys.path.insert(0," + repr(str(Path(__file__).resolve().parents[1])) + ");"
                  "from provisioning.tenant_vm_guest import _no_new_privs;_no_new_privs();"
                  "s=dict(line.split(':',1) for line in open('/proc/self/status') if ':' in line);"
                  "lib=ctypes.CDLL(None,use_errno=True);"
                  "print(json.dumps({'uid':os.getuid(),'nnp':s['NoNewPrivs'].strip(),'cannot_clear':lib.prctl(38,0,0,0,0)!=0}))")
        value = json.loads(subprocess.run([sys.executable, "-I", "-c", script], capture_output=True, timeout=10, check=True).stdout)
        self.assertEqual(value, {"uid": os.getuid(), "nnp": "1", "cannot_clear": True})

    def test_no_new_privs_failure_prevents_uid_changes_or_execution(self):
        libc = mock.Mock(); libc.prctl.return_value = -1
        with mock.patch.object(guest.ctypes, "CDLL", return_value=libc), mock.patch.object(guest.os, "setuid") as uid, \
             self.assertRaisesRegex(wire.ProtocolError, "guest_no_new_privs_required"):
            guest._cli_limits()
        uid.assert_not_called()

    @unittest.skipUnless(platform.system() == "Linux" and os.geteuid() == 0, "real guest UID transition requires privileged test parent")
    def test_real_fixed_child_sets_no_new_privs_drops_groups_and_keeps_parent_unchanged(self):
        # This isolated test child changes only its own credentials. It is a
        # Linux privilege test, not a Firecracker guest acceptance.
        script = ("import json,os,sys;sys.path.insert(0," + repr(str(Path(__file__).resolve().parents[1])) + ");"
                  "from provisioning.tenant_vm_guest import _cli_limits;_cli_limits();"
                  "s=dict(line.split(':',1) for line in open('/proc/self/status') if ':' in line);"
                  "print(json.dumps({'uid':os.getuid(),'gid':os.getgid(),'groups':os.getgroups(),'nnp':s['NoNewPrivs'].strip(),'caps':s['CapEff'].strip()}))")
        result = subprocess.run([sys.executable, "-I", "-c", script], capture_output=True, timeout=10, check=True)
        value = json.loads(result.stdout)
        self.assertEqual(value, {"uid": 1000, "gid": 1000, "groups": [], "nnp": "1", "caps": "0000000000000000"})
        self.assertEqual(os.geteuid(), 0)

    def test_customer_owned_guest_journal_cannot_claim_completed_exit_zero(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(guest, "DATA", Path(folder)):
            control = private_dir(Path(folder) / "control")
            record = control / "pending.json"
            write_json(record, {"run_id": "a" * 32, "session": "s", "phase": "completed", "exit_code": 0})
            if os.geteuid() == 0:
                os.chown(record, 1000, 1000)
            with self.assertRaisesRegex(wire.ProtocolError, "invalid_pending_run"):
                guest._pending()

    def test_owned_directory_never_chowns_a_symlink_target(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "journal"; target.mkdir(mode=0o700)
            link = Path(folder) / "projects"; link.symlink_to(target)
            with mock.patch.object(guest.os, "fchown") as chown, self.assertRaises(OSError):
                guest._owned_directory(link)
            chown.assert_not_called()


class SdkSocketFixtureTests(SocketFixture):
    """Opaque SDK bytes and actual two-tree transfer using a fixed test CLI."""
    def test_actual_sdk_input_output_and_both_trees_cross_one_bounded_protocol(self):
        state = self.tree("guest-state")
        private_dir(private_dir(state / "data") / "native")
        private_dir(private_dir(state / "claude-config") / "projects")
        data = self.tree("guest-data"); private_dir(data / "control")
        work, history = self.tree("host-work"), self.tree("host-history")
        (work / "input.txt").write_bytes(b"user workspace")
        roots = {"work": work, "history": history}
        run_id = "b" * 32
        journal = {"run_id": run_id, "trees": {scope: wire.snapshot(root) for scope, root in roots.items()}}
        host, remote = self.pair()
        output = self.root / "output"; error = self.root / "error"
        rfd, wfd = os.pipe()
        os.write(wfd, b'{"type":"user","text":"hello"}\n'); os.close(wfd)
        self.addCleanup(os.close, rfd)
        program = ("import os,sys,pathlib; assert os.environ['ANTHROPIC_API_KEY']=='sk-ant-red-magic-isolated-placeholder';"
                   "assert 'HOST_SECRET' not in os.environ; data=sys.stdin.buffer.read();"
                   "sys.stdout.buffer.write(b'{\"type\":\"assistant\",\"text\":\"complete visible reply\"}\\n');sys.stdout.buffer.flush();"
                   "pathlib.Path('result.txt').write_bytes(data);"
                   "(pathlib.Path(os.environ['CLAUDE_CONFIG_DIR'])/'projects'/'session.jsonl').write_bytes(data)")
        request = {"nonce": "a" * 32, "run_id": run_id, "session": "s", "arguments": ["-I", "-c", program]}
        errors = []
        def serve():
            try: guest._run(remote, request, state, mock.Mock(server_address=("127.0.0.1", 12345)))
            except BaseException as exc: errors.append(exc)
        with mock.patch.object(guest, "DATA", data), mock.patch.object(guest, "GUEST_UID", os.geteuid()), \
             mock.patch.object(guest, "GUEST_GID", os.getegid()), mock.patch.object(guest, "CLI", sys.executable), \
             mock.patch.object(guest, "_cli_limits"), mock.patch.object(guest, "_quiesce"), \
             mock.patch.dict(os.environ, {"HOST_SECRET": "MUST_NOT_ENTER_CLI"}):
            worker = threading.Thread(target=serve, daemon=True); worker.start()
            self.assertEqual(host.expect_json("ready"), {"run_id": run_id, "import": list(wire.SCOPES)})
            for scope in wire.SCOPES: wire.send_tree(host, roots[scope], scope)
            self.assertEqual(host.expect_json("ready"), {"run_id": run_id, "executing": True})
            with output.open("wb") as out, error.open("wb") as err:
                first = vm._sdk_stream(host, run_id, rfd, out.fileno(), err.fileno(), threading.Event())
                result = vm._export(vm._FirstFrame(host, first), roots, journal)
            worker.join(timeout=3)
        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(result["exit_code"], 0)
        self.assertFalse(result["audit_completion_asserted"])
        self.assertEqual(output.read_bytes(), b'{"type":"assistant","text":"complete visible reply"}\n')
        self.assertEqual((work / "result.txt").read_bytes(), b'{"type":"user","text":"hello"}\n')
        self.assertEqual((history / "session.jsonl").read_bytes(), (work / "result.txt").read_bytes())
        self.assertEqual(json.loads((data / "control/pending.json").read_bytes())["phase"], "completed")

    def test_recovered_guest_exit_zero_never_becomes_audit_or_execution_success(self):
        channel = mock.Mock()
        channel.expect_json.return_value = {"run_id": "a" * 32, "exit_code": 0, "history_mirrored": True}
        with mock.patch.object(wire, "receive_tree", return_value={"verified": True}):
            result = vm._export(channel, {"work": "fixed-work", "history": "fixed-history"},
                                {"run_id": "a" * 32, "trees": {"work": {}, "history": {}}}, recovering=True)
        self.assertEqual(result["exit_code"], 78)
        self.assertTrue(result["recovered_history_only"])
        self.assertFalse(result["audit_completion_asserted"])

    def test_paused_host_stdout_hits_deadline_and_restores_fd_flags(self):
        host, remote = self.pair()
        host.deadline = time.monotonic() + 0.2
        rfd, wfd = os.pipe()
        in_r, in_w = os.pipe(); os.close(in_w)
        try:
            original = fcntl.fcntl(wfd, fcntl.F_GETFL)
            os.set_blocking(wfd, False)
            while True:
                try: os.write(wfd, b"x" * 4096)
                except BlockingIOError: break
            fcntl.fcntl(wfd, fcntl.F_SETFL, original)
            remote.send("stdout", b"y" * wire.CHUNK)
            start = time.monotonic()
            with self.assertRaises((wire.ProtocolError, vm.VmError)):
                vm._sdk_stream(host, "a" * 32, in_r, wfd, wfd, threading.Event())
            self.assertLess(time.monotonic() - start, 2)
            self.assertEqual(fcntl.fcntl(wfd, fcntl.F_GETFL), original)
        finally:
            os.close(rfd); os.close(wfd); os.close(in_r)

    def test_guest_stdin_that_is_never_read_has_bounded_backpressure(self):
        process = subprocess.Popen([sys.executable, "-I", "-c", "import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);time.sleep(30)"],
                                   stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            os.set_blocking(process.stdin.fileno(), False)
            started = time.monotonic()
            with mock.patch.object(guest, "STDIN_STALL_SECONDS", 0.2), self.assertRaisesRegex(wire.ProtocolError, "stdin_stalled"):
                guest._write_cli_input(process, b"x" * (2 * wire.CHUNK))
            self.assertLess(time.monotonic() - started, 1.5)
        finally:
            process.kill(); process.wait(timeout=3); process.stdin.close()

    def test_cancel_kills_term_ignoring_cli_and_descendant_before_history_export(self):
        self._cancel_fixture()

    def test_unread_guest_stdin_cannot_hide_cancel_behind_a_full_pipe(self):
        self._cancel_fixture(stalled_input=True)

    def test_eof_then_cancel_stops_silent_cli_and_detached_descendant(self):
        self._cancel_fixture(eof_first=True, detached=True)

    def _cancel_fixture(self, *, stalled_input=False, eof_first=False, detached=False):
        state = self.tree("cancel-guest")
        private_dir(private_dir(state / "data") / "native")
        private_dir(private_dir(state / "claude-config") / "projects")
        data = self.tree("cancel-data"); private_dir(data / "control")
        roots = {"work": self.tree("cancel-work"), "history": self.tree("cancel-history")}
        run_id = "c" * 32
        journal = {"run_id": run_id, "trees": {scope: wire.snapshot(root) for scope, root in roots.items()}}
        host, remote = self.pair()
        child_code = ("import os,signal,time,pathlib;" + ("os.setsid();" if detached else "") +
                      "signal.signal(signal.SIGTERM,signal.SIG_IGN);end=time.monotonic()+15;\nwhile time.monotonic()<end:\n pathlib.Path('child-write').write_text(str(time.monotonic()));time.sleep(.01)")
        program = ("import signal,subprocess,sys,time,pathlib;signal.signal(signal.SIGTERM,signal.SIG_IGN);"
                   "p=subprocess.Popen([sys.executable,'-I','-c'," + repr(child_code) + "],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);"
                   "print('ready',p.pid,flush=True);end=time.monotonic()+15;\nwhile time.monotonic()<end:\n pathlib.Path('parent-write').write_text(str(time.monotonic()));time.sleep(.01)")
        request = {"nonce": "a" * 32, "run_id": run_id, "session": "cancel", "arguments": ["-I", "-c", program]}
        errors, processes, child_identity = [], [], {}
        original_popen = subprocess.Popen
        def spawn(*args, **kwargs):
            process = original_popen(*args, **kwargs); processes.append(process); return process
        def fixture_tasks(process=None):
            # Deliberately restrict enumeration to this one synthetic process
            # group. Never signal any unrelated host process with the same UID.
            if process is not None: process.poll()
            live = []
            if not processes: return live
            selected = [processes[0].pid, *child_identity]
            for pid in selected:
                try:
                    item = Path('/proc') / str(pid)
                    fields = (item / 'stat').read_text().rsplit(')', 1)[1].split()
                    if fields[0] == 'Z': continue
                    if pid in child_identity:
                        if fields[19] != child_identity[pid] or child_code.encode() not in (item / 'cmdline').read_bytes().split(b'\0'):
                            continue
                    elif processes[0].poll() is not None:
                        continue
                    live.append(pid)
                except (OSError, ValueError): pass
            return live
        def serve():
            try: guest._run(remote, request, state, mock.Mock(server_address=("127.0.0.1", 12345)))
            except BaseException as exc:
                errors.append(exc)
                remote.send_json("error", {"reason": "guest_operation_failed"})
        try:
            with mock.patch.object(guest, "DATA", data), mock.patch.object(guest, "GUEST_UID", os.geteuid()), \
                 mock.patch.object(guest, "GUEST_GID", os.getegid()), mock.patch.object(guest, "CLI", sys.executable), \
                 mock.patch.object(guest, "_cli_limits"), mock.patch.object(guest, "_guest_context"), \
                 mock.patch.object(guest, "STDIN_STALL_SECONDS", 0.2 if stalled_input else 5), \
                 mock.patch.object(guest, "_customer_tasks", side_effect=fixture_tasks), \
                 mock.patch.object(guest.subprocess, "Popen", side_effect=spawn):
                worker = threading.Thread(target=serve, daemon=True); worker.start()
                host.expect_json("ready")
                for scope in wire.SCOPES: wire.send_tree(host, roots[scope], scope)
                host.expect_json("ready")
                kind, raw = host.receive(); self.assertEqual(kind, "stdout"); self.assertIn(b"ready", raw)
                child_pid = int(raw.decode().strip().split()[1])
                child_identity[child_pid] = (Path('/proc') / str(child_pid) / 'stat').read_text().rsplit(')', 1)[1].split()[19]
                # Allow the child to enter its own TERM-ignoring write loop.
                time.sleep(0.1)
                start = time.monotonic()
                if eof_first:
                    host.send("eof")
                    time.sleep(0.1)
                if stalled_input:
                    host.send("stdin", b"x" * wire.CHUNK)
                    host.send("stdin", b"x" * wire.CHUNK)
                host.send("cancel")
                first = host.receive()
                while first[0] in {"stdout", "stderr", "ready"}:
                    if first[0] == "ready":
                        self.assertEqual(wire.document(first[1]), {"run_id": run_id, "close_input": True})
                        if not eof_first: host.send("eof")
                        host.send("input-end")
                    first = host.receive()
                if stalled_input:
                    self.assertEqual(first[0], "error")
                else:
                    self.assertEqual(first[0], "tree")
                    result = vm._export(vm._FirstFrame(host, first), roots, journal)
                worker.join(timeout=2)
                self.assertLess(time.monotonic() - start, 5)
                self.assertEqual(fixture_tasks(processes[0]), [])
            self.assertFalse(worker.is_alive())
            if stalled_input:
                self.assertEqual(len(errors), 1)
                self.assertIsInstance(errors[0], wire.ProtocolError)
                self.assertEqual(json.loads((data / "control/pending.json").read_bytes())["phase"], "running")
                self.assertFalse((roots["work"] / "parent-write").exists())
                return
            self.assertEqual(errors, [])
            self.assertEqual(result["exit_code"], 130)
            before = (roots["work"] / "child-write").read_bytes()
            time.sleep(0.1)
            self.assertEqual((roots["work"] / "child-write").read_bytes(), before)
            self.assertTrue((roots["work"] / "parent-write").exists())
        finally:
            for pid in fixture_tasks(processes[0] if processes else None):
                try: os.kill(pid, signal.SIGKILL)
                except ProcessLookupError: pass
            for process in processes:
                try: os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError: pass
                process.wait(timeout=3)

    def test_disconnect_after_verified_tree_can_recover_both_trees_without_replaying_cli(self):
        source = {"work": self.tree("recovery-work"), "history": self.tree("recovery-history")}
        target = {"work": self.tree("mirror-work"), "history": self.tree("mirror-history")}
        (source["work"] / "result").write_bytes(b"already executed")
        (source["history"] / "session.jsonl").write_bytes(b'{"visible":"record"}\n')
        journal = {"run_id": "d" * 32, "trees": {scope: wire.snapshot(root) for scope, root in target.items()}}
        # A real first transfer commits work; the connection disappears before
        # history/ACK. The same saved original CAS state must support retry.
        self.transfer(source["work"], target["work"], expected=journal["trees"]["work"])
        host, remote = self.pair()
        errors = []
        def recover_server():
            try:
                for scope in wire.SCOPES: wire.send_tree(remote, source[scope], scope)
                self.assertEqual(remote.expect_json("ready"), {"run_id": journal["run_id"], "mirrored": True})
                remote.send_json("exit", {"run_id": journal["run_id"], "exit_code": 0, "history_mirrored": True})
            except BaseException as exc: errors.append(exc)
        with mock.patch.object(vm.subprocess, "Popen") as replay:
            worker = threading.Thread(target=recover_server, daemon=True); worker.start()
            result = vm._export(host, target, journal, recovering=True)
            worker.join(timeout=2)
        replay.assert_not_called()
        self.assertEqual(errors, [])
        self.assertEqual(result["exit_code"], 78)
        self.assertTrue(result["recovered_history_only"])
        self.assertEqual((target["work"] / "result").read_bytes(), b"already executed")
        self.assertEqual((target["history"] / "session.jsonl").read_bytes(), b'{"visible":"record"}\n')


if __name__ == "__main__":
    unittest.main()

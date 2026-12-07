"""Guest-only Firecracker service. Install in a reviewed read-only root image.

The executable is fixed; callers supply bounded SDK arguments, never a shell
command or executable path. No real provider credential enters this VM.
"""
from __future__ import annotations

import hashlib
import ctypes
import os
from pathlib import Path
import re
import resource
import select
import signal
import socket
import socketserver
import stat
import subprocess
import sys
import threading
import time

from provisioning import tenant_vm_protocol as wire

CLI = "/opt/redmagic/claude"
DATA = Path("/tenant")
GUEST_UID = 1000
GUEST_GID = 1000
STDIN_STALL_SECONDS = 5
HEX32 = re.compile(r"[a-f0-9]{32}\Z")


def _save(file, value):
    file = Path(file)
    temporary = file.with_name(file.name + ".new")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(wire.encoded(value)); stream.flush(); os.fsync(stream.fileno())
    os.replace(temporary, file)
    directory = os.open(file.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _pending():
    file = DATA / "control/pending.json"
    if not file.exists():
        return None
    fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or info.st_nlink != 1:
            raise wire.ProtocolError("invalid_pending_run")
        raw = os.read(fd, 4097)
        if len(raw) > 4096:
            raise wire.ProtocolError("invalid_pending_run")
        value = wire.document(raw)
        if (set(value) != {"run_id", "session", "phase", "exit_code"}
                or not isinstance(value["run_id"], str) or not HEX32.fullmatch(value["run_id"])
                or not isinstance(value["session"], str) or not wire.NAME.fullmatch(value["session"])
                or value["phase"] not in {"importing", "running", "completed"}
                or type(value["exit_code"]) is not int or not 0 <= value["exit_code"] <= 255):
            raise wire.ProtocolError("invalid_pending_run")
        return value
    finally:
        os.close(fd)


def _fixed(command):
    # Boot-time internal commands are fixed by this image, not request payloads.
    subprocess.run(command, check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}, timeout=15)


def bootstrap():
    """PID 1 setup inside the guest, not a host mounting helper."""
    if os.getpid() != 1 or os.geteuid() != 0:
        raise wire.ProtocolError("guest_boot_context_required")
    for filesystem, target in (("proc", "/proc"), ("sysfs", "/sys"), ("devtmpfs", "/dev")):
        _fixed(["/bin/mount", "-t", filesystem, filesystem, target])
    for target, cap in (("/run", "64m"), ("/tmp", "128m"), ("/home", "16m"),
                        ("/workspace", "16m"), ("/srv", "16m")):
        _fixed(["/bin/mount", "-t", "tmpfs", "-o", "nodev,nosuid,size=" + cap, "tmpfs", target])
    _fixed(["/bin/mount", "-t", "ext4", "-o", "rw,nodev,nosuid", "/dev/vdb", str(DATA)])
    _fixed(["/sbin/ip", "link", "set", "lo", "up"])
    # The root filesystem and boot agent stay read-only. Only the second disk
    # and fixed, memory-bounded tmpfs mounts are writable.


def _validate_data_root():
    data_fd = os.open(DATA, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(data_fd)
        if info.st_uid != 0 or info.st_mode & 0o6022:
            raise wire.ProtocolError("guest_disk_root_untrusted")
    finally:
        os.close(data_fd)


def initialize(value):
    if os.geteuid() != 0:
        raise wire.ProtocolError("guest_boot_context_required")
    fields = {"protocol", "nonce", "instance_dir", "tenant_sha256", "cli_sha256", "agent_sha256", "wire_sha256"}
    if (set(value) != fields or value["protocol"] != wire.PROTOCOL
            or not isinstance(value["nonce"], str) or not HEX32.fullmatch(value["nonce"])
            or any(not isinstance(value[name], str) or not wire.HEX.fullmatch(value[name])
                   for name in ("tenant_sha256", "cli_sha256", "agent_sha256", "wire_sha256"))):
        raise wire.ProtocolError("invalid_guest_identity")
    state = Path(wire.instance_path(value["instance_dir"]))
    for name, file in (("cli_sha256", Path(CLI)), ("agent_sha256", Path(__file__)),
                       ("wire_sha256", Path(wire.__file__))):
        digest = hashlib.sha256()
        with file.open("rb") as stream:
            for chunk in iter(lambda: stream.read(wire.CHUNK), b""):
                digest.update(chunk)
        if digest.hexdigest() != value[name]:
            raise wire.ProtocolError("guest_image_contract_changed")
    _validate_data_root()
    marker = DATA / "tenant.json"
    binding = {"protocol": wire.PROTOCOL, "tenant_sha256": value["tenant_sha256"], "instance_dir": str(state)}
    if marker.exists():
        fd = os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or info.st_nlink != 1
                    or info.st_size > 4096 or wire.document(os.read(fd, 4097)) != binding):
                raise wire.ProtocolError("guest_disk_identity_changed")
        finally:
            os.close(fd)
    else:
        if any(item.name != "lost+found" for item in DATA.iterdir()):
            raise wire.ProtocolError("guest_disk_not_empty")
        _save(marker, binding)
    for name in ("home", "claude-config", "native", "control"):
        tree = DATA / name
        created = False
        try:
            tree.mkdir(mode=0o700); created = True
        except FileExistsError:
            pass
        if tree.is_symlink() or not tree.is_dir():
            raise wire.ProtocolError("guest_disk_identity_changed")
        expected_uid = 0 if name == "control" else GUEST_UID
        if not created and (tree.stat().st_uid != expected_uid or tree.stat().st_mode & 0o077):
            raise wire.ProtocolError("guest_disk_identity_changed")
        if created:
            os.chown(tree, expected_uid, 0 if name == "control" else GUEST_GID)
    state.mkdir(parents=True, mode=0o755, exist_ok=True)
    for source, destination in ((DATA / "home", state / "home"),
                                (DATA / "claude-config", state / "claude-config"),
                                (DATA / "native", state / "data/native")):
        destination.mkdir(parents=True, mode=0o700, exist_ok=True)
        _fixed(["/bin/mount", "--bind", str(source), str(destination)])
    projects = state / "claude-config/projects"
    _owned_directory(projects)
    return state


def _owned_directory(directory):
    # Persistent guest entries are adversarial, including pre-existing links.
    created = False
    try:
        directory.mkdir(mode=0o700)
        created = True
    except FileExistsError:
        pass
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != (os.geteuid() if created else GUEST_UID) or info.st_mode & 0o077:
            raise wire.ProtocolError("guest_directory_identity_changed")
        if created:
            os.fchown(fd, GUEST_UID, GUEST_GID)
    finally:
        os.close(fd)


class ModelBridge(socketserver.ThreadingTCPServer):
    allow_reuse_address = False
    daemon_threads = True
    request_queue_size = 8

    def __init__(self):
        self.slots = threading.BoundedSemaphore(4)
        super().__init__(("127.0.0.1", 0), ModelHandler)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()

    def handle_error(self, *_):
        pass


class ModelHandler(socketserver.BaseRequestHandler):
    def handle(self):
        deadline, total = time.monotonic() + 300, 0
        with socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM) as remote:
            try:
                remote.settimeout(5)
                remote.connect((wire.HOST_CID, wire.MODEL_PORT))
                peers = {remote: self.request, self.request: remote}
                while time.monotonic() < deadline:
                    ready, _, _ = select.select(list(peers), [], [], min(1, max(0, deadline - time.monotonic())))
                    for source in ready:
                        chunk = source.recv(wire.CHUNK)
                        if not chunk:
                            return
                        total += len(chunk)
                        if total > 40 * 1024 * 1024:
                            return
                        peers[source].settimeout(5); peers[source].sendall(chunk)
            except (OSError, ValueError):
                return


def _guest_context():
    if os.getpid() != 1 or os.geteuid() != 0:
        raise wire.ProtocolError("guest_boot_context_required")


def _customer_tasks(process=None):
    """Guest PID 1 reaps adopted zombies and reports only live customer tasks."""
    if process is not None:
        process.poll()  # Preserve the actual main-child return code first.
    tasks, count = [], 0
    for item in Path("/proc").iterdir():
        if not item.name.isdecimal() or int(item.name) == os.getpid():
            continue
        count += 1
        if count > 4096:
            raise wire.ProtocolError("guest_process_limit")
        try:
            # /proc/PID directory ownership changes to root for nondumpable
            # processes. Read kernel Uid fields instead: a customer must not
            # hide from cancellation by calling PR_SET_DUMPABLE(0).
            status = (item / "status").read_text()
            if len(status) > 65536:
                raise wire.ProtocolError("guest_process_limit")
            fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
            uids = fields.get("Uid", "").split()
            if len(uids) != 4 or any(not uid.isdecimal() for uid in uids):
                raise wire.ProtocolError("guest_process_identity_invalid")
            if str(GUEST_UID) not in uids:
                continue
            state = (item / "stat").read_text().rsplit(")", 1)[1].split()[0]
            if state == "Z":
                if process is None or int(item.name) != process.pid:
                    try:
                        os.waitpid(int(item.name), os.WNOHANG)
                    except ChildProcessError:
                        pass
            else:
                tasks.append(int(item.name))
        except (FileNotFoundError, ProcessLookupError):
            pass
    return tasks


def _quiesce(process=None):
    """Bound TERM -> KILL, then prove no live UID 1000 task before export."""
    _guest_context()
    for sig in (signal.SIGTERM, signal.SIGKILL):
        deadline = time.monotonic() + 2
        while True:
            tasks = _customer_tasks(process)
            if not tasks:
                if process is not None:
                    process.wait(timeout=1)
                return
            for pid in tasks:
                try:
                    os.kill(pid, sig)
                except ProcessLookupError:
                    pass
            if time.monotonic() >= deadline:
                break
            time.sleep(0.02)
    if _customer_tasks(process):
        raise wire.ProtocolError("guest_process_cleanup_failed")


def _roots(state, session):
    if not isinstance(session, str) or not wire.NAME.fullmatch(session):
        raise wire.ProtocolError("invalid_session")
    work = state / "data/native" / session
    _owned_directory(work)
    return {"work": work, "history": state / "claude-config/projects"}


def _no_new_privs():
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        raise wire.ProtocolError("guest_no_new_privs_required")


def _cli_limits():
    """No SUID/file-capability program may regain guest controller identity."""
    _no_new_privs()
    libc = ctypes.CDLL(None, use_errno=True)
    os.setgroups([]); os.setgid(GUEST_GID); os.setuid(GUEST_UID)
    parent = os.getppid()
    if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
        raise wire.ProtocolError("guest_parent_guard_required")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
    resource.setrlimit(resource.RLIMIT_NPROC, (128, 128))


def _write_cli_input(process, raw):
    """A CLI that stops reading must not hide cancel behind a full pipe."""
    deadline, offset = time.monotonic() + STDIN_STALL_SECONDS, 0
    while offset < len(raw):
        if time.monotonic() >= deadline or process.poll() is not None:
            raise wire.ProtocolError("guest_stdin_stalled")
        _, ready, _ = select.select([], [process.stdin.fileno()], [], min(0.2, max(0, deadline - time.monotonic())))
        if not ready:
            continue
        try:
            count = os.write(process.stdin.fileno(), raw[offset:])
        except BlockingIOError:
            continue
        if count <= 0:
            raise wire.ProtocolError("guest_stdin_closed")
        offset += count


def _export(channel, roots, pending):
    for scope in wire.SCOPES:
        wire.send_tree(channel, roots[scope], scope, expected_uid=GUEST_UID)
    if channel.expect_json("ready") != {"mirrored": True, "run_id": pending["run_id"]}:
        raise wire.ProtocolError("history_ack_required")
    pending["phase"] = "completed"
    _save(DATA / "control/pending.json", pending)
    os.sync()
    channel.send_json("exit", {"run_id": pending["run_id"], "exit_code": pending["exit_code"], "history_mirrored": True})


def _run(channel, value, state, bridge):
    if (set(value) != {"nonce", "run_id", "session", "arguments"} or not isinstance(value["run_id"], str)
            or not HEX32.fullmatch(value["run_id"])):
        raise wire.ProtocolError("invalid_run")
    arguments = wire.arguments(value["arguments"])
    roots = _roots(state, value["session"])
    prior = _pending()
    if prior is not None and prior["phase"] == "running":
        raise wire.ProtocolError("guest_history_recovery_required")
    pending = {"run_id": value["run_id"], "session": value["session"], "phase": "importing", "exit_code": 78}
    _save(DATA / "control/pending.json", pending)
    channel.send_json("ready", {"run_id": value["run_id"], "import": list(wire.SCOPES)})
    for scope in wire.SCOPES:
        wire.receive_tree(channel, roots[scope], scope, expected=wire.snapshot(roots[scope], expected_uid=GUEST_UID), expected_uid=GUEST_UID)
    pending["phase"] = "running"
    _save(DATA / "control/pending.json", pending)
    environment = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": str(state / "home"),
                   "CLAUDE_CONFIG_DIR": str(state / "claude-config"), "DISABLE_AUTOUPDATER": "1",
                   "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                   "ANTHROPIC_API_KEY": "sk-ant-red-magic-isolated-placeholder",
                   "ANTHROPIC_BASE_URL": "http://127.0.0.1:" + str(bridge.server_address[1])}
    process = None
    failed, cancelled = threading.Event(), threading.Event()
    reader = None
    try:
        process = subprocess.Popen([CLI, *arguments], cwd=roots["work"], env=environment,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            close_fds=True, start_new_session=True, preexec_fn=_cli_limits)
        os.set_blocking(process.stdin.fileno(), False)
        channel.send_json("ready", {"run_id": value["run_id"], "executing": True})
        def input_stream():
            total = 0
            input_closed = False
            try:
                while True:
                    kind, raw = channel.receive()
                    if kind == "cancel" and not raw:
                        cancelled.set()
                        continue
                    if kind == "eof" and not raw:
                        if not input_closed:
                            process.stdin.close(); input_closed = True
                        continue
                    if kind == "input-end" and not raw and process.poll() is not None:
                        if not input_closed:
                            process.stdin.close()
                        return
                    if kind != "stdin" or input_closed or cancelled.is_set():
                        raise wire.ProtocolError("unexpected_sdk_input")
                    total += len(raw)
                    if total > wire.MAX_STREAM:
                        raise wire.ProtocolError("sdk_input_limit")
                    _write_cli_input(process, raw)
            except (OSError, ValueError, wire.ProtocolError):
                failed.set()
                if process.poll() is None:
                    process.terminate()
        reader = threading.Thread(target=input_stream, daemon=True)
        reader.start()
        streams, count = {process.stdout: "stdout", process.stderr: "stderr"}, 0
        cancellation_done = False
        while streams:
            if time.monotonic() >= channel.deadline or failed.is_set():
                raise wire.ProtocolError("sdk_stream_failed")
            if cancelled.is_set() and not cancellation_done:
                _quiesce(process)
                cancellation_done = True
                channel.deadline = min(channel.deadline, time.monotonic() + 10)
            ready, _, _ = select.select(list(streams), [], [], 0.2)
            for stream in ready:
                raw = os.read(stream.fileno(), wire.CHUNK)
                if not raw:
                    del streams[stream]
                    continue
                count += len(raw)
                if count > wire.MAX_STREAM:
                    raise wire.ProtocolError("sdk_output_limit")
                channel.send(streams[stream], raw)
        code = process.wait(timeout=5)
        pending["exit_code"] = 130 if cancelled.is_set() else code if 0 <= code <= 255 else 78
        if reader.is_alive():
            channel.send_json("ready", {"run_id": value["run_id"], "close_input": True})
    finally:
        cleanup_error = None
        try:
            _quiesce(process)
        except (OSError, subprocess.SubprocessError, wire.ProtocolError) as exc:
            cleanup_error = exc
        # EOF closes only CLI stdin: cancellation must still be consumed while
        # the CLI computes. The explicit input-end handshake joins this sole
        # inbound reader before the tree ACK is read on the main thread.
        if reader is not None:
            reader.join(timeout=5)
            if reader.is_alive():
                try:
                    channel.socket.shutdown(socket.SHUT_RD)
                except OSError:
                    pass
                reader.join(timeout=1)
                cleanup_error = wire.ProtocolError("sdk_input_not_closed")
        if process is not None:
            for stream in (process.stdin, process.stdout, process.stderr):
                if stream is not None and not stream.closed:
                    stream.close()
        if cleanup_error is not None:
            raise cleanup_error
    _export(channel, roots, pending)


def serve():
    state = identity = bridge = None
    with socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM) as server:
        server.bind((socket.VMADDR_CID_ANY, wire.SDK_PORT)); server.listen(4)
        while True:
            connection, _ = server.accept()
            with connection:
                channel = wire.Channel(connection)
                try:
                    kind, raw = channel.receive()
                    value = wire.document(raw)
                    if kind == "hello" and identity is None:
                        state = initialize(value); identity = value
                        bridge = ModelBridge()
                        threading.Thread(target=bridge.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
                        channel.send_json("ready", {"protocol": wire.PROTOCOL, "nonce": value["nonce"],
                            "tenant_sha256": value["tenant_sha256"], "cli_sha256": value["cli_sha256"],
                            "agent_sha256": value["agent_sha256"], "wire_sha256": value["wire_sha256"],
                            "guest_booted": True, "model_called": False})
                        continue
                    if identity is None or value.get("nonce") != identity["nonce"]:
                        raise wire.ProtocolError("guest_identity_required")
                    if kind == "run":
                        _run(channel, value, state, bridge)
                    elif kind == "recover":
                        if set(value) != {"nonce", "run_id", "session"}:
                            raise wire.ProtocolError("invalid_recovery")
                        pending = _pending()
                        if pending is None or pending["phase"] == "importing":
                            channel.send_json("ready", {"run_id": value["run_id"], "unstarted": True})
                        else:
                            if any(pending[k] != value[k] for k in ("run_id", "session")):
                                raise wire.ProtocolError("recovery_identity_changed")
                            _quiesce()
                            channel.send_json("ready", {"run_id": value["run_id"], "recovering": True})
                            _export(channel, _roots(state, pending["session"]), pending)
                    elif kind == "stop" and set(value) == {"nonce"}:
                        _quiesce(); os.sync()
                        channel.send_json("stopped", {"guest_synced": True})
                        return
                    else:
                        raise wire.ProtocolError("unsupported_guest_action")
                except (OSError, ValueError, subprocess.SubprocessError, wire.ProtocolError):
                    try:
                        channel.send_json("error", {"reason": "guest_operation_failed"})
                    except (OSError, wire.ProtocolError):
                        pass


def main():
    if os.getpid() != 1 or os.geteuid() != 0:
        raise SystemExit(78)
    try:
        bootstrap(); serve()
        # The host terminates the VMM after the explicit sync acknowledgement.
        # PID 1 must remain alive until then instead of provoking a reboot.
        while True:
            signal.pause()
    except BaseException:
        # No guest traceback, session content or credentials enter host logs.
        while True:
            time.sleep(1)


if __name__ == "__main__":
    main()

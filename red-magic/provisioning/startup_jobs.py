"""Small persistent scheduler for detached, non-activating startup checks.

The foreground only validates local state/source and starts a fixed worker.
Its inherited flock owns the job until the worker exits, even if the launcher
or a temporary extracted installation has disappeared in the meantime.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import stat
import subprocess
import sys
import threading
import time

from provisioning.common import SetupError, json_object, lock, path, private_dir, read_private, write_json


ROOT = Path(__file__).resolve().parents[1]
FORMAT = "red-magic-startup-jobs-v1"
SUCCESS_SECONDS = 6 * 60 * 60
RETRY_SECONDS = 30 * 60
KINDS = frozenset({"sources", "installation_check", "managed_runtime_check"})
HEX = re.compile(r"[a-f0-9]{64}\Z")
TOKEN = re.compile(r"[a-f0-9]{32}\Z")
BOOTSTRAP = ("import sys; sys.path.insert(0, sys.argv[1]); "
             "from provisioning.startup_jobs import _worker_main; "
             "raise SystemExit(_worker_main(sys.argv[2:]))")


def _home():
    try:
        return _absolute(pwd.getpwuid(os.geteuid()).pw_dir)
    except (KeyError, OSError):
        raise SetupError("无法确定后台更新所属系统用户。") from None


def default_state():
    return path(_home() / ".config/red-magic/startup-jobs")


def _absolute(value):
    value = str(value)
    if (not value or len(value) > 4096 or not Path(value).is_absolute()
            or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise SetupError("后台更新路径必须是有效的绝对路径。")
    return path(value)


def _identity(kind, target, role):
    if (not isinstance(kind, str) or kind not in KINDS
            or role is not None and not isinstance(role, str)
            or role not in ({"desk", "audit"} if kind == "managed_runtime_check" else {None})):
        raise SetupError("后台更新任务类型或角色无效。")
    if target is None:
        if kind != "sources":
            raise SetupError("后台更新缺少已安装目标。")
        from provisioning.startup_updates import default_state as source_state
        target = source_state()
    value = {"kind": kind, "target": str(_absolute(target)), "role": role}
    job_id = hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return job_id, value


def _root(state, *, create):
    state = _absolute(state)
    if create:
        private_dir(state)
    info = state.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise SetupError("后台更新目录必须属于当前用户且为私有目录。")
    owner = {"schema": 1, "format": FORMAT, "uid": os.geteuid(), "state_dir": str(state)}
    raw = read_private(state / "owner.json", missing=True, maximum=4096)
    if raw is None and create:
        with lock(state):
            raw = read_private(state / "owner.json", missing=True, maximum=4096)
            if raw is None:
                if any(child.name != ".installer.lock" for child in state.iterdir()):
                    raise SetupError("后台更新目录缺少归属记录，未自动接管。")
                write_json(state / "owner.json", owner)
                raw = read_private(state / "owner.json", maximum=4096)
    if raw is None or json_object(raw) != owner:
        raise SetupError("后台更新目录归属不正确。")
    if create:
        private_dir(state / "jobs")
        private_dir(state / "releases")
    return state


def _lock_file(folder):
    target = path(folder / ".worker.lock")
    if target.exists():
        read_private(target, maximum=4096)
    fd = os.open(target, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        _verify_fd(fd, target)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except BlockingIOError:
        os.close(fd)
        return None
    except BaseException:
        os.close(fd)
        raise


def _verify_fd(fd, target):
    info, named = os.fstat(fd), target.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077
            or info.st_nlink != 1 or (info.st_dev, info.st_ino) != (named.st_dev, named.st_ino)):
        raise SetupError("后台更新锁身份无效。")


def _load(folder, job_id, identity=None):
    raw = read_private(folder / "schedule.json", missing=True, maximum=16384)
    if raw is None:
        return None
    value = json_object(raw)
    fields = {"schema", "format", "job_id", "kind", "target", "role", "phase", "attempt",
              "queued_at", "started_at", "finished_at", "next_check_at", "worker_pid",
              "toolkit", "manifest", "binding", "result", "reason", "recovered_interrupted"}
    if (set(value) != fields or type(value.get("schema")) is not int or value["schema"] != 1
            or value.get("format") != FORMAT or value.get("job_id") != job_id
            or not isinstance(value.get("attempt"), str) or not TOKEN.fullmatch(value["attempt"])
            or not isinstance(value.get("phase"), str)
            or value.get("phase") not in {"queued", "running", "succeeded", "partial", "failed"}
            or type(value.get("recovered_interrupted")) is not bool):
        raise SetupError("后台更新任务记录无效。")
    actual_id, actual_identity = _identity(value["kind"], value["target"], value["role"])
    if actual_id != job_id or identity is not None and actual_identity != identity:
        raise SetupError("后台更新任务记录不属于此目标。")
    binding = value["binding"]
    if value["kind"] == "installation_check":
        if (not isinstance(binding, dict) or set(binding) != {"role", "identity", "target"}
                or not isinstance(binding["role"], str) or binding["role"] not in {"server", "client", "native-client"}
                or not isinstance(binding["identity"], str) or not binding["identity"]
                or not isinstance(binding["target"], dict)
                or not all(isinstance(k, str) and isinstance(v, str) for k, v in binding["target"].items())):
            raise SetupError("后台更新安装绑定记录无效。")
    elif value["kind"] == "managed_runtime_check":
        if (not isinstance(binding, dict) or set(binding) != {"identity"}
                or not isinstance(binding["identity"], str) or not HEX.fullmatch(binding["identity"])):
            raise SetupError("后台更新受管安装绑定记录无效。")
    elif binding is not None:
        raise SetupError("后台更新安装绑定记录无效。")
    for key in ("queued_at", "started_at", "finished_at", "next_check_at", "worker_pid"):
        number = value[key]
        if number is not None and (type(number) is not int or not 0 <= number < 2**53):
            raise SetupError("后台更新时间记录无效。")
    if value["queued_at"] is None or value["worker_pid"] == 0:
        raise SetupError("后台更新启动记录无效。")
    if value["toolkit"] is not None:
        _absolute(value["toolkit"])
    if value["manifest"] is not None and (not isinstance(value["manifest"], str) or not HEX.fullmatch(value["manifest"])):
        raise SetupError("后台更新程序记录无效。")
    if (value["result"] is not None and not isinstance(value["result"], str)
            or value["result"] not in {None, "updated", "completed", "disabled", "partial", "failed", "deferred"}):
        raise SetupError("后台更新结果记录无效。")
    if (value["reason"] is not None and not isinstance(value["reason"], str)
            or value["reason"] not in {None, "background_worker_start_failed", "background_check_failed",
                                       "background_check_incomplete", "background_check_disabled",
                                       "worker_integrity_failed", "worker_interrupted"}):
        raise SetupError("后台更新原因记录无效。")
    if value["phase"] in {"succeeded", "partial", "failed"}:
        delay = SUCCESS_SECONDS if value["phase"] == "succeeded" else RETRY_SECONDS
        if (value["finished_at"] is None or value["finished_at"] > int(time.time()) + 300
                or value["next_check_at"] != value["finished_at"] + delay):
            raise SetupError("后台更新下次检查记录无效。")
    elif value["finished_at"] is not None or value["next_check_at"] is not None:
        raise SetupError("后台更新未完成记录无效。")
    return value


def _verified_toolkit(folder, expected=None):
    """Retain the installer's whole-manifest checks, including worker imports."""
    from oneclick import source_manifest
    folder = _absolute(folder)
    _, files = source_manifest(folder)
    if not {"provisioning/startup_jobs.py", "provisioning/common.py"}.issubset(files):
        raise SetupError("后台更新程序未包含完整文件清单。")
    for member in [folder, *(folder / name for name in [*files, "SHA256SUMS"])]:
        info = member.stat()
        if (info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022
                or member != folder and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1)):
            raise SetupError("后台更新程序的所有者或权限无效。")
        for parent in member.parents:
            if parent == folder or member == folder:
                break
            info = parent.stat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022:
                raise SetupError("后台更新程序目录权限无效。")
    digest = hashlib.sha256((folder / "SHA256SUMS").read_bytes()).hexdigest()
    if expected is not None and digest != expected:
        raise SetupError("后台更新程序完整性记录已改变。")
    return folder, digest


def _persist(state):
    from oneclick import VERSION, persist_source
    source, digest = _verified_toolkit(ROOT)
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", VERSION):
        raise SetupError("后台更新程序版本无效。")
    destination = state / "releases" / (VERSION + "-" + digest[:16])
    # Different job kinds may share a release. The short lock protects copying;
    # a busy local copy is retried later instead of holding up session entry.
    with lock(state / "releases"):
        folder = persist_source("client", source=source, destination=destination)
        return _verified_toolkit(folder, digest)


def _command(toolkit, state, job_id, attempt, fd):
    interpreter = Path(sys.executable).resolve(strict=True)
    info = interpreter.stat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, os.geteuid()}
            or info.st_mode & 0o022 or not os.access(interpreter, os.X_OK)):
        raise SetupError("后台更新 Python 程序不安全。")
    return [str(interpreter), "-I", "-B", "-c", BOOTSTRAP, str(toolkit), str(state), job_id, attempt, str(fd)]


def _public(status, job_id, kind, now, record=None, **extra):
    return {"status": status, "job_id": job_id, "kind": kind, "requested_at": now,
            "next_check_at": record["next_check_at"] if record else None,
            "blocking": False, "runtime_applied": False, "all_repositories_latest": False, **extra}


def request(kind, *, target=None, role=None, state_dir=None, force=False):
    """Request one detached check; no network operation runs in this process.

    ``target`` is the updater's existing state. ``state_dir`` is the scheduler's
    private root, independent of that target. Force bypasses time throttling,
    never another worker's lock or local integrity/ownership checks.
    """
    if type(force) is not bool:
        raise SetupError("后台更新强制检查选项无效。")
    job_id, identity = _identity(kind, target, role)
    state = _root(default_state() if state_dir is None else state_dir, create=True)
    folder = private_dir(state / "jobs" / job_id)
    now = int(time.time())
    fd = _lock_file(folder)
    if fd is None:
        return _public("already_running", job_id, kind, now)
    try:
        previous = _load(folder, job_id, identity)
        binding = None
        if kind == "installation_check":
            import updates
            policy = updates.load_policy(identity["target"])
            if policy["mode"] != "auto":
                return _public("disabled", job_id, kind, now)
            binding = {key: policy[key] for key in ("role", "identity", "target")}
        elif kind == "managed_runtime_check":
            from provisioning import managed_runtime_updates
            binding = {"identity": managed_runtime_updates._identity(path(identity["target"]), role)}
        # A reused state path is not evidence that a newly installed target was
        # checked. Neither freshness nor a previous target's crash delays it.
        if previous and previous["binding"] != binding:
            previous = None
        recovered = bool(previous and previous["phase"] in {"queued", "running"})
        if recovered and not force:
            # The lifetime lock is free, so the old receipt cannot represent a
            # live worker. Back off instead of repeatedly relaunching a crash.
            previous.update(phase="failed", finished_at=now, next_check_at=now + RETRY_SECONDS,
                            result="failed", reason="worker_interrupted", recovered_interrupted=True)
            write_json(folder / "schedule.json", previous)
            return _public("retry_later", job_id, kind, now, previous, reason="worker_interrupted")
        if previous and previous["next_check_at"] is not None and previous["next_check_at"] > now and not force:
            status = "fresh" if previous["phase"] == "succeeded" else "retry_later"
            return _public(status, job_id, kind, now, previous, reason=previous["reason"])
        record = {"schema": 1, "format": FORMAT, "job_id": job_id, **identity, "phase": "queued",
                  "attempt": secrets.token_hex(16), "queued_at": now, "started_at": None,
                  "finished_at": None, "next_check_at": None, "worker_pid": None,
                  "toolkit": None, "manifest": None, "binding": binding, "result": None, "reason": None,
                  "recovered_interrupted": recovered}
        write_json(folder / "schedule.json", record)
        try:
            toolkit, digest = _persist(state)
            record.update(toolkit=str(toolkit), manifest=digest)
            write_json(folder / "schedule.json", record)
            process = subprocess.Popen(_command(toolkit, state, job_id, record["attempt"], fd),
                cwd=str(toolkit), env={"PATH": os.defpath, "HOME": str(_home()), "LANG": "C.UTF-8", "LC_ALL": "C"},
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                close_fds=True, pass_fds=(fd,), start_new_session=True, umask=0o077)
        except (SetupError, OSError, ValueError):
            finished = int(time.time())
            record.update(phase="failed", finished_at=finished, next_check_at=finished + RETRY_SECONDS,
                          result="failed", reason="background_worker_start_failed")
            write_json(folder / "schedule.json", record)
            return _public("failed", job_id, kind, now, record, reason=record["reason"])
        # A daemon reaper only prevents zombies while the launcher stays open;
        # the worker's session and inherited lock do not depend on this thread.
        try:
            threading.Thread(target=process.wait, name="red-magic-update-reaper", daemon=True).start()
        except RuntimeError:
            pass
        return _public("scheduled", job_id, kind, now, record, recovered_interrupted=recovered)
    finally:
        # Do not LOCK_UN: the child shares this open file description and must
        # retain exclusive ownership after the parent's descriptor is closed.
        os.close(fd)


def _dispatch(kind, target, role, binding=None):
    if kind == "sources":
        from provisioning import startup_updates
        return startup_updates.run(target)
    if kind == "installation_check":
        import updates
        policy = updates.load_policy(target)
        if binding is None or any(policy[key] != binding[key] for key in ("role", "identity", "target")):
            raise SetupError("后台更新策略已不属于排队时的安装。")
        if policy["mode"] != "auto":
            return {"status": "disabled", "runtime_applied": False}
        return updates.run_updates(target, action="check")
    if kind == "managed_runtime_check":
        from provisioning import managed_runtime_updates
        if binding is None or managed_runtime_updates._identity(path(target), role) != binding["identity"]:
            raise SetupError("后台更新受管目标已不属于排队时的安装。")
        return managed_runtime_updates.run(target, role, apply=False, startup=False)
    raise SetupError("后台更新任务类型无效。")


def _worker_main(argv):
    """Private fixed-argument entry; an inherited, matching lock is required."""
    fd = None
    try:
        if (len(argv) != 4 or not HEX.fullmatch(argv[1]) or not TOKEN.fullmatch(argv[2])
                or not re.fullmatch(r"[0-9]{1,8}", argv[3]) or int(argv[3]) < 3):
            return 2
        state, job_id, attempt, fd = _root(argv[0], create=False), argv[1], argv[2], int(argv[3])
        folder = path(state / "jobs" / job_id)
        private_dir(folder)
        _verify_fd(fd, folder / ".worker.lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        record = _load(folder, job_id)
        if record is None or record["attempt"] != attempt or record["phase"] != "queued":
            return 2
        try:
            if record["toolkit"] != str(ROOT) or record["manifest"] is None:
                raise SetupError("后台更新程序位置无效。")
            toolkit = _absolute(record["toolkit"])
            if toolkit.parent != state / "releases":
                raise SetupError("后台更新程序不属于已保存版本。")
            _verified_toolkit(toolkit, record["manifest"])
        except (SetupError, OSError, ValueError):
            finished = int(time.time())
            record.update(phase="failed", finished_at=finished, next_check_at=finished + RETRY_SECONDS,
                          result="failed", reason="worker_integrity_failed")
            write_json(folder / "schedule.json", record)
            return 1
        record.update(phase="running", started_at=int(time.time()), worker_pid=os.getpid())
        write_json(folder / "schedule.json", record)
        try:
            report = _dispatch(record["kind"], record["target"], record["role"], record["binding"])
            good = {"updated"} if record["kind"] == "sources" else {"completed"}
            result = report.get("status") if isinstance(report, dict) else None
            if not isinstance(report, dict) or report.get("runtime_applied") is True or result not in good | {"partial", "failed", "deferred", "disabled"}:
                raise SetupError("后台检查结果无效。")
            phase = "succeeded" if result in good else "failed" if result == "failed" else "partial"
            reason = None if phase == "succeeded" else "background_check_incomplete"
            if result == "disabled":
                reason = "background_check_disabled"
        except Exception:
            # Never persist exception text, API responses, credentials or paths
            # from a failed upstream adapter in this small scheduling receipt.
            phase, result, reason = "failed", "failed", "background_check_failed"
        finished = int(time.time())
        record.update(phase=phase, result=result, reason=reason, finished_at=finished,
                      next_check_at=finished + (SUCCESS_SECONDS if phase == "succeeded" else RETRY_SECONDS))
        write_json(folder / "schedule.json", record)
        return 0 if phase == "succeeded" else 1
    except (SetupError, OSError, ValueError, TypeError):
        return 2
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


if __name__ == "__main__":
    raise SystemExit(_worker_main(sys.argv[1:]))

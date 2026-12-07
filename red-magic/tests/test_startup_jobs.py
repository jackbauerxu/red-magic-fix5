"""Detached startup checks: real processes/locks, fake worker network body."""
import hashlib
import inspect
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

import oneclick
from provisioning import startup_jobs as jobs
from provisioning.common import SetupError, write_json


SOURCE = Path(__file__).resolve().parents[1]
# Only tests replace the fixed bootstrap. Production has no command, Python
# code, environment, or dispatch override in its request API/receipt.
FIXTURE_BOOTSTRAP = """
import json, os, sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from provisioning import startup_jobs as jobs
def fixture(kind, target, role, binding=None):
    folder = Path(target)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (folder / 'calls').open('a') as handle:
        handle.write(str(os.getpid()) + '\\n')
    (folder / 'started').write_text(str(os.getpid()))
    until = time.monotonic() + 12
    while not (folder / 'release').exists():
        if time.monotonic() > until:
            raise RuntimeError('fixture timed out')
        time.sleep(0.02)
    if (folder / 'fail').exists():
        raise RuntimeError('secret-api-response-must-not-be-saved')
    if (folder / 'disabled').exists():
        return {'status': 'disabled', 'runtime_applied': False}
    return {'status': 'updated' if kind == 'sources' else 'completed', 'runtime_applied': False}
jobs._dispatch = fixture
raise SystemExit(jobs._worker_main(sys.argv[2:]))
"""


def _interpreter_runs(candidate):
    """The worker runs the interpreter with -I -B; prove the stdlib it needs loads."""
    try:
        result = subprocess.run([str(candidate), "-I", "-B", "-c", "import encodings, hashlib, json, fcntl"],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


def _passes_worker_trust(candidate):
    # Same conditions production applies to sys.executable before spawning the worker.
    info = candidate.stat()
    return (stat.S_ISREG(info.st_mode) and info.st_uid in {0, os.geteuid()}
            and not info.st_mode & 0o022 and os.access(candidate, os.X_OK))


def _trusted_interpreter(root):
    """Return a real interpreter binary that production trust checks accept unchanged.

    The interpreter that is running the tests (not a hardcoded /usr/bin/python3,
    which on macOS is only an xcrun launcher stub and may be an older Python) is
    copied first, as before. A copy of a relocatable build (python.org,
    python-build-standalone, Homebrew) cannot find its standard library, and a
    copied macOS stub is killed by the OS; only then is the resolved interpreter
    itself used, and only if it already satisfies the unchanged worker trust check.
    """
    real = Path(getattr(sys, "_base_executable", None) or sys.executable).resolve(strict=True)
    copy = root / "python3"
    shutil.copyfile(real, copy)
    copy.chmod(0o700)
    if _interpreter_runs(copy):
        return copy
    copy.unlink()
    if _passes_worker_trust(real) and _interpreter_runs(real):
        return real
    raise AssertionError("no interpreter binary both runs isolated and passes the unchanged worker trust check: "
                         + str(real))


class StartupJobTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state = self.root / "jobs-state"
        self.target = self.root / "target"
        self.target.mkdir(mode=0o700)
        # Shared CI runtimes belong to a service uid, so use an owned copy of
        # the system interpreter rather than relaxing production trust checks.
        self.python = _trusted_interpreter(self.root)
        self.fixture = self.root / "temporary-source"
        self.fixture.mkdir(mode=0o700)
        (self.fixture / "provisioning").mkdir(mode=0o700)
        common = SOURCE / "provisioning/common.py"
        files = {
            "oneclick.py": ("from pathlib import Path\nimport hashlib, re\n"
                            "from provisioning.common import SetupError, path\n"
                            "SOURCE = Path(__file__).resolve().parent\n" + inspect.getsource(oneclick.source_manifest)),
            "gateway.py": "# fixture\n",
            "install.sh": "# fixture\n",
            "bootstrap.sh": "# fixture\n",
            "provisioning/__init__.py": "",
            "provisioning/common.py": common.read_text(),
            "provisioning/startup_jobs.py": (SOURCE / "provisioning/startup_jobs.py").read_text(),
        }
        lines = []
        for name, content in files.items():
            entry = self.fixture / name
            entry.write_text(content)
            entry.chmod(0o600)
            lines.append(hashlib.sha256(entry.read_bytes()).hexdigest() + "  " + name)
        (self.fixture / "SHA256SUMS").write_text("\n".join(lines) + "\n")
        (self.fixture / "SHA256SUMS").chmod(0o600)
        self.real_popen = subprocess.Popen
        self.workers = []
        self.addCleanup(self.release_workers)

    def release_workers(self):
        if self.target.exists():
            (self.target / "release").touch()
        for worker in self.workers:
            try:
                worker.wait(timeout=5)
            except subprocess.TimeoutExpired:
                worker.kill()
                worker.wait(timeout=5)

    def fixture_spawn(self, command, **kwargs):
        self.assertEqual(command[1:5], ["-I", "-B", "-c", jobs.BOOTSTRAP])
        command = [*command]
        command[4] = FIXTURE_BOOTSTRAP
        process = self.real_popen(command, **kwargs)
        self.workers.append(process)
        return process

    def request(self, *, force=False, spawn=None, kind="sources", role=None):
        with mock.patch.object(jobs, "ROOT", self.fixture), mock.patch.object(jobs.sys, "executable", str(self.python)), mock.patch.object(
                jobs.subprocess, "Popen", side_effect=spawn or self.fixture_spawn):
            return jobs.request(kind, target=self.target, role=role, state_dir=self.state, force=force)

    def wait_until(self, condition):
        until = time.monotonic() + 5
        while time.monotonic() < until:
            value = condition()
            if value:
                return value
            time.sleep(0.02)
        self.fail("worker did not reach the expected state")

    def record(self, receipt):
        return json.loads((self.state / "jobs" / receipt["job_id"] / "schedule.json").read_text())

    def finish(self, receipt):
        (self.target / "release").touch()
        return self.wait_until(lambda: (value if (value := self.record(receipt))["phase"]
                                      in {"succeeded", "partial", "failed"} else None))

    def launch_parent(self, *, remove_source=False):
        # Each independent launcher exits without joining the detached worker.
        code = f"""
import json, shutil, subprocess, sys
from pathlib import Path
from unittest import mock
sys.path.insert(0, {str(SOURCE)!r})
from provisioning import startup_jobs as jobs
real_popen = subprocess.Popen
def spawn(command, **kwargs):
    command = list(command)
    command[4] = {FIXTURE_BOOTSTRAP!r}
    return real_popen(command, **kwargs)
with mock.patch.object(jobs, 'ROOT', Path({str(self.fixture)!r})), mock.patch.object(jobs.subprocess, 'Popen', side_effect=spawn):
    result = jobs.request('sources', target={str(self.target)!r}, state_dir={str(self.state)!r})
if {remove_source!r}:
    shutil.rmtree({str(self.fixture)!r})
print(json.dumps(result), flush=True)
"""
        result = subprocess.run([str(self.python), "-I", "-B", "-c", code],
                                capture_output=True, text=True, timeout=5, check=True)
        return json.loads(result.stdout)

    def test_foreground_returns_while_worker_waits_and_never_calls_network(self):
        from provisioning import startup_updates
        with mock.patch.object(startup_updates, "run", side_effect=AssertionError("foreground network")) as network:
            receipt = self.request()
            self.assertEqual(receipt["status"], "scheduled")
            self.assertFalse(receipt["blocking"])
            self.assertFalse(receipt["all_repositories_latest"])
            self.wait_until(lambda: (self.target / "started").exists())
            self.assertEqual(self.record(receipt)["phase"], "running")
            network.assert_not_called()
        self.assertEqual(self.finish(receipt)["phase"], "succeeded")

    def test_two_launchers_singleflight_worker_survives_parent_and_source_cleanup(self):
        first = self.launch_parent(remove_source=True)
        self.assertEqual(first["status"], "scheduled")
        self.assertFalse(self.fixture.exists())
        self.wait_until(lambda: (self.target / "started").exists())
        self.assertEqual(self.record(first)["phase"], "running")
        second = self.launch_parent()
        self.assertEqual(second["status"], "already_running")
        self.assertEqual(first["job_id"], second["job_id"])
        self.assertEqual(len((self.target / "calls").read_text().splitlines()), 1)
        self.assertEqual(self.finish(first)["phase"], "succeeded")

    def test_success_ttl_reuses_small_receipt_and_force_still_respects_lock(self):
        first = self.request()
        self.wait_until(lambda: (self.target / "started").exists())
        self.assertEqual(self.request(force=True)["status"], "already_running")
        done = self.finish(first)
        self.assertEqual(done["next_check_at"] - done["finished_at"], 6 * 60 * 60)
        self.wait_until(lambda: all(worker.poll() is not None for worker in self.workers))
        with mock.patch.object(jobs, "_persist", side_effect=AssertionError("unneeded source hash")):
            self.assertEqual(self.request()["status"], "fresh")
        self.assertEqual(self.request(force=True)["status"], "scheduled")

    def test_failure_backoff_does_not_persist_exception_text(self):
        (self.target / "fail").touch()
        first = self.request()
        done = self.finish(first)
        self.assertEqual(done["phase"], "failed")
        self.assertEqual(done["next_check_at"] - done["finished_at"], 30 * 60)
        self.assertNotIn("secret-api-response", json.dumps(done))
        self.wait_until(lambda: all(worker.poll() is not None for worker in self.workers))
        with mock.patch.object(jobs, "_persist", side_effect=AssertionError("retry too soon")):
            self.assertEqual(self.request()["status"], "retry_later")

    def test_skipped_check_never_receives_success_freshness(self):
        write_json(self.target / "installation.json", {"schema": 1, "kind": "red-magic-audit-installation-v1",
                   "state_dir": str(self.target), "status": "prepared"})
        (self.target / "disabled").touch()
        first = self.request(kind="managed_runtime_check", role="audit")
        self.assertEqual(first["status"], "scheduled")
        done = self.finish(first)
        self.assertEqual(done["phase"], "partial")
        self.assertEqual(done["reason"], "background_check_disabled")
        self.assertEqual(done["next_check_at"] - done["finished_at"], jobs.RETRY_SECONDS)
        self.wait_until(lambda: all(worker.poll() is not None for worker in self.workers))
        self.assertEqual(self.request(kind="managed_runtime_check", role="audit")["status"], "retry_later")

    def test_spawn_failure_is_safe_and_backed_off(self):
        first = self.request(spawn=mock.Mock(side_effect=OSError("secret failure detail")))
        self.assertEqual(first["status"], "failed")
        self.assertEqual(first["reason"], "background_worker_start_failed")
        self.assertNotIn("secret", json.dumps(self.record(first)))
        self.assertEqual(self.request()["status"], "retry_later")

    def test_interrupted_claim_backs_off_and_force_recovers(self):
        fake = mock.Mock(wait=lambda: 0)
        first = self.request(spawn=mock.Mock(return_value=fake))
        self.assertEqual(self.record(first)["phase"], "queued")
        second = self.request()
        self.assertEqual(second["status"], "retry_later")
        self.assertEqual(second["reason"], "worker_interrupted")
        self.assertEqual(self.request(force=True)["status"], "scheduled")
        self.assertEqual(self.finish(first)["phase"], "succeeded")

    def test_sanitized_detached_command_and_no_caller_home(self):
        captured = {}
        def capture(command, **kwargs):
            captured.update(command=command, **kwargs)
            return mock.Mock(wait=lambda: 0)
        with mock.patch.dict(os.environ, {"HOME": "/attacker", "PYTHONPATH": "/attacker", "ANTHROPIC_API_KEY": "secret"}):
            first = self.request(spawn=capture)
        self.assertEqual(first["status"], "scheduled")
        self.assertTrue(captured["start_new_session"])
        self.assertTrue(captured["close_fds"])
        self.assertEqual(len(captured["pass_fds"]), 1)
        self.assertEqual(captured["umask"], 0o077)
        self.assertEqual(set(captured["env"]), {"PATH", "HOME", "LANG", "LC_ALL"})
        self.assertEqual(captured["env"]["HOME"], str(jobs._home()))
        self.assertNotEqual(captured["env"]["HOME"], "/attacker")
        self.assertEqual(captured["command"][1:5], ["-I", "-B", "-c", jobs.BOOTSTRAP])
        self.assertTrue(Path(captured["cwd"]).is_relative_to(self.state / "releases"))

    def test_default_scheduler_uses_account_home(self):
        with mock.patch.dict(os.environ, {"HOME": "/wrong", "XDG_CONFIG_HOME": "/wrong"}), mock.patch.object(
                jobs.pwd, "getpwuid", return_value=SimpleNamespace(pw_dir=str(self.root))):
            self.assertEqual(jobs.default_state(), self.root / ".config/red-magic/startup-jobs")

    def test_optional_reaper_failure_does_not_fail_scheduled_job(self):
        with mock.patch.object(jobs.threading.Thread, "start", side_effect=RuntimeError("no thread")):
            first = self.request()
        self.assertEqual(first["status"], "scheduled")
        self.assertEqual(self.finish(first)["phase"], "succeeded")

    def test_unsafe_or_changed_worker_is_never_spawned(self):
        for mode, change in ((0o666, False), (0o600, True)):
            with self.subTest(mode=mode, change=change):
                worker = self.fixture / "provisioning/startup_jobs.py"
                worker.chmod(mode)
                if change:
                    worker.write_text(worker.read_text() + "\n# tampered\n")
                spawn = mock.Mock()
                receipt = self.request(force=True, spawn=spawn)
                self.assertEqual(receipt["status"], "failed")
                spawn.assert_not_called()

    def test_unsafe_state_and_symlinks_rejected_without_spawn(self):
        self.state.mkdir(mode=0o755)
        with self.assertRaises(SetupError):
            self.request()
        self.state.chmod(0o700)
        (self.state / "unknown").write_text("do not adopt")
        with self.assertRaises(SetupError):
            self.request()
        shutil.rmtree(self.state)
        self.state.symlink_to(self.target, target_is_directory=True)
        with self.assertRaises(SetupError):
            self.request()
        self.state.unlink()
        alias = self.root / "alias"
        alias.symlink_to(self.target, target_is_directory=True)
        with self.assertRaises(SetupError):
            jobs.request("sources", target=alias, state_dir=self.state)

    def test_future_receipt_cannot_suppress_updates_indefinitely(self):
        first = self.request(spawn=mock.Mock(side_effect=OSError("spawn")))
        record = self.record(first)
        record.update(finished_at=int(time.time()) + 86400)
        record["next_check_at"] = record["finished_at"] + jobs.RETRY_SECONDS
        write_json(self.state / "jobs" / first["job_id"] / "schedule.json", record)
        with self.assertRaises(SetupError):
            self.request()

    def test_malformed_schedule_is_a_safe_setup_error(self):
        first = self.request(spawn=mock.Mock(side_effect=OSError("spawn")))
        record = self.record(first)
        for field in ("phase", "result", "reason", "kind", "role", "binding"):
            for malformed in ([], {}):
                with self.subTest(field=field, malformed=malformed):
                    write_json(self.state / "jobs" / first["job_id"] / "schedule.json", {**record, field: malformed})
                    with self.assertRaises(SetupError):
                        self.request()

    def test_wrong_inherited_lock_is_rejected(self):
        first = self.request(spawn=mock.Mock(return_value=mock.Mock(wait=lambda: 0)))
        record = self.record(first)
        other = self.root / "other.lock"
        fd = os.open(other, os.O_CREAT | os.O_RDWR, 0o600)
        with mock.patch.object(jobs, "_dispatch") as dispatch:
            code = jobs._worker_main([str(self.state), first["job_id"], record["attempt"], str(fd)])
        self.assertEqual(code, 2)
        dispatch.assert_not_called()

    def test_worker_revalidates_persisted_source_before_dispatch(self):
        first = self.request(spawn=mock.Mock(return_value=mock.Mock(wait=lambda: 0)))
        record = self.record(first)
        saved = Path(record["toolkit"])
        (saved / "gateway.py").write_text("# corrupted after queue\n")
        folder = self.state / "jobs" / first["job_id"]
        fd = jobs._lock_file(folder)
        with mock.patch.object(jobs, "ROOT", saved), mock.patch.object(jobs, "_dispatch") as dispatch:
            code = jobs._worker_main([str(self.state), first["job_id"], record["attempt"], str(fd)])
        self.assertEqual(code, 1)
        self.assertEqual(self.record(first)["reason"], "worker_integrity_failed")
        dispatch.assert_not_called()

    def test_only_fixed_non_activating_dispatches(self):
        from provisioning import managed_runtime_updates, startup_updates
        import updates
        binding = {"role": "client", "identity": "mine", "target": {"cage_home": "/owned"}}
        policy = {**binding, "mode": "auto"}
        with mock.patch.object(startup_updates, "run", return_value={"status": "updated"}) as sources, mock.patch.object(
                updates, "load_policy", return_value=policy), mock.patch.object(updates, "run_updates") as installed, mock.patch.object(
                managed_runtime_updates, "run") as managed, mock.patch.object(managed_runtime_updates, "_identity", return_value="a" * 64):
            jobs._dispatch("sources", self.target, None)
            jobs._dispatch("installation_check", self.target, None, binding)
            jobs._dispatch("managed_runtime_check", self.target, "desk", {"identity": "a" * 64})
            sources.assert_called_once_with(self.target)
            installed.assert_called_once_with(self.target, action="check")
            managed.assert_called_once_with(self.target, "desk", apply=False, startup=False)

    def test_queued_installation_policy_disable_or_rebind_prevents_check(self):
        import updates
        binding = {"role": "client", "identity": "mine", "target": {"cage_home": "/owned"}}
        for mode in ("off", "check"):
            with self.subTest(mode=mode), mock.patch.object(updates, "load_policy", return_value={**binding, "mode": mode}), mock.patch.object(
                    updates, "run_updates") as run:
                self.assertEqual(jobs._dispatch("installation_check", self.target, None, binding)["status"], "disabled")
                run.assert_not_called()
        with mock.patch.object(updates, "load_policy", return_value={**binding, "identity": "different", "mode": "auto"}), mock.patch.object(
                updates, "run_updates") as run, self.assertRaises(SetupError):
            jobs._dispatch("installation_check", self.target, None, binding)
        run.assert_not_called()

    def test_request_records_installation_binding_and_respects_changed_preference(self):
        import updates
        binding = {"role": "client", "identity": "mine", "target": {"cage_home": "/owned"}}
        with mock.patch.object(updates, "load_policy", return_value={**binding, "mode": "auto"}):
            first = self.request(kind="installation_check", spawn=mock.Mock(return_value=mock.Mock(wait=lambda: 0)))
        self.assertEqual(self.record(first)["binding"], binding)
        with mock.patch.object(updates, "load_policy", return_value={**binding, "mode": "off"}):
            self.assertEqual(self.request(kind="installation_check", force=True)["status"], "disabled")

    def test_managed_job_rejects_replaced_installation_before_check(self):
        from provisioning import managed_runtime_updates
        with mock.patch.object(managed_runtime_updates, "_identity", return_value="b" * 64), mock.patch.object(
                managed_runtime_updates, "run") as run, self.assertRaises(SetupError):
            jobs._dispatch("managed_runtime_check", self.target, "desk", {"identity": "a" * 64})
        run.assert_not_called()

    def test_installation_cooldown_does_not_transfer_to_reused_state_path(self):
        import updates
        binding = {"role": "client", "identity": "mine", "target": {"cage_home": "/owned"}}
        spawn = mock.Mock(return_value=mock.Mock(wait=lambda: 0))
        with mock.patch.object(updates, "load_policy", return_value={**binding, "mode": "auto"}):
            first = self.request(kind="installation_check", spawn=spawn)
        record = self.record(first)
        now = int(time.time())
        record.update(phase="succeeded", result="completed", finished_at=now, next_check_at=now + jobs.SUCCESS_SECONDS)
        write_json(self.state / "jobs" / first["job_id"] / "schedule.json", record)
        with mock.patch.object(updates, "load_policy", return_value={**binding, "identity": "new", "mode": "auto"}):
            next_one = self.request(kind="installation_check", spawn=spawn)
        self.assertEqual(next_one["status"], "scheduled")
        self.assertEqual(self.record(next_one)["binding"]["identity"], "new")

    def test_managed_cooldown_does_not_transfer_to_reused_state_path(self):
        from provisioning import managed_runtime_updates
        spawn = mock.Mock(return_value=mock.Mock(wait=lambda: 0))
        with mock.patch.object(managed_runtime_updates, "_identity", return_value="a" * 64):
            first = self.request(kind="managed_runtime_check", role="desk", spawn=spawn)
        record = self.record(first)
        now = int(time.time())
        record.update(phase="succeeded", result="completed", finished_at=now, next_check_at=now + jobs.SUCCESS_SECONDS)
        write_json(self.state / "jobs" / first["job_id"] / "schedule.json", record)
        with mock.patch.object(managed_runtime_updates, "_identity", return_value="b" * 64):
            next_one = self.request(kind="managed_runtime_check", role="desk", spawn=spawn)
        self.assertEqual(next_one["status"], "scheduled")
        self.assertEqual(self.record(next_one)["binding"]["identity"], "b" * 64)

    def test_invalid_job_inputs_are_rejected(self):
        for kind, target, role in (("shell", self.target, None), ("sources", "relative", None),
                                   ("managed_runtime_check", self.target, "other"),
                                   ("installation_check", None, None), ([], self.target, None),
                                   ({}, self.target, None), ("managed_runtime_check", self.target, []),
                                   ("managed_runtime_check", self.target, {})):
            with self.subTest(kind=kind), self.assertRaises(SetupError):
                jobs.request(kind, target=target, role=role, state_dir=self.state)


if __name__ == "__main__":
    unittest.main()

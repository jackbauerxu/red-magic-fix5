"""Pinned Cage application installation and resumable Linux guest preparation.

This module is called by the one-click client wizard. It never imports host
Claude credentials, changes global proxy settings, or silently upgrades Cage.
New guest creation is explicit and retains Cage's own installation policies.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import stat
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from integrations import cage as client

RELEASE = "v0.1.7"
REPOSITORY = "Lee-xeo/Claude-Cage"
SOURCE_COMMIT = "9ade09f52981262916aacf404de34b018b602942"
SUMS_SHA256 = "b3897e5e786ee333c1698430372b2fb57e8f70090c78a910d8b51303807546d3"
ASSETS = {
    "linux-amd64": {"name": "Cage-0.1.7-linux-amd64.deb", "bytes": 120558566,
                    "sha256": "1d1fd030d901be08d72d0dbee12607512922d437374792606cdc3cd07db05188"},
    "darwin-arm64": {"name": "Cage-0.1.7-macos-arm64.dmg", "bytes": 189912760,
                     "sha256": "e8c8d00a1e66c38771c9bfd3e810804800be2f381a55ef1cfe91785ffd3be287"},
}
MAX_JSON = 12 * 1024 * 1024
JOB_RE = re.compile(r"[a-zA-Z0-9_-]{1,128}\Z")


class CageSetupError(Exception):
    """A stable, safe error code. Raw child output and secrets are never included."""


def _safe_path(value, *, absolute=False):
    try:
        path = client._absolute(value, explicit=absolute)
        client._chain(path)
        return path
    except (client.CageError, OSError, ValueError):
        raise CageSetupError("unsafe_local_path") from None


def _private(path):
    try:
        client._private_dir(path)
    except (client.CageError, OSError):
        raise CageSetupError("private_directory_required") from None


def _read(path, missing=False):
    try:
        return client._read(path, missing=missing)
    except (client.CageError, OSError):
        raise CageSetupError("private_regular_file_required") from None


def _save(path, value):
    try:
        raw = _read(path, missing=True)
        client._atomic(path, (json.dumps(value, sort_keys=True) + "\n").encode(), expected=raw)
    except (client.CageError, OSError, TypeError):
        raise CageSetupError("state_write_failed") from None


def _parse(raw):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_JSON:
        raise CageSetupError("invalid_cage_json")
    try:
        return client._json(raw)
    except (client.CageError, UnicodeError, ValueError, TypeError):
        raise CageSetupError("invalid_cage_json") from None


def _progress(callback, message):
    if callback:
        callback(message)


def _normal_user():
    if os.name != "posix" or os.geteuid() == 0:
        raise CageSetupError("run_client_installer_as_the_environment_owner")


def platform_key(system=None, machine=None):
    system, machine = system or platform.system(), (machine or platform.machine()).lower()
    if system == "Linux" and machine in ("x86_64", "amd64"):
        return "linux-amd64"
    if system == "Darwin" and machine in ("arm64", "aarch64"):
        return "darwin-arm64"
    raise CageSetupError("unsupported_cage_package_platform")


def _execute(argv, *, payload=None, timeout=60, visible=False, env=None):
    try:
        result = subprocess.run([str(x) for x in argv], input=payload,
                                stdout=None if visible else subprocess.PIPE,
                                stderr=None if visible else subprocess.PIPE,
                                timeout=timeout, check=False, env=env)
    except (OSError, subprocess.TimeoutExpired):
        raise CageSetupError("cage_command_unavailable_or_timed_out") from None
    return result


def _agent(binary, config, command, *, payload=None, wait=None):
    argv = [str(binary), "agent", *command, "--config", str(config)]
    if payload is not None:
        argv += ["--input", "-"]
        payload = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode()
        if len(payload) > MAX_JSON:
            raise CageSetupError("cage_input_too_large")
    if wait is not None:
        argv += ["--wait", str(wait) + "s"]
    result = _execute(argv, payload=payload, timeout=45,
                      env=client._env({"config": str(config)}))
    reply = _parse(result.stdout)
    if type(reply.get("protocol")) is not int or reply["protocol"] != 1:
        raise CageSetupError("cage_agent_protocol_1_required")
    if reply.get("config_path") != str(config):
        raise CageSetupError("cage_config_response_mismatch")
    if reply.get("status") not in ("completed", "accepted", "error"):
        raise CageSetupError("invalid_cage_reply")
    if reply["status"] != "error" and result.returncode != 0:
        raise CageSetupError("cage_exit_status_mismatch")
    if reply["status"] == "error":
        error = reply.get("error")
        error = error if isinstance(error, dict) else {}
        code = error.get("code", "operation_failed")
        if not isinstance(code, str) or not re.fullmatch(r"[a-z_]{1,80}", code):
            code = "operation_failed"
        # Only the stable code is propagated; error message and data may be private.
        safe = {"status": "error", "code": code}
        http_status = error.get("http_status")
        if type(http_status) is int and 100 <= http_status <= 599:
            safe["http_status"] = http_status
        return safe
    data = reply.get("data")
    if not isinstance(data, dict):
        raise CageSetupError("invalid_cage_data")
    return {"status": reply["status"], "data": data}


def _completed(reply):
    if reply["status"] != "completed":
        raise CageSetupError("cage_" + reply.get("code", "operation_incomplete"))
    return reply["data"]


def _capabilities(binary, config):
    result = _completed(_agent(binary, config, ["capabilities"]))
    operations = result.get("operations")
    if not isinstance(operations, list):
        raise CageSetupError("cage_capabilities_missing")
    names = {x.get("name") for x in operations if isinstance(x, dict)}
    if not {"status", "proxy.status"}.issubset(names):
        raise CageSetupError("cage_required_operations_missing")
    return names


def _binary(value):
    try:
        # Official Linux packaging uses a /usr/bin symlink. Resolve binaries,
        # while data/config paths above must never traverse a symlink.
        return client._binary(client._absolute(value, explicit=True))
    except (client.CageError, OSError):
        raise CageSetupError("cage_executable_not_usable") from None


def _candidates():
    if platform.system() == "Darwin":
        return [Path.home() / "Applications/Cage.app/Contents/Resources/cage",
                Path("/Applications/Cage.app/Contents/Resources/cage")]
    return [Path("/usr/bin/claude-cage"), Path.home() / ".local/lib/cage/cage"]


def _public_url(url):
    try:
        p = urllib.parse.urlsplit(url)
        hosts = {"github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com",
                 "github-releases.githubusercontent.com"}
        valid = (p.scheme == "https" and p.hostname in hosts and not p.username and not p.password
                 and p.port in (None, 443) and not p.fragment)
    except ValueError:
        valid = False
    if not valid:
        raise CageSetupError("unexpected_release_download_origin")
    return url


class _ReleaseRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return super().redirect_request(req, fp, code, msg, headers, _public_url(newurl))


def _open_public(url):
    _public_url(url)
    request = urllib.request.Request(url, headers={"User-Agent": "Claude-Gateway-Kit-Cage/1"})
    opener = urllib.request.build_opener(_ReleaseRedirect())
    try:
        return opener.open(request, timeout=60)
    except (OSError, urllib.error.URLError):
        raise CageSetupError("official_release_download_failed") from None


def _cached_package(path, asset):
    try:
        client._chain(path)
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_size != asset["bytes"]
                or info.st_uid != os.geteuid() or info.st_mode & 0o077):
            raise CageSetupError("cached_cage_package_invalid")
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
        if digest.hexdigest() != asset["sha256"]:
            raise CageSetupError("cached_cage_package_hash_mismatch")
    except FileNotFoundError:
        return False
    except (client.CageError, OSError):
        raise CageSetupError("cached_cage_package_invalid") from None
    return True


def download_package(state_dir, key, *, progress=None):
    if key not in ASSETS:
        raise CageSetupError("unsupported_cage_package_platform")
    root = _safe_path(state_dir) / "cage-packages"
    _private(root)
    asset = ASSETS[key]
    target = root / asset["name"]
    if _cached_package(target, asset):
        return target
    base = f"https://github.com/{REPOSITORY}/releases/download/{RELEASE}/"
    with _open_public(base + "SHA256SUMS") as response:
        sums = response.read(65537)
    if len(sums) > 65536 or hashlib.sha256(sums).hexdigest() != SUMS_SHA256:
        raise CageSetupError("cage_checksum_manifest_mismatch")
    try:
        matches = [m.group(1).lower() for line in sums.decode("utf-8").splitlines()
                   if (m := re.fullmatch(r"([a-fA-F0-9]{64}) [ *](.+)", line))
                   and m.group(2) == asset["name"]]
    except UnicodeError:
        raise CageSetupError("cage_checksum_manifest_invalid") from None
    if matches != [asset["sha256"]]:
        raise CageSetupError("cage_asset_not_in_pinned_manifest")
    fd, temporary = tempfile.mkstemp(prefix=".package-", dir=root)
    stage = Path(temporary)
    try:
        digest, size = hashlib.sha256(), 0
        _progress(progress, "正在下载并校验 Red Magic 独立工作台所需的官方组件 " + RELEASE + " 安装包")
        with os.fdopen(fd, "wb") as output, _open_public(base + asset["name"]) as response:
            while chunk := response.read(1024 * 1024):
                size += len(chunk)
                if size > asset["bytes"]:
                    raise CageSetupError("cage_package_size_mismatch")
                digest.update(chunk)
                output.write(chunk)
            output.flush()
            os.fsync(output.fileno())
        if size != asset["bytes"] or digest.hexdigest() != asset["sha256"]:
            raise CageSetupError("cage_package_hash_or_size_mismatch")
        # Exclusive publication; do not replace any file placed there meanwhile.
        os.link(stage, target)
        return target
    finally:
        stage.unlink(missing_ok=True)


def _linux_install(package):
    try:
        values = dict(line.split("=", 1) for line in Path("/etc/os-release").read_text().splitlines()
                      if "=" in line)
    except OSError:
        raise CageSetupError("linux_distribution_unknown") from None
    if values.get("ID", "").strip('"') not in {"debian", "ubuntu"}:
        raise CageSetupError("cage_deb_requires_debian_or_ubuntu")
    if not shutil.which("sudo") or not shutil.which("apt-get"):
        raise CageSetupError("sudo_and_apt_get_required")
    result = _execute(["sudo", "--", "apt-get", "install", "-y", "--", package],
                      timeout=1800, visible=True)
    if result.returncode:
        raise CageSetupError("cage_package_manager_failed")
    return _binary("/usr/bin/claude-cage")


def _mac_install(package):
    version = platform.mac_ver()[0].split(".")
    if not version[0].isdigit() or int(version[0]) < 14:
        raise CageSetupError("cage_requires_macos_14_or_later")
    parent = Path.home() / "Applications"
    client._chain(parent)
    parent.mkdir(mode=0o755, exist_ok=True)
    info = parent.stat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise CageSetupError("private_user_applications_directory_required")
    destination = parent / "Cage.app"
    if destination.exists() or destination.is_symlink():
        raise CageSetupError("existing_cage_application_preserved")
    for command in (["/usr/bin/hdiutil", "verify", package],
                    ["/usr/bin/codesign", "--verify", "--strict", package],
                    ["/usr/sbin/spctl", "--assess", "--type", "open", "--context",
                     "context:primary-signature", package]):
        if _execute(command, timeout=120).returncode:
            raise CageSetupError("cage_macos_package_signature_or_gatekeeper_failed")
    mounted = _execute(["/usr/bin/hdiutil", "attach", "-readonly", "-nobrowse", "-plist", package], timeout=120)
    if mounted.returncode:
        raise CageSetupError("cage_dmg_mount_requires_user_action")
    mounts = []
    stage = None
    try:
        if len(mounted.stdout) > 1024 * 1024:
            raise ValueError()
        document = plistlib.loads(mounted.stdout)
        mounts = [Path(x["mount-point"]) for x in document.get("system-entities", [])
                  if isinstance(x, dict) and isinstance(x.get("mount-point"), str)]
        sources = [m / "Cage.app" for m in mounts if (m / "Cage.app").is_dir()]
        if len(sources) != 1 or sources[0].is_symlink():
            raise CageSetupError("cage_dmg_application_missing_or_ambiguous")
        source = sources[0]
        for command in (["/usr/bin/codesign", "--verify", "--deep", "--strict", source],
                        ["/usr/sbin/spctl", "--assess", "--type", "execute", source]):
            if _execute(command, timeout=120).returncode:
                raise CageSetupError("cage_macos_signature_or_gatekeeper_failed")
        stage = Path(tempfile.mkdtemp(prefix=".cage-install-", dir=parent))
        copied = stage / "Cage.app"
        if _execute(["/usr/bin/ditto", source, copied], timeout=300).returncode:
            raise CageSetupError("cage_application_copy_failed")
        if _execute(["/usr/bin/codesign", "--verify", "--deep", "--strict", copied], timeout=120).returncode:
            raise CageSetupError("cage_copied_application_signature_failed")
        if destination.exists() or destination.is_symlink():
            raise CageSetupError("existing_cage_application_preserved")
        copied.rename(destination)
    except (plistlib.InvalidFileException, ValueError, KeyError, TypeError):
        raise CageSetupError("cage_dmg_metadata_invalid") from None
    finally:
        if stage:
            shutil.rmtree(stage)
        for mount in mounts:
            _execute(["/usr/bin/hdiutil", "detach", mount], timeout=60)
    return _binary(destination / "Contents/Resources/cage")


def ensure_application(state_dir, *, binary=None, install_missing=False, progress=None):
    """Preserve an existing application, or install the fixed public package.

    Success means the actual Agent capability check passed, not that a guest or
    model account is ready. Never update or replace an existing installation.
    """
    _normal_user()
    root = _safe_path(state_dir)
    _private(root)
    selected = None
    if binary is not None:
        selected = _binary(binary)
    else:
        for candidate in _candidates():
            if candidate.exists() or candidate.is_symlink():
                selected = _binary(candidate)
                break
    installed = False
    if selected is None:
        if not install_missing:
            return {"status": "action_required", "reason": "cage_application_missing"}
        key = platform_key()
        package = download_package(root, key, progress=progress)
        _progress(progress, "安装 Red Magic 独立工作台所需的应用；系统可能要求管理员授权")
        selected = _linux_install(package) if key == "linux-amd64" else _mac_install(package)
        installed = True
    try:
        _capabilities(selected, root / "capability-probe" / "config.json")
    except CageSetupError:
        return {"status": "action_required", "reason": "installed_cage_agent_capability_check_failed",
                "binary": str(selected), "application_installed": installed, "existing_preserved": not installed}
    return {"status": "application_ready", "binary": str(selected), "application_installed": installed,
            "existing_preserved": not installed, "pinned_release": RELEASE if installed else None,
            "guest_ready": False}


class _Pending(Exception):
    def __init__(self, reason, **extra):
        self.reason, self.extra = reason, extra


@contextlib.contextmanager
def _profile_lock(path):
    """An OS-owned lock is released after a crash; the empty file may remain."""
    import fcntl

    _safe_path(path, absolute=True)
    descriptor = None
    try:
        descriptor = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
                             | getattr(os, "O_CLOEXEC", 0), 0o600)
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise CageSetupError("invalid_cage_setup_lock")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise CageSetupError("cage_setup_already_running") from None
        yield
    except OSError:
        raise CageSetupError("cage_setup_lock_unavailable") from None
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _node_list(proxy):
    result = []
    sources = proxy.get("sources")
    if not isinstance(sources, list):
        raise CageSetupError("invalid_cage_proxy_status")
    for source in sources:
        if not isinstance(source, dict) or not isinstance(source.get("nodes"), list):
            raise CageSetupError("invalid_cage_proxy_source")
        for node in source["nodes"]:
            if (not isinstance(node, dict) or not isinstance(node.get("id"), str)
                    or not JOB_RE.fullmatch(node["id"]) or not isinstance(node.get("name"), str)):
                raise CageSetupError("invalid_cage_proxy_node")
            label = "".join(c for c in node["name"] if c.isprintable())[:120]
            result.append({"id": node["id"], "name": label})
    if len({n["id"] for n in result}) != len(result):
        raise CageSetupError("duplicate_cage_proxy_node")
    return result


def prepare_profile(binary, config, *, state_dir, account=None, proxy=None,
                    selected_node_id=None, selected_node_name=None,
                    proxy_revision=None, force_node_selection=False,
                    create_environment=False, start_existing=False, reopen_network=False,
                    guest_system="ubuntu-22.04", wait_seconds=1800, progress=None):
    """Initialize/configure an explicit profile and return ready/action_required.

    account is {username,password[,confirm_password]}; proxy is exactly one of
    {content: YAML} or {url: HTTPS}. Credentials are transient and passed on stdin.
    An explicit 16-hex proxy_revision imports a new, uniquely named content
    source, preserving old sources and resuming its original import on retry.
    force_node_selection asks for a node even when a previous node is selected.
    create_environment authorizes a new Linux guest with upstream Cage defaults;
    it never modifies managed permission policy in an existing guest.
    """
    _normal_user()
    selected = _binary(binary)
    target = _safe_path(config, absolute=True)
    root = _safe_path(state_dir)
    _private(root)
    if type(wait_seconds) is not int or not 0 <= wait_seconds <= 7200:
        raise CageSetupError("invalid_wait_budget")
    if guest_system not in {"ubuntu-22.04", "debian-13"}:
        raise CageSetupError("linux_guest_system_required")
    if any(type(x) is not bool for x in (create_environment, start_existing, reopen_network,
                                       force_node_selection)):
        raise CageSetupError("invalid_setup_flags")
    if proxy_revision is not None and (not isinstance(proxy_revision, str)
            or not re.fullmatch(r"[a-f0-9]{16}", proxy_revision)):
        raise CageSetupError("invalid_proxy_revision")
    key = hashlib.sha256(str(target).encode()).hexdigest()[:24]
    receipt = root / ("cage-profile-" + key + ".json")
    lock = root / (".cage-setup-" + key + ".lock")
    with _profile_lock(lock):
        return _prepare(selected, target, receipt, account=account, proxy=proxy,
                        node_id=selected_node_id, node_name=selected_node_name,
                        create=create_environment, start_existing=start_existing,
                        reopen=reopen_network, guest_system=guest_system,
                        deadline=time.monotonic() + wait_seconds, progress=progress,
                        proxy_revision=proxy_revision, force_node_selection=force_node_selection)


def _prepare(binary, config, receipt, *, account, proxy, node_id, node_name,
             create, start_existing, reopen, guest_system, deadline, progress,
             proxy_revision=None, force_node_selection=False):
    raw = _read(receipt, missing=True)
    state = _parse(raw) if raw is not None else {
        "schema": 1, "config": str(config), "binary": str(binary),
        "source_name": "gateway-kit-" + os.urandom(8).hex(),
        "created_config": False, "created_environment": False, "pending": None,
    }
    if (type(state.get("schema")) is not int or state["schema"] != 1
            or state.get("config") != str(config) or state.get("binary") != str(binary)
            or not isinstance(state.get("source_name"), str)
            or not re.fullmatch(r"gateway-kit-[a-f0-9]{16}", state["source_name"])
            or type(state.get("created_config")) is not bool
            or type(state.get("created_environment")) is not bool
            or ("ready" in state and type(state["ready"]) is not bool)):
        raise CageSetupError("cage_setup_receipt_mismatch")
    _save(receipt, state)

    def save():
        _save(receipt, state)

    def query(name):
        result = _agent(binary, config, ["call", name])
        if result["status"] == "error":
            raise _Pending("cage_" + result["code"], operation=name)
        return _completed(result)

    def finish_pending():
        pending = state.get("pending")
        if not isinstance(pending, dict):
            if pending is not None:
                raise CageSetupError("invalid_pending_operation")
            return
        job_id, operation = pending.get("job_id"), pending.get("operation")
        if not isinstance(operation, str) or not re.fullmatch(r"[a-z.]{1,60}", operation):
            raise CageSetupError("invalid_pending_operation")
        if job_id is None:
            # A mutation might have completed before its response was lost.
            # Reconcile only effects with an exact identity; never replay imports.
            matched = False
            if operation == "proxy.import":
                sources = query("proxy.status").get("sources", [])
                matched = sum(isinstance(s, dict) and s.get("name") == state["source_name"]
                              for s in sources) == 1
            elif operation == "account.create":
                account_state = query("account.status")
                matched = (account_state.get("exists") is True
                           and account_state.get("username") == state.get("account_username"))
            elif operation == "network.check":
                matched = query("proxy.status").get("network_open") is True
            elif operation == "proxy.select":
                ps = query("proxy.status")
                matched = ps.get("selected") == state.get("selected_node_id") and ps.get("active") is True
            elif operation == "environment.start":
                st = query("status")
                matched = st.get("ready") is True and st.get("vm_running") is True
            elif operation == "initialization.set":
                matched = query("initialization.status").get("required") is False
            elif operation == "account.unlock":
                matched = query("account.status").get("unlocked") is True
            if matched:
                state["pending"] = None
                save()
                return
            raise _Pending("previous_cage_operation_outcome_unknown", operation=operation)
        if not isinstance(job_id, str) or not JOB_RE.fullmatch(job_id):
            raise CageSetupError("invalid_pending_job")
        while True:
            if time.monotonic() >= deadline:
                raise _Pending("cage_job_still_running", operation=operation, job_id=job_id)
            result = _agent(binary, config, ["job", job_id], wait=5)
            if result["status"] == "error":
                if result["code"] == "wait_timeout":
                    _progress(progress, "Red Magic 独立工作台正在执行 " + operation + "，保留原任务继续等待")
                    continue
                if result["code"] in {"job_failed", "job_canceled"}:
                    state["pending"] = None
                    state["last_failure"] = {"operation": operation, "code": result["code"]}
                    save()
                elif result["code"] in {"job_not_found", "outcome_unknown"}:
                    state["pending"]["job_id"] = None
                    save()
                    return finish_pending()
                # Keep receipt, so another run cannot silently repeat an uncertain mutation.
                raise _Pending("cage_" + result["code"], operation=operation, job_id=job_id)
            if result["status"] == "completed":
                if result["data"].get("id") != job_id or result["data"].get("running") is not False:
                    raise CageSetupError("cage_job_result_mismatch")
                if result["data"].get("error") or result["data"].get("canceled"):
                    state["pending"] = None
                    state["last_failure"] = {"operation": operation, "code": "job_failed"}
                    save()
                    raise _Pending("cage_job_failed", operation=operation, job_id=job_id)
                state["pending"] = None
                save()
                return
            if result["data"].get("id") != job_id or result["data"].get("running") is not True:
                raise CageSetupError("cage_job_result_mismatch")
            _progress(progress, "Red Magic 独立工作台正在执行 " + operation)

    def mutate(operation, payload):
        state["pending"] = {"operation": operation, "job_id": None}
        save()
        _progress(progress, "Red Magic 独立工作台：" + operation)
        result = _agent(binary, config, ["call", operation], payload=payload)
        if result["status"] == "error":
            # A known operation error needs an explicit investigation/recovery;
            # readback in finish_pending may resolve already-completed effects.
            rejected_before_mutation = result["code"] in {"invalid_input", "account_locked",
                                  "user_action_required", "unsupported_operation",
                                  "authentication_failed", "state_conflict", "job_failed", "job_canceled"}
            rejected_http = (result["code"] in {"request_rejected", "service_busy"}
                             and type(result.get("http_status")) is int
                             and 400 <= result["http_status"] < 500)
            if rejected_before_mutation or rejected_http:
                state["pending"] = None
                state["last_failure"] = {"operation": operation, "code": result["code"]}
                save()
            raise _Pending("cage_" + result["code"], operation=operation)
        if result["status"] == "accepted":
            job_id = result["data"].get("id")
            if not isinstance(job_id, str) or not JOB_RE.fullmatch(job_id):
                raise CageSetupError("cage_job_identity_missing")
            state["pending"]["job_id"] = job_id
            save()
            finish_pending()
        else:
            state["pending"] = None
            save()
        return result.get("data", {})

    try:
        available = _capabilities(binary, config)
        required = {"account.status", "account.create", "account.unlock", "proxy.status", "proxy.import",
                    "proxy.select", "guest.options", "environment.start", "network.check",
                    "initialization.status", "initialization.set", "status"}
        if not required.issubset(available):
            raise _Pending("cage_setup_capabilities_missing")
        if not config.exists():
            if state["created_config"]:
                raise _Pending("cage_profile_config_missing_preserve_existing_data")
            if config.parent.exists() and any(config.parent.iterdir()):
                raise _Pending("cage_profile_directory_not_empty")
            _completed(_agent(binary, config, ["init"]))
            state["created_config"] = True
            save()
        else:
            # A private config file must be present; do not overwrite its policy.
            _read(config)
        _completed(_agent(binary, config, ["service.start"]))
        finish_pending()
        acc = query("account.status")
        # A caller-provided password must be verified even if this controller
        # is already unlocked; otherwise the wizard could cache a wrong secret.
        if acc.get("exists") is not True or acc.get("unlocked") is not True or account is not None:
            if not isinstance(account, dict) or not isinstance(account.get("password"), str):
                raise _Pending("cage_account_credentials_required", account_exists=acc.get("exists") is True)
            password = account["password"]
            if not 8 <= len(password) <= 4096 or "\0" in password:
                raise CageSetupError("invalid_cage_account_password")
            if acc.get("exists") is True:
                mutate("account.unlock", {"password": password})
            else:
                username = account.get("username")
                if (not isinstance(username, str) or not username.strip() or len(username) > 64
                        or any(ord(c) < 32 for c in username)
                        or account.get("confirm_password", password) != password):
                    raise CageSetupError("invalid_cage_account_identity")
                username = username.strip()
                state["account_username"] = username
                save()
                mutate("account.create", {"username": username, "password": password,
                                          "confirm_password": password})
            if query("account.status").get("unlocked") is not True:
                raise _Pending("cage_account_unlock_required")
        ps = query("proxy.status")
        nodes = _node_list(ps)
        owned_sources = [s for s in ps["sources"] if s.get("name") == state["source_name"]]
        if len(owned_sources) > 1:
            raise CageSetupError("duplicate_owned_proxy_source")
        if proxy_revision is not None:
            requested_source = "gateway-kit-" + proxy_revision
            changing_source = requested_source != state["source_name"]
            if changing_source or not owned_sources:
                # A revision selects a new explicit local YAML import. It must
                # not silently use the previous node when its input is absent.
                if not isinstance(proxy, dict) or set(proxy) != {"content"}:
                    raise CageSetupError("proxy_revision_requires_explicit_content")
                value = proxy["content"]
                try:
                    valid = isinstance(value, str) and 0 < len(value.encode("utf-8")) <= 8 * 1024 * 1024
                except UnicodeError:
                    valid = False
                if not valid:
                    raise CageSetupError("invalid_private_proxy_input")
            if changing_source:
                if any(source.get("name") == requested_source for source in ps["sources"]):
                    raise CageSetupError("proxy_revision_source_already_exists")
                # finish_pending() above must settle the OLD operation before
                # this identity changes. Save first so a lost import response
                # reconciles the exact NEW name and cannot duplicate the import.
                # Do not reset ready/created_environment: that could resume a
                # user-paused network or recreate a completed guest on retry.
                state["source_name"] = requested_source
                state.pop("selected_node_id", None)
                save()
                owned_sources = []
        if proxy is not None and not owned_sources:
            if not isinstance(proxy, dict) or set(proxy) not in ({"content"}, {"url"}):
                raise CageSetupError("provide_proxy_content_or_url")
            field = next(iter(proxy))
            value = proxy[field]
            if not isinstance(value, str) or not value or len(value.encode()) > 8 * 1024 * 1024:
                raise CageSetupError("invalid_private_proxy_input")
            if field == "url":
                p = urllib.parse.urlsplit(value)
                if p.scheme != "https" or not p.hostname or p.username or p.password or p.fragment:
                    raise CageSetupError("proxy_subscription_must_be_https")
            mutate("proxy.import", {"name": state["source_name"], field: value,
                                     "interval_hours": 0, "host_download": field == "url"})
            ps = query("proxy.status")
            nodes = _node_list(ps)
            owned_sources = [s for s in ps["sources"] if s.get("name") == state["source_name"]]
            if len(owned_sources) > 1:
                raise CageSetupError("duplicate_owned_proxy_source")
            if not owned_sources:
                # A completed reply without a readable effect is unresolved.
                # Preserve an unknown receipt instead of replaying the import.
                state["pending"] = {"operation": "proxy.import", "job_id": None}
                save()
                raise _Pending("cage_proxy_import_not_observed")
        if not nodes:
            raise _Pending("cage_proxy_input_required")
        if node_id is not None and node_name is not None:
            raise CageSetupError("choose_proxy_node_by_id_or_name")
        if force_node_selection and node_id is None and node_name is None:
            intended = {n["id"] for n in owned_sources[0]["nodes"]} if owned_sources else None
            choices = [n for n in nodes if intended is None or n["id"] in intended]
            if not choices:
                raise _Pending("cage_proxy_input_required")
            raise _Pending("cage_proxy_node_selection_required", nodes=choices)
        if node_name is not None:
            matching = [n for n in nodes if n["name"] == node_name]
            if len(matching) != 1:
                raise _Pending("cage_proxy_node_name_missing_or_ambiguous", nodes=nodes)
            node_id = matching[0]["id"]
        if node_id is None:
            node_id = ps.get("selected")
            if proxy is not None and owned_sources:
                intended = {n["id"] for n in owned_sources[0]["nodes"]}
                if node_id not in intended:
                    raise _Pending("cage_proxy_node_selection_required",
                                   nodes=[n for n in nodes if n["id"] in intended])
        if node_id not in {n["id"] for n in nodes}:
            raise _Pending("cage_proxy_node_selection_required", nodes=nodes)
        if ps.get("selected") != node_id or ps.get("active") is not True:
            state["selected_node_id"] = node_id
            save()
            mutate("proxy.select", {"node_id": node_id})
            ps = query("proxy.status")
            if ps.get("selected") != node_id or ps.get("active") is not True:
                raise _Pending("cage_proxy_selection_not_applied")
        st = query("status")
        if isinstance(st.get("job"), dict) and st["job"].get("running") is True:
            raise _Pending("another_cage_operation_is_running")
        if not (st.get("ready") is True and st.get("vm_running") is True):
            options = query("guest.options")
            fresh = options.get("fresh") is True
            if fresh and not create:
                raise _Pending("new_cage_guest_installation_not_selected")
            continuing = state["created_environment"] and state.get("ready") is not True
            if not fresh and not (start_existing or continuing):
                raise _Pending("existing_cage_environment_start_not_selected")
            payload = {}
            pending = options.get("pending")
            if isinstance(pending, dict):
                if pending.get("system") not in {"ubuntu-22.04", "debian-13"}:
                    raise _Pending("existing_guest_installation_choice_differs")
                payload["guest_system"] = pending["system"]
            if fresh:
                linux = options.get("linux_systems", [])
                if not isinstance(linux, list) or guest_system not in linux:
                    raise _Pending("selected_linux_guest_not_available")
                if isinstance(pending, dict) and pending.get("system") != guest_system:
                    raise _Pending("existing_guest_installation_choice_differs")
                payload["guest_system"] = guest_system
                state["created_environment"] = True
                state["ready"] = False
                save()
            mutate("environment.start", payload)
            st, ps = query("status"), query("proxy.status")
        if st.get("guest_system", "debian-13") not in {"debian-13", "ubuntu-22.04"}:
            raise _Pending("cage_gateway_adapter_requires_linux_guest")
        if not (st.get("ready") is True and st.get("vm_running") is True):
            raise _Pending("cage_environment_needs_system_action")
        if ps.get("network_open") is not True:
            continuing = state["created_environment"] and state.get("ready") is not True
            if not (reopen or continuing):
                raise _Pending("existing_cage_network_pause_preserved")
            mutate("network.check", {})
            ps = query("proxy.status")
        if ps.get("network_open") is not True:
            raise _Pending("cage_network_checks_not_passed")
        initial = query("initialization.status")
        if initial.get("required") is True:
            mutate("initialization.set", {"action": "complete"})
        st, ps = query("status"), query("proxy.status")
        if (st.get("ready") is not True or st.get("vm_running") is not True
                or ps.get("network_open") is not True
                or (isinstance(st.get("job"), dict) and st["job"].get("running") is True)
                or any(st.get(k) for k in ("guest_system_error", "environment_update_required",
                                           "environment_update_error", "network_error"))):
            raise _Pending("cage_readiness_verification_failed")
        state["ready"] = True
        save()
        return {"status": "ready", "binary": str(binary), "config": str(config),
                "guest_system": st.get("guest_system", "debian-13"), "network_open": True,
                "created_environment": state["created_environment"], "gateway_configured": False}
    except _Pending as pending:
        return {"status": "action_required", "reason": pending.reason, "binary": str(binary),
                "config": str(config), "gateway_configured": False, **pending.extra}

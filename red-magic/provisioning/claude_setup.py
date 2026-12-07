"""Prepare a private, verified native Claude CLI without running an installer.

Authoritative contracts: https://code.claude.com/docs/en/setup
Release root/key: https://downloads.claude.ai/claude-code-releases and
https://downloads.claude.ai/keys/claude-code.asc . macOS Team ID was checked
against the official 2.1.311 Darwin binary's Apple Developer ID certificate.

Only --version is executed here. No account login, prompt, update, global
launcher, shell profile, existing Claude state, or package manager is modified.
"""
from __future__ import annotations

import hashlib
import http.client
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from provisioning.common import (SetupError, json_object, lock, path, private_dir,
                                 read_private, write_json, write_private)


RELEASE_ROOT = "https://downloads.claude.ai/claude-code-releases"
KEY_URL = "https://downloads.claude.ai/keys/claude-code.asc"
SIGNING_FINGERPRINT = "31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE"
MAC_TEAM_ID = "Q6L2SF6YDW"
MAC_AUTHORITY = "Developer ID Application: Anthropic PBC (Q6L2SF6YDW)"
VERSION_RE = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z")
PLATFORMS = frozenset({"linux-x64", "linux-arm64", "linux-x64-musl", "linux-arm64-musl",
                      "darwin-x64", "darwin-arm64"})
MAX_METADATA = 1024 * 1024
MAX_BINARY = 1024 * 1024 * 1024
MAX_OUTPUT = 65536


class ClaudeSetupError(SetupError):
    """Safe fixed reason code; no subprocess or HTTP response bodies."""


def _action(reason, **public):
    return {"status": "action_required", "reason": reason, "required_action": reason, **public}


def _version(value):
    if not isinstance(value, str) or not VERSION_RE.fullmatch(value) or len(value) > 40:
        raise ClaudeSetupError("claude_version_must_be_exact_semver")
    return value


def _signed_version(value):
    value = _version(value)
    if tuple(map(int, value.split("."))) < (2, 1, 89):
        raise ClaudeSetupError("native_claude_release_predates_signed_manifests")
    return value


def _normal_user():
    if os.name != "posix" or os.geteuid() == 0:
        raise ClaudeSetupError("run_native_client_as_ordinary_user")


def platform_key(system=None, machine=None, *, libc=None, mac_version=None):
    system = platform.system() if system is None else system
    machine = (platform.machine() if machine is None else machine).lower()
    architecture = {"x86_64": "x64", "amd64": "x64", "arm64": "arm64", "aarch64": "arm64"}.get(machine)
    if architecture is None:
        raise ClaudeSetupError("unsupported_native_claude_architecture")
    if system == "Darwin":
        mac_version = platform.mac_ver()[0] if mac_version is None else mac_version
        try:
            major = int(mac_version.split(".")[0])
        except (ValueError, AttributeError):
            raise ClaudeSetupError("native_claude_macos_version_unknown") from None
        if major < 13:
            raise ClaudeSetupError("native_claude_requires_macos_13")
        return "darwin-" + architecture
    if system == "Linux":
        if libc is None:
            libc = platform.libc_ver()[0].lower()
            if not libc and (Path("/etc/alpine-release").exists() or
                             any(Path("/lib").glob("ld-musl-*.so.1"))):
                libc = "musl"
        return "linux-" + architecture + ("-musl" if libc == "musl" else "")
    raise ClaudeSetupError("unsupported_native_claude_platform")


def _executable(value):
    """Keep a stable official launcher symlink, but validate its current target."""
    selected = Path(os.path.abspath(os.path.expanduser(str(value))))
    try:
        resolved = selected.resolve(strict=True)
        for item in (selected, resolved):
            if (Path("/usr/local/lib/cage-claude-bin") in item.parents or
                    item == Path("/usr/local/bin/cage-claude-account")):
                raise ClaudeSetupError("native_claude_cage_shim_not_supported")
        info = resolved.stat()
        if (not stat.S_ISREG(info.st_mode) or not os.access(resolved, os.X_OK)
                or info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022):
            raise ClaudeSetupError("claude_executable_not_usable")
    except (OSError, RuntimeError):
        raise ClaudeSetupError("claude_executable_not_usable") from None
    return selected, resolved


def _discover():
    candidates = [Path.home() / ".local/bin/claude", Path("/opt/homebrew/bin/claude"),
                  Path("/usr/local/bin/claude"), Path("/usr/bin/claude")]
    available = shutil.which("claude")
    if available:
        candidates.append(Path(available))
    for candidate in candidates:
        if candidate.exists() or candidate.is_symlink():
            _executable(candidate)
            return candidate
    return None


def _execute(argv, *, env=None, cwd=None, timeout=60):
    """Bound retained output, hiding raw errors that may name private paths."""
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        try:
            result = subprocess.run([str(x) for x in argv], stdin=subprocess.DEVNULL,
                                    stdout=out, stderr=err, timeout=timeout, check=False,
                                    env=env, cwd=cwd)
        except (OSError, subprocess.TimeoutExpired):
            raise ClaudeSetupError("claude_verification_command_failed_or_timed_out") from None
        if out.tell() > MAX_OUTPUT or err.tell() > MAX_OUTPUT:
            raise ClaudeSetupError("claude_verification_output_too_large")
        out.seek(0); err.seek(0)
        return result.returncode, out.read(), err.read()


def _probe(binary, directory, expected=None):
    selected, resolved = _executable(binary)
    with tempfile.TemporaryDirectory(prefix=".version-check-", dir=directory) as temporary:
        clean = {key: value for key, value in os.environ.items()
                 if not (key.upper().startswith(("ANTHROPIC_", "CLAUDE_", "NODE_", "CAGE_CLAUDE_"))
                         or key.upper() in {"BASH_ENV", "ENV", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES"})}
        clean.update({"HOME": temporary, "XDG_CONFIG_HOME": temporary,
                      "CLAUDE_CONFIG_DIR": temporary, "DISABLE_AUTOUPDATER": "1",
                      "DISABLE_UPDATES": "1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                      "NO_COLOR": "1"})
        code, output, _ = _execute([selected, "--version"], env=clean, cwd=temporary, timeout=30)
    try:
        text = output.decode("ascii").strip()
    except UnicodeError:
        raise ClaudeSetupError("claude_version_response_invalid") from None
    match = re.fullmatch(r"([0-9]+\.[0-9]+\.[0-9]+) \(Claude Code\)", text)
    if code or match is None:
        raise ClaudeSetupError("claude_version_check_failed")
    actual = _version(match[1])
    if expected is not None and actual != expected:
        raise ClaudeSetupError("claude_executable_version_mismatch")
    return {"binary": str(selected), "resolved_binary": str(resolved), "version": actual}


def _public_url(url):
    try:
        parsed = urllib.parse.urlsplit(url)
        version = r"[0-9]+\.[0-9]+\.[0-9]+"
        platform_names = "(?:" + "|".join(sorted(PLATFORMS)) + ")"
        allowed = (parsed.path == "/keys/claude-code.asc" or
                   re.fullmatch(r"/claude-code-releases/(?:stable|" + version +
                                r"/(?:manifest\.json(?:\.sig)?|" + platform_names + r"/claude))", parsed.path))
        if (parsed.scheme != "https" or parsed.hostname != "downloads.claude.ai"
                or parsed.username is not None or parsed.password is not None
                or parsed.port not in (None, 443) or parsed.query or parsed.fragment or not allowed):
            raise ValueError()
    except (ValueError, TypeError):
        raise ClaudeSetupError("unexpected_claude_download_origin") from None
    return url


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _open_public(url):
    _public_url(url)
    # HTTPS proxies may be used, but certificate verification remains enabled.
    opener = urllib.request.build_opener(_NoRedirect())
    request = urllib.request.Request(url, headers={"User-Agent": "Claude-Gateway-Kit-Native/1",
                                                   "Accept-Encoding": "identity"})
    try:
        response = opener.open(request, timeout=60)
        if response.status != 200 or response.geturl() != url:
            response.close()
            raise ClaudeSetupError("unexpected_claude_download_response")
        return response
    except (OSError, urllib.error.URLError):
        raise ClaudeSetupError("official_claude_download_failed") from None


def _small(url, maximum=MAX_METADATA):
    try:
        with _open_public(url) as response:
            raw = response.read(maximum + 1)
    except (OSError, http.client.HTTPException):
        raise ClaudeSetupError("official_claude_download_failed") from None
    if not raw or len(raw) > maximum:
        raise ClaudeSetupError("claude_release_metadata_size_invalid")
    return raw


def _saved_metadata(file, url):
    previous = read_private(file, missing=True, maximum=MAX_METADATA)
    if previous is not None:
        return previous
    raw = _small(url)
    write_private(file, raw)
    return raw


def _gpg():
    binary = shutil.which("gpg")
    if binary:
        return _executable(binary)[0]
    return None


def _verify_manifest_signature(directory, gpg):
    key = directory / "claude-code.asc"
    _saved_metadata(key, KEY_URL)
    with tempfile.TemporaryDirectory(prefix=".gpg-", dir=directory) as temporary:
        # Inspect/dearmor a public key in an empty temporary home. Importing it
        # can start gpg-agent and query secret-key availability unnecessarily.
        prefix = [gpg, "--homedir", temporary, "--no-options", "--batch",
                  "--no-auto-key-retrieve", "--no-autostart"]
        code, output, _ = _execute([*prefix, "--with-colons", "--fingerprint", "--show-keys", key])
        fingerprints, primary = [], False
        for line in output.decode("ascii", "replace").splitlines():
            fields = line.split(":")
            if fields[0] == "pub":
                primary = True
            elif fields[0] == "sub":
                primary = False
            elif fields[0] == "fpr" and primary:
                fingerprints.append(fields[9] if len(fields) > 9 else "")
                primary = False
        if code or fingerprints != [SIGNING_FINGERPRINT]:
            raise ClaudeSetupError("claude_release_signing_key_fingerprint_mismatch")
        keyring = Path(temporary) / "release-key.gpg"
        code, _, _ = _execute([*prefix, "--output", keyring, "--dearmor", key])
        if code:
            raise ClaudeSetupError("claude_release_signing_key_decode_failed")
        code, output, _ = _execute([*prefix, "--no-default-keyring", "--keyring", keyring,
                                    "--status-fd", "1", "--verify",
                                    directory / "manifest.json.sig", directory / "manifest.json"])
        valid, rejected = [], False
        for line in output.decode("ascii", "replace").splitlines():
            if not line.startswith("[GNUPG:] "):
                continue
            fields = line[9:].split()
            if fields and fields[0] in {"BADSIG", "ERRSIG", "REVKEYSIG", "EXPSIG", "EXPKEYSIG"}:
                rejected = True
            if fields and fields[0] == "VALIDSIG":
                valid.append(fields[1:])
        if (code or rejected or len(valid) != 1 or not valid[0]
                or not (valid[0][0] == SIGNING_FINGERPRINT or
                        len(valid[0]) >= 10 and valid[0][9] == SIGNING_FINGERPRINT)):
            raise ClaudeSetupError("claude_manifest_signature_invalid")


def _macos_signature(binary):
    requirement = ('anchor apple generic and certificate leaf[subject.OU] = "' + MAC_TEAM_ID +
                   '" and certificate leaf[subject.CN] = "' + MAC_AUTHORITY + '"')
    code, _, _ = _execute(["/usr/bin/codesign", "--verify", "--strict", "--verbose=2",
                            "--test-requirement", requirement, binary])
    if code:
        raise ClaudeSetupError("claude_macos_code_signature_invalid")
    code, out, err = _execute(["/usr/bin/codesign", "--display", "--verbose=4", binary])
    lines = (out + b"\n" + err).decode("utf-8", "replace").splitlines()
    if (code or lines.count("TeamIdentifier=" + MAC_TEAM_ID) != 1 or
            "Authority=" + MAC_AUTHORITY not in lines):
        raise ClaudeSetupError("claude_macos_signer_identity_mismatch")
    code, _, _ = _execute(["/usr/sbin/spctl", "--assess", "--type", "execute", "--verbose=2", binary], timeout=120)
    if code:
        raise ClaudeSetupError("claude_macos_gatekeeper_rejected")


def _manifest(directory, version, platform_name, gpg):
    raw = _saved_metadata(directory / "manifest.json", f"{RELEASE_ROOT}/{version}/manifest.json")
    signature_verified = False
    if gpg is not None:
        _saved_metadata(directory / "manifest.json.sig", f"{RELEASE_ROOT}/{version}/manifest.json.sig")
        _verify_manifest_signature(directory, gpg)
        signature_verified = True
    elif platform_name.startswith("linux-"):
        raise ClaudeSetupError("claude_manifest_requires_gnupg")
    document = json_object(raw)
    entry = document.get("platforms", {}).get(platform_name) if isinstance(document.get("platforms"), dict) else None
    if (document.get("version") != version or not isinstance(entry, dict)
            or entry.get("binary") != "claude" or type(entry.get("size")) is not int
            or not 0 < entry["size"] <= MAX_BINARY or not isinstance(entry.get("checksum"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", entry["checksum"])):
        raise ClaudeSetupError("claude_release_manifest_contract_invalid")
    return {"schema": 1, "version": version, "platform": platform_name,
            "artifact_sha256": entry["checksum"], "size": entry["size"],
            "manifest_sha256": hashlib.sha256(raw).hexdigest()}, signature_verified


def _check_binary(binary, release):
    binary = path(binary)
    try:
        info = binary.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077
                or info.st_nlink != 1 or info.st_size != release["size"]):
            raise ClaudeSetupError("managed_claude_binary_properties_changed")
        digest = hashlib.sha256()
        fd = os.open(binary, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                raise ClaudeSetupError("managed_claude_binary_changed_during_check")
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
        if digest.hexdigest() != release["artifact_sha256"]:
            raise ClaudeSetupError("managed_claude_binary_checksum_mismatch")
    except OSError:
        raise ClaudeSetupError("managed_claude_binary_missing_or_unreadable") from None


def _download_binary(binary, release, progress):
    url = f"{RELEASE_ROOT}/{release['version']}/{release['platform']}/claude"
    fd = os.open(binary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream, _open_public(url) as response:
            length = response.headers.get("Content-Length")
            if length is not None and (not re.fullmatch(r"[0-9]+", length) or int(length) != release["size"]):
                raise ClaudeSetupError("claude_binary_content_length_mismatch")
            size, digest, start, last_report = 0, hashlib.sha256(), time.monotonic(), 0
            while chunk := response.read(1024 * 1024):
                size += len(chunk)
                if size > release["size"] or time.monotonic() - start > 1800:
                    raise ClaudeSetupError("claude_binary_download_limit_exceeded")
                stream.write(chunk); digest.update(chunk)
                if progress and size - last_report >= 16 * 1024 * 1024:
                    progress(f"Red Magic 本机开发组件已下载 {size // (1024 * 1024)} MiB。")
                    last_report = size
            if size != release["size"] or digest.hexdigest() != release["artifact_sha256"]:
                raise ClaudeSetupError("claude_binary_download_checksum_mismatch")
            stream.flush(); os.fsync(stream.fileno())
        binary.chmod(0o500)
    except (OSError, urllib.error.URLError, http.client.HTTPException):
        raise ClaudeSetupError("official_claude_binary_download_failed") from None


def _sync(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def ensure_application(state_dir, *, binary=None, install_missing=False, version=None, progress=None,
                       isolated_probe=None):
    """Reuse an existing CLI, or install one exact signed release privately.

    The ``binary`` result preserves an existing launcher's symlink path; callers
    must resolve and validate that executable on each launch. Managed binaries
    are fixed private paths and must run with their auto-updater disabled.
    Automatic compatibility updates supply an isolated_probe callback. It is
    invoked only after the existing authenticity/integrity checks and has no
    fallback to host execution when the sandbox is unavailable.
    """
    try:
        return _ensure_application(state_dir, binary=binary, install_missing=install_missing,
                                   version=version, progress=progress, isolated_probe=isolated_probe)
    except ClaudeSetupError:
        raise
    except SetupError:
        raise ClaudeSetupError("native_claude_private_state_invalid") from None
    except (OSError, ValueError, TypeError):
        raise ClaudeSetupError("native_claude_local_operation_failed") from None


def _ensure_application(state_dir, *, binary, install_missing, version, progress, isolated_probe=None):
    _normal_user()
    platform_name = platform_key()
    if isolated_probe is not None and not callable(isolated_probe):
        raise ClaudeSetupError("claude_isolated_probe_invalid")
    probe = _probe if isolated_probe is None else isolated_probe
    if version is not None:
        _version(version)
    directory = private_dir(state_dir)
    with lock(directory):
        selection_file = directory / "selection.json"
        raw = read_private(selection_file, missing=True)
        selection = json_object(raw) if raw is not None else None
        explicit = str(Path(os.path.abspath(os.path.expanduser(str(binary))))) if binary is not None else None
        if selection is not None:
            if (selection.get("schema") != 1 or type(selection.get("schema")) is not int
                    or selection.get("source") not in {"existing", "managed"}
                    or selection.get("platform") != platform_name):
                raise ClaudeSetupError("native_claude_selection_invalid_or_platform_changed")
            if explicit is not None and (selection["source"] != "existing" or explicit != selection.get("binary")):
                raise ClaudeSetupError("native_claude_selection_would_change")
            if selection["source"] == "managed" and version is not None and selection.get("version") != version:
                raise ClaudeSetupError("native_claude_release_already_pinned")
        else:
            candidate = explicit or (_discover() if version is None else None)
            if candidate is not None:
                candidate, _ = _executable(candidate)
                selection = {"schema": 1, "source": "existing", "platform": platform_name, "binary": str(candidate)}
            elif not install_missing:
                return _action("native_claude_missing", managed_installation=False)
            else:
                if platform_name.startswith("linux-") and _gpg() is None:
                    return _action("native_claude_requires_gnupg", managed_installation=True)
                if version is None:
                    try:
                        version = _small(RELEASE_ROOT + "/stable", maximum=256).decode("ascii").strip()
                    except UnicodeError:
                        raise ClaudeSetupError("claude_stable_version_response_invalid") from None
                    _version(version)
                _signed_version(version)
                selection = {"schema": 1, "source": "managed", "platform": platform_name, "version": version}
                # A failed later download never causes a floating stable re-query.
                write_json(selection_file, selection)
        if selection["source"] == "existing":
            chosen = selection.get("binary")
            if not isinstance(chosen, str) or not Path(chosen).is_absolute():
                raise ClaudeSetupError("native_claude_existing_selection_invalid")
            try:
                checked = probe(chosen, directory, expected=version)
            except ClaudeSetupError as error:
                return _action(str(error), managed_installation=False)
            result = {"status": "application_ready", **checked, "platform": platform_name,
                      "managed_installation": False, "artifact_sha256": None,
                      "signature_method": "existing_cli_version_check_only",
                      "manifest_signature_verified": False, "inference_tested": False}
            if raw is None:
                write_json(selection_file, selection)
            write_json(directory / "application.json", result)
            return result
        version = _signed_version(selection.get("version"))
        gpg = _gpg()
        if platform_name.startswith("linux-") and gpg is None:
            return _action("native_claude_requires_gnupg", managed_installation=True, version=version)
        metadata = private_dir(directory / "metadata" / version)
        release, manifest_verified = _manifest(metadata, version, platform_name, gpg)
        receipt_file = directory / "release.json"
        previous = read_private(receipt_file, missing=True)
        if previous is not None and json_object(previous) != release:
            raise ClaudeSetupError("native_claude_pinned_release_changed")
        if previous is None:
            write_json(receipt_file, release)
        versions = private_dir(directory / "versions")
        target = path(versions / (version + "-" + platform_name + "-" + release["artifact_sha256"][:16]))
        repair = False
        if target.exists():
            private_dir(target)
            if json_object(read_private(target / "release.json")) != release:
                raise ClaudeSetupError("managed_claude_directory_not_owned_by_release")
            # Only our absent reproducible executable can be restored. A
            # changed file, missing receipt, symlink or other entry is refused.
            repair = not os.path.lexists(target / "claude")
        if target.exists() and not repair:
            _check_binary(target / "claude", release)
            if platform_name.startswith("darwin-"):
                _macos_signature(target / "claude")
            checked = probe(target / "claude", directory, expected=version)
        else:
            if progress:
                progress(f"下载 Red Magic 本机开发所需的官方组件 {version}（{platform_name}），校验后安装到当前用户私有目录。")
            staging = Path(tempfile.mkdtemp(prefix=".claude-stage-", dir=versions))
            try:
                _download_binary(staging / "claude", release, progress)
                _check_binary(staging / "claude", release)
                if platform_name.startswith("darwin-"):
                    _macos_signature(staging / "claude")
                probe(staging / "claude", directory, expected=version)
                write_json(staging / "release.json", release)
                _sync(staging)
                if repair:
                    # link() refuses an unexpectedly appeared destination;
                    # unlinking staging restores the required single link.
                    os.link(staging / "claude", target / "claude", follow_symlinks=False)
                    (staging / "claude").unlink()
                    _sync(target)
                elif target.exists():
                    raise ClaudeSetupError("managed_claude_target_appeared_during_install")
                else:
                    os.rename(staging, target)
                _sync(versions)
            finally:
                if staging.exists():
                    shutil.rmtree(staging)
            checked = {"binary": str(target / "claude"), "resolved_binary": str(target / "claude"), "version": version}
        method = "gpg_manifest" if manifest_verified else "https_manifest"
        if platform_name.startswith("darwin-"):
            method += "+anthropic_codesign+gatekeeper"
        result = {"status": "application_ready", **checked, "platform": platform_name,
                  "managed_installation": True, "artifact_sha256": release["artifact_sha256"],
                  "signature_method": method, "manifest_signature_verified": manifest_verified,
                  "inference_tested": False}
        write_json(directory / "application.json", result)
        return result

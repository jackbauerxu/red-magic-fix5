#!/usr/bin/env python3
"""Native Developer ID signing and durable, explicit Apple notarization.

Only an existing Red Magic app is copied and signed. Credentials remain in the
operator's macOS keychain. A timed-out submission is never submitted again.
Apple receipt hashes, stapling and Gatekeeper must agree before release-ready.

References:
https://developer.apple.com/documentation/security/customizing-the-notarization-workflow
https://www.electronjs.org/docs/latest/tutorial/code-signing
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import fcntl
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
import uuid

KIND = "red-magic-macos-production-release-v1"
CONFIG_KIND = "red-magic-macos-release-config-v1"
MAX_BYTES = 2 * 1024 * 1024 * 1024
MAX_FILES = 12000
MACHO = {b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf",
         b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
         b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"}
STATES = {"prepared", "signing", "signed", "submitting", "submission_unknown",
          "submitted", "notarization_pending", "notarized", "rejected",
          "stapling", "release_ready", "failed"}
FIELDS = {"schema", "kind", "operation_id", "state", "created_at", "updated_at",
          "config", "input_sha256", "prepared_sha256", "signed_sha256",
          "submission_id", "submission_archive", "submission_archive_sha256",
          "notarization_status", "apple_log_verified", "production_signed",
          "notarized", "stapled", "gatekeeper_accepted", "final_archive",
          "final_archive_sha256", "reason"}


class ReleaseError(ValueError):
    def __init__(self, reason):
        self.reason = reason
        super().__init__("Mac 发布操作未完成：" + reason)


def _now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ReleaseError("duplicate_json_key")
            result[key] = value
        return result
    def invalid_constant(value):
        raise ReleaseError("invalid_json_number")
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_constant)


def _directory(value):
    value = Path(value).expanduser().absolute()
    if value.is_symlink():
        raise ReleaseError("private_directory_required")
    info = value.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ReleaseError("private_directory_required")
    # Parent links would allow an operation to move to another destination.
    if value.resolve() != value:
        raise ReleaseError("symlink_parent_rejected")
    return value


def _read(file, maximum=65536):
    fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077
                or info.st_nlink != 1 or not 0 < info.st_size <= maximum):
            raise ReleaseError("private_file_required")
        value = stream.read(maximum + 1)
        if len(value) != info.st_size:
            raise ReleaseError("file_changed")
        return value


def _write(file, value):
    raw = _canonical(value)
    fd, name = tempfile.mkstemp(prefix=".release-state-", dir=file.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, file)
        directory_fd = os.open(file.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        Path(name).unlink(missing_ok=True)


def _config(value):
    required = {"schema", "kind", "app", "output_dir", "identity_sha1", "team_id", "bundle_id", "notary_profile"}
    if not isinstance(value, dict) or set(value) != required or type(value["schema"]) is not int or value["schema"] != 1 or value["kind"] != CONFIG_KIND:
        raise ReleaseError("invalid_configuration")
    value = dict(value)
    for name in ("app", "output_dir"):
        if not isinstance(value[name], str) or not Path(value[name]).is_absolute() or any(ord(c) < 32 for c in value[name]):
            raise ReleaseError("invalid_configuration")
        if ".." in Path(value[name]).parts:
            raise ReleaseError("invalid_configuration")
        # Path drops harmless trailing separators before the record is written.
        # Symlinks are still rejected against actual filesystem objects.
        value[name] = str(Path(value[name]))
    if not isinstance(value["identity_sha1"], str) or not re.fullmatch(r"[0-9A-F]{40}", value["identity_sha1"]):
        raise ReleaseError("exact_signing_identity_required")
    if not isinstance(value["team_id"], str) or not re.fullmatch(r"[A-Z0-9]{10}", value["team_id"]):
        raise ReleaseError("exact_team_required")
    if not isinstance(value["bundle_id"], str) or not re.fullmatch(r"[a-z][a-z0-9]*(?:\.[a-z][a-z0-9-]*){2,8}", value["bundle_id"]):
        raise ReleaseError("invalid_bundle_id")
    if not isinstance(value["notary_profile"], str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_. -]{0,79}", value["notary_profile"]):
        raise ReleaseError("keychain_profile_required")
    return dict(value)


def _tree(bundle):
    """Hash every ordinary file and validate all internal framework symlinks."""
    bundle = Path(bundle).absolute()
    if bundle.suffix != ".app" or bundle.is_symlink() or bundle.resolve() != bundle or not bundle.is_dir():
        raise ReleaseError("invalid_app")
    root_info = bundle.stat()
    if root_info.st_uid != os.geteuid() or root_info.st_mode & 0o022:
        raise ReleaseError("app_owner_or_permissions_invalid")
    rows, total = [], 0
    entries = sorted(bundle.rglob("*"))
    if len(entries) > MAX_FILES:
        raise ReleaseError("app_too_large")
    for file in entries:
        relative = file.relative_to(bundle).as_posix()
        info = file.lstat()
        if info.st_uid != os.geteuid() or not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o022:
            raise ReleaseError("app_owner_or_permissions_invalid")
        if file.is_symlink():
            target = os.readlink(file)
            if os.path.isabs(target) or not file.resolve(strict=True).is_relative_to(bundle):
                raise ReleaseError("external_app_link")
            rows.append([relative, "link", target])
        elif file.is_dir():
            rows.append([relative, "dir", stat.S_IMODE(info.st_mode)])
        elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
            total += info.st_size
            if total > MAX_BYTES:
                raise ReleaseError("app_too_large")
            digest = hashlib.sha256()
            with file.open("rb") as source:
                while chunk := source.read(1024 * 1024):
                    digest.update(chunk)
            rows.append([relative, "file", info.st_size, stat.S_IMODE(info.st_mode), digest.hexdigest()])
        else:
            raise ReleaseError("unsupported_app_file")
    try:
        package = json.loads((bundle / "Contents/Resources/app/package.json").read_text())
        info = plistlib.loads((bundle / "Contents/Info.plist").read_bytes())
    except (OSError, ValueError):
        raise ReleaseError("red_magic_app_required") from None
    if package.get("name") != "red-magic-desktop" or info.get("CFBundleExecutable") != "RedMagic":
        raise ReleaseError("red_magic_app_required")
    return hashlib.sha256(_canonical(rows)).hexdigest()


def _file_digest(file):
    digest, total = hashlib.sha256(), 0
    fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > MAX_BYTES):
            raise ReleaseError("private_archive_required")
        while data := source.read(1024 * 1024):
            total += len(data)
            if total > MAX_BYTES:
                raise ReleaseError("archive_too_large")
            digest.update(data)
    return digest.hexdigest()


def _native():
    if (platform.system() != "Darwin" or os.geteuid() == 0
            or os.getuid() != os.geteuid() or os.getgid() != os.getegid()):
        raise ReleaseError("native_macos_normal_user_required")


def _tool(name):
    candidate = Path("/usr/bin") / name
    info = candidate.stat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
            or not info.st_mode & 0o111):
        raise ReleaseError("trusted_apple_tool_required")
    return str(candidate)


def _run(arguments, *, timeout=55):
    _native()
    command = [_tool(arguments[0]), *arguments[1:]]
    environment = {key: os.environ[key] for key in ("HOME", "USER", "LOGNAME", "TMPDIR") if key in os.environ}
    environment.update(PATH="/usr/bin:/bin:/usr/sbin:/sbin", LANG="en_US.UTF-8", LC_ALL="en_US.UTF-8")
    try:
        result = subprocess.run(command, env=environment, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        raise ReleaseError("apple_tool_timeout") from None
    except OSError:
        raise ReleaseError("apple_tool_unavailable") from None
    if len(result.stdout) + len(result.stderr) > 2 * 1024 * 1024:
        raise ReleaseError("apple_tool_output_too_large")
    if result.returncode:
        raise ReleaseError("apple_tool_failed")
    return result.stdout.decode("utf-8", "strict"), result.stderr.decode("utf-8", "strict")


def _identity(config):
    stdout, _ = _run(["security", "find-identity", "-v", "-p", "codesigning"])
    pattern = r'^\s*\d+\)\s+' + config["identity_sha1"] + r'\s+"Developer ID Application: [^\r\n"]+ \(' + config["team_id"] + r'\)"\s*$'
    if re.search(pattern, stdout, re.M) is None:
        raise ReleaseError("developer_id_identity_not_found")


def _verify_signature(bundle, config):
    _run(["codesign", "--verify", "--deep", "--strict", str(bundle)])
    stdout, stderr = _run(["codesign", "--display", "--verbose=4", str(bundle)])
    details = stdout + "\n" + stderr
    if ("TeamIdentifier=" + config["team_id"]) not in details or not re.search(r"^Authority=Developer ID Application:", details, re.M):
        raise ReleaseError("production_identity_mismatch")
    if not re.search(r"^Identifier=" + re.escape(config["bundle_id"]) + r"$", details, re.M):
        raise ReleaseError("bundle_identity_mismatch")
    if "(runtime)" not in details or not re.search(r"^Timestamp=.+$", details, re.M):
        raise ReleaseError("hardened_runtime_or_timestamp_missing")


def _public(row):
    return {key: value for key, value in row.items() if key != "config"} | {
        "application_runtime_verified": False, "backend_lifecycle_verified": False,
        "automatic_resubmission": False, "keychain_credentials_exported": False}


def _load(folder):
    folder = _directory(folder)
    row = _json(_read(folder / "release.json"))
    if (not isinstance(row, dict) or set(row) != FIELDS or row["kind"] != KIND
            or type(row["schema"]) is not int or row["schema"] != 1 or row["state"] not in STATES
            or not re.fullmatch(r"[a-f0-9]{32}", row["operation_id"])
            or _config(row["config"])["output_dir"] != str(folder)):
        raise ReleaseError("release_record_invalid")
    for key in ("input_sha256", "prepared_sha256", "signed_sha256", "submission_archive_sha256", "final_archive_sha256"):
        if row[key] is not None and (not isinstance(row[key], str) or not re.fullmatch(r"[0-9a-f]{64}", row[key])):
            raise ReleaseError("release_record_invalid")
    for key in ("apple_log_verified", "production_signed", "notarized", "stapled", "gatekeeper_accepted"):
        if type(row[key]) is not bool:
            raise ReleaseError("release_record_invalid")
    if (row["submission_archive"] not in {None, "submission-" + row["operation_id"] + ".zip"}
            or row["final_archive"] not in {None, "Red-Magic-macos-production.zip"}):
        raise ReleaseError("release_record_invalid")
    if row["submission_id"] is not None:
        try:
            if str(uuid.UUID(row["submission_id"])) != row["submission_id"]:
                raise ValueError()
        except (ValueError, TypeError, AttributeError):
            raise ReleaseError("release_record_invalid") from None
    return row


@contextlib.contextmanager
def _locked(folder):
    folder = _directory(folder)
    fd = os.open(folder / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_nlink != 1:
            raise ReleaseError("release_lock_invalid")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ReleaseError("release_operation_busy") from None
        yield folder
    finally:
        os.close(fd)


def prepare(config):
    config = _config(config)
    _native()
    _identity(config)
    app, output = Path(config["app"]), Path(config["output_dir"])
    _directory(output.parent)
    if output.exists() or output.is_symlink() or output.is_relative_to(app):
        raise ReleaseError("fresh_output_directory_required")
    original = _tree(app)
    output.mkdir(mode=0o700)
    copied = output / "Red Magic.app"
    row = {key: None for key in FIELDS}
    row.update(schema=1, kind=KIND, operation_id=uuid.uuid4().hex, state="prepared",
               created_at=_now(), updated_at=_now(), config=config, input_sha256=original,
               production_signed=False, notarized=False, stapled=False, gatekeeper_accepted=False,
               apple_log_verified=False)
    try:
        shutil.copytree(app, copied, symlinks=True)
        if _tree(app) != original or _tree(copied) != original:
            raise ReleaseError("input_app_changed")
        # Rebrand every helper identifier before creating any production seals.
        for plist in [copied / "Contents/Info.plist", *sorted((copied / "Contents/Frameworks").glob("*.app/Contents/Info.plist"))]:
            info = plistlib.loads(plist.read_bytes())
            identifier = info.get("CFBundleIdentifier", "")
            if not identifier.startswith("com.redmagic.workspace.development"):
                raise ReleaseError("unexpected_app_identifier")
            info["CFBundleIdentifier"] = config["bundle_id"] + identifier[len("com.redmagic.workspace.development"):]
            plist.write_bytes(plistlib.dumps(info))
        row["prepared_sha256"] = _tree(copied)
        _write(output / "release.json", row)
        return _public(row)
    except Exception:
        row.update(state="failed", reason="prepare_failed", updated_at=_now())
        _write(output / "release.json", row)
        raise


def _sign(folder, row):
    if row["state"] != "prepared":
        raise ReleaseError("prepared_app_required")
    app = folder / "Red Magic.app"
    if _tree(app) != row["prepared_sha256"]:
        raise ReleaseError("prepared_app_changed")
    _identity(row["config"])
    row.update(state="signing", updated_at=_now())
    _write(folder / "release.json", row)
    # The client uses Chromium JIT, but no camera/microphone/library-validation exceptions.
    entitlement = folder / "entitlements.plist"
    entitlement.write_bytes(plistlib.dumps({"com.apple.security.cs.allow-jit": True}))
    entitlement.chmod(0o600)
    targets = []
    for file in app.rglob("*"):
        if file.is_symlink():
            continue
        if file.is_dir() and file.suffix in {".app", ".framework", ".xpc"}:
            targets.append(file)
        elif file.is_file():
            with file.open("rb") as source:
                if source.read(4) in MACHO:
                    targets.append(file)
    for target in sorted(set(targets), key=lambda p: (-len(p.parts), str(p))) + [app]:
        _run(["codesign", "--force", "--options", "runtime", "--timestamp", "--sign",
              row["config"]["identity_sha1"], "--entitlements", str(entitlement), str(target)])
    _verify_signature(app, row["config"])
    row.update(state="signed", production_signed=True, signed_sha256=_tree(app), updated_at=_now())
    _write(folder / "release.json", row)


def _submission_archive(folder, row):
    app = folder / "Red Magic.app"
    if _tree(app) != row["signed_sha256"]:
        raise ReleaseError("signed_app_changed")
    _verify_signature(app, row["config"])
    archive = folder / ("submission-" + row["operation_id"] + ".zip")
    if archive.exists() or archive.is_symlink():
        raise ReleaseError("submission_archive_already_exists")
    _run(["ditto", "-c", "-k", "--keepParent", str(app), str(archive)])
    archive.chmod(0o600)
    row["submission_archive"] = archive.name
    row["submission_archive_sha256"] = _file_digest(archive)


def _submit(folder, row):
    if row["state"] != "signed" or row["submission_id"] is not None:
        raise ReleaseError("new_signed_release_required")
    _submission_archive(folder, row)
    row.update(state="submitting", updated_at=_now())
    _write(folder / "release.json", row)
    try:
        stdout, _ = _run(["xcrun", "notarytool", "submit", str(folder / row["submission_archive"]),
                          "--keychain-profile", row["config"]["notary_profile"], "--output-format", "json"])
        submitted = json.loads(stdout)
        identifier = str(uuid.UUID(submitted["id"]))
        row.update(state="submitted", submission_id=identifier, updated_at=_now())
        _write(folder / "release.json", row)
    except Exception:
        row.update(state="submission_unknown", reason="query_apple_history_before_any_resubmission", updated_at=_now())
        _write(folder / "release.json", row)
        raise


def _query(folder, row, submission_id=None):
    if row["state"] not in {"submitting", "submission_unknown", "submitted", "notarization_pending", "notarized", "rejected"}:
        raise ReleaseError("submitted_release_required")
    identifier = row["submission_id"]
    if identifier is None:
        try:
            identifier = str(uuid.UUID(submission_id))
        except (ValueError, TypeError, AttributeError):
            raise ReleaseError("original_apple_submission_id_required") from None
    elif submission_id is not None and submission_id != identifier:
        raise ReleaseError("submission_identity_mismatch")
    archive = folder / row["submission_archive"]
    if _file_digest(archive) != row["submission_archive_sha256"]:
        raise ReleaseError("submission_archive_changed")
    stdout, _ = _run(["xcrun", "notarytool", "info", identifier, "--keychain-profile",
                      row["config"]["notary_profile"], "--output-format", "json"])
    info = json.loads(stdout)
    if str(uuid.UUID(info["id"])) != identifier or info.get("name") != row["submission_archive"]:
        raise ReleaseError("apple_receipt_identity_mismatch")
    status = info.get("status")
    if status not in {"Accepted", "Invalid", "Rejected", "In Progress"}:
        raise ReleaseError("unknown_notarization_status")
    if status == "In Progress":
        # An explicitly recovered id is provisional until its final log binds the hash.
        row.update(state="notarization_pending", submission_id=identifier,
                   notarization_status=status, updated_at=_now())
    else:
        log = folder / ("apple-log-" + uuid.uuid4().hex + ".json")
        try:
            _run(["xcrun", "notarytool", "log", identifier, "--keychain-profile",
                  row["config"]["notary_profile"], str(log)])
            log.chmod(0o600)
            data = json.loads(_read(log, maximum=2 * 1024 * 1024))
            if (str(uuid.UUID(data["jobId"])) != identifier or data.get("sha256") != row["submission_archive_sha256"]
                    or data.get("archiveFilename") != row["submission_archive"] or data.get("status") != status):
                raise ReleaseError("apple_log_archive_mismatch")
            row.update(state="notarized" if status == "Accepted" else "rejected",
                       submission_id=identifier, notarization_status=status, apple_log_verified=True,
                       notarized=status == "Accepted", updated_at=_now())
            _write(folder / "apple-notarization-receipt.json", {
                "job_id": identifier, "archive_sha256": data["sha256"],
                "archive_filename": data["archiveFilename"], "status": status,
                "issue_count": len(data.get("issues") or []), "observed_at": _now()})
        finally:
            log.unlink(missing_ok=True)
    _write(folder / "release.json", row)


def _staple(folder, row):
    if row["state"] not in {"notarized", "stapling"} or row["apple_log_verified"] is not True or row["notarized"] is not True:
        raise ReleaseError("accepted_hash_bound_notarization_required")
    app = folder / "Red Magic.app"
    # A previous stapler invocation may have changed the bundle before its
    # result was saved. Never infer that changed content belongs to the same
    # Apple submission merely because it has the same Team and Bundle ID.
    if _tree(app) != row["signed_sha256"]:
        raise ReleaseError("signed_app_changed")
    _verify_signature(app, row["config"])
    row.update(state="stapling", updated_at=_now())
    _write(folder / "release.json", row)
    _run(["xcrun", "stapler", "staple", str(app)])
    _run(["xcrun", "stapler", "validate", str(app)])
    _verify_signature(app, row["config"])
    _run(["spctl", "--assess", "--type", "execute", "--verbose=2", str(app)])
    archive = folder / "Red-Magic-macos-production.zip"
    if archive.exists() or archive.is_symlink():
        raise ReleaseError("final_archive_already_exists")
    _run(["ditto", "-c", "-k", "--keepParent", str(app), str(archive)])
    archive.chmod(0o600)
    row.update(state="release_ready", stapled=True, gatekeeper_accepted=True,
               final_archive=archive.name, final_archive_sha256=_file_digest(archive), updated_at=_now())
    _write(folder / "release.json", row)


def execute(action, *, config=None, operation_dir=None, submission_id=None):
    if action == "prepare":
        if operation_dir is not None or submission_id is not None:
            raise ReleaseError("invalid_parameters")
        return prepare(config)
    if config is not None or operation_dir is None or action not in {"status", "sign", "submit", "query", "staple"}:
        raise ReleaseError("invalid_parameters")
    if submission_id is not None and action != "query":
        raise ReleaseError("submission_id_only_for_query")
    folder = Path(operation_dir).absolute()
    if action == "status":
        return {**_public(_load(folder)), "recorded_status_only": True}
    _native()
    with _locked(folder):
        row = _load(folder)
        if action == "sign":
            _sign(folder, row)
        elif action == "submit":
            _submit(folder, row)
        elif action == "query":
            _query(folder, row, submission_id)
        else:
            _staple(folder, row)
        return _public(row)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--action", choices=("prepare", "status", "sign", "submit", "query", "staple"), required=True)
    parser.add_argument("--config-file")
    parser.add_argument("--operation-dir")
    parser.add_argument("--submission-id")
    args = parser.parse_args(argv)
    try:
        config = _json(_read(Path(args.config_file))) if args.config_file else None
        result = execute(args.action, config=config, operation_dir=args.operation_dir, submission_id=args.submission_id)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except (ReleaseError, OSError, ValueError, KeyError, TypeError) as error:
        reason = error.reason if isinstance(error, ReleaseError) else "invalid_state_or_input"
        print(json.dumps({"kind": KIND, "status": "target_required" if reason == "native_macos_normal_user_required" else "blocked",
                          "reason": reason, "production_signed": False, "notarized": False,
                          "automatic_resubmission": False}, ensure_ascii=False))
        return 10


if __name__ == "__main__":
    raise SystemExit(main())

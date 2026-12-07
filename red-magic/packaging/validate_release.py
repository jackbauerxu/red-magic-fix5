#!/usr/bin/env python3
"""Strict, offline release acceptance with a disposable TEST ONLY GPG identity.

This is an acceptance gate, not a publisher. It never takes a production key,
publishes files, skips failed prerequisites, or substitutes mock signatures.
Only a fully exercised signing/verification path and successful cleanup pass.
"""
from __future__ import annotations

import argparse
import ast
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time


SOURCE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE))
from provisioning import toolkit_release as release
from provisioning.common import path, read_private, write_private

spec = importlib.util.spec_from_file_location("cgk_validation_publisher", SOURCE / "packaging/release_sign.py")
publisher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publisher)

IDENTITY = "Red Magic TEST ONLY Release Validation <never-trust@cgk.invalid>"
STAGES = {
    "source": "读取源码版本",
    "prerequisites": "检查真实 GnuPG 工具",
    "key_generation": "生成一次性测试签名身份",
    "build_and_sign": "构建并实际签名完整源码包",
    "verify": "按固定指纹验证签名及完整源码",
    "tampered_manifest": "确认篡改清单被拒绝",
    "tampered_archive": "确认篡改源码包被拒绝",
    "wrong_fingerprint": "确认错误发布者指纹被拒绝",
    "invalid_signature": "确认无效签名被拒绝",
    "cleanup": "停止一次性 agent 并删除测试密钥和产物",
}


class ValidationError(Exception):
    """A fixed failure marker; never forward child output or private values."""


class _Discard:
    def write(self, value):
        return len(value)

    def flush(self):
        pass


def _version(source):
    filename = path(source) / "oneclick.py"
    if not filename.is_file() or filename.stat().st_size > 1024**2:
        raise ValidationError()
    tree = ast.parse(filename.read_bytes(), filename="oneclick.py")
    values = [node.value.value for node in tree.body
              if isinstance(node, ast.Assign)
              and any(isinstance(target, ast.Name) and target.id == "VERSION" for target in node.targets)
              and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)]
    if len(values) != 1:
        raise ValidationError()
    release._version(values[0])
    return values[0]


def _gpgconf():
    name = shutil.which("gpgconf")
    if name is None:
        raise ValidationError()
    binary = Path(name).resolve(strict=True)
    info = binary.stat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, os.geteuid()}
            or info.st_mode & 0o022 or not os.access(binary, os.X_OK)):
        raise ValidationError()
    return str(binary)


def _stop_agent(binary, home):
    # This is the freshly created test home, never the user's default keyring.
    completed = subprocess.run([binary, "--homedir", str(home), "--kill", "all"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
    return completed.returncode == 0


def _must_reject(operation, reasons):
    try:
        operation()
    except release.ReleaseError as error:
        if error.reason in reasons:
            return
        raise ValidationError() from None
    # An unrelated exception is a broken check, not proof of rejection.
    raise ValidationError()


def validate(source=SOURCE):
    """Return a non-secret report. All runtime failures are explicit failures."""
    started = time.monotonic()
    report = {"schema": 1, "kind": "cgk-release-validation-v1", "status": "failed",
              "stage": "source", "version": None, "checks": [], "test_only": True,
              "production_signing_key_used": False, "published_online": False,
              "temporary_directory_removed": True, "agent_stopped": None}
    temporary = None
    directory = home = gpgconf = None
    key_attempted = False
    password = None

    def stage(name):
        report["stage"] = name

    def passed():
        report["checks"].append({"check": report["stage"], "status": "passed"})

    try:
        with contextlib.redirect_stdout(_Discard()), contextlib.redirect_stderr(_Discard()):
            source = path(source)
            version = _version(source)
            report["version"] = version
            passed()
            stage("prerequisites")
            release._gpg()
            gpgconf = _gpgconf()
            passed()
            temporary = tempfile.TemporaryDirectory(prefix="cgk-test-only-signing-")
            directory = Path(temporary.name)
            directory.chmod(0o700)
            home, output = directory / "test-only-keyring", directory / "test-only-release"
            # Both the runtime's own source tree and an explicitly chosen tree
            # must be disjoint from all private key material and output.
            publisher._external_home(home, source, output)
            if directory == source or directory.is_relative_to(source) or source.is_relative_to(directory):
                raise ValidationError()
            password = secrets.token_urlsafe(48)
            stage("key_generation")
            key_attempted = True
            identity = publisher.init_key(home, IDENTITY, password)
            pin = identity.get("fingerprint")
            if identity.get("status") != "created" or not isinstance(pin, str) or not release.FINGERPRINT_RE.fullmatch(pin):
                raise ValidationError()
            public = home / "publisher.asc"
            passed()
            stage("build_and_sign")
            built = publisher._build(source, output, home, pin, version=version, sequence=1,
                rollout_percent=10, channel="candidate", lifetime_days=1, passphrase=password)
            if built.get("status") != "signed" or built.get("published_online") is not False:
                raise ValidationError()
            manifest = output / "manifest.json"
            signature = output / "manifest.json.asc"
            archive = output / ("claude-gateway-kit-" + version + ".tar.gz")
            passed()
            stage("verify")
            verified = publisher.verify(manifest, signature, archive, public, pin)
            if verified.get("status") != "verified" or verified.get("version") != version:
                raise ValidationError()
            value = release.validate_manifest(read_private(manifest, maximum=release.MAX_MANIFEST))
            files = release.unpack_verified(read_private(archive, maximum=release.MAX_ARCHIVE), value)
            report["source_files_verified"] = len(files)
            passed()
            stage("tampered_manifest")
            bad_manifest = output / "tampered-manifest.json"
            write_private(bad_manifest, release._canonical({**value, "rollout_percent": 100}))
            _must_reject(lambda: publisher.verify(bad_manifest, signature, archive, public, pin), {"signature_invalid"})
            passed()
            stage("tampered_archive")
            changed = bytearray(read_private(archive, maximum=release.MAX_ARCHIVE))
            if not changed:
                raise ValidationError()
            changed[len(changed) // 2] ^= 1
            bad_archive = output / "tampered-source.tar.gz"
            write_private(bad_archive, bytes(changed))
            _must_reject(lambda: publisher.verify(manifest, signature, bad_archive, public, pin), {"archive_invalid"})
            passed()
            stage("wrong_fingerprint")
            wrong_pin = ("0" if pin[0] != "0" else "1") + pin[1:]
            _must_reject(lambda: publisher.verify(manifest, signature, archive, public, wrong_pin),
                         {"key_invalid", "signature_invalid"})
            passed()
            stage("invalid_signature")
            bad_signature = output / "invalid-signature.asc"
            write_private(bad_signature, b"INVALID TEST SIGNATURE\n")
            _must_reject(lambda: publisher.verify(manifest, bad_signature, archive, public, pin), {"signature_invalid"})
            passed()
            report["status"] = "passed"
    except (Exception, KeyboardInterrupt):
        report["status"] = "failed"
        report["reason"] = report["stage"] + "_failed"
    finally:
        password = None
        cleanup_ok = True
        if key_attempted:
            try:
                report["agent_stopped"] = _stop_agent(gpgconf, home)
            except Exception:
                report["agent_stopped"] = False
            cleanup_ok = report["agent_stopped"]
        if temporary is not None:
            try:
                temporary.cleanup()
            except Exception:
                cleanup_ok = False
            report["temporary_directory_removed"] = not directory.exists()
            cleanup_ok = cleanup_ok and report["temporary_directory_removed"]
            if not report["temporary_directory_removed"]:
                report["cleanup_directory"] = str(directory)
        if not cleanup_ok:
            if report["status"] == "passed":
                report["stage"] = "cleanup"
            report["status"] = "failed"
            report.setdefault("reason", "cleanup_failed")
            report["cleanup_status"] = "failed"
        elif temporary is not None:
            report["checks"].append({"check": "cleanup", "status": "passed"})
            report["cleanup_status"] = "passed"
        if report["status"] == "passed":
            report["stage"] = "complete"
    report["message"] = ("真实测试签名、验签、篡改拒绝及清理全部通过；未创建生产发布。"
        if report["status"] == "passed" else
        "发布验收未通过，失败阶段：" + STAGES.get(report["stage"], "清理") + "。此结果必须阻断发布；未显示原始错误或凭证。")
    report["elapsed_seconds"] = round(time.monotonic() - started, 3)
    return report


def parser():
    result = argparse.ArgumentParser(description="严格发布验收：真实一次性测试钥、源码签名、固定指纹验签与篡改拒绝；失败不跳过")
    result.add_argument("--source", type=Path, default=SOURCE, help="待验收完整源码目录，默认当前工具包")
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    previous_umask = os.umask(0o077)
    try:
        report = validate(args.source)
        print(json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False))
        return 0 if report["status"] == "passed" else 1
    finally:
        os.umask(previous_umask)


if __name__ == "__main__":
    raise SystemExit(main())

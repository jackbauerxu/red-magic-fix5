#!/usr/bin/env python3
"""Publisher-only OpenPGP release builder; private keys never enter packages."""
from __future__ import annotations

import argparse
import ast
import getpass
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import warnings


SOURCE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE))
from provisioning import toolkit_release as release
from provisioning.common import path, private_dir, read_private, write_private


def _passphrase():
    if not sys.stdin.isatty():
        raise ValueError("发布签名需要交互终端隐藏输入私钥密码。")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        value = getpass.getpass("发布私钥密码（隐藏输入）：")
    if not value or any(c in value for c in "\r\n\x00"):
        raise ValueError("请使用非空私钥密码。")
    return value


def _external_home(home, *others):
    home = path(home)
    for value in (SOURCE, *others):
        other = path(value)
        if home == other or home.is_relative_to(other) or other.is_relative_to(home):
            raise ValueError("发布私钥目录必须与源码和发布输出目录相互独立。")
    return home


def _signing_run(arguments, *, passphrase=None):
    result = subprocess.run([str(x) for x in arguments],
        input=(passphrase + "\n").encode() if passphrase is not None else None,
        stdin=subprocess.DEVNULL if passphrase is None else None,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
    if result.returncode or len(result.stdout) > release.MAX_KEY:
        raise ValueError("GnuPG 发布操作未成功，请核对私钥目录、指纹及密码；未显示凭证或原始错误。")
    return result.stdout


def fingerprint(home):
    raw = _signing_run([release._gpg(), "--homedir", home, "--no-options", "--batch", "--with-colons",
                        "--fingerprint", "--list-secret-keys"])
    found, primary = [], False
    for line in raw.decode("ascii", "replace").splitlines():
        values = line.split(":")
        if values[0] == "sec":
            primary = True
        elif values[0] == "ssb":
            primary = False
        elif values[0] == "fpr" and primary:
            found.append(values[9] if len(values) > 9 else "")
            primary = False
    if len(found) != 1 or not release.FINGERPRINT_RE.fullmatch(found[0]):
        raise ValueError("发布目录需且仅需一个可明确核验的私钥身份。")
    return found[0]


def init_key(home, identity, passphrase):
    home = _external_home(home)
    if home.exists() and any(home.iterdir()):
        raise ValueError("私钥目录已经存在内容，未创建或替换身份。")
    if not isinstance(identity, str) or not 3 <= len(identity) <= 160 or any(ord(c) < 32 for c in identity):
        raise ValueError("发布者名称格式无效。")
    private_dir(home)
    _signing_run([release._gpg(), "--homedir", home, "--no-options", "--batch", "--pinentry-mode", "loopback",
                  "--passphrase-fd", "0", "--quick-generate-key", identity, "ed25519", "sign", "1y"],
                 passphrase=passphrase)
    pin = fingerprint(home)
    public = _signing_run([release._gpg(), "--homedir", home, "--no-options", "--batch", "--armor", "--export", pin])
    write_private(home / "publisher.asc", public)
    return {"status": "created", "fingerprint": pin, "public_key": str(home / "publisher.asc"),
            "private_key_directory": str(home), "trusted_by_clients": False}


def _build(source, output, home, expected_fingerprint, *, version, sequence, rollout_percent=10,
          channel="stable", lifetime_days=14, passphrase):
    """Low-level signing primitive for the disposable signing exercise only.

    The operator-facing command and application integrations must call build(),
    which binds every signed source byte to a current strict acceptance report.
    This primitive cannot require that report: generating the report itself
    includes a real signing exercise with a disposable, untrusted test key.
    """
    source, output = path(source), path(output)
    home = _external_home(home, source, output)
    if source == output or output.is_relative_to(source) or source.is_relative_to(output):
        raise ValueError("发布输出目录必须在源码目录之外。")
    if not 1 <= lifetime_days <= 90:
        raise ValueError("清单有效期需为 1–90 天。")
    pin = fingerprint(home)
    if pin != expected_fingerprint.replace(" ", "").upper():
        raise ValueError("私钥指纹与明确选择的发布者不一致。")
    spec = importlib.util.spec_from_file_location("cgk_trusted_builder", SOURCE / "packaging/build_oneclick.py")
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    # Recompute the complete source inventory in a private staging copy. This
    # permits an intentional new source version without editing the live tree
    # or requiring the publisher to hand-write SHA256SUMS.
    with tempfile.TemporaryDirectory(prefix="cgk-publish-source-") as temporary:
        staged = Path(temporary)
        entries = []
        for relative in builder.source_files(source):
            name = relative.as_posix()
            if name == "SHA256SUMS":
                continue
            data = builder.read_source(source, relative)
            write_private(staged / relative, data)
            entries.append((name, release._sha(data)))
        manifest_bytes = "".join(digest + "  " + name + "\n" for name, digest in sorted(entries)).encode()
        write_private(staged / "SHA256SUMS", manifest_bytes)
        payload, _ = builder.make_payload(staged, archive_root="claude-gateway-kit")
    now = int(time.time())
    manifest = {"schema": 1, "kind": release.FORMAT, "version": version, "sequence": sequence,
        "issued_at": now, "expires_at": now + lifetime_days * 86400, "channel": channel,
        "rollout_percent": rollout_percent,
        "artifact": {"filename": "claude-gateway-kit-" + version + ".tar.gz", "sha256": release._sha(payload), "size": len(payload)},
        "source_manifest_sha256": release._sha(manifest_bytes)}
    raw = release._canonical(manifest)
    release.validate_manifest(raw)
    release.unpack_verified(payload, manifest)
    if output.exists() and any(output.iterdir()):
        raise ValueError("发布输出目录已有文件，请选择新的批次目录；不会覆盖已有发布。")
    private_dir(output)
    public = _signing_run([release._gpg(), "--homedir", home, "--no-options", "--batch", "--armor", "--export", pin])
    file = output / "manifest.json"
    write_private(file, raw)
    write_private(output / manifest["artifact"]["filename"], payload)
    _signing_run([release._gpg(), "--homedir", home, "--no-options", "--batch", "--yes", "--pinentry-mode", "loopback",
                  "--passphrase-fd", "0", "--armor", "--digest-algo", "SHA256", "--local-user", pin + "!",
                  "--output", output / "manifest.json.asc", "--detach-sign", file], passphrase=passphrase)
    (output / "manifest.json.asc").chmod(0o600)
    release.verify_signature(public, pin, raw, read_private(output / "manifest.json.asc", maximum=release.MAX_KEY))
    write_private(output / "publisher.asc", public)
    return {"status": "signed", "version": version, "sequence": sequence, "rollout_percent": rollout_percent,
            "fingerprint": pin, "manifest": str(file), "signature": str(output / "manifest.json.asc"),
            "archive": str(output / manifest["artifact"]["filename"]), "published_online": False,
            "public_key_is_not_automatically_trusted": True}


class PublisherGateError(ValueError):
    """Fixed, credential-free operator guidance before or after signing."""


def _verification():
    # Lazy loading avoids a cycle through the strict gate's signing exercise.
    spec = importlib.util.spec_from_file_location("red_magic_publisher_verification", SOURCE / "packaging/verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _validated_source(source, report_dir, version=None):
    verification = _verification()
    source = path(source)
    try:
        report = verification.read_verified_report(path(report_dir))
        verification.assert_source_unchanged(source, report["source"])
        tree = ast.parse(verification.builder.read_source(source, Path("oneclick.py")))
        versions = [node.value.value for node in tree.body if isinstance(node, ast.Assign)
                    and any(isinstance(target, ast.Name) and target.id == "VERSION" for target in node.targets)
                    and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)]
        if len(versions) != 1 or versions[0] != verification.builder.VERSION:
            raise ValueError()
        actual_version = versions[0]
        if version is not None and version != actual_version:
            raise ValueError()
    except Exception:
        raise PublisherGateError("需要与当前源码及版本完全一致的严格验收通过记录；开发报告、跳过必需项目或源码变化均不能签名发布。") from None
    return verification, source, report, actual_version


def preflight(source, report_dir):
    """Read-only release eligibility check; no keyring, password, or network."""
    _, _, report, version = _validated_source(source, report_dir)
    return {"status": "ready_for_signing", "version": version,
            "strict_verification_passed": True, "source_digest": report["source"]["digest"],
            "source_files": len(report["source"]["files"]), "signed": False, "published_online": False}


def _output(source, output, report_dir):
    output, report_dir = path(output), path(report_dir)
    if any(output == other or output.is_relative_to(other) or other.is_relative_to(output)
           for other in (source, SOURCE, report_dir)):
        raise PublisherGateError("发布输出目录必须与源码和验收记录相互独立。")
    if output.exists() or not output.parent.is_dir():
        raise PublisherGateError("请选择父目录已存在、尚未创建的新发布目录；原文件不会覆盖。")
    return output


def _assert_unchanged(verification, source, expected):
    try:
        verification.assert_source_unchanged(source, expected)
    except Exception:
        raise PublisherGateError("签名准备或执行期间源码发生变化；未生成可交付发布目录，请重新验收。") from None


def build(source, output, home, expected_fingerprint, *, report_dir, version, sequence,
          rollout_percent=10, channel="stable", lifetime_days=14, passphrase_provider):
    """Sign a private snapshot only after strict acceptance, then publish locally.

    The password callback is deliberately invoked after every non-secret
    preflight and snapshot check. The output directory appears only after the
    signed archive, snapshot, and original source have been compared again.
    A local acceptance report is an operator guard, not a new trust root.
    """
    verification, source, report, version = _validated_source(source, report_dir, version)
    output = _output(source, output, report_dir)
    home = _external_home(home, source, output, path(report_dir))
    if (type(sequence) is not int or not 1 <= sequence <= 2**53
            or type(rollout_percent) is not int or not 0 <= rollout_percent <= 100
            or channel not in {"stable", "candidate"}
            or type(lifetime_days) is not int or not 1 <= lifetime_days <= 90
            or not isinstance(expected_fingerprint, str)
            or not release.FINGERPRINT_RE.fullmatch(expected_fingerprint.replace(" ", "").upper())
            or not callable(passphrase_provider)):
        raise PublisherGateError("发布版本、序号、批次、渠道、有效期或完整指纹无效。")
    selected_pin = expected_fingerprint.replace(" ", "").upper()
    expected = report["source"]
    with tempfile.TemporaryDirectory(prefix=".red-magic-verified-publish-", dir=output.parent) as temporary:
        root = private_dir(temporary)
        staged, signed = root / "source", root / "signed"
        try:
            verification._copy_snapshot(source, expected, staged)
        except Exception:
            raise PublisherGateError("无法建立与严格验收一致的私有源码快照；尚未读取签名密码。") from None
        _assert_unchanged(verification, staged, expected)
        _assert_unchanged(verification, source, expected)
        if fingerprint(home) != selected_pin:
            raise PublisherGateError("私钥指纹与明确核验的发布者不一致；尚未读取签名密码。")
        password = None
        try:
            password = passphrase_provider()
            if not isinstance(password, str) or not password or any(c in password for c in "\r\n\x00"):
                raise PublisherGateError("请使用非空且不含换行的私钥密码。")
            _assert_unchanged(verification, source, expected)
            _assert_unchanged(verification, staged, expected)
            result = _build(staged, signed, home, selected_pin, version=version, sequence=sequence,
                            rollout_percent=rollout_percent, channel=channel,
                            lifetime_days=lifetime_days, passphrase=password)
        finally:
            password = None
        # Do not trust the signing function's success flag or the re-created
        # inventory alone: compare the actual signed artifact with the report.
        raw_manifest = read_private(signed / "manifest.json", maximum=release.MAX_MANIFEST)
        manifest = release.validate_manifest(raw_manifest)
        if (manifest["version"] != version or manifest["sequence"] != sequence
                or manifest["rollout_percent"] != rollout_percent or manifest["channel"] != channel):
            raise PublisherGateError("签名清单与明确选择的发布参数不一致；未生成可交付发布目录。")
        if {file.name for file in signed.iterdir()} != {
                "manifest.json", "manifest.json.asc", manifest["artifact"]["filename"], "publisher.asc"}:
            raise PublisherGateError("临时签名目录包含非发布文件；未生成可交付发布目录。")
        raw_archive = read_private(signed / manifest["artifact"]["filename"], maximum=release.MAX_ARCHIVE)
        raw_signature = read_private(signed / "manifest.json.asc", maximum=release.MAX_KEY)
        raw_public = read_private(signed / "publisher.asc", maximum=release.MAX_KEY)
        release.verify_signature(raw_public, selected_pin, raw_manifest, raw_signature)
        files = release.unpack_verified(raw_archive, manifest)
        expected_files = {row["path"]: row for row in expected["files"]}
        if set(files) != set(expected_files) | {"SHA256SUMS"} or any(
                len(files[name]) != row["size"] or release._sha(files[name]) != row["sha256"]
                for name, row in expected_files.items()):
            raise PublisherGateError("已签名源码与严格验收字节不一致；未生成可交付发布目录。")
        _assert_unchanged(verification, staged, expected)
        _assert_unchanged(verification, source, expected)
        # Do not overwrite even an empty pre-existing destination. All files
        # use the exact in-memory bytes checked above, not files reopened after
        # verification. No logs/private keys enter the release directory.
        verified_bytes = {"manifest.json": raw_manifest, "manifest.json.asc": raw_signature,
                          manifest["artifact"]["filename"]: raw_archive, "publisher.asc": raw_public,
                          "verification-report.json": (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode()}
        output.mkdir(mode=0o700)
        try:
            for name, content in sorted(verified_bytes.items()):
                _write_new(output / name, content)
            _assert_unchanged(verification, source, expected)
            _assert_unchanged(verification, staged, expected)
            descriptor = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        except BaseException:
            shutil.rmtree(output)
            raise
    return {**result, "manifest": str(output / "manifest.json"),
            "signature": str(output / "manifest.json.asc"),
            "archive": str(output / manifest["artifact"]["filename"]),
            "verification_report": str(output / "verification-report.json"),
            "strict_verification_passed": True, "source_digest": expected["digest"],
            "source_snapshot_used": True, "published_online": False}


def _write_new(file, content):
    descriptor = os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())


def verify(manifest, signature, archive, public_key, pin):
    raw = read_private(manifest, maximum=release.MAX_MANIFEST)
    release.verify_signature(read_private(public_key, maximum=release.MAX_KEY), pin,
                             raw, read_private(signature, maximum=release.MAX_KEY))
    value = release.validate_manifest(raw)
    release.unpack_verified(read_private(archive, maximum=release.MAX_ARCHIVE), value)
    return {"status": "verified", "version": value["version"], "sequence": value["sequence"],
            "fingerprint": pin, "rollout_percent": value["rollout_percent"]}


def parser():
    p = argparse.ArgumentParser(description="Red Magic 发布者工具：外置私钥、可复现源码包、固定指纹签名及分批清单")
    sub = p.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init-key", help="在独立私有目录创建受密码保护的发布身份，不自动加入客户端信任")
    init.add_argument("--home", type=Path, required=True)
    init.add_argument("--identity", required=True)
    show = sub.add_parser("fingerprint", help="显示独立发布目录的唯一私钥指纹")
    show.add_argument("--home", type=Path, required=True)
    check = sub.add_parser("preflight", help="只读检查严格验收与当前源码，不读取私钥或密码")
    check.add_argument("--source", type=Path, required=True)
    check.add_argument("--report-dir", type=Path, required=True)
    create = sub.add_parser("build", help="构建并签名，不执行上传或公网发布")
    for name in ("source", "output", "home"):
        create.add_argument("--" + name, type=Path, required=True)
    create.add_argument("--report-dir", type=Path, required=True,
                        help="同一份源码通过 packaging/verify.py --strict 后的验收目录")
    create.add_argument("--fingerprint", required=True)
    create.add_argument("--version", required=True)
    create.add_argument("--sequence", type=int, required=True)
    create.add_argument("--rollout-percent", type=int, default=10)
    create.add_argument("--channel", choices=("stable", "candidate"), default="stable")
    create.add_argument("--lifetime-days", type=int, default=14)
    inspect = sub.add_parser("verify", help="按独立取得的指纹验证离线三文件，不执行包中代码")
    for name in ("manifest", "signature", "archive", "public-key"):
        inspect.add_argument("--" + name, type=Path, required=True)
    inspect.add_argument("--fingerprint", required=True)
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    os.umask(0o077)
    try:
        if args.command == "init-key":
            result = init_key(args.home, args.identity, _passphrase())
        elif args.command == "fingerprint":
            result = {"fingerprint": fingerprint(_external_home(args.home))}
        elif args.command == "preflight":
            result = preflight(args.source, args.report_dir)
        elif args.command == "verify":
            result = verify(args.manifest, args.signature, args.archive, args.public_key, args.fingerprint.upper())
        else:
            result = build(args.source, args.output, args.home, args.fingerprint, version=args.version,
                sequence=args.sequence, rollout_percent=args.rollout_percent, channel=args.channel,
                lifetime_days=args.lifetime_days, report_dir=args.report_dir, passphrase_provider=_passphrase)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except PublisherGateError as error:
        print(str(error), file=sys.stderr)
        return 1
    except (Exception, KeyboardInterrupt):
        print("发布操作未完成，请核对参数、独立私钥目录、指纹与隐藏输入的密码。未显示原始错误或凭证。", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

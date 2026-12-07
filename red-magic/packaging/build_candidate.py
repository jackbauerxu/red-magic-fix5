#!/usr/bin/env python3
"""Build an unsigned review candidate only from strictly verified source bytes.

The local verification report is an acceptance record, not a signature or a
trust root. This command never signs, publishes, or uploads a release.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]


def _module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "packaging" / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


verification = _module("cgk_candidate_verification", "verify.py")
builder = _module("cgk_candidate_builder", "build_oneclick.py")
signing_validation = _module("cgk_candidate_signing_validation", "validate_release.py")


class CandidateError(Exception):
    pass


def _write(filename, data):
    filename.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def _destination(source, output):
    output = Path(os.path.abspath(output))
    if output.is_relative_to(source):
        raise CandidateError("候选包必须输出到源码目录之外。")
    for component in [*reversed(output.parents), output]:
        if component.is_symlink():
            raise CandidateError("输出路径不能经过符号链接。")
    if output.exists():
        raise CandidateError("输出目录已存在，请选择新的候选目录；原文件未覆盖。")
    if not output.parent.is_dir():
        raise CandidateError("候选包的父目录不存在。")
    return output


def _zip(source, output):
    with zipfile.ZipFile(output, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for relative in builder.source_files(source):
            info = zipfile.ZipInfo(builder.ARCHIVE_ROOT + "/" + relative.as_posix(), (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (0o100755 if relative.suffix in {".sh", ".command"} else 0o100644) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, builder.read_source(source, relative), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    output.chmod(0o600)


def _compare(staged, run_file, zip_file):
    expected = {builder.ARCHIVE_ROOT + "/" + relative.as_posix(): builder.read_source(staged, relative)
                for relative in builder.source_files(staged)}
    content = run_file.read_bytes()
    if content != builder.launcher(builder.make_payload(staged)[0]):
        raise CandidateError("安装包重建结果不一致。")
    payload = content.split(b"\n__CGK_PAYLOAD__\n", 1)[1]
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
        members = [member for member in archive.getmembers() if not member.isdir()]
        if len(members) != len(expected) or {member.name for member in members} != set(expected):
            raise CandidateError("安装包成员与已验收源码不一致。")
        for member in members:
            if not member.isfile():
                raise CandidateError("安装包出现非普通源码文件。")
            with archive.extractfile(member) as stream:
                if stream.read() != expected[member.name]:
                    raise CandidateError("安装包源码校验未通过。")
    with zipfile.ZipFile(zip_file) as archive:
        if archive.testzip() is not None or len(archive.namelist()) != len(expected) or set(archive.namelist()) != set(expected):
            raise CandidateError("ZIP 内容校验未通过。")
        for name, data in expected.items():
            if archive.read(name) != data:
                raise CandidateError("ZIP 与单文件安装包不一致。")
    return len(expected)


def build(source, report_dir, output):
    source = Path(source).resolve(strict=True)
    report = verification.read_verified_report(Path(report_dir))
    verification.assert_source_unchanged(source, report["source"])
    output = _destination(source, output)
    version = signing_validation._version(source)
    if version != builder.VERSION:
        raise CandidateError("构建程序版本与已验收源码版本不一致。")

    with tempfile.TemporaryDirectory(prefix=".cgk-candidate-", dir=output.parent) as directory:
        temporary = Path(directory)
        temporary.chmod(0o700)
        staged = temporary / "source"
        staged.mkdir(mode=0o700)
        for row in report["source"]["files"]:
            relative = Path(row["path"])
            data = builder.read_source(source, relative)
            if len(data) != row["size"] or hashlib.sha256(data).hexdigest() != row["sha256"]:
                raise CandidateError("源码在复制期间发生变化，请重新验收。")
            _write(staged / relative, data)
        verification.assert_source_unchanged(staged, report["source"])
        inventory = "".join(row["sha256"] + "  " + row["path"] + "\n" for row in report["source"]["files"])
        _write(staged / "SHA256SUMS", inventory.encode("utf-8"))
        bundle = temporary / "candidate"
        bundle.mkdir(mode=0o700)
        run_file = bundle / "Red-Magic-Setup.run"
        zip_file = bundle / "Red-Magic.zip"
        run_result = builder.build(staged, run_file)
        _zip(staged, zip_file)
        files = _compare(staged, run_file, zip_file)
        verification.assert_source_unchanged(source, report["source"])
        # Only the structured, non-secret report is included. Test logs, browser
        # traces, and the ephemeral signing home never enter this bundle.
        _write(bundle / "verification-report.json", (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode())
        result = {"status": "built", "kind": "unsigned-review-candidate", "version": version,
                  "source_digest": report["source"]["digest"], "source_files": files,
                  "strict_verification_passed": True, "signed": False, "published_online": False,
                  "zip_and_run_contents_equal": True, "run_reproducible": True,
                  "installer_sha256": run_result["sha256"]}
        _write(bundle / "candidate.json", (json.dumps(result, ensure_ascii=False, indent=2) + "\n").encode())
        checksums = "".join(hashlib.sha256(file.read_bytes()).hexdigest() + "  " + file.name + "\n"
                            for file in sorted(bundle.iterdir()))
        _write(bundle / "SHA256SUMS", checksums.encode())
        # Reserve the output name without replacing even an empty existing
        # directory. A workflow only uploads it after this command succeeds.
        output.mkdir(mode=0o700)
        try:
            for file in sorted(bundle.iterdir()):
                os.link(file, output / file.name)
            parent_fd = os.open(output, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(parent_fd)
            finally:
                os.close(parent_fd)
        except BaseException:
            shutil.rmtree(output)
            raise
    return {**result, "output": str(output)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT)
    parser.add_argument("--report-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    previous = os.umask(0o077)
    try:
        result = build(args.source, args.report_dir, args.output)
    except (CandidateError, verification.VerificationError, OSError, ValueError, builder.BuildError, signing_validation.ValidationError) as error:
        message = str(error) if isinstance(error, CandidateError) else "严格验收记录、源码或输出条件不满足；没有生成合格候选包。"
        print(json.dumps({"status": "failed", "message": message}, ensure_ascii=False))
        return 1
    finally:
        os.umask(previous)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

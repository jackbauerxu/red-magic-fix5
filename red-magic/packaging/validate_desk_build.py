#!/usr/bin/env python3
"""Build the pinned, adapted Desk source in a new isolated development tree.

This records an actual npm ci / TypeScript / Vite build. It never prepares a
customer instance, reads provider credentials, starts a service, or calls a
model. The receipt describes this build only; it is not release acceptance.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import sys

SOURCE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE))

import gateway as core
from integrations import cc_desk
from provisioning.common import SetupError, path, private_dir, write_json, write_private

FORMAT = "red-magic-pinned-desk-build-v1"
INPUTS = (
    "integrations/cc_desk.py",
    "integrations/cc_desk/source.json",
    "integrations/cc_desk/red_magic_audit.mjs",
    "integrations/cc_desk/red_magic_transcript.mjs",
    "integrations/cc_desk/red_magic_attachment.mjs",
    "integrations/cc_desk/red_magic_connection.mjs",
    "packaging/validate_desk_build.py",
)


class DeskBuildError(SetupError):
    pass


def input_identity():
    """Bind the exact adapter and coordinator, not an earlier release report."""
    return {name: hashlib.sha256((SOURCE / name).read_bytes()).hexdigest() for name in INPUTS}


def validate(*, output, source_archive=None, node="node", npm="npm"):
    output = path(output)
    source_root = path(SOURCE)
    if output == source_root or output.is_relative_to(source_root) or source_root.is_relative_to(output):
        raise DeskBuildError("构建输出必须是源码之外的新目录，且不能包含源码。")
    # Do not overwrite, reuse, or 'repair' a previous build's evidence.
    if output.exists():
        raise DeskBuildError("构建输出目录已存在，请选择新目录以保留原有证据。")
    output = private_dir(output)
    expected = input_identity()
    record = {
        "schema": 1, "kind": FORMAT, "version": core.VERSION, "status": "running",
        "started_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "source_commit": cc_desk.COMMIT, "adapter_inputs": expected,
        "archive_verified": False, "adapter_applied": False,
        "npm_ci_executed": False, "typescript_executed": False, "vite_executed": False,
        "build_verified_this_release": False, "inputs_unchanged": False,
        "package_lifecycle_scripts_executed": False,
        "customer_instance_prepared": False, "provider_credentials_read": False,
        "model_called": False, "service_started": False,
        "electron_binary_built": False, "production_signed": False,
        "receipt_is_signed": False,
    }
    write_json(output / "result.json", record)
    try:
        raw = cc_desk._archive(source_archive)
        record["upstream_archive_sha256"] = hashlib.sha256(raw).hexdigest()
        record["archive_verified"] = True
        write_private(output / "upstream.tar.gz", raw)
        source = private_dir(output / "source")
        cc_desk._extract(raw, source)
        expected_lock = cc_desk.METADATA["source_hashes"]["package-lock.json"]
        record["package_lock_sha256"] = hashlib.sha256((source / "package-lock.json").read_bytes()).hexdigest()
        if record["package_lock_sha256"] != expected_lock:
            raise DeskBuildError("固定依赖清单不匹配，未开始安装。")
        hashes = cc_desk.patch_source(source)
        record["adapter_applied"] = True
        record["adapted_source_files"] = len(hashes)
        write_json(output / "result.json", record)
        runtime_home = private_dir(output / "home")
        record["node_version"] = cc_desk._build_source(source, runtime_home, node=node, npm=npm)
        # _build_source returns only after all three real commands and output
        # checks succeed. A partial failure never sets any success flags.
        record.update(npm_ci_executed=True, typescript_executed=True, vite_executed=True)
        built = cc_desk._built_source_hashes(source, hashes)
        if input_identity() != expected:
            raise DeskBuildError("构建期间适配源码发生变化，请从当前版本重新执行构建。")
        record["inputs_unchanged"] = True
        record["source_and_web_hashes"] = built
        record["web_files"] = [
            {"path": name.removeprefix("apps/server/web/"), "sha256": digest,
             "bytes": (source / name).stat().st_size}
            for name, digest in sorted(built.items()) if name.startswith("apps/server/web/")
        ]
        record["build_verified_this_release"] = True
        record["status"] = "passed"
        record["message"] = "当前固定源码已实际完成依赖安装、类型检查与网页构建；未启动客户服务或调用模型。"
    except (Exception, KeyboardInterrupt) as error:
        record["status"] = "failed"
        record["build_verified_this_release"] = False
        record["reason"] = "fixed_source_build_not_completed"
        record["message"] = str(error) if isinstance(error, SetupError) else "固定源码构建未完成；保留当前目录用于排查，不能作为通过证据。"
    record["finished_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
    write_json(output / "result.json", record)
    return record


def parser():
    p = argparse.ArgumentParser(description="实际验证固定 Desk 源码的 npm、TypeScript 与 Vite；不启动客户实例")
    p.add_argument("--output", required=True, type=Path, help="源码之外的新私有构建目录")
    p.add_argument("--source-archive", type=Path, help="可选的固定源码归档；始终核对内置 SHA256")
    p.add_argument("--node", default="node", help="Node.js 24 可执行文件")
    p.add_argument("--npm", default="npm", help="与所选 Node.js 配套的 npm")
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    previous = os.umask(0o077)
    try:
        try:
            record = validate(output=args.output, source_archive=args.source_archive, node=args.node, npm=args.npm)
        except (Exception, KeyboardInterrupt):
            record = {"schema": 1, "kind": FORMAT, "status": "failed",
                      "build_verified_this_release": False,
                      "message": "无法安全创建新构建目录；请选用源码之外尚不存在的目录。"}
        print(json.dumps({k: v for k, v in record.items() if k not in {"source_and_web_hashes", "web_files"}},
                         ensure_ascii=False, indent=2))
        return 0 if record["status"] == "passed" else 1
    finally:
        os.umask(previous)


if __name__ == "__main__":
    raise SystemExit(main())

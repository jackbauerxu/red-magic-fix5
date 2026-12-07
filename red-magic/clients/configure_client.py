#!/usr/bin/env python3
"""安全配置 Claude Code 的个人 Magpie 网关；仅使用 Python 3 标准库。

密钥仅从隐藏输入或文件读取。此程序修改用户指定的 settings.json，
不修改终端环境、项目设置或组织受管设置，也不会替用户登录 Claude。
"""

from __future__ import annotations

import argparse
import base64
import copy
import datetime as dt
import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import warnings as warning_control


BACKUP_FORMAT = "claude-gateway-client-backup-v1"
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MANAGED_ENV = ("ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_MODEL")
CONFLICT_ENV = (
    "ANTHROPIC_API_KEY",
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
    "CLAUDE_CODE_USE_FOUNDRY",
    "ANTHROPIC_BEDROCK_BASE_URL",
    "ANTHROPIC_VERTEX_BASE_URL",
    "ANTHROPIC_FOUNDRY_BASE_URL",
)


class ClientError(Exception):
    """可安全显示给用户的错误；不包含密钥或远端响应正文。"""


def local_path(value: str | Path) -> Path:
    return Path(os.path.abspath(os.path.expanduser(str(value))))


def _is_link(info: os.stat_result) -> bool:
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & reparse
    )


def check_path(path: Path, *, file_required: bool = False) -> None:
    """拒绝路径中的符号链接、Windows 重解析点和非普通目标文件。"""
    for item in reversed((path, *path.parents)):
        try:
            info = item.lstat()
        except FileNotFoundError:
            if file_required and item == path:
                raise ClientError("指定文件不存在。") from None
            continue
        except OSError:
            raise ClientError("无法检查文件路径或权限。") from None
        if _is_link(info):
            raise ClientError("拒绝通过符号链接或 Windows 重解析点读写配置。")
        if item != path and not stat.S_ISDIR(info.st_mode):
            raise ClientError("配置路径的父级不是目录。")
        if item == path and not stat.S_ISREG(info.st_mode):
            raise ClientError("目标必须是普通文件。")


def read_bytes(path: Path, *, required: bool = True, limit: int = MAX_FILE_BYTES) -> bytes | None:
    check_path(path, file_required=required)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        if not required:
            return None
        raise ClientError("指定文件不存在。") from None
    except OSError:
        raise ClientError("文件无法读取，请检查权限。") from None
    try:
        with os.fdopen(fd, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise ClientError("只允许读取普通文件。")
            data = handle.read(limit + 1)
    except OSError:
        raise ClientError("读取文件失败。") from None
    if len(data) > limit:
        raise ClientError("文件超过允许大小，已停止操作。")
    return data


def digest(data: bytes | None) -> str | None:
    return hashlib.sha256(data).hexdigest() if data is not None else None


def _sync_directory(directory: Path) -> None:
    if os.name != "posix":
        return
    try:
        fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass  # Some network filesystems do not support directory fsync.


def atomic_write(path: Path, data: bytes, *, expected_sha256: str | None) -> None:
    check_path(path)
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError:
        raise ClientError("无法创建配置目录。") from None
    check_path(path)
    if os.name == "posix" and path.parent.stat().st_mode & 0o022:
        raise ClientError("配置目录允许其他用户写入；请先收紧目录写权限。")
    temporary: str | None = None
    try:
        fd, temporary = tempfile.mkstemp(prefix=".gateway-tmp-", dir=path.parent)
        with os.fdopen(fd, "wb") as handle:
            if hasattr(os, "fchmod"):
                os.fchmod(handle.fileno(), 0o600)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if digest(read_bytes(path, required=False)) != expected_sha256:
            raise ClientError("配置在操作期间发生变化，已停止覆盖；请重试。")
        check_path(path)
        os.replace(temporary, path)
        temporary = None
        if os.name == "posix":
            os.chmod(path, 0o600)
        _sync_directory(path.parent)
    except ClientError:
        raise
    except OSError:
        raise ClientError("写入配置失败，原配置未被有意删除。") from None
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass


def decode_object(raw: bytes, label: str) -> dict:
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def reject_constant(_value):
        raise ValueError("non-finite JSON number")

    try:
        value = json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_constant)
    except (ValueError, UnicodeError, RecursionError):
        raise ClientError(f"{label}不是有效 JSON，已拒绝覆盖。") from None
    if not isinstance(value, dict):
        raise ClientError(f"{label}的顶层必须是 JSON 对象，已拒绝覆盖。")
    return value


def normalize_url(value: str) -> str:
    if not value or any(ord(char) <= 32 or ord(char) == 127 for char in value):
        raise ClientError("网关 URL 为空或包含空白、控制字符。")
    try:
        parts = urllib.parse.urlsplit(value)
        host = parts.hostname
        port = parts.port
    except ValueError:
        raise ClientError("网关 URL 或端口格式无效。") from None
    if parts.scheme not in ("https", "http") or not host:
        raise ClientError("请提供完整的 https:// 网关根地址。")
    if parts.username is not None or parts.password is not None:
        raise ClientError("网关 URL 不允许包含用户名或密码。")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ClientError("请使用网关根地址，不要附加 /v1、路径、查询参数或片段。")
    try:
        address = ipaddress.ip_address(host)
        loopback = address.is_loopback
        normal_host = f"[{address}]" if address.version == 6 else str(address)
    except ValueError:
        try:
            normal_host = host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise ClientError("网关主机名无效。") from None
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", normal_host):
            raise ClientError("网关主机名无效。")
        loopback = normal_host == "localhost"
    if parts.scheme == "http" and not loopback:
        raise ClientError("公网网关必须使用 HTTPS；HTTP 仅允许本机回环地址或 SSH 隧道。")
    if port is not None and not 1 <= port <= 65535:
        raise ClientError("端口必须位于 1–65535。")
    authority = normal_host + (f":{port}" if port is not None else "")
    return f"{parts.scheme}://{authority}"


def validate_key(key: str) -> str:
    if not key or len(key) > 8192 or any(ord(c) <= 32 or ord(c) == 127 for c in key):
        raise ClientError("网关密钥为空、过长或包含空白/控制字符。")
    try:
        key.encode("ascii")
    except UnicodeError:
        raise ClientError("网关密钥必须是 ASCII 字符。") from None
    return key


def load_key(path: str | None) -> str:
    if path:
        raw = read_bytes(local_path(path), limit=8192)
        try:
            # A text file may end in exactly one conventional line terminator.
            key = raw.decode("ascii")  # type: ignore[union-attr]
        except UnicodeError:
            raise ClientError("密钥文件必须是 ASCII 文本。") from None
        if key.endswith("\r\n"):
            key = key[:-2]
        elif key.endswith("\n"):
            key = key[:-1]
    else:
        if not sys.stdin.isatty():
            raise ClientError("未连接交互终端；请使用 --key-file，程序不会退回到明文输入。")
        try:
            with warning_control.catch_warnings():
                warning_control.simplefilter("error", getpass.GetPassWarning)
                key = getpass.getpass("请输入该设备的 Magpie 网关密钥（输入不显示）：")
        except (EOFError, KeyboardInterrupt):
            raise ClientError("未读取到密钥；也可以使用 --key-file。") from None
        except getpass.GetPassWarning:
            raise ClientError("终端无法隐藏输入；请改用 --key-file。") from None
    return validate_key(key)


def validate_model(value: str) -> str:
    if not value or len(value) > 300 or any(ord(c) <= 32 or ord(c) == 127 for c in value):
        raise ClientError("模型 ID 不能为空或包含空白/控制字符；请使用 probe 返回的完整 ID。")
    return value


def json_bytes(value: dict) -> bytes:
    return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def backup_name(settings: Path, suffix: str = "gateway-backup") -> Path:
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return settings.with_name(f"{settings.name}.{suffix}-{stamp}-{secrets.token_hex(4)}.json")


def apply_settings(settings: Path, url: str, model: str, key: str) -> tuple[Path, list[str], list[str]]:
    settings = local_path(settings)
    url, model, key = normalize_url(url), validate_model(model), validate_key(key)
    original = read_bytes(settings, required=False)
    document = decode_object(original, "现有配置") if original is not None else {}
    existing_env = document.get("env", {})
    if not isinstance(existing_env, dict):
        raise ClientError("现有配置中的 env 必须是 JSON 对象，已拒绝覆盖。")
    updated = copy.deepcopy(document)
    env = copy.deepcopy(existing_env)
    removed = [name for name in CONFLICT_ENV if name in env]
    for name in CONFLICT_ENV:
        env.pop(name, None)
    desired = dict(zip(MANAGED_ENV, (url, key, model)))
    env.update(desired)
    updated["env"] = env
    applied = json_bytes(updated)
    backup = backup_name(settings)
    envelope = {
        "backup_format": BACKUP_FORMAT,
        "created_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "settings_path": str(settings),
        "original_exists": original is not None,
        "original_data_b64": base64.b64encode(original or b"").decode("ascii"),
        "applied_sha256": digest(applied),
    }
    atomic_write(backup, json_bytes(envelope), expected_sha256=None)
    atomic_write(settings, applied, expected_sha256=digest(original))
    warnings = []
    for name in (*CONFLICT_ENV, *MANAGED_ENV):
        actual = os.environ.get(name)
        if actual and (name not in desired or actual != desired[name]):
            warnings.append(name)
    if "apiKeyHelper" in updated:
        warnings.append("settings.json:apiKeyHelper")
    return backup, removed, warnings


def restore_settings(settings: Path, backup: Path, *, replace: bool = False) -> Path | None:
    settings, backup = local_path(settings), local_path(backup)
    if settings == backup:
        raise ClientError("备份与目标配置不能是同一文件。")
    envelope = decode_object(read_bytes(backup), "备份")  # type: ignore[arg-type]
    if envelope.get("backup_format") != BACKUP_FORMAT:
        raise ClientError("备份格式不属于本程序；请使用 apply 输出的备份文件。")
    if not isinstance(envelope.get("settings_path"), str):
        raise ClientError("备份缺少目标路径。")
    if local_path(envelope["settings_path"]) != settings and not replace:
        raise ClientError("备份属于另一配置路径；确认目标后使用 --replace。")
    if type(envelope.get("original_exists")) is not bool:
        raise ClientError("备份中的 original_exists 无效。")
    if not re.fullmatch(r"[0-9a-f]{64}", str(envelope.get("applied_sha256", ""))):
        raise ClientError("备份中的应用后校验值无效。")
    try:
        original = base64.b64decode(envelope["original_data_b64"], validate=True)
    except (KeyError, ValueError, TypeError):
        raise ClientError("备份中的原始配置数据无效。") from None
    if envelope["original_exists"]:
        decode_object(original, "备份中的原始配置")
    elif original:
        raise ClientError("备份中的原始文件状态不一致。")
    current = read_bytes(settings, required=False)
    if digest(current) != envelope["applied_sha256"] and not replace:
        raise ClientError("配置在 apply 之后已变化；未执行恢复。确认覆盖后使用 --replace。")
    recovery = None
    if current is not None:
        recovery = backup_name(settings, "before-restore")
        atomic_write(recovery, current, expected_sha256=None)
    if envelope["original_exists"]:
        atomic_write(settings, original, expected_sha256=digest(current))
    elif current is not None:
        check_path(settings, file_required=True)
        if digest(read_bytes(settings)) != digest(current):
            raise ClientError("恢复期间配置又发生变化，已停止删除。")
        try:
            settings.unlink()
            _sync_directory(settings.parent)
        except OSError:
            raise ClientError("无法移除本程序新建的配置文件。") from None
    return recovery


class NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        fp.close()
        raise ClientError("网关返回了重定向，已停止，以免密钥被发送到其他地址。")


def probe_models(url: str, key: str, *, timeout: float = 30) -> list[str]:
    url, key = normalize_url(url), validate_key(key)
    request = urllib.request.Request(
        url + "/v1/models",
        headers={"Authorization": f"Bearer {key}", "Accept": "application/json"},
        method="GET",
    )
    opener = urllib.request.build_opener(NoRedirects())
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as error:
        code = error.code
        error.close()
        if code in (401, 403):
            raise ClientError(f"网关拒绝认证（HTTP {code}）；请检查设备密钥和访问策略。") from None
        raise ClientError(f"网关返回 HTTP {code}；为保护密钥，不显示远端错误正文。") from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise ClientError("无法连接网关；请检查域名、证书、隧道和网络。") from None
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ClientError("网关响应过大，已停止读取。")
    document = decode_object(raw, "网关响应")
    data = document.get("data")
    if not isinstance(data, list):
        raise ClientError("模型列表格式无效：需要包含 data 数组的 JSON 对象。")
    models = []
    for item in data:
        if isinstance(item, dict) and isinstance(item.get("id"), str):
            value = item["id"]
            if value and len(value) <= 300:
                models.append(value.replace(key, "[已隐藏密钥]"))
    return list(dict.fromkeys(models))


def print_warnings(warnings: list[str]) -> None:
    shell_names = [name for name in warnings if ":" not in name]
    if shell_names:
        print("注意：当前终端仍有可能冲突的环境变量（仅显示名称）：", file=sys.stderr)
        for name in shell_names:
            print(f"  {name}", file=sys.stderr)
        print("Bash/Zsh：unset " + " ".join(shell_names), file=sys.stderr)
        print("PowerShell：" + "; ".join(f"Remove-Item Env:{name} -ErrorAction SilentlyContinue" for name in shell_names), file=sys.stderr)
    if "settings.json:apiKeyHelper" in warnings:
        print("注意：现有 apiKeyHelper 已保留，请确认它不会改变认证路径。", file=sys.stderr)
    print("项目设置、组织受管设置及新终端里的环境变量可能影响最终配置；请在 Red Magic 开发会话中用 /status 检查。", file=sys.stderr)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description="Red Magic 本机接入配置：合并网关连接、检查模型授权及恢复原配置。",
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = result.add_subparsers(dest="command", required=True)
    apply = sub.add_parser("apply", help="合并网关配置并备份现有配置")
    apply.add_argument("--url", required=True, help="HTTPS 网关根地址；不要加 /v1")
    apply.add_argument("--model", required=True, help="probe 返回的完整模型 ID")
    apply.add_argument("--key-file", help="网关密钥文件；省略时隐藏输入")
    apply.add_argument("--settings", default=str(Path.home() / ".claude" / "settings.json"), help="开发引擎的用户配置文件")
    probe = sub.add_parser("probe", help="认证请求 GET /v1/models，并列出可用模型 ID")
    probe.add_argument("--url", required=True, help="HTTPS 网关根地址；本机隧道允许 HTTP")
    probe.add_argument("--key-file", help="网关密钥文件；省略时隐藏输入")
    restore = sub.add_parser("restore", help="恢复 apply 生成的备份；配置冲突时停止")
    restore.add_argument("--backup", required=True, help="apply 输出的 gateway-backup 文件")
    restore.add_argument("--settings", default=str(Path.home() / ".claude" / "settings.json"), help="需要恢复的配置文件")
    restore.add_argument("--replace", action="store_true", help="明确允许覆盖 apply 之后的改动或恢复到另一目标路径")
    return result


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        if args.command == "apply":
            # Reject an invalid destination before prompting for a secret.
            settings = local_path(args.settings)
            check_path(settings)
            normalize_url(args.url)
            validate_model(args.model)
            backup, removed, warnings = apply_settings(settings, args.url, args.model, load_key(args.key_file))
            print(f"已更新：{settings}")
            print(f"恢复备份：{backup}")
            if removed:
                print("已从该配置文件移除冲突项：" + ", ".join(removed))
            print("网关密钥已写入配置，未打印到终端。关闭旧开发会话后重新启动 Red Magic。")
            if os.name == "nt":
                print("Windows：请将配置和备份保存在自己的用户目录，并检查 NTFS ACL；chmod 不能代替 ACL。")
            print_warnings(warnings)
        elif args.command == "probe":
            normalize_url(args.url)
            models = probe_models(args.url, load_key(args.key_file))
            print("模型列表（每行一个 JSON 字符串；不触发模型推理）：")
            for model in models:
                print(json.dumps(model, ensure_ascii=False))
            if not models:
                print("尚未返回模型。请先在服务器完成 provider 登录/配置，并检查该密钥的模型权限。")
        else:
            recovery = restore_settings(local_path(args.settings), local_path(args.backup), replace=args.replace)
            print("已恢复 apply 之前的配置状态。")
            if recovery:
                print(f"恢复前副本：{recovery}")
        return 0
    except ClientError as error:
        print(f"错误：{error}", file=sys.stderr)
        return 2
    except (OSError, UnicodeError, ValueError):
        print("错误：本地文件或输入处理失败；未输出可能包含密钥的底层异常。", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("操作已取消。", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())

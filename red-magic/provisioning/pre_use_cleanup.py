"""First-use cache cleanup using a pinned, unchanged claude-cleanup skill.

Only its discovery, backup and trash helpers are used. Identity rotation,
Keychain, Desktop data, timezone and context/model probes are never invoked.
The preparation applies to the old ~/.claude environment, not to Red Magic's
separate personal profile. No user data is permanently deleted.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import hashlib
import os
from pathlib import Path
import platform
import re
import secrets
import stat
import subprocess
import sys
import types

from provisioning.common import ActionRequired, InputCancelled, SetupError, json_object, read_private, write_json


UPSTREAM_COMMIT = "5a6848ffd3c2b4f6705aa18547117ed1b1bf05cb"
SCRIPT_SHA256 = "82ab27aa14c83773a1d7246667f3d2f7019a2bba8ea2d5e59c859050171ad7de"
SCRIPT = Path(__file__).resolve().parents[1] / "integrations/claude_cleanup/scripts/claude_cleanup.py"
FORMAT = "red-magic-pre-use-cleanup-v1"
STATE_RELATIVE = Path(".config/red-magic/pre-use-cleanup")
FINAL_STATES = {"completed", "not_needed", "skipped_by_user"}
STATUS_NAMES = {
    "completed": "已完成缓存和日志清理", "not_needed": "没有需要清理的旧 CLI 环境或目标",
    "skipped_by_user": "本人选择保留现状", "partial": "上次清理未完整结束",
    "not_applicable": "此项仅适用于 macOS", "audited": "只读检查完成",
    "not_recorded": "尚无清理记录", "skipped_this_time": "本次跳过清理",
}


def add_parser(sub):
    parser = sub.add_parser("cleanup", help="Red Magic 使用前清理：旧 Claude 缓存和日志，先备份再移入废纸篓")
    parser.add_argument("--action", choices=("audit", "clean", "status"), default="clean")
    parser.add_argument("--no-prompt", action="store_true", help="只检查；有待清理目标时不读取确认、不执行清理")
    parser.add_argument("--simple", action="store_true", help="显示清理结果和下一步")
    return parser


def _now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _text(value):
    value = str(value)
    if not value or any(not c.isprintable() or c in "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069" for c in value):
        raise SetupError("清理路径含有不能安全显示的字符。")
    return value


def _home():
    if not hasattr(os, "geteuid") or os.geteuid() == 0:
        raise ActionRequired("使用前清理需由本人普通用户运行，请去掉 sudo。")
    home = Path(os.path.abspath(_text(Path.home())))
    for item in (home, *home.parents):
        info = item.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise SetupError("主目录或其上级经过链接，已停止清理。")
    _owned(home.lstat(), directory=True)
    return home


def _owned(info, *, directory=False):
    if info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise SetupError("清理路径的所有者或写权限不符合要求，未接管。")
    if directory:
        if not stat.S_ISDIR(info.st_mode):
            raise SetupError("清理路径需要普通目录。")
    elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise SetupError("清理只接受普通文件，不处理设备、管道或硬链接文件。")


def _check_path(home, target, *, missing=False, final_link=False):
    """Check every existing component under HOME without following links."""
    target = Path(_text(target))
    try:
        relative = target.relative_to(home)
    except ValueError:
        raise SetupError("清理路径超出本人主目录。") from None
    if ".." in relative.parts:
        raise SetupError("清理路径不能含有上级跳转。")
    current = home
    _owned(home.lstat(), directory=True)
    for index, part in enumerate(relative.parts):
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            if missing:
                return None
            raise SetupError("清理期间路径已变化，请重新检查。") from None
        last = index == len(relative.parts) - 1
        if stat.S_ISLNK(info.st_mode):
            if last and final_link and info.st_uid == os.geteuid():
                return info
            raise SetupError("清理目标或其上级经过链接，已停止；未跟随到其他目录。")
        _owned(info, directory=stat.S_ISDIR(info.st_mode))
        if not last and not stat.S_ISDIR(info.st_mode):
            raise SetupError("清理路径上级不是普通目录。")
    return current.lstat()


def _fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _digest_file(home, item):
    before = _check_path(home, item)
    _owned(before)
    fd = os.open(item, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if _fingerprint(opened) != _fingerprint(before):
            raise SetupError("文件在校验时发生变化，已停止清理。")
        digest = hashlib.sha256()
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
        if _fingerprint(os.fstat(stream.fileno())) != _fingerprint(opened):
            raise SetupError("文件在校验时发生变化，已停止清理。")
    if _fingerprint(item.lstat()) != _fingerprint(before):
        raise SetupError("文件在校验时被替换，已停止清理。")
    return ("file", before.st_size, digest.hexdigest())


def _snapshot(home, root):
    """Compare content privately; links are copied as links, never traversed."""
    result = {}

    def visit(item, name):
        before = _check_path(home, item, final_link=True)
        if stat.S_ISLNK(before.st_mode):
            result[name] = ("link", os.readlink(item))
            return
        if stat.S_ISREG(before.st_mode):
            result[name] = _digest_file(home, item)
            return
        _owned(before, directory=True)
        result[name] = ("directory",)
        with os.scandir(item) as listing:
            entries = sorted(list(listing), key=lambda entry: entry.name)
        for entry in entries:
            _text(entry.name)
            visit(item / entry.name, name + "/" + entry.name)
        if _fingerprint(item.lstat()) != _fingerprint(before):
            raise SetupError("目录在校验时发生变化，已停止清理。")

    visit(root, "")
    return result


def _upstream():
    info = SCRIPT.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid not in {0, os.geteuid()}
            or info.st_mode & 0o022 or info.st_size > 1024 * 1024):
        raise SetupError("清理组件的文件类型或权限不正确。")
    for parent in SCRIPT.parents:
        if parent.is_symlink():
            raise SetupError("清理组件路径不能经过链接。")
    fd = os.open(SCRIPT, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    if hashlib.sha256(raw).hexdigest() != SCRIPT_SHA256:
        raise SetupError("清理组件与固定版本不一致；请重新取得完整 Red Magic 安装包。")
    module = types.ModuleType("red_magic_pinned_claude_cleanup")
    module.__file__ = str(SCRIPT)
    # Execute precisely the bytes that were checked, not a second path read.
    exec(compile(raw, str(SCRIPT), "exec"), module.__dict__)
    return module


def _process_state():
    """Checked command/argument tables; never log arguments or credentials.

    comm must be the last column: macOS executable paths can contain spaces.
    A second table identifies npm/node launchers without splitting that path.
    """
    def query(columns):
        try:
            result = subprocess.run(["/bin/ps", "-ww", "-axo", columns],
                                    capture_output=True, text=True, encoding="utf-8", errors="replace",
                                    check=False, timeout=15)
        except (OSError, subprocess.SubprocessError):
            raise ActionRequired("无法检查当前 Claude 进程，尚未清理；请稍后在普通终端重试。") from None
        if result.returncode != 0 or not result.stdout.strip():
            raise ActionRequired("系统进程检查未成功，尚未清理；请稍后重试。")
        return result.stdout

    rows = {}
    for line in query("pid=,ppid=,comm=").splitlines():
        parts = line.strip().split(maxsplit=2)
        if len(parts) != 3 or not parts[0].isdigit() or not parts[1].isdigit():
            raise ActionRequired("系统进程检查结果不完整，尚未清理。")
        pid, parent = int(parts[0]), int(parts[1])
        if pid in rows:
            raise ActionRequired("系统进程检查结果重复，尚未清理。")
        command = Path(parts[2]).name.lower()
        active = command in {"claude", "claude-code"} or "/claude.app/" in parts[2].lower()
        rows[pid] = [parent, bool(active), command]
    if os.getpid() not in rows:
        raise ActionRequired("无法确认当前进程归属，尚未清理。")
    arguments = {}
    for line in query("pid=,args=").splitlines():
        parts = line.strip().split(maxsplit=1)
        if len(parts) != 2 or not parts[0].isdigit() or int(parts[0]) in arguments:
            raise ActionRequired("系统进程参数检查不完整，尚未清理。")
        arguments[int(parts[0])] = parts[1]
    if os.getpid() not in arguments:
        raise ActionRequired("无法确认当前进程参数，尚未清理。")
    for pid, row in rows.items():
        if row[2] in {"node", "nodejs"}:
            if pid not in arguments:
                raise ActionRequired("进程列表在检查期间变化，请稍后重试。")
            row[1] = row[1] or "@anthropic-ai/claude-code" in arguments[pid] or "/claude-code/" in arguments[pid]
    ancestor, seen, under = os.getppid(), set(), False
    while ancestor > 1 and ancestor not in seen:
        seen.add(ancestor)
        if ancestor not in rows:
            raise ActionRequired("无法确认启动来源，尚未清理；请在普通终端重试。")
        parent, active, _ = rows[ancestor]
        under = under or active
        ancestor = parent
    return {"active_count": sum(active for pid, (_, active, _) in rows.items() if pid != os.getpid()),
            "under_claude": under}


def _require_idle():
    processes = _process_state()
    if processes["under_claude"]:
        raise ActionRequired("当前由 Claude Code 自身启动，只能查看清单；请在普通终端打开 Red Magic 完成清理。")
    if processes["active_count"]:
        raise ActionRequired("Claude 仍在运行。请本人正常退出 Claude Code 和 Claude Desktop 后重试；本次没有继续清理。")


def _state(home):
    state = home / STATE_RELATIVE
    _check_path(home, state, missing=True)
    return state


def _read_receipt(home):
    raw = read_private(_state(home) / "receipt.json", missing=True)
    if raw is None:
        return None
    record = json_object(raw)
    if (record.get("schema") != 1 or type(record.get("schema")) is not int
            or record.get("kind") != FORMAT or record.get("home") != str(home)
            or not isinstance(record.get("status"), str) or record["status"] not in FINAL_STATES | {"partial"}
            or not isinstance(record.get("moved"), list) or len(record["moved"]) > 10000
            or not isinstance(record.get("upstream_commit"), str)
            or not re.fullmatch(r"[0-9a-f]{40}", record["upstream_commit"])):
        raise SetupError("清理记录格式不正确，未把它当作已完成。")
    for key, prefix in (("backup", home / "ClaudeBackups"), ("trash_batch", home / ".Trash")):
        value = record.get(key)
        if value is not None:
            target = Path(_text(value))
            if target.parent != prefix or not target.name.startswith("claude-cleanup-"):
                raise SetupError("清理记录的归属路径不正确。")
    for item in record["moved"]:
        if not isinstance(item, dict) or set(item) != {"source", "destination"}:
            raise SetupError("清理记录的移动清单不正确。")
        for value in item.values():
            target = Path(_text(value))
            if not target.is_relative_to(home) or ".." in target.parts:
                raise SetupError("清理记录包含其他环境的路径。")
    for key in ("pending_source", "pending_destination"):
        value = record.get(key)
        if value is not None:
            target = Path(_text(value))
            if not target.is_relative_to(home) or ".." in target.parts:
                raise SetupError("清理记录包含其他环境的路径。")
    if record["status"] == "completed" and (record.get("backup_content_verified") is not True
            or not record.get("backup") or not record.get("trash_batch") or not record["moved"]):
        raise SetupError("清理完成记录缺少备份及移动校验，未把它当作已完成。")
    return record


def _record(home, status, reason, *, targets=(), backup=None, batch=None, moved=(), pending=None, pending_destination=None):
    return {"schema": 1, "kind": FORMAT, "home": str(home), "status": status,
            "reason": reason, "updated_at": _now(), "scope": "legacy_claude_home",
            "upstream_commit": UPSTREAM_COMMIT, "candidate_count": len(targets),
            "backup": str(backup) if backup else None, "trash_batch": str(batch) if batch else None,
            "moved": list(moved), "pending_source": str(pending) if pending else None,
            "pending_destination": str(pending_destination) if pending_destination else None,
            "inference_tested": False, "risk_operations_enabled": False}


def _save(home, record):
    state = _state(home)
    # Each receipt is retained before the current pointer changes. Backups and
    # trash batches from a previous interrupted attempt are never overwritten.
    history = state / "history"
    _check_path(home, history, missing=True)
    name = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%f") + "-" + secrets.token_hex(4) + ".json"
    write_json(history / name, record)
    write_json(state / "receipt.json", record)


@contextlib.contextmanager
def _directory_lock(home, claude):
    before = _check_path(home, claude)
    _owned(before, directory=True)
    fd = os.open(claude, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        if _fingerprint(os.fstat(fd)) != _fingerprint(before):
            raise SetupError("旧配置目录已变化，请重新检查。")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ActionRequired("另一项清理正在进行，请等待它结束。") from None
        yield
    finally:
        os.close(fd)


def _show(record):
    print("Red Magic 使用前清理：" + STATUS_NAMES[record["status"]])
    if record.get("backup"):
        print("完整备份：" + _text(record["backup"]))
    if record.get("trash_batch"):
        print("废纸篓批次：" + _text(record["trash_batch"]))
    if "moved" in record:
        print("已核实移入废纸篓：" + str(len(record["moved"])) + " 项。")
    if record.get("pending_source"):
        print("中断时待核实的目标：" + _text(record["pending_source"]))
        if record.get("pending_destination"):
            print("对应废纸篓位置：" + _text(record["pending_destination"]))


def _discover(home, upstream):
    # The unchanged helper also inventories Desktop candidates. Validate its
    # fixed traversal parents before either glob can encounter a linked path.
    paths = [home / ".claude" / name for name in upstream.CLI_CACHE]
    paths += [home / name for name in upstream.SAFE_RELATIVE]
    paths += [(home / name).parent for name in (*upstream.SAFE_GLOBS, *upstream.DESKTOP_GLOBS,
                                               *upstream.DESKTOP_RELATIVE)]
    for target in paths:
        _check_path(home, target, missing=True)
    return upstream.discover(home)


def _audit(home, upstream):
    claude = home / ".claude"
    existing = _check_path(home, claude, missing=True)
    if existing is None:
        return {"status": "not_needed", "reason": "no_legacy_cli_directory", "targets": []}
    _owned(existing, directory=True)
    _check_path(home, home / ".claude.json", missing=True)
    _check_path(home, home / "ClaudeBackups", missing=True)
    _check_path(home, home / ".Trash", missing=True)
    # Audit performs no writes and only displays explicitly allowlisted paths.
    safe, _ = _discover(home, upstream)
    for target in safe:
        _check_path(home, target)
        if target == claude or any(target == claude / name or (claude / name) in target.parents for name in upstream.PROTECTED):
            raise SetupError("候选目标与受保护内容重叠，已停止。")
    processes = _process_state()
    print("\nRed Magic 将检查旧 ~/.claude 的缓存及相关日志；个人独立配置目录不在本次范围。")
    print("发现 " + str(len(safe)) + " 项可再生缓存或日志：")
    for target in safe:
        print("  " + _text(target))
    if processes["active_count"]:
        print("检测到 Claude 正在运行；执行清理前需本人正常退出。")
    if processes["under_claude"]:
        print("当前来自 Claude Code 自身，只允许查看清单。")
    return {"status": "audited" if safe else "not_needed", "reason": "targets_found" if safe else "no_targets",
            "targets": safe, "processes": processes}


def _private_backup(home, backup):
    _check_path(home, backup)
    for directory, directories, files in os.walk(backup, followlinks=False):
        folder = Path(directory)
        _check_path(home, folder)
        folder.chmod(0o700)
        directories[:] = [name for name in directories if not (folder / name).is_symlink()]
        for name in files:
            item = folder / name
            info = _check_path(home, item, final_link=True)
            if stat.S_ISREG(info.st_mode):
                item.chmod(0o600)


def _clean(home, upstream, args, *, previous=None):
    audit = _audit(home, upstream)
    targets = audit["targets"]
    if audit["status"] == "not_needed":
        if previous and previous["status"] == "partial":
            _show(previous)
            print("上次清理未完整校验，当前没有可移动目标；请先查看备份及已移动内容。")
            if getattr(args, "no_prompt", False) or not sys.stdin.isatty() or not sys.stdout.isatty():
                raise ActionRequired("未确认上次清理异常，仍保留未完成记录；请在本人交互终端重新打开清理入口。")
            _require_idle()
            try:
                answer = input("本人查看后接受当前状态请输入 SKIP；其他输入返回并保留未完成记录：").strip()
            except (EOFError, KeyboardInterrupt):
                raise InputCancelled("已取消，仍保留上次未完成记录，没有启动后续步骤。") from None
            if answer != "SKIP":
                raise InputCancelled("仍保留上次未完成记录，没有启动后续步骤。")
            record = {**previous, "status": "skipped_by_user", "reason": "explicit_partial_review", "updated_at": _now()}
            _save(home, record)
            _show(record)
            return record
        record = _record(home, "not_needed", audit["reason"])
        _save(home, record)
        _show(record)
        return record
    if getattr(args, "no_prompt", False) or not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ActionRequired("发现旧缓存。请在本人交互终端打开清理入口，查看清单并输入 CONFIRM；自动化模式未清理。")
    _require_idle()
    claude = home / ".claude"
    with _directory_lock(home, claude):
        print("\n确认后先完整备份 ~/.claude 和现有 ~/.claude.json，再核对文件内容；链接仅按链接保留。")
        print("只将上述缓存和日志移入废纸篓；保留登录、身份、桌面数据、项目、历史、技能、配置、遥测设置和时区。")
        try:
            answer = input("输入 CONFIRM 清理并继续；输入 SKIP 保留现状并继续；其他输入返回：").strip()
        except (EOFError, KeyboardInterrupt):
            raise InputCancelled("已取消使用前清理，尚未开始备份或移动文件。") from None
        if answer == "SKIP":
            record = _record(home, "skipped_by_user", "explicit_terminal_choice", targets=targets)
            _save(home, record)
            _show(record)
            return record
        if answer != "CONFIRM":
            raise InputCancelled("已返回，尚未开始备份或移动文件。")

        _require_idle()
        current, _ = _discover(home, upstream)
        if current != targets:
            raise ActionRequired("清理清单在确认期间发生变化，请重新查看后再确认。")
        for target in targets:
            _check_path(home, target)
        _check_path(home, home / "ClaudeBackups", missing=True)
        _check_path(home, home / ".Trash", missing=True)
        before = _snapshot(home, claude)
        identity = home / ".claude.json"
        identity_before = _digest_file(home, identity) if _check_path(home, identity, missing=True) else None
        candidate_snapshots = {target: _snapshot(home, target) for target in targets}
        backup = batch = None
        moved = []
        record = _record(home, "partial", "backup_started", targets=targets)
        try:
            # The upstream full backup is the first write to user data.
            backup = Path(upstream.create_backup(home))
            if backup.parent != home / "ClaudeBackups" or not backup.name.startswith("claude-cleanup-"):
                raise SetupError("备份返回的位置不属于本次清理。")
            _check_path(home, backup.parent)
            backup.parent.chmod(0o700)
            _private_backup(home, backup)
            if _snapshot(home, backup / "dot-claude") != before or _snapshot(home, claude) != before:
                raise SetupError("备份内容或源文件发生变化，尚未移动任何目标。")
            identity_after = _digest_file(home, identity) if _check_path(home, identity, missing=True) else None
            if identity_before != identity_after:
                raise SetupError("身份文件在备份期间变化，尚未移动任何目标。")
            if identity_before is not None and _digest_file(home, backup / "claude.json") != identity_before:
                raise SetupError("身份文件备份内容不一致，尚未移动任何目标。")
            _require_idle()
            stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S-%f") + "-" + secrets.token_hex(4)
            batch = home / ".Trash" / ("claude-cleanup-" + stamp)
            _check_path(home, batch, missing=True)
            batch.mkdir(parents=True, mode=0o700)
            _check_path(home, batch.parent)
            batch.parent.chmod(0o700)
            record = _record(home, "partial", "backup_verified", targets=targets, backup=backup, batch=batch)
            _save(home, record)
            for target in targets:
                _require_idle()
                _check_path(home, target)
                _check_path(home, batch)
                if _snapshot(home, target) != candidate_snapshots[target]:
                    raise SetupError("待清理内容在备份期间发生变化，已停止后续移动。")
                expected_destination = batch / f"{len(list(batch.iterdir())):02d}-{target.name}"
                if expected_destination.exists() or expected_destination.is_symlink():
                    raise SetupError("本次废纸篓目标位置已被占用，未覆盖。")
                record = _record(home, "partial", "move_pending", targets=targets, backup=backup,
                                 batch=batch, moved=moved, pending=target, pending_destination=expected_destination)
                _save(home, record)
                destination = Path(upstream.move_to_trash(target, set(targets), claude, batch))
                if destination != expected_destination:
                    raise SetupError("移动返回的位置与本次废纸篓批次不一致。")
                moved.append({"source": str(target), "destination": str(destination)})
                record = _record(home, "partial", "move_recorded", targets=targets, backup=backup, batch=batch, moved=moved)
                _save(home, record)
                if target.exists() or target.is_symlink() or _snapshot(home, destination) != candidate_snapshots[target]:
                    raise SetupError("移入废纸篓后的内容检查未通过，已停止。")
                if destination.is_dir():
                    _private_backup(home, destination)
                else:
                    _check_path(home, destination)
                    destination.chmod(0o600)
            remaining = _snapshot(home, claude)
            excluded = ["/" + target.relative_to(claude).as_posix() for target in targets if target.is_relative_to(claude)]
            expected = {key: value for key, value in before.items()
                        if not any(key == prefix or key.startswith(prefix + "/") for prefix in excluded)}
            if remaining != expected:
                raise SetupError("受保护内容在清理期间发生变化，已停止并保留备份。")
            current_identity = _digest_file(home, identity) if _check_path(home, identity, missing=True) else None
            if current_identity != identity_before:
                raise SetupError("身份文件在清理期间变化，已停止并保留备份。")
            record = _record(home, "completed", "all_selected_targets_moved", targets=targets, backup=backup, batch=batch, moved=moved)
            record["backup_content_verified"] = True
            _save(home, record)
        except (Exception, KeyboardInterrupt) as error:
            # A move can finish before a helper raises or is interrupted. Keep
            # the exact pending pair, and count it only after verifying content.
            pending_source, pending_destination = record.get("pending_source"), record.get("pending_destination")
            if pending_source and pending_destination:
                source, destination = Path(pending_source), Path(pending_destination)
                try:
                    absent = _check_path(home, source, missing=True) is None
                    if absent and _snapshot(home, destination) == candidate_snapshots[source]:
                        moved.append({"source": str(source), "destination": str(destination)})
                        record.update(pending_source=None, pending_destination=None)
                except (OSError, SetupError):
                    pass  # Leave the pending pair visible rather than invent success.
            record.update(status="partial", reason="interrupted" if isinstance(error, KeyboardInterrupt) else "operation_stopped",
                          backup=str(backup) if backup else None, trash_batch=str(batch) if batch else None,
                          moved=list(moved), updated_at=_now())
            try:
                _save(home, record)
            except Exception:
                print("清理记录未能完整写入；请保留 ~/ClaudeBackups 和废纸篓中的本次批次，先检查再继续。", file=sys.stderr)
            _show(record)
            if isinstance(error, KeyboardInterrupt):
                raise InputCancelled("清理中断，已完成的步骤未撤销；备份和清理记录保留。") from None
            raise ActionRequired("清理未完整结束，已停止后续启动。请查看清理状态及备份，再从清理入口重新检查。") from None
        _show(record)
        return record


def _execute(args, *, action, once=False):
    if platform.system() != "Darwin":
        result = {"status": "not_applicable", "reason": "macos_only", "inference_tested": False}
        _show(result)
        return result
    home = _home()
    if once and getattr(args, "pre_use_cleanup", "auto") == "skip":
        result = {"status": "skipped_this_time", "inference_tested": False}
        _show(result)
        return result
    previous = _read_receipt(home) if action != "audit" else None
    if action == "status":
        result = previous or {"status": "not_recorded"}
        _show(result)
        return result
    if once and previous and previous["status"] in FINAL_STATES:
        return {**previous, "reused_previous_decision": True}
    if once and previous and previous["status"] == "partial":
        _show(previous)
        raise ActionRequired("上次清理未完整结束。请先打开清理菜单查看并重新检查；没有自动启动 Claude。")
    upstream = _upstream()
    if action == "audit":
        audit = _audit(home, upstream)
        result = {"status": audit["status"], "reason": audit["reason"],
                  "candidate_count": len(audit["targets"]), "inference_tested": False}
        _show(result)
        return result
    previous_umask = os.umask(0o077)
    try:
        return _clean(home, upstream, args, previous=previous)
    finally:
        os.umask(previous_umask)


def ensure_before_use(args, installer):
    """Run once before an explicit install/start; skip flags never clean."""
    return _execute(args, action="clean", once=True)


def run(args, installer):
    _execute(args, action=args.action, once=False)
    return 0

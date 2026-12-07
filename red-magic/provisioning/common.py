"""Private local state and journal helpers used by the installer."""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
from pathlib import Path
import stat
import tempfile


class SetupError(Exception):
    """Only credential-free messages should be raised as SetupError."""


class ActionRequired(SetupError):
    """A concrete unresolved prerequisite, not a completed installation."""


class InputCancelled(ActionRequired):
    """The user chose to stop; interactive retry menus must preserve that choice."""


def path(value):
    item = Path(os.path.abspath(os.path.expanduser(str(value))))
    if ".." in Path(str(value)).parts:
        raise SetupError("安装路径不能包含 ..。")
    for parent in (item, *item.parents):
        try:
            info = parent.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise SetupError("安装状态和配置路径不能经过链接。")
    return item


def private_dir(value):
    item = path(value)
    item.mkdir(parents=True, mode=0o700, exist_ok=True)
    info = item.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise SetupError("安装状态目录必须属于当前用户，且为 0700。")
    return item


def read_private(value, *, missing=False, maximum=1024 * 1024):
    item = path(value)
    try:
        before = item.lstat()
    except FileNotFoundError:
        if missing:
            return None
        raise SetupError("必需的私有文件不存在。") from None
    if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
            or before.st_mode & 0o077 or before.st_nlink != 1 or before.st_size > maximum):
        raise SetupError("需要当前用户持有的 0600 普通文件。")
    fd = os.open(item, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        after = os.fstat(handle.fileno())
        if (not stat.S_ISREG(after.st_mode) or after.st_uid != os.geteuid()
                or after.st_mode & 0o077 or after.st_nlink != 1
                or (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino)):
            raise SetupError("私有文件在读取期间改变。")
        raw = handle.read(maximum + 1)
    if len(raw) > maximum:
        raise SetupError("安装输入文件超过大小限制。")
    return raw


def json_object(raw):
    def unique(pairs):
        result = {}
        for name, value in pairs:
            if name in result:
                raise ValueError()
            result[name] = value
        return result
    try:
        value = json.loads(raw, object_pairs_hook=unique,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        if not isinstance(value, dict):
            raise ValueError()
        return value
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise SetupError("安装状态不是受支持的 JSON 对象。") from None


def write_private(value, content):
    item = path(value)
    private_dir(item.parent)
    if item.exists():
        read_private(item, maximum=8 * 1024 * 1024)
    raw = content.encode("utf-8") if isinstance(content, str) else content
    fd, temporary = tempfile.mkstemp(prefix=".setup-", dir=item.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, item)
        dfd = os.open(item.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def write_json(value, document):
    write_private(value, json.dumps(document, ensure_ascii=False, indent=2,
                                    sort_keys=True, allow_nan=False) + "\n")


@contextlib.contextmanager
def lock(directory):
    directory = private_dir(directory)
    target = path(directory / ".installer.lock")
    if target.exists():
        read_private(target)
    fd = os.open(target, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise SetupError("安装锁文件权限不正确。")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SetupError("同一个安装任务正在运行，请等待该任务结束。") from None
        yield
    finally:
        os.close(fd)


class Journal:
    def __init__(self, directory, role, identity, plan=None):
        self.directory = private_dir(directory)
        self.file = self.directory / "installer.json"
        raw = read_private(self.file, missing=True)
        if raw is None:
            if plan is None:
                raise SetupError("尚无可继续的安装记录。")
            self.data = {"schema": 1, "role": role, "identity": identity,
                         "plan": plan, "status": "planned", "stages": {}}
            self.save()
        else:
            self.data = json_object(raw)
            if (type(self.data.get("schema")) is not int or self.data["schema"] != 1
                    or self.data.get("role") != role or self.data.get("identity") != identity
                    or not isinstance(self.data.get("plan"), dict)
                    or not isinstance(self.data.get("stages"), dict)):
                raise SetupError("安装记录不属于此目标，或格式已损坏。")
            if plan is not None and self.data["plan"] != plan:
                raise SetupError("已有安装计划与新输入不同；不会自动改绑或重置用户。")

    @property
    def plan(self):
        return self.data["plan"]

    def save(self):
        write_json(self.file, self.data)

    def stage(self, name, operation):
        # A completed entry is never accepted as proof of current remote state.
        # Every caller must verify its actual resources on every invocation.
        self.data["status"] = "running"
        self.data["current_stage"] = name
        self.data["stages"][name] = "running"
        self.save()
        from provisioning.easy_state import stage_label
        print(f"\n正在执行：{stage_label(name)}", flush=True)
        try:
            result = operation()
        except BaseException as error:
            self.data["status"] = "action_required" if isinstance(error, ActionRequired) else "failed"
            self.data["stages"][name] = self.data["status"]
            self.data["error_type"] = type(error).__name__
            self.save()
            raise
        self.data["stages"][name] = "verified"
        self.data.pop("error_type", None)
        self.save()
        return result

    def complete(self, summary):
        self.data["status"] = "complete"
        self.data["summary"] = summary
        self.data.pop("current_stage", None)
        self.data.pop("error_type", None)
        self.save()

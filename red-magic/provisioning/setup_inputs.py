"""Beginner-friendly, private setup input. No YAML parsing or network access.

Files explicitly selected by the user may have ordinary desktop permissions.
They are copied, never chmodded in place. The persisted copy is private and
the official Cage importer remains responsible for interpreting the YAML.
"""
from __future__ import annotations

import copy
import os
from pathlib import Path
import re
import shlex
import signal
import stat
import sys
import termios

from provisioning.common import (ActionRequired, InputCancelled, SetupError, path,
                                 private_dir, read_private, write_private)


MAX_PROXY_BYTES = 2 * 1024 * 1024
MAX_SECRET_BYTES = 16 * 1024
_ABSOLUTE_MAXIMUM = 16 * 1024 * 1024
_QUIT = {"0", "q", "quit", "exit", "退出", "取消"}
_URI = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")


def _limit(maximum):
    if type(maximum) is not int or not 0 < maximum <= _ABSOLUTE_MAXIMUM:
        raise SetupError("输入大小限制无效。")
    return maximum


def normalize_dropped_path(text) -> Path:
    """Accept one quoted, shell-escaped or literal dragged filename; no shell."""
    if not isinstance(text, str) or not text.strip() or len(text) > 8192:
        raise SetupError("请拖入一个配置文件，或粘贴该文件的完整路径。")
    value = text.strip()
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise SetupError("文件路径包含不支持的字符，请重新选择文件。")
    if _URI.match(value):
        raise SetupError("这里需要本地文件，请先从现有代理客户端导出配置文件。")
    # A drag-and-drop field is not a command prompt. Deliberately reject shell
    # operators even in unusually named files, rather than guessing intent.
    if any(char in value for char in ";|&<>`") or "$" in value:
        raise SetupError("这里只接受一个文件路径，不接受命令或变量。")
    try:
        # Finder's Copy as Path can produce an unquoted path containing spaces.
        # Prefer that exact file only when it really exists. This never expands
        # a glob or treats a collection of filenames as several inputs.
        literal = Path(os.path.expanduser(value))
        if not value.startswith(("'", '"')):
            try:
                literal.lstat()
            except (OSError, ValueError):
                pass
            else:
                return path(literal)
        pieces = shlex.split(value, posix=True)
        if len(pieces) != 1 or not pieces[0]:
            raise SetupError("请一次只拖入一个文件；含空格的路径可加引号。")
        if _URI.match(pieces[0]):
            raise SetupError("这里需要本地文件，请先导出配置文件。")
        return path(pieces[0])
    except (ValueError, OSError):
        raise SetupError("文件路径无效，请重新拖入一个文件。") from None


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_mode,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _selected_info(info, maximum):
    if not stat.S_ISREG(info.st_mode):
        raise SetupError("请选择普通文件，不能使用目录、设备或管道。")
    if info.st_uid != os.geteuid():
        raise SetupError("请选择当前登录用户拥有的文件。")
    if info.st_nlink != 1:
        raise SetupError("请选择独立的原始文件，不能使用硬链接。")
    if info.st_size > maximum:
        raise SetupError("所选文件过大，请导出较小的配置文件后重试。")


def _read_selected(source, maximum):
    """Anchor every directory with O_NOFOLLOW, then verify before/after read."""
    item = path(source)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    directory_fd = None
    file_fd = None
    try:
        before = item.lstat()
        _selected_info(before, maximum)
        directory_fd = os.open(item.anchor, flags | os.O_DIRECTORY)
        for component in item.parts[1:-1]:
            next_fd = os.open(component, flags | os.O_DIRECTORY, dir_fd=directory_fd)
            os.close(directory_fd)
            directory_fd = next_fd
        file_fd = os.open(item.name, flags, dir_fd=directory_fd)
        opened = os.fstat(file_fd)
        _selected_info(opened, maximum)
        if _identity(before) != _identity(opened):
            raise SetupError("文件在读取期间发生变化，请重新选择。")
        chunks = []
        remaining = maximum + 1
        while remaining:
            chunk = os.read(file_fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        if len(raw) > maximum:
            raise SetupError("所选文件过大，请导出较小的配置文件后重试。")
        after = os.fstat(file_fd)
        named = path(item).lstat()
        _selected_info(after, maximum)
        _selected_info(named, maximum)
        if _identity(opened) != _identity(after) or _identity(after) != _identity(named):
            raise SetupError("文件在读取期间发生变化，请重新选择。")
        return raw
    except (OSError, ValueError):
        raise SetupError("无法安全读取所选文件，请确认文件存在且可以读取。") from None
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if directory_fd is not None:
            os.close(directory_fd)


def _normalize_text(raw, *, maximum, kind):
    _limit(maximum)
    if kind not in ("proxy", "secret"):
        raise SetupError("不支持的私有输入类型。")
    if isinstance(raw, str):
        try:
            raw = raw.encode("utf-8")
        except UnicodeError:
            raise SetupError("内容不是有效的 UTF-8 文本，请重新导出。") from None
    if not isinstance(raw, bytes) or len(raw) > maximum:
        raise SetupError("输入内容超过大小限制，请改用较小的配置文件。")
    try:
        text = raw.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
    except UnicodeError:
        raise SetupError("内容不是有效的 UTF-8 文本，请重新导出。") from None
    if not text.strip():
        raise SetupError("文件或粘贴内容为空，请重新选择。")
    if any((ord(char) < 32 and char not in "\t\n") or ord(char) == 127 for char in text):
        raise SetupError("内容含有不支持的控制字符，请重新导出文本文件。")
    if kind == "secret":
        text = text.strip()
        if any(char.isspace() for char in text):
            raise SetupError("凭据文件应只包含一行密钥，不能包含说明文字或多项内容。")
    else:
        meaningful = [line.strip() for line in text.splitlines()
                      if line.strip() and not line.lstrip().startswith("#")]
        if len(meaningful) == 1 and _URI.match(meaningful[0]):
            raise SetupError("这是订阅地址，请在现有代理客户端中导出 Clash / Mihomo 配置文件。")
        if text.lstrip().lower().startswith(("<!doctype html", "<html")):
            raise SetupError("这是网页内容，请从现有代理客户端导出配置文件。")
    return text


def _private_parent(destination):
    target = path(destination)
    missing = []
    parent = target.parent
    while not parent.exists():
        missing.append(parent)
        parent = parent.parent
    for folder in reversed(missing):
        private_dir(folder)
    private_dir(target.parent)
    return target


def import_selected_file(source, destination, maximum=MAX_PROXY_BYTES, kind="proxy") -> str:
    """Copy an explicitly selected file to private storage; return safe text.

    ``kind='secret'`` accepts a single token; provider-specific validation is
    intentionally left to the calling wizard. The original is never modified.
    """
    maximum = _limit(maximum)
    source = path(source) if isinstance(source, Path) else normalize_dropped_path(source)
    destination = path(destination)
    if source == destination:
        raise SetupError("请选择原始文件；不能把文件导入到它自身。")
    text = _normalize_text(_read_selected(source, maximum), maximum=maximum, kind=kind)
    target = _private_parent(destination)
    try:
        write_private(target, text)
    except OSError:
        raise SetupError("无法保存私有配置副本，请检查安装目录权限和剩余空间。") from None
    return text


def _restore_terminal(fd, saved):
    # Block a second Ctrl+C just long enough to restore the terminal. A pending
    # signal is delivered when the original mask is restored below.
    previous_mask = None
    if hasattr(signal, "pthread_sigmask"):
        previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
    try:
        try:
            termios.tcsetattr(fd, termios.TCSAFLUSH, saved)
        except (OSError, termios.error):
            try:
                termios.tcflush(fd, termios.TCIFLUSH)
                termios.tcsetattr(fd, termios.TCSANOW, saved)
            except (OSError, termios.error):
                raise SetupError("终端状态未能恢复，请关闭当前终端窗口后重试。") from None
    finally:
        if previous_mask is not None:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)


def read_hidden_multiline(prompt="粘贴配置内容", maximum=MAX_PROXY_BYTES) -> str:
    """Read one hidden paste from a real TTY, ending with a standalone END.

    Echo stays disabled for the entire operation, including oversize draining.
    Noncanonical mode avoids silently truncating long YAML lines. Any unread
    tail is flushed before echo is restored, including on Ctrl+C or exceptions.
    """
    maximum = _limit(maximum)
    try:
        fd = sys.stdin.fileno()
        if not os.isatty(fd):
            raise ValueError()
        saved = termios.tcgetattr(fd)
    except (AttributeError, ValueError, OSError, termios.error):
        raise ActionRequired("粘贴配置需要交互终端；也可以选择从本地文件导入。") from None

    hidden = copy.deepcopy(saved)
    hidden[0] &= ~(termios.ICRNL | termios.INLCR | termios.IGNCR)
    hidden[3] &= ~(termios.ECHO | termios.ECHONL | termios.ICANON)
    hidden[3] |= termios.ISIG
    hidden[6][termios.VMIN] = 1
    hidden[6][termios.VTIME] = 0
    body = bytearray()
    line = bytearray()
    probe = bytearray()
    oversize = False
    previous_cr = False
    escape = bytearray()
    paste_markers = (b"\x1b[200~", b"\x1b[201~")

    def decoded(chunk):
        # Some terminals wrap a paste. Strip only those two fixed markers;
        # other escape sequences remain text and fail normal input validation.
        nonlocal escape
        for byte in chunk:
            if escape or byte == 27:
                escape.append(byte)
                candidate = bytes(escape)
                if candidate in paste_markers:
                    escape.clear()
                    continue
                if any(marker.startswith(candidate) for marker in paste_markers):
                    continue
                pending = bytes(escape)
                escape.clear()
                yield from pending
            else:
                yield byte

    def too_large():
        nonlocal oversize
        if not oversize:
            oversize = True
            body.clear()
            line.clear()
            print("\n内容过大。请仍输入单独一行 END，随后改为选择配置文件。",
                  file=sys.stderr, flush=True)

    try:
        # Discard input typed before the hidden prompt. Ready is printed only
        # after echo is disabled, so the user can safely paste on seeing it.
        termios.tcsetattr(fd, termios.TCSAFLUSH, hidden)
        print(f"{prompt}（输入期间不显示内容；完成后另起一行输入 END；Ctrl+C 取消）：",
              file=sys.stderr, flush=True)
        while True:
            chunk = os.read(fd, 4096)
            if not chunk:
                raise InputCancelled("已取消配置输入。")
            for byte in decoded(chunk):
                if byte == 3:  # Also support terminals whose signal mode differs.
                    raise KeyboardInterrupt()
                if byte == 4:
                    raise InputCancelled("已取消配置输入。")
                if byte == 10 and previous_cr:
                    previous_cr = False
                    continue
                previous_cr = byte == 13
                if byte in (10, 13):
                    if probe == b"END":
                        if oversize:
                            raise SetupError("输入内容超过大小限制，请选择配置文件重新导入。")
                        try:
                            return body.decode("utf-8-sig")
                        except UnicodeError:
                            raise SetupError("粘贴内容不是有效的 UTF-8 文本，请重新导出文件。") from None
                    if not oversize:
                        if len(body) + len(line) + 1 > maximum:
                            too_large()
                        else:
                            body.extend(line)
                            body.append(10)
                    line.clear()
                    probe.clear()
                    continue
                if byte in (8, 127) and not oversize:
                    # Erase one UTF-8 character, without echoing it.
                    if line:
                        while len(line) > 1 and line[-1] & 0xC0 == 0x80:
                            line.pop()
                        line.pop()
                    probe[:] = line[:4]
                    continue
                if byte == 21 and not oversize:  # Ctrl+U: erase this line.
                    line.clear()
                    probe.clear()
                    continue
                if len(probe) < 4:
                    probe.append(byte)
                if not oversize:
                    line.append(byte)
                    # The terminator is not part of the content allowance.
                    # Keep at most three extra bytes while it may still be END.
                    if len(body) + len(line) > maximum and not b"END".startswith(line):
                        too_large()
    except (OSError, termios.error):
        raise SetupError("终端输入中断，请重新选择配置文件或重新粘贴。") from None
    finally:
        _restore_terminal(fd, saved)
        print(file=sys.stderr, flush=True)


def collect_proxy(destination, *, ask, no_prompt=False, supplied_path=None) -> Path:
    """Collect a private proxy configuration without interpreting its YAML."""
    target = path(destination)
    if supplied_path is not None:
        import_selected_file(supplied_path, target)
        return target
    if target.exists():
        _normalize_text(read_private(target, maximum=MAX_PROXY_BYTES),
                        maximum=MAX_PROXY_BYTES, kind="proxy")
        return target
    if no_prompt:
        raise ActionRequired("还需要代理配置文件；请在交互向导中导入，或指定本地配置文件。")
    while True:
        print("\n网络配置\n  1. 拖入节点配置文件（推荐）\n  2. 粘贴配置内容\n"
              "  3. 还没有配置文件\n  0. 保存并退出，稍后继续", flush=True)
        try:
            choice = ask("请选择", "1", no_prompt=False).strip()
            if choice.lower() in _QUIT:
                raise InputCancelled("已取消网络配置，稍后可继续安装。")
            if choice in ("", "1"):
                selected = ask("拖入一个 .yaml / .yml 配置文件后按回车（0 保存并退出）",
                               no_prompt=False).strip()
                if selected.lower() in _QUIT:
                    raise InputCancelled("已取消网络配置，稍后可继续安装。")
                import_selected_file(selected, target)
            elif choice == "2":
                text = _normalize_text(read_hidden_multiline(), maximum=MAX_PROXY_BYTES, kind="proxy")
                write_private(_private_parent(target), text)
            elif choice == "3":
                print("打开你已经在使用的代理客户端，找到“配置 / Profiles”，选择当前可用配置，"
                      "使用“导出配置 / 打开配置文件”。保存为 Clash / Mihomo 的 .yaml 或 .yml 文件，"
                      "然后回到这里选择 1。需要完整配置正文；订阅链接本身不能作为文件导入。"
                      "若客户端只支持导出订阅链接，请先在该客户端生成本地配置。", flush=True)
                continue
            else:
                print("请输入 1、2 或 3；保存并退出请输入 0。", flush=True)
                continue
            print("已保存私有配置副本；可用节点将在运行环境中检查。", flush=True)
            return target
        except ActionRequired:
            raise
        except EOFError:
            raise InputCancelled("输入已结束，稍后可继续安装。") from None
        except SetupError as error:
            print(str(error), flush=True)
        except OSError:
            print("无法保存配置文件，请检查安装目录权限和剩余空间后重试。", flush=True)

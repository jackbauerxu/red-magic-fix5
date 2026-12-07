"""Foreground, loopback-only browser management inside an owned Cage guest.

No host/guest port-forwarding rules are installed. A random read-only proof
distinguishes an existing Cage loopback forward from an unrelated host service.
The guest UI has a stdin heartbeat lease and closes when its owner disconnects.
"""
from __future__ import annotations

import hmac
import json
import queue
import re
import secrets
import subprocess
import threading
import time
import urllib.error
import urllib.request
import webbrowser

from integrations import cage
from provisioning import cage_gateway
from provisioning.common import ActionRequired, SetupError


ORIGIN = "http://127.0.0.1:17644"
PROBE_PATH = "/__red_magic_gateway_probe"
MARKER = "RED_MAGIC_GATEWAY_WEB_V1 "
MAX_LINE = 8192
LEASE_SECONDS = 12
MESSAGES = {
    "invalid_request": "本地管理启动参数无效。",
    "root_required": "客机没有可用的非交互管理员权限，管理界面未启动。",
    "unsafe_state": "客机安装记录或程序路径的权限不符合要求，管理界面未启动。",
    "identity_mismatch": "客机安装身份与当前本地任务不一致，管理界面未启动。",
    "not_ready": "客机网关安装尚未完成，请先继续原安装。",
    "invalid_source": "客机持久程序校验失败，管理界面未启动。",
    "port_unavailable": "客机本地 17644 端口不可用；请先关闭原管理会话，不会改用公网监听。",
    "guest_runtime_failed": "客机管理界面未能正常运行，原始日志未显示。",
}


class CageGatewayWebError(SetupError):
    pass


# Executed through ``cage run sudo -n python3 -I -c``. Do not interpolate any
# identity, credential, private path, or browser URL into this program's argv.
GUEST_SOURCE = r'''
import contextlib, hashlib, hmac, json, os, pathlib, re, signal, stat, sys, threading, time
BASE = pathlib.Path("/opt/red-magic-local")
GATEWAY = pathlib.Path("/opt/red-magic-gateway")
JOURNAL = pathlib.Path("/opt/red-magic-gateway.installer/installer.json")
RELEASES = pathlib.Path("/opt/claude-gateway-kit/releases")
MARKER = "RED_MAGIC_GATEWAY_WEB_V1 "
PROBE_PATH = "/__red_magic_gateway_probe"
LEASE_SECONDS = 12
MAX_LINE = 8192
class Failure(Exception): pass
def require(value, reason):
    if not value: raise Failure(reason)
def parse(raw):
    def unique(items):
        result = {}
        for key, value in items:
            require(key not in result, "invalid_request")
            result[key] = value
        return result
    value = json.loads(raw, object_pairs_hook=unique,
        parse_constant=lambda _: (_ for _ in ()).throw(Failure("invalid_request")))
    require(isinstance(value, dict), "invalid_request")
    return value
def chain(target):
    require(target.is_absolute() and ".." not in target.parts, "unsafe_state")
    for item in (target, *target.parents):
        info = item.lstat()
        require(not stat.S_ISLNK(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022, "unsafe_state")
        require(stat.S_ISDIR(info.st_mode) if item != target else True, "unsafe_state")
def read(target, *, private=True, limit=1024*1024):
    chain(target)
    with os.fdopen(os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
            and not info.st_mode & (0o077 if private else 0o022), "unsafe_state")
        data = stream.read(limit + 1)
    require(len(data) <= limit, "unsafe_state")
    return data
def selected(values, flag):
    require(isinstance(values, list) and len(values) <= 60 and values.count(flag) == 1, "identity_mismatch")
    index = values.index(flag)
    require(index + 1 < len(values) and isinstance(values[index + 1], str), "identity_mismatch")
    return values[index + 1]
def verified_installation(identity):
    require(type(identity) is str and re.fullmatch(r"[a-f0-9]{32}", identity), "invalid_request")
    plan = parse(read(BASE / "installation.json"))
    require(type(plan.get("schema")) is int and plan["schema"] == 1
        and plan.get("installation_id") == identity, "identity_mismatch")
    job = parse(read(BASE / "job.json"))
    require(job.get("installation_id") == identity, "identity_mismatch")
    require(job.get("status") == "complete" and type(job.get("exit_code")) is int
        and job["exit_code"] == 0, "not_ready")
    journal = parse(read(JOURNAL))
    require(journal.get("role") == "server" and journal.get("identity") == str(GATEWAY)
        and journal.get("status") == "complete", "not_ready")
    target = journal.get("plan")
    require(isinstance(target, dict) and target.get("root") == str(GATEWAY)
        and target.get("mode") == "tunnel"
        and target.get("user") == selected(plan.get("server_args"), "--user")
        and target.get("domain") == selected(plan.get("server_args"), "--domain"), "identity_mismatch")
    location = journal.get("toolkit_directory")
    require(isinstance(location, str), "invalid_source")
    toolkit = pathlib.Path(location)
    require(toolkit.parent == RELEASES and re.fullmatch(r"[A-Za-z0-9._-]+", toolkit.name), "invalid_source")
    chain(toolkit)
    require(toolkit.is_dir(), "invalid_source")
    manifest = read(toolkit / "SHA256SUMS", private=False, limit=256*1024)
    seen = set()
    for line in manifest.decode("utf-8").splitlines():
        digest, separator, name = line.partition("  ")
        require(separator and re.fullmatch(r"[a-f0-9]{64}", digest)
            and re.fullmatch(r"[A-Za-z0-9._/-]+", name) and name not in seen
            and not any(part in {"", ".", ".."} for part in name.split("/"))
            and not pathlib.Path(name).is_absolute(), "invalid_source")
        seen.add(name)
        require(len(seen) <= 2000 and name != "SHA256SUMS", "invalid_source")
        content = read(toolkit / name, private=False, limit=8*1024*1024)
        require(hashlib.sha256(content).hexdigest() == digest, "invalid_source")
    require({"oneclick.py", "gateway.py", "provisioning/easy_state.py",
        "provisioning/web_admin.py", "provisioning/web_extensions.py"} <= seen, "invalid_source")
    return toolkit
def create_ui(identity, nonce):
    toolkit = verified_installation(identity)
    sys.path.insert(0, str(toolkit))
    import oneclick
    oneclick.source_manifest(toolkit)
    from provisioning import easy_state, web_admin, web_extensions
    record = easy_state.read_installation(JOURNAL.parent)
    require(record.get("role") == "server" and record.get("status") == "complete"
        and record.get("runtime_prepared") is True, "not_ready")
    try:
        server = web_admin.create_server(record, port=17644, extensions=web_extensions.extensions(record))
    except OSError:
        raise Failure("port_unavailable") from None
    class ProbeHandler(web_admin._Handler):
        def do_GET(self):
            if self.path != PROBE_PATH:
                return super().do_GET()
            try:
                self._headers_valid()
                self._send(200, json.dumps({"nonce": nonce}).encode("utf-8"))
            except Exception as error:
                self._failure(error)
    server.RequestHandlerClass = ProbeHandler
    return server
def serve(server, incoming, stopped, *, clock=time.monotonic):
    last = [clock()]
    def controls():
        try:
            while not stopped.is_set():
                line = incoming.readline(MAX_LINE + 1)
                if not line or len(line) > MAX_LINE:
                    break
                request = parse(line)
                if request == {"action": "heartbeat"}:
                    last[0] = clock()
                else:
                    break
        except Exception:
            pass
        stopped.set()
    def lease():
        while not stopped.wait(0.25):
            if clock() - last[0] > LEASE_SECONDS:
                stopped.set()
        server.shutdown()
    threading.Thread(target=controls, name="red-magic-web-control", daemon=True).start()
    threading.Thread(target=lease, name="red-magic-web-lease", daemon=True).start()
    try:
        server.serve_forever(poll_interval=0.25)
    finally:
        stopped.set()
        # Stop accepting connections before waiting for already-started work.
        server.socket.close()
        server.server_close()
def main():
    os.umask(0o077)
    control_out = sys.stdout
    nonce = None
    server = None
    stopped = threading.Event()
    def emit(value):
        control_out.write(MARKER + json.dumps(value, sort_keys=True) + "\n")
        control_out.flush()
    try:
        require(os.geteuid() == 0, "root_required")
        line = sys.stdin.buffer.readline(MAX_LINE + 1)
        require(line and len(line) <= MAX_LINE, "invalid_request")
        request = parse(line)
        require(set(request) == {"installation_id", "nonce"}, "invalid_request")
        nonce = request["nonce"]
        require(isinstance(nonce, str) and re.fullmatch(r"[a-f0-9]{64}", nonce), "invalid_request")
        signal.signal(signal.SIGTERM, lambda *_: stopped.set())
        signal.signal(signal.SIGINT, lambda *_: stopped.set())
        # Library progress and third-party errors are never protocol output.
        with open(os.devnull, "w") as quiet, contextlib.redirect_stdout(quiet), contextlib.redirect_stderr(quiet):
            server = create_ui(request["installation_id"], nonce)
            emit({"status": "ready", "origin": server.origin, "code": server.bootstrap_code, "nonce": nonce})
            serve(server, sys.stdin.buffer, stopped)
            server = None
        emit({"status": "stopped", "nonce": nonce})
        return 0
    except BaseException as error:
        if server is not None:
            try:
                server.socket.close()
                server.server_close()
            except BaseException:
                pass
        reason = str(error) if isinstance(error, Failure) else "guest_runtime_failed"
        emit({"status": "error", "reason": reason, "nonce": nonce})
        return 1
if __name__ == "__main__":
    raise SystemExit(main())
'''


def _event(line, nonce):
    if not isinstance(line, bytes) or len(line) > MAX_LINE:
        raise CageGatewayWebError("客机管理响应超过允许大小。")
    prefix = MARKER.encode()
    if not line.startswith(prefix):
        return None
    try:
        value = cage._json(line[len(prefix):])
    except cage.CageError:
        raise CageGatewayWebError("客机管理响应格式无效。") from None
    if value.get("nonce") != nonce:
        raise CageGatewayWebError("客机管理响应不属于此次会话。")
    if value.get("status") == "ready":
        if (set(value) != {"status", "origin", "code", "nonce"} or value["origin"] != ORIGIN
                or not isinstance(value["code"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{20,100}", value["code"])):
            raise CageGatewayWebError("客机管理地址或登录码格式无效。")
    elif value.get("status") == "stopped":
        if set(value) != {"status", "nonce"}:
            raise CageGatewayWebError("客机管理结束响应格式无效。")
    elif value.get("status") == "error":
        reason = value.get("reason")
        raise CageGatewayWebError(MESSAGES.get(reason, MESSAGES["guest_runtime_failed"]))
    else:
        raise CageGatewayWebError("客机管理响应状态无效。")
    return value


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)


def host_forward_verified(nonce):
    """A GET never consumes login credentials; no proxy or redirect is allowed."""
    if not isinstance(nonce, str) or not re.fullmatch(r"[a-f0-9]{64}", nonce):
        return False
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(ORIGIN + PROBE_PATH, timeout=2) as response:
            if response.status != 200 or response.geturl() != ORIGIN + PROBE_PATH:
                return False
            value = cage._json(response.read(513))
            return (set(value) == {"nonce"} and isinstance(value["nonce"], str)
                    and hmac.compare_digest(value["nonce"], nonce))
    except (OSError, ValueError, cage.CageError):
        return False


def _reader(stream, output):
    total = 0
    try:
        while True:
            line = stream.readline(MAX_LINE + 1)
            if not line:
                break
            total += len(line)
            if len(line) > MAX_LINE or total > 256 * 1024:
                output.put(("error", None), timeout=1)
                return
            if line.startswith(MARKER.encode()):
                output.put(("line", line), timeout=1)
    except (OSError, ValueError, queue.Full):
        try:
            output.put_nowait(("error", None))
        except queue.Full:
            pass
    finally:
        try:
            output.put(("eof", None), timeout=1)
        except queue.Full:
            pass


def _heartbeat(stream, finished):
    try:
        while not finished.wait(2):
            stream.write(b'{"action":"heartbeat"}\n')
            stream.flush()
    except (OSError, ValueError):
        finished.set()


def _stop(process, finished):
    """Close the lease first, then reap only this invocation's local process."""
    finished.set()
    try:
        process.stdin.close()
    except (OSError, ValueError):
        pass
    try:
        process.wait(timeout=LEASE_SECONDS + 4)
    except subprocess.TimeoutExpired:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)


def run(binding, installation_id, *, open_browser=False):
    identity = cage_gateway._identity(installation_id)
    if type(open_browser) is not bool:
        raise CageGatewayWebError("打开浏览器选项无效。")
    cage.probe(binding, ready=True)
    if cage_gateway.status(binding, identity).get("status") != "complete":
        raise ActionRequired("本机虚拟机网关尚未完成安装，请先继续原安装。")
    nonce = secrets.token_hex(32)
    try:
        process = subprocess.Popen(
            [binding["cage_bin"], "run", "sudo", "-n", "python3", "-I", "-c", GUEST_SOURCE],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env=cage._env(binding), bufsize=0, start_new_session=True)
    except OSError:
        raise CageGatewayWebError("无法启动本机虚拟机管理通道。") from None
    finished = threading.Event()
    messages = queue.Queue(maxsize=16)
    ready = False
    stopped = False
    interrupted = False
    reader_thread = None
    heartbeat_thread = None
    try:
        process.stdin.write(json.dumps({"installation_id": identity, "nonce": nonce}).encode() + b"\n")
        process.stdin.flush()
        reader_thread = threading.Thread(target=_reader, args=(process.stdout, messages), daemon=True)
        heartbeat_thread = threading.Thread(target=_heartbeat, args=(process.stdin, finished), daemon=True)
        reader_thread.start()
        heartbeat_thread.start()
        deadline = time.monotonic() + 60
        while True:
            try:
                kind, line = messages.get(timeout=0.25)
            except queue.Empty:
                if not ready and time.monotonic() > deadline:
                    raise CageGatewayWebError("客机管理界面启动超时；本次前台通道将关闭。")
                continue
            if kind == "error":
                raise CageGatewayWebError("客机管理通道响应无效；未显示原始输出。")
            if kind == "eof":
                break
            event = _event(line, nonce)
            if event is None:
                continue
            if event["status"] == "stopped":
                stopped = True
                break
            if ready:
                raise CageGatewayWebError("客机重复报告管理启动结果，已停止本次通道。")
            ready = True
            forwarded = host_forward_verified(nonce)
            print("\nRed Magic 浏览器管理界面已在虚拟机内启动。")
            print("管理地址：" + ORIGIN + "/")
            print("一次性登录码（10 分钟内使用）：" + event["code"])
            if forwarded:
                print("已核验这台电脑的本机端口连接到本次管理会话，可以在本机浏览器打开。")
                if open_browser:
                    try:
                        if not webbrowser.open(ORIGIN + "/"):
                            print("浏览器未自动打开，请手动打开上面的本机地址。")
                    except Exception:
                        print("浏览器未自动打开，请手动打开上面的本机地址。")
            else:
                print("尚未确认主机端口映射。请在 Red Magic 工作台内的浏览器打开该地址，或使用原有私有转发。")
                print("没有修改网卡或端口转发规则，也没有把管理页面暴露到公网。")
            print("保持这个终端运行；按 Ctrl+C 关闭管理界面。", flush=True)
    except KeyboardInterrupt:
        interrupted = True
        print("\n正在关闭本次管理会话；已开始的管理操作可能需要完成。", flush=True)
    except (OSError, ValueError):
        raise CageGatewayWebError("本地管理通道已断开；没有显示原始错误或凭据。") from None
    finally:
        _stop(process, finished)
        if reader_thread is not None:
            reader_thread.join(timeout=2)
        if heartbeat_thread is not None:
            heartbeat_thread.join(timeout=2)
        try:
            process.stdout.close()
        except (OSError, ValueError):
            pass
        # Consume any shutdown acknowledgement that arrived during cleanup.
        while True:
            try:
                kind, line = messages.get_nowait()
            except queue.Empty:
                break
            if kind == "line":
                try:
                    event = _event(line, nonce)
                    stopped = stopped or bool(event and event["status"] == "stopped")
                except CageGatewayWebError:
                    pass
    if not stopped or process.returncode != 0:
        raise CageGatewayWebError("管理通道已经结束，但未收到完整关闭确认；请在工作台核验原会话和已开始的任务。")
    if not ready:
        raise CageGatewayWebError("客机未报告管理界面就绪。")
    print("Red Magic 本次浏览器管理会话已关闭。")
    return 130 if interrupted else 0

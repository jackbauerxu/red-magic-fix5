"""One tenant's bounded Anthropic API egress; no general HTTP/CONNECT proxy.

Provider credentials live only in this host-side object. Untrusted execution
receives a Unix socket that accepts a tiny fixed HTTP surface. DNS is public-only
and pinned, TLS verifies the fixed host, and environment proxies are ignored.
"""
from __future__ import annotations

from collections import deque
from contextlib import contextmanager
import http.client
import ipaddress
import json
import os
from pathlib import Path
import queue
import re
import socket
import socketserver
import ssl
import threading
import time

HOST = "api.anthropic.com"
MAX_REQUEST = 8 * 1024 * 1024
MAX_RESPONSE = 32 * 1024 * 1024
REQUEST_SECONDS = 15
RESPONSE_SECONDS = 300
ROUTES = {("POST", "/v1/messages"), ("POST", "/v1/messages?beta=true"),
          ("POST", "/v1/messages/count_tokens"), ("POST", "/v1/messages/count_tokens?beta=true"),
          ("GET", "/v1/models")}
_resolver_slot = threading.BoundedSemaphore(1)


class BrokerError(Exception):
    pass


def _remaining(deadline, stopped):
    remaining = deadline - time.monotonic()
    if stopped.is_set() or remaining <= 0:
        raise BrokerError()
    return remaining


def _resolve(deadline, stopped):
    if not _resolver_slot.acquire(blocking=False):
        raise BrokerError()
    result = queue.Queue(maxsize=1)
    def lookup():
        try:
            result.put(socket.getaddrinfo(HOST, 443, type=socket.SOCK_STREAM))
        except OSError:
            result.put(None)
        finally:
            _resolver_slot.release()
    threading.Thread(target=lookup, daemon=True).start()
    try:
        rows = result.get(timeout=min(10, _remaining(deadline, stopped)))
    except queue.Empty:
        raise BrokerError() from None
    if not rows:
        raise BrokerError()
    for family, kind, protocol, _, address in rows:
        if family not in {socket.AF_INET, socket.AF_INET6} or not ipaddress.ip_address(address[0]).is_global:
            raise BrokerError()
    family, kind, protocol, _, address = rows[0]
    return family, kind, protocol, address


def _request(connection, stopped):
    deadline, data = time.monotonic() + REQUEST_SECONDS, bytearray()
    while b"\r\n\r\n" not in data:
        connection.settimeout(_remaining(deadline, stopped))
        chunk = connection.recv(4096)
        if not chunk:
            raise BrokerError()
        data.extend(chunk)
        if len(data) > 16384 + MAX_REQUEST:
            raise BrokerError()
        if b"\r\n\r\n" not in data and len(data) > 16384:
            raise BrokerError()
    raw_headers, body = bytes(data).split(b"\r\n\r\n", 1)
    if len(raw_headers) > 16384:
        raise BrokerError()
    try:
        lines = raw_headers.decode("ascii").split("\r\n")
        method, target, version = lines[0].split(" ")
        if (method, target) not in ROUTES or version != "HTTP/1.1" or len(lines) > 33:
            raise ValueError()
        headers = {}
        for line in lines[1:]:
            name, value = line.split(":", 1)
            name, value = name.lower(), value.strip()
            if (not re.fullmatch(r"[a-z0-9-]{1,64}", name) or name in headers
                    or len(value) > 4096 or any(ord(c) < 32 or ord(c) > 126 for c in value)):
                raise ValueError()
            headers[name] = value
        if not re.fullmatch(r"127\.0\.0\.1:[0-9]{1,5}", headers.get("host", "")):
            raise ValueError()
        if ("transfer-encoding" in headers or "expect" in headers or "upgrade" in headers
                or headers.get("content-encoding", "identity") != "identity"):
            raise ValueError()
        length = headers.get("content-length", "0")
        if not re.fullmatch(r"0|[1-9][0-9]{0,8}", length) or int(length) > MAX_REQUEST:
            raise ValueError()
        length = int(length)
        if method == "POST" and (length == 0 or headers.get("content-type", "").split(";", 1)[0].lower() != "application/json"):
            raise ValueError()
        if method == "GET" and length:
            raise ValueError()
        if len(body) > length:
            raise ValueError()
        body = bytearray(body)
        while len(body) < length:
            connection.settimeout(_remaining(deadline, stopped))
            chunk = connection.recv(min(65536, length - len(body)))
            if not chunk:
                raise ValueError()
            body.extend(chunk)
        if method == "POST":
            def unique(pairs):
                result = {}
                for name, value in pairs:
                    if name in result:
                        raise ValueError()
                    result[name] = value
                return result
            decoded = json.loads(body, object_pairs_hook=unique,
                                 parse_constant=lambda value: (_ for _ in ()).throw(ValueError()))
            if not isinstance(decoded, dict):
                raise ValueError()
        # These are the only caller-controlled headers forwarded to the provider.
        forward = {key: headers[key] for key in ("anthropic-version", "anthropic-beta") if key in headers}
        return {"method": method, "target": target, "headers": forward, "body": bytes(body)}
    except (UnicodeError, ValueError, TypeError, RecursionError):
        raise BrokerError() from None


@contextmanager
def _upstream(request, key, stopped):
    raw = connection = response = None
    deadline = time.monotonic() + RESPONSE_SECONDS
    try:
        family, kind, protocol, address = _resolve(deadline, stopped)
        raw = socket.socket(family, kind, protocol)
        raw.settimeout(min(10, _remaining(deadline, stopped)))
        raw.connect(address)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_default_certs(ssl.Purpose.SERVER_AUTH)
        context.check_hostname, context.verify_mode = True, ssl.CERT_REQUIRED
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.set_alpn_protocols(["http/1.1"])
        connection = context.wrap_socket(raw, server_hostname=HOST)
        raw = None
        headers = {"Host": HOST, "x-api-key": key.decode("ascii"), "anthropic-version": "2023-06-01",
                   "Content-Type": "application/json", "Content-Length": str(len(request["body"])),
                   "Accept": "application/json, text/event-stream", "Accept-Encoding": "identity",
                   "Connection": "close", "User-Agent": "Red-Magic-Isolated-Executor/1", **request["headers"]}
        wire = (request["method"] + " " + request["target"] + " HTTP/1.1\r\n" +
                "".join(k + ": " + v + "\r\n" for k, v in headers.items()) + "\r\n").encode("ascii")
        connection.settimeout(min(30, _remaining(deadline, stopped)))
        connection.sendall(wire + request["body"])
        response = http.client.HTTPResponse(connection, method=request["method"])
        response.begin()
        content_type = response.getheader("Content-Type", "").split(";", 1)[0].lower().strip()
        lengths = response.headers.get_all("Content-Length", [])
        transfer = response.getheader("Transfer-Encoding")
        if (not 200 <= response.status < 300 and not 400 <= response.status < 600
                or content_type not in {"application/json", "text/event-stream"}
                or response.getheader("Content-Encoding", "identity") != "identity"
                or len(lengths) > 1 or lengths and (not lengths[0].isdigit() or int(lengths[0]) > MAX_RESPONSE)
                or transfer not in (None, "chunked") or transfer is not None and lengths):
            raise BrokerError()
        def chunks():
            total = 0
            while True:
                connection.settimeout(min(30, _remaining(deadline, stopped)))
                chunk = response.read1(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_RESPONSE:
                    raise BrokerError()
                yield chunk
        yield response.status, content_type, chunks()
    finally:
        if response is not None:
            response.close()
        if connection is not None:
            connection.close()
        if raw is not None:
            raw.close()


class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    block_on_close = False
    request_queue_size = 8

    def process_request(self, request, client_address):
        if not self.owner.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        with self.owner.guard:
            self.owner.connections.add(request)
        try:
            super().process_request(request, client_address)
        except Exception:
            self.owner.slots.release()
            with self.owner.guard:
                self.owner.connections.discard(request)
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self.owner.guard:
                self.owner.connections.discard(request)
            self.owner.slots.release()

    def handle_error(self, request, client_address):
        pass


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        owner, started = self.server.owner, False
        try:
            if not owner.accept_request():
                self.request.sendall(b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            request = _request(self.request, owner.stopped)
            with owner.transport(request, owner.key, owner.stopped) as (status, content_type, chunks):
                if (type(status) is not int or not 200 <= status < 600 or 300 <= status < 400
                        or content_type not in {"application/json", "text/event-stream"}):
                    raise BrokerError()
                self.request.settimeout(10)
                self.request.sendall(("HTTP/1.1 " + str(status) + " Response\r\nContent-Type: " + content_type +
                    "\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n").encode("ascii"))
                started, total, pending = True, 0, b""
                for chunk in chunks:
                    if not isinstance(chunk, bytes):
                        raise BrokerError()
                    total += len(chunk)
                    if total > MAX_RESPONSE or owner.stopped.is_set():
                        raise BrokerError()
                    pending += chunk
                    # Hold a key-length suffix so a reflected key split over chunks
                    # cannot be copied back to the untrusted execution namespace.
                    if owner.key in pending:
                        raise BrokerError()
                    emit = max(0, len(pending) - len(owner.key) + 1)
                    if emit:
                        self.request.sendall(pending[:emit]); pending = pending[emit:]
                if pending:
                    self.request.sendall(pending)
        except (BrokerError, OSError, ValueError, UnicodeError, http.client.HTTPException):
            if not started:
                try:
                    self.request.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                except OSError:
                    pass


class ModelBroker:
    def __init__(self, socket_path, key, *, transport=None):
        if (not isinstance(key, bytes) or not key.startswith(b"sk-ant-") or not 24 <= len(key) <= 1024
                or any(value < 33 or value > 126 for value in key)):
            raise BrokerError()
        self.socket_path = Path(socket_path)
        if self.socket_path.exists() or self.socket_path.is_symlink() or len(os.fsencode(self.socket_path)) > 100:
            raise BrokerError()
        self.key, self.transport = key, transport or _upstream
        self.stopped = threading.Event()
        self.guard, self.slots = threading.Lock(), threading.BoundedSemaphore(4)
        self.connections, self.times = set(), deque()
        self.server = self.thread = None

    def accept_request(self):
        with self.guard:
            now = time.monotonic()
            while self.times and self.times[0] < now - 60:
                self.times.popleft()
            if len(self.times) >= 60 or self.stopped.is_set():
                return False
            self.times.append(now)
            return True

    def __enter__(self):
        try:
            self.server = _Server(str(self.socket_path), _Handler, bind_and_activate=False)
            self.server.owner = self
            self.server.server_bind(); self.socket_path.chmod(0o600); self.server.server_activate()
            self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
            self.thread.start()
            return self
        except BaseException:
            if self.server is not None:
                self.server.server_close()
            if self.socket_path.exists():
                self.socket_path.unlink()
            raise

    def __exit__(self, *_):
        self.stopped.set()
        if self.server is not None:
            self.server.shutdown()
            with self.guard:
                active = list(self.connections)
            for connection in active:
                try:
                    connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                connection.close()
            self.server.server_close()
        if self.thread is not None:
            self.thread.join(timeout=2)
        if self.socket_path.exists():
            self.socket_path.unlink()
        self.key = b""

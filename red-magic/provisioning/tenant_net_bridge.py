"""Executed INSIDE the private network namespace; no secret or host command API.

Forward only to the single mounted model broker socket. The external broker
validates HTTP and endpoint scope; this bridge cannot select an external host.
"""
from __future__ import annotations

import os
import select
import signal
import socket
import socketserver
import subprocess
import sys
import threading
import time


class Bridge(socketserver.ThreadingTCPServer):
    allow_reuse_address = False
    daemon_threads = True
    request_queue_size = 8

    def __init__(self):
        self.slots = threading.BoundedSemaphore(8)
        super().__init__(("127.0.0.1", 0), Handler)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        pass


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        deadline, total = time.monotonic() + 300, 0
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as upstream:
            upstream.settimeout(5)
            try:
                upstream.connect("/run/model.sock")
                peers = {self.request: upstream, upstream: self.request}
                while peers and time.monotonic() < deadline:
                    readable, _, _ = select.select(list(peers), [], [], min(5, deadline - time.monotonic()))
                    for source in readable:
                        data = source.recv(65536)
                        if not data:
                            return
                        total += len(data)
                        if total > 40 * 1024 * 1024:
                            return
                        destination = peers[source]
                        destination.settimeout(min(5, max(0.1, deadline - time.monotonic())))
                        destination.sendall(data)
            except (OSError, ValueError):
                return


def main(arguments):
    if not arguments or arguments[0] != "/opt/redmagic/claude":
        return 78
    process = None
    with Bridge() as bridge:
        thread = threading.Thread(target=bridge.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        thread.start()
        try:
            environment = {k: os.environ[k] for k in ("PATH", "LANG", "HOME", "CLAUDE_CONFIG_DIR") if k in os.environ}
            environment.update(ANTHROPIC_API_KEY="sk-ant-red-magic-isolated-placeholder", DISABLE_AUTOUPDATER="1",
                CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1",
                ANTHROPIC_BASE_URL="http://127.0.0.1:" + str(bridge.server_address[1]))
            process = subprocess.Popen(arguments, env=environment, close_fds=True)
            def stop(signum, frame):
                if process.poll() is None:
                    process.send_signal(signum)
            signal.signal(signal.SIGTERM, stop); signal.signal(signal.SIGINT, stop)
            return process.wait()
        finally:
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill(); process.wait(timeout=5)
            bridge.shutdown(); thread.join(timeout=2)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

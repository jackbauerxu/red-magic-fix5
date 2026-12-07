"""Fixed VMM entrypoint, executed only inside the host namespace jail.

Its small evidence document contains kernel observations, never guest text.
"""
import ctypes
import json
import os
from pathlib import Path
import signal


def main():
    parent = os.getppid()
    libc = ctypes.CDLL(None, use_errno=True)
    if parent <= 0 or libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
        raise SystemExit(78)
    fields = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    proof = json.loads(Path("/run/redmagic/proof.json").read_bytes())
    evidence = {"namespaces": {name: os.readlink("/proc/self/ns/" + name) for name in ("user", "pid", "net", "mnt")},
                "no_new_privs": fields.get("NoNewPrivs", "").strip(),
                "capabilities": fields.get("CapEff", "").strip(), "control_visible": Path(proof["control_path"]).exists(),
                "nonce": proof["nonce"]}
    fd = os.open("/run/redmagic/namespace.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as target:
        json.dump(evidence, target); target.flush(); os.fsync(target.fileno())
    os.execve("/opt/redmagic/firecracker", ["/opt/redmagic/firecracker", "--api-sock", "/run/redmagic/api.sock",
              "--config-file", "/run/redmagic/firecracker.json"], {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})


if __name__ == "__main__":
    main()

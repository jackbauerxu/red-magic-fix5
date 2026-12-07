#!/usr/bin/env python3
"""Explicit, optional client integrations for Red Magic."""
from __future__ import annotations

import json
from pathlib import Path
import sys

VERSION = "4.26.4"
MODULES = {
    "updates": "Synchronize every integrated repository and manage verified periodic maintenance.",
    "cc-gateway": "Manage Red Magic native development profiles.",
    "cage": "Prepare and manage the Red Magic isolated workspace.",
    "network": "Manage built-in Claude routing and verified AgentRoute exports.",
}


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help", "help"):
        print("Red Magic optional integrations " + VERSION)
        print("Usage: python3 plugins.py list")
        print("       python3 plugins.py cage [--state-dir DIR] COMMAND ...")
        print("       python3 plugins.py network [--state-dir DIR] COMMAND ...")
        print("       python3 plugins.py network claude show|export [--policy NAME] ...")
        print("       python3 plugins.py cc-gateway [--state-dir DIR] COMMAND ...")
        print("       python3 plugins.py updates --state-dir DIR COMMAND ...")
        print("       python3 plugins.py <module> --help")
        print("\nRun as the owner of the client environment; see INTEGRATIONS_zh.md.")
        return 0
    if args == ["--version"]:
        print(VERSION)
        return 0
    if args == ["list"]:
        for name, description in MODULES.items():
            print(f"{name:10s} {description}")
        return 0
    if args == ["sources"]:
        path = Path(__file__).resolve().parent / "integrations" / "upstreams.lock.json"
        print(json.dumps(json.loads(path.read_text(encoding="utf-8")), ensure_ascii=False, indent=2))
        return 0
    command = args.pop(0)
    if command == "cage":
        from integrations.cage import main as entry
    elif command == "network":
        from integrations.agent_route import main as entry
    elif command == "cc-gateway":
        from integrations.cc_gateway import main as entry
    elif command == "updates":
        from updates import main as entry
    else:
        print("Unknown integration. Use 'list', 'cage', 'network', 'cc-gateway', or 'updates'.", file=sys.stderr)
        return 2
    return entry(args)


if __name__ == "__main__":
    raise SystemExit(main())

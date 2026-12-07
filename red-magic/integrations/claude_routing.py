#!/usr/bin/env python3
"""Offline Claude rule fragments shared with the Red Magic desktop client.

Only DOMAIN-SUFFIX and IPv4 IP-CIDR,no-resolve are accepted. This module does
not load a general YAML/configuration language, resolve DNS, invoke a client,
create a policy group, or prove an exit address. Image transcription provenance
is distinct from runtime verification, which remains false on every result.
"""

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys
import unicodedata


PRESET_PATH = Path(__file__).resolve().parents[1] / "desktop" / "claude-routing-preset.json"
PRESET_ID = "claude-qwerty-20261122"
ORIGINAL_POST = "https://x.com/qwerty__cs/status/2124495008070091159"
CORRECTION_POST = "https://x.com/qwerty__cs/status/2124502685210804571"
MAX_INPUT_BYTES = 64 * 1024
MAX_RULES = 256
MAX_LINE_CHARS = 1024
MAX_LINES = 1024
MAX_POLICY_CHARS = 128
FORMATS = ("mihomo", "shadowrocket")
DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
CIDR = re.compile(r"(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}/(?:0|[1-9][0-9]?)\Z")
RESERVED_POLICIES = {"DIRECT", "REJECT", "PASS", "COMPATIBLE", "GLOBAL"}


class ClaudeRoutingError(ValueError):
    """A rejected rule or input. Messages never include submitted content."""


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ClaudeRoutingError("duplicate_json_key")
        result[key] = value
    return result


def _reject_constant(_value):
    raise ClaudeRoutingError("non_finite_json_number")


def _json(data):
    try:
        return json.loads(data, object_pairs_hook=_unique_object,
                          parse_constant=_reject_constant)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ClaudeRoutingError("invalid_json") from exc


def _read_regular_file(path):
    """Read a bounded regular file without following symlinks or blocking on IPC."""
    def identity(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
                info.st_mtime_ns, info.st_ctime_ns)

    try:
        path = Path(path).absolute()
        for current in (*reversed(path.parents), path):
            info = current.lstat()
            if (stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0)
                    & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)):
                raise ClaudeRoutingError("symlink_path_rejected")
            if current != path and not stat.S_ISDIR(info.st_mode):
                raise ClaudeRoutingError("invalid_file_parent")
        before = path.lstat()
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_size > MAX_INPUT_BYTES):
            raise ClaudeRoutingError("invalid_or_oversized_file")
        flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
        with os.fdopen(os.open(path, flags), "rb") as handle:
            actual = os.fstat(handle.fileno())
            if identity(actual) != identity(before):
                raise ClaudeRoutingError("invalid_or_changed_file")
            data = handle.read(MAX_INPUT_BYTES + 1)
            if (identity(os.fstat(handle.fileno())) != identity(before)
                    or identity(path.lstat()) != identity(before) or len(data) != before.st_size):
                raise ClaudeRoutingError("invalid_or_changed_file")
        if not data or len(data) > MAX_INPUT_BYTES:
            raise ClaudeRoutingError("empty_or_oversized_input")
        return data
    except ClaudeRoutingError:
        raise
    except (OSError, TypeError, ValueError) as exc:
        raise ClaudeRoutingError("file_unavailable") from exc


def _forbidden_character(char):
    return unicodedata.category(char).startswith("C") or char in "\u2028\u2029"


def validate_policy_name(name):
    """Validate a literal existing proxy/group name without trimming or creating it."""
    if (not isinstance(name, str) or not 1 <= len(name) <= MAX_POLICY_CHARS
            or name != name.strip()
            or any(_forbidden_character(char) or char in ",#'\"\\" for char in name)):
        raise ClaudeRoutingError("invalid_policy_name")
    upper = name.upper()
    if upper in RESERVED_POLICIES or upper.startswith("REJECT-"):
        raise ClaudeRoutingError("proxy_policy_required")
    return name


def _domain(value):
    if not isinstance(value, str) or not value.isascii() or not 1 <= len(value) <= 253:
        raise ClaudeRoutingError("invalid_domain_suffix")
    normalized = value.lower()
    labels = normalized.split(".")
    if len(labels) < 2 or any(not DOMAIN_LABEL.fullmatch(label) for label in labels):
        raise ClaudeRoutingError("invalid_domain_suffix")
    try:
        ipaddress.ip_address(normalized)
    except ValueError:
        return normalized
    raise ClaudeRoutingError("domain_suffix_is_ip")


def _network(value):
    if not isinstance(value, str) or not CIDR.fullmatch(value):
        raise ClaudeRoutingError("invalid_ipv4_cidr")
    try:
        network = ipaddress.IPv4Network(value, strict=True)
    except ValueError as exc:
        raise ClaudeRoutingError("invalid_ipv4_cidr") from exc
    if str(network) != value:
        raise ClaudeRoutingError("noncanonical_ipv4_cidr")
    return value


def _normalize_rule(rule, *, with_policy=True):
    if not isinstance(rule, dict):
        raise ClaudeRoutingError("invalid_rule")
    kind = rule.get("type")
    keys = {"type", "value"} | ({"policy"} if with_policy else set())
    if kind == "DOMAIN-SUFFIX":
        value = _domain(rule.get("value"))
    elif kind == "IP-CIDR":
        keys.add("no_resolve")
        if rule.get("no_resolve") is not True:
            raise ClaudeRoutingError("cidr_requires_no_resolve")
        value = _network(rule.get("value"))
    else:
        raise ClaudeRoutingError("unsupported_rule_type")
    if set(rule) != keys:
        raise ClaudeRoutingError("unexpected_or_missing_rule_field")
    result = {"type": kind, "value": value}
    if with_policy:
        result["policy"] = validate_policy_name(rule["policy"])
    if kind == "IP-CIDR":
        result["no_resolve"] = True
    return result


def _validate_preset(preset):
    if (not isinstance(preset, dict)
            or set(preset) != {"schema", "id", "revision", "name", "sources", "main", "shared"}
            or type(preset["schema"]) is not int or preset["schema"] != 1
            or preset["id"] != PRESET_ID or type(preset["revision"]) is not int
            or preset["revision"] != 1 or preset["name"] != "Claude 专用分流"):
        raise ClaudeRoutingError("invalid_preset_schema")
    sources = preset["sources"]
    if (not isinstance(sources, dict)
            or set(sources) != {"original_post", "correction_post", "verified_from", "images"}
            or sources["original_post"] != ORIGINAL_POST
            or sources["correction_post"] != CORRECTION_POST
            or sources["verified_from"] != "user-supplied-corrected-images"
            or not isinstance(sources["images"], list) or len(sources["images"]) != 2):
        raise ClaudeRoutingError("invalid_preset_sources")
    filenames = set()
    for entry in sources["images"]:
        if (not isinstance(entry, dict) or set(entry) != {"filename", "sha256"}
                or not isinstance(entry["filename"], str)
                or not re.fullmatch(r"image\([0-9]{8}-[0-9]{6}\)\.png", entry["filename"])
                or entry["filename"] in filenames
                or not isinstance(entry["sha256"], str) or not DIGEST.fullmatch(entry["sha256"])):
            raise ClaudeRoutingError("invalid_preset_image")
        filenames.add(entry["filename"])
    if (not isinstance(preset["main"], list) or len(preset["main"]) != 36
            or not isinstance(preset["shared"], list) or len(preset["shared"]) != 6):
        raise ClaudeRoutingError("invalid_preset_counts")
    seen = set()
    for index, rule in enumerate(preset["main"] + preset["shared"]):
        normalized = _normalize_rule(rule, with_policy=False)
        expected_type = "IP-CIDR" if 32 <= index < 36 else "DOMAIN-SUFFIX"
        if normalized != rule or normalized["type"] != expected_type:
            raise ClaudeRoutingError("noncanonical_preset_rule")
        key = (normalized["type"], normalized["value"])
        if key in seen:
            raise ClaudeRoutingError("duplicate_rule")
        seen.add(key)
    return preset


def _snapshot_from_data(data):
    if not isinstance(data, bytes) or not 0 < len(data) <= MAX_INPUT_BYTES:
        raise ClaudeRoutingError("invalid_preset_snapshot")
    preset = _validate_preset(_json(data))
    metadata = {"id": preset["id"], "revision": preset["revision"], "name": preset["name"],
                "sha256": hashlib.sha256(data).hexdigest(),
                "main_count": len(preset["main"]), "shared_count": len(preset["shared"]),
                "total_count": len(preset["main"]) + len(preset["shared"]),
                "sources": preset["sources"], "runtime_verified": False, "client_applied": False}
    return {"raw": data, "preset": preset, "metadata": metadata}


def preset_snapshot():
    """Read once, binding the validated rules and metadata to the same exact bytes."""
    return _snapshot_from_data(_read_regular_file(PRESET_PATH))


def _checked_snapshot(snapshot):
    if snapshot is None:
        return preset_snapshot()
    if not isinstance(snapshot, dict) or set(snapshot) != {"raw", "preset", "metadata"}:
        raise ClaudeRoutingError("invalid_preset_snapshot")
    # Never re-read the source file when consuming a supplied snapshot. Check its
    # mutable views against the immutable raw bytes, then return fresh views.
    fresh = _snapshot_from_data(snapshot["raw"])
    if snapshot["preset"] != fresh["preset"] or snapshot["metadata"] != fresh["metadata"]:
        raise ClaudeRoutingError("inconsistent_preset_snapshot")
    return fresh


def load_preset(*, snapshot=None):
    """Return a validated copy of the bundled image transcription."""
    return _checked_snapshot(snapshot)["preset"]


def preset_metadata(*, snapshot=None):
    return _checked_snapshot(snapshot)["metadata"]


def _rule_line(rule, policy=None):
    policy = rule["policy"] if policy is None else policy
    fields = [rule["type"], rule["value"], policy]
    if rule["type"] == "IP-CIDR":
        fields.append("no-resolve")
    return ",".join(fields)


def rules_for(policy="Claude", include_shared=True, *, snapshot=None):
    """Return complete client rule strings in corrected-image order."""
    policy = validate_policy_name(policy)
    if type(include_shared) is not bool:
        raise ClaudeRoutingError("include_shared_must_be_boolean")
    preset = load_preset(snapshot=snapshot)
    entries = preset["main"] + (preset["shared"] if include_shared else [])
    return [_rule_line(rule, policy) for rule in entries]


def _parse_line(line):
    fields = line.split(",")
    if len(fields) == 3 and fields[0] == "DOMAIN-SUFFIX":
        return _normalize_rule({"type": fields[0], "value": fields[1], "policy": fields[2]})
    if len(fields) == 4 and fields[0] == "IP-CIDR" and fields[3] == "no-resolve":
        return _normalize_rule({"type": fields[0], "value": fields[1],
                                "policy": fields[2], "no_resolve": True})
    raise ClaudeRoutingError("invalid_rule_line")


def _validated_rules(rules):
    if not isinstance(rules, (list, tuple)) or not 1 <= len(rules) <= MAX_RULES:
        raise ClaudeRoutingError("invalid_rule_count")
    normalized, seen, policy = [], set(), None
    for entry in rules:
        rule = _parse_line(entry) if isinstance(entry, str) else _normalize_rule(entry)
        key = (rule["type"], rule["value"])
        if key in seen:
            raise ClaudeRoutingError("duplicate_rule")
        seen.add(key)
        if policy is not None and policy != rule["policy"]:
            raise ClaudeRoutingError("mixed_policies")
        policy = rule["policy"]
        normalized.append(rule)
    return normalized, policy


def _text_input(text):
    if isinstance(text, (bytes, str)) and (not text or len(text) > MAX_INPUT_BYTES):
        raise ClaudeRoutingError("empty_or_oversized_input")
    if isinstance(text, bytes):
        data = text
        try:
            text = text.decode("utf-8", errors="strict")
        except UnicodeError as exc:
            raise ClaudeRoutingError("invalid_utf8") from exc
    elif isinstance(text, str):
        try:
            data = text.encode("utf-8", errors="strict")
        except UnicodeError as exc:
            raise ClaudeRoutingError("invalid_utf8") from exc
    else:
        raise ClaudeRoutingError("text_input_required")
    if not data or len(data) > MAX_INPUT_BYTES:
        raise ClaudeRoutingError("empty_or_oversized_input")
    text = text.replace("\r\n", "\n")
    if any(char != "\n" and _forbidden_character(char) for char in text):
        raise ClaudeRoutingError("forbidden_input_character")
    lines = text.split("\n")
    if len(lines) > MAX_LINES or any(len(line) > MAX_LINE_CHARS for line in lines):
        raise ClaudeRoutingError("input_line_limit")
    return data, lines


def parse_rules(text, format=None):
    """Parse a standalone rules: or [Rule] fragment, never a full client config.

    Mihomo accepts plain scalars, JSON double-quoted scalars, or single-quoted
    literal scalars. Only standalone # comments are ignored. Every rule must
    specify the same non-reserved policy; duplicate normalized targets fail.
    """
    if format is not None and format not in FORMATS:
        raise ClaudeRoutingError("unsupported_format")
    data, lines = _text_input(text)
    content = [line for line in lines if line.strip(" ") and not line.lstrip(" ").startswith("#")]
    if not content:
        raise ClaudeRoutingError("empty_rules_fragment")
    header = content.pop(0)
    detected = {"rules:": "mihomo", "[Rule]": "shadowrocket"}.get(header)
    if detected is None or format is not None and format != detected:
        raise ClaudeRoutingError("rules_fragment_header_required")
    entries, indentation = [], None
    for line in content:
        if detected == "mihomo":
            match = re.fullmatch(r"( *)- (.+)", line)
            if not match:
                raise ClaudeRoutingError("invalid_mihomo_fragment_line")
            if indentation is None:
                indentation = len(match[1])
            elif len(match[1]) != indentation:
                raise ClaudeRoutingError("inconsistent_rule_indentation")
            value = match[2]
            if value.startswith('"'):
                value = _json(value)
                if not isinstance(value, str):
                    raise ClaudeRoutingError("rule_string_required")
            elif value.startswith("'"):
                if not value.endswith("'") or "'" in value[1:-1]:
                    raise ClaudeRoutingError("invalid_quoted_rule")
                value = value[1:-1]
            elif ": " in value or value.endswith(":"):
                raise ClaudeRoutingError("yaml_mapping_not_rule")
        else:
            value = line
        entries.append(_parse_line(value))
    rules, policy = _validated_rules(entries)
    return {"format": detected, "policy": policy, "rules": rules,
            "source": {"kind": "imported-fragment", "sha256": hashlib.sha256(data).hexdigest()},
            "runtime_verified": False, "client_applied": False}


def import_rules(path, format=None):
    """Read and validate a local regular rule fragment; never persist or apply it."""
    return parse_rules(_read_regular_file(path), format=format)


def _render(format, policy, include_shared, rules, snapshot):
    policy = validate_policy_name(policy)
    if type(include_shared) is not bool:
        raise ClaudeRoutingError("include_shared_must_be_boolean")
    if rules is None:
        snapshot = _checked_snapshot(snapshot)
        lines = rules_for(policy, include_shared, snapshot=snapshot)
        metadata = preset_metadata(snapshot=snapshot)
        comments = ["# Red Magic Claude routing preset: " + metadata["id"],
                    "# revision: " + str(metadata["revision"]) + "; sha256: " + metadata["sha256"],
                    "# source: " + ORIGINAL_POST, "# correction: " + CORRECTION_POST,
                    "# transcription: user-supplied-corrected-images"]
    else:
        entries, _previous_policy = _validated_rules(rules)
        if not include_shared:
            shared = {(entry["type"], entry["value"]) for entry in load_preset(snapshot=snapshot)["shared"]}
            entries = [entry for entry in entries if (entry["type"], entry["value"]) not in shared]
        if not entries:
            raise ClaudeRoutingError("no_rules_after_shared_filter")
        lines = [_rule_line(entry, policy) for entry in entries]
        digest = hashlib.sha256(("\n".join(lines) + "\n").encode("utf-8")).hexdigest()
        comments = ["# source: validated-local-rule-fragment; normalized_sha256: " + digest]
    comments.extend(["# runtime_verified: false; client_applied: false",
                     "# Use an existing proxy policy; place before general routing rules."])
    if format == "mihomo":
        body = ["rules:"] + ["  - " + json.dumps(line, ensure_ascii=False) for line in lines]
    else:
        body = ["[Rule]"] + lines
    return "\n".join(comments + body) + "\n"


def render_mihomo(policy="Claude", include_shared=True, *, rules=None, snapshot=None):
    """Render a UTF-8-compatible standalone fragment, safely quoting YAML scalars."""
    return _render("mihomo", policy, include_shared, rules, snapshot)


def render_shadowrocket(policy="Claude", include_shared=True, *, rules=None, snapshot=None):
    return _render("shadowrocket", policy, include_shared, rules, snapshot)


def rule_matches(rule, target):
    """Offline predicate for a hostname or literal IP; no-resolve never performs DNS."""
    rule = _parse_line(rule) if isinstance(rule, str) else _normalize_rule(rule)
    if not isinstance(target, str) or not target or target != target.strip():
        return False
    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        address = None
    if rule["type"] == "IP-CIDR":
        return address is not None and address.version == 4 and address in ipaddress.IPv4Network(rule["value"])
    if address is not None:
        return False
    try:
        hostname = _domain(target[:-1] if target.endswith(".") else target)
    except ClaudeRoutingError:
        return False
    return hostname == rule["value"] or hostname.endswith("." + rule["value"])


def main(argv=None):
    parser = argparse.ArgumentParser(description="离线查看或导出 Claude 专用规则片段，不修改运行中的代理")
    commands = parser.add_subparsers(dest="command", required=True)
    show = commands.add_parser("show", help="输出来源、规则和未验证运行状态")
    show.add_argument("--policy", default="Claude")
    show.add_argument("--without-shared", action="store_true")
    export = commands.add_parser("export", help="向标准输出导出独立规则片段")
    export.add_argument("--format", choices=FORMATS, required=True)
    export.add_argument("--policy", default="Claude")
    export.add_argument("--without-shared", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.command == "show":
            snapshot = preset_snapshot()
            result = preset_metadata(snapshot=snapshot)
            result.update({"policy": validate_policy_name(args.policy),
                           "include_shared": not args.without_shared,
                           "rules": rules_for(args.policy, not args.without_shared, snapshot=snapshot)})
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            renderer = render_mihomo if args.format == "mihomo" else render_shadowrocket
            print(renderer(args.policy, not args.without_shared), end="")
        return 0
    except ClaudeRoutingError as exc:
        print("claude_routing: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

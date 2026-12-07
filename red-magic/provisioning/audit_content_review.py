"""Bounded, explainable local review; never executes text or calls a model."""
from __future__ import annotations

import hashlib
import json
import re


ENGINE = "deterministic-local-rules-v1"
ROLES = frozenset({"user", "assistant", "tool", "system"})
MAX_RULES = 32
DEFAULT_POLICY = {"schema": 1, "enabled": True, "credential_action": "alert", "rules": []}
ID = re.compile(r"[a-z][a-z0-9_-]{0,63}\Z")
PATTERNS = (
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "疑似私钥材料"),
    ("provider_key", re.compile(r"\b(?:sk-ant-[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9_-]{20,}|cg_[A-Za-z0-9_-]{32,}|rm_(?:customer|ingest|admin)_[A-Za-z0-9_-]{32,})\b"), "疑似服务访问凭据"),
    ("bearer_token", re.compile(r"\bBearer[ \t]+[A-Za-z0-9._~+/-]{12,}=*", re.I), "疑似 Bearer 访问凭据"),
    ("credential_assignment", re.compile(r"\b(?:api[_-]?key|access[_-]?token|client[_-]?secret|password)\b[\"']?\s*[:=]\s*[\"']?[^\s\"',;]{8,}", re.I), "疑似明文密码或令牌赋值"),
)


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def validate_policy(value):
    if (not isinstance(value, dict) or set(value) != {"schema", "enabled", "credential_action", "rules"}
            or type(value["schema"]) is not int or value["schema"] != 1
            or type(value["enabled"]) is not bool or value["credential_action"] not in {"alert", "block", "off"}
            or not isinstance(value["rules"], list) or len(value["rules"]) > MAX_RULES):
        raise ValueError("invalid_review_policy")
    normalized, ids = [], set()
    for rule in value["rules"]:
        if (not isinstance(rule, dict) or set(rule) != {"id", "name", "pattern", "action", "case_sensitive", "roles"}
                or not isinstance(rule["id"], str) or not ID.fullmatch(rule["id"]) or rule["id"] in ids
                or not isinstance(rule["name"], str) or not 1 <= len(rule["name"]) <= 80
                or any(ord(c) < 32 for c in rule["name"])
                or not isinstance(rule["pattern"], str) or not 1 <= len(rule["pattern"]) <= 512
                or "\x00" in rule["pattern"] or rule["action"] not in {"alert", "block"}
                or type(rule["case_sensitive"]) is not bool or not isinstance(rule["roles"], list)
                or not rule["roles"] or len(set(rule["roles"])) != len(rule["roles"])
                or any(role not in ROLES for role in rule["roles"])):
            raise ValueError("invalid_review_rule")
        canonical(rule)  # Refuse invalid Unicode instead of replacing content.
        ids.add(rule["id"])
        normalized.append(dict(rule, roles=list(rule["roles"])))
    return dict(value, rules=normalized)


def policy_digest(value):
    return hashlib.sha256(canonical(validate_policy(value))).hexdigest()


def inspect_text(text, role, policy, *, revision=0):
    """Return metadata only: no excerpts, credentials, user patterns or matches."""
    if not isinstance(text, str) or role not in ROLES:
        raise ValueError("invalid_review_input")
    policy = validate_policy(policy)
    findings = []
    if policy["enabled"]:
        if policy["credential_action"] != "off":
            for identifier, pattern, label in PATTERNS:
                count = sum(1 for _ in pattern.finditer(text))
                if count:
                    findings.append({"rule_id": "builtin_" + identifier, "action": policy["credential_action"],
                                     "count": count, "explanation": label + "；格式匹配可能误报，请核对样例或测试数据。"})
        for rule in policy["rules"]:
            if role not in rule["roles"]:
                continue
            haystack, needle = ((text, rule["pattern"]) if rule["case_sensitive"] else
                                (text.casefold(), rule["pattern"].casefold()))
            count = haystack.count(needle)
            if count:
                findings.append({"rule_id": rule["id"], "action": rule["action"], "count": count,
                                 "explanation": "命中管理员配置的字面文本规则；不代表模型语义判断或已经证实违规。"})
    outcome = "block" if any(item["action"] == "block" for item in findings) else "alert" if findings else "clear"
    return {"engine": ENGINE, "enabled": policy["enabled"], "policy_revision": revision, "policy_sha256": policy_digest(policy),
            "outcome": outcome, "findings": findings, "semantic_model_used": False,
            "external_content_transmitted": False}


def visible_strings(value):
    """Walk already allowlisted visible protocol data; depth/size is checked upstream."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from visible_strings(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            if key not in {"type", "source_run_id", "admission_event_id", "previous_entry_id", "chain_sha256", "data_base64"}:
                yield from visible_strings(item)


def role_for_kind(kind):
    if kind in {"message.user", "approval.reply"}:
        return "user"
    if kind.startswith("tool."):
        return "tool"
    if kind == "text.delta":
        return "assistant"
    return "system"

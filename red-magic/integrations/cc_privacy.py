"""Explicit Claude Code privacy profiles using documented upstream settings.

Inspired by motiful/cc-gateway's process-local launcher. No request bodies,
device identities, prompts, working directories, or OAuth tokens are rewritten.
"""
from __future__ import annotations

MODES = ("minimal", "strict", "off")
PRIVACY_ENV = ("DISABLE_TELEMETRY", "DISABLE_ERROR_REPORTING",
               "CLAUDE_CODE_ATTRIBUTION_HEADER", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")
_MINIMAL = {"DISABLE_TELEMETRY": "1", "DISABLE_ERROR_REPORTING": "1",
            "CLAUDE_CODE_ATTRIBUTION_HEADER": "0"}


class PrivacyError(ValueError):
    """A credential-free profile validation failure."""


def env_for_mode(mode: str) -> dict[str, str]:
    if not isinstance(mode, str) or mode not in MODES:
        raise PrivacyError("隐私模式必须是 minimal、strict 或 off。")
    if mode == "off":
        # For DISABLE_* variables, even "0"/"false" can mean enabled. An
        # unselected profile must not manufacture values or unset user choices.
        return {}
    values = _MINIMAL.copy()
    if mode == "strict":
        values["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
    return values


def describe(mode: str) -> dict:
    environment = env_for_mode(mode)
    effects = []
    if mode != "off":
        effects = ["关闭此启动进程的遥测、feature-flag fetching（功能旗标拉取）和错误报告；部分依赖功能旗标的功能可能不可用。",
                   "通过官方开关省略提示词 attribution block；不承诺缓存或费用降低。"]
    if mode == "strict":
        effects.append("还关闭自动更新、反馈、发布说明、部分可用性检查及插件 command 来源的后台活动。")
    return {"mode": mode, "environment": environment, "configured_only": True,
            "network_isolation": False, "scope": "launched_process",
            "preserves_user_settings": True, "effects": effects}


def sanitize_tls_environment(environment: dict[str, str]) -> dict[str, str]:
    """Remove only inherited verification bypasses; preserve custom CA paths."""
    result = environment.copy()
    for name, value in environment.items():
        upper = name.upper()
        if (upper in {"NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONHTTPSVERIFY"}
                and value.strip() == "0"):
            result.pop(name, None)
        elif upper == "GIT_SSL_NO_VERIFY" and value.lower().strip() not in {"", "0", "false", "no", "off"}:
            result.pop(name, None)
    return result

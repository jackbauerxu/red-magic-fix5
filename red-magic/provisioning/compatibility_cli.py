"""Installation-bound CLI for source and runtime compatibility evidence."""
from __future__ import annotations

import json
import re

from provisioning import managed_maintenance, startup_updates, upstream_compatibility as compatibility
from provisioning.common import SetupError, json_object, path, read_private

HISTORY_ACTIONS = frozenset({"runtime-history", "runtime-archive-preview", "runtime-archive", "runtime-archive-status"})


def add_parser(sub):
    parser = sub.add_parser("compatibility", help="上游固定候选、兼容契约及受管迁移")
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--scope", required=True, choices=("audit", "desk", "server", "client", "native-client"))
    parser.add_argument("--action", choices=("status", "check", "validate", "run", "transport-configure", "transport-direct", "transport-status", "runtime-configure", "runtime-status", *sorted(HISTORY_ACTIONS)), default="status")
    parser.add_argument("--component", choices=compatibility.COMPONENTS)
    parser.add_argument("--sync", action="store_true", help="check 时刷新公共仓库后固定候选")
    parser.add_argument("--source-state-dir", help="仅允许该安装已绑定缓存或同一用户默认启动缓存")
    parser.add_argument("--updates-state-dir", help="必须与该安装现有运行更新策略完全绑定")
    parser.add_argument("--transport-file", help="私有 JSON 文件，仅接受无凭据的 http CONNECT proxy_url")
    parser.add_argument("--mode", choices=("auto", "check", "off"), help="runtime-configure 的运行更新策略")
    parser.add_argument("--transaction", help="原升级事务的 32 位编号；仅用于运行历史预览、归档或核查")
    parser.add_argument("--confirm", action="store_true", help="明确确认 runtime-archive；归档保留所有原文件")
    parser.add_argument("--expected-preview", help="GUI 预览绑定的摘要；执行前及持锁后重新核验")
    parser.add_argument("--no-prompt", action="store_true")
    return parser


def _context(args):
    import updates
    state = path(args.state_dir)
    target = None
    allowed_sources = {startup_updates.default_state() / "sources"}
    if args.scope in {"audit", "desk"}:
        managed_maintenance._installation(state, args.scope)
        allowed_sources.add(state / "maintenance/sources")
        if getattr(args, "updates_state_dir", None) is not None and path(args.updates_state_dir) != state / "runtime-updates":
            raise compatibility.CompatibilityError("managed_runtime_updates_target_not_bound")
        target = {"role": args.scope, "state_dir": str(state)}
    else:
        from provisioning import easy_state
        record = easy_state.read_installation(state)
        if record["role"] != args.scope or record["status"] != "complete":
            raise compatibility.CompatibilityError("compatibility_installation_identity_invalid")
        bound = path(record["updates_state_dir"])
        if getattr(args, "updates_state_dir", None) is not None and path(args.updates_state_dir) != bound:
            raise compatibility.CompatibilityError("compatibility_updates_target_not_bound")
        if (bound / "policy.json").exists():
            policy = updates.load_policy(bound)
            if any(policy[key] != record[key] for key in ("role", "identity", "target")):
                raise compatibility.CompatibilityError("compatibility_updates_policy_identity_changed")
            target = bound
            allowed_sources.add(bound / "sources")
        elif getattr(args, "updates_state_dir", None) is not None:
            raise compatibility.CompatibilityError("compatibility_updates_policy_missing")
    sources = path(args.source_state_dir) if getattr(args, "source_state_dir", None) else startup_updates.default_state() / "sources"
    if sources not in allowed_sources:
        raise compatibility.CompatibilityError("compatibility_source_cache_not_bound")
    return state / "compatibility", sources, target


def run(args, installer=None):
    try:
        state, sources, target = _context(args)
        if args.action != "check" and args.sync:
            raise compatibility.CompatibilityError("compatibility_sync_only_valid_for_check")
        if args.action == "run" and args.component is not None:
            raise compatibility.CompatibilityError("compatibility_run_requires_all_components")
        if args.action != "transport-configure" and getattr(args, "transport_file", None) is not None:
            raise compatibility.CompatibilityError("transport_file_only_for_configure")
        if args.action != "runtime-configure" and getattr(args, "mode", None) is not None:
            raise compatibility.CompatibilityError("runtime_mode_only_for_configure")
        if args.action.startswith(("transport-", "runtime-")) and args.component is not None:
            raise compatibility.CompatibilityError("configuration_component_not_allowed")
        transaction = getattr(args, "transaction", None)
        confirm = getattr(args, "confirm", False)
        expected = getattr(args, "expected_preview", None)
        if transaction is not None and args.action not in HISTORY_ACTIONS - {"runtime-history"}:
            raise compatibility.CompatibilityError("runtime_history_transaction_only_for_archive")
        if (confirm or expected is not None) and args.action != "runtime-archive":
            raise compatibility.CompatibilityError("runtime_history_confirmation_only_for_archive")
        if args.action in HISTORY_ACTIONS:
            from provisioning import runtime_upgrade_history as history
            if args.scope not in {"audit", "desk"} or not isinstance(target, dict):
                raise history.HistoryError("invalid_role")
            if args.action == "runtime-history":
                result = history.snapshot(args.state_dir, args.scope)
            elif args.action == "runtime-archive-status":
                result = history.archive_status(args.state_dir, args.scope, transaction)
            elif args.action == "runtime-archive-preview":
                result = history.inspect_preview(args.state_dir, args.scope, transaction)
            else:
                if not confirm:
                    raise history.HistoryError("preview_required")
                preview = history.preview(args.state_dir, args.scope, transaction)
                if expected is not None and expected != preview["preview_digest"]:
                    raise history.HistoryError("preview_changed")
                result = history.archive(args.state_dir, args.scope, preview, confirmed=True,
                                         expected_preview=expected)
        elif args.action.startswith("transport-"):
            from provisioning import update_sources
            if args.action == "transport-status":
                result = update_sources.transport_status(sources)
            else:
                proxy = None
                if args.action == "transport-configure":
                    if getattr(args, "transport_file", None) is None:
                        raise compatibility.CompatibilityError("private_transport_file_required")
                    value = json_object(read_private(path(args.transport_file), maximum=4096))
                    if set(value) != {"proxy_url"} or not isinstance(value["proxy_url"], str):
                        raise compatibility.CompatibilityError("private_transport_file_invalid")
                    proxy = value["proxy_url"]
                result = (startup_updates.configure_transport(proxy_url=proxy)
                          if sources == startup_updates.default_state() / "sources" else
                          update_sources.configure_transport(sources, proxy_url=proxy))
        elif args.action.startswith("runtime-"):
            if args.action == "runtime-configure" and getattr(args, "mode", None) is None:
                raise compatibility.CompatibilityError("explicit_runtime_mode_required")
            if isinstance(target, dict):
                from provisioning import managed_runtime_updates
                result = (managed_runtime_updates.status(args.state_dir, args.scope) if args.action == "runtime-status" else
                          managed_runtime_updates.configure(args.state_dir, args.scope, mode=args.mode))
                if args.action == "runtime-configure":
                    result = {"status": "configured", "mode": result["mode"], "runtime_applied": False}
            elif target is not None:
                import updates
                result = updates.status(target) if args.action == "runtime-status" else updates.reconfigure(target, mode=args.mode)
            else:
                raise compatibility.CompatibilityError("compatibility_updates_policy_missing")
        elif args.action == "status":
            result = compatibility.status(state)
        elif args.action == "check":
            result = compatibility.check(state, sources,
                components=[args.component] if args.component else None, synchronize=args.sync)
        elif args.action == "validate":
            result = compatibility.validate(state, component=args.component)
        else:
            result = compatibility.run_auto(state, sources, target=target)
        result = {**result, "scope": args.scope, "installation_state_dir": str(path(args.state_dir)),
                  "runtime_policy_bound": target is not None, "source_only": result.get("source_only", target is None),
                  "message": ("此安装尚未绑定运行维护策略；源码检查不表示服务运行版本已升级。" if target is None
                              else "运行升级遵守已绑定策略；未知版本或隔离失败会保留现有运行版本。")}
        if args.action in HISTORY_ACTIONS:
            result["message"] = "历史归档保留原字节和最新事务，不删除记录、不启用旧版本；不确定结果请按原事务编号核查。"
        print(json.dumps(result, ensure_ascii=False, indent=2))
        if args.action in {"status", "runtime-status", "transport-status", "runtime-history", "runtime-archive-preview", "runtime-archive-status"}:
            return 0
        return 0 if result.get("status") in {"checked", "validated", "completed", "updated", "synced",
                                             "source_verified", "not_configured", "configured", "enabled", "disabled",
                                             "archived", "already_archived"} else 10
    except (SetupError, OSError, ValueError) as error:
        reason = getattr(error, "reason", None)
        result = {"status": "blocked", "reason": (reason if isinstance(reason, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,119}", reason)
                          else "compatibility_installation_or_state_invalid"),
                  "runtime_applied": False, "all_runtimes_latest": False}
        if getattr(args, "action", None) in HISTORY_ACTIONS:
            result["mutation_started"] = getattr(error, "mutation_started", False) is True
            transaction = getattr(args, "transaction", None)
            if isinstance(transaction, str) and re.fullmatch(r"[a-f0-9]{32}", transaction):
                result["transaction_id"] = transaction
                result["query_action"] = "runtime-archive-status"
        print(json.dumps(result, ensure_ascii=False))
        return 10

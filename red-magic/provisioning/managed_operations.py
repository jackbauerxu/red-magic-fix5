"""Small, shared operator entry points for optional Red Magic services.

Service management and source checks remain independent of model runtimes.
Neither status nor stopping a registered service installs dependencies.
"""
from __future__ import annotations

import json
import shlex

from provisioning.common import ActionRequired, SetupError, path


SERVICE_ACTIONS = ("service-install", "service-start", "service-stop", "service-disable", "service-status")
UPDATE_ACTIONS = ("update-enable", "update-check", "update-status", "update-disable")
RUNTIME_ACTIONS = ("health", "runtime-check", "runtime-repair")
ACTIONS = SERVICE_ACTIONS + UPDATE_ACTIONS + RUNTIME_ACTIONS
READ_OR_CONTROL = frozenset(ACTIONS) - {"service-install"}


def execute(action, state_dir, installer, role, *, no_prompt=False):
    """Dispatch only explicit maintenance actions, returning the real outcome."""
    if role not in {"audit", "desk"} or action not in ACTIONS:
        raise SetupError("后台管理操作不正确。")
    state = path(state_dir)
    if action in RUNTIME_ACTIONS:
        if action == "health":
            from provisioning import managed_readiness, managed_proxy
            local = managed_readiness.check(state, role)
            proxy = managed_proxy.check(state, role, offline=local.get("application_ready_verified") is not True)
            if local.get("application_ready_verified") is not True and proxy.get("configured"):
                proxy.update(status="not_checked", reason="local_not_ready", message=managed_proxy.MESSAGES["local_not_ready"])
            result = {"product": "Red Magic", "role": role, "local_readiness": local, "public_proxy": proxy,
                      "model_called": False, "configuration_modified": False}
            print(json.dumps(result, ensure_ascii=False, indent=2))
            if not local.get("application_ready_verified"):
                raise ActionRequired("本地应用连接尚未核验通过，请按检查结果处理后再次检查；没有调用模型或重发客户消息。")
            if proxy.get("status") not in {"ready", "not_configured"}:
                raise ActionRequired("本机应用已就绪，但已配置公开入口尚未核验通过；请按 public_proxy 结果处理，没有改动反代配置。")
            print("本机应用已按当前配置接受连接；公开入口结果见 public_proxy。模型额度、客户同意、真实任务和其他网络访问仍需各自核验。")
            return 0
        from provisioning import runtime_repair
        result = (runtime_repair.check(state, role) if action == "runtime-check"
                  else runtime_repair.repair(state, role, no_prompt=no_prompt))
        print(json.dumps(result, ensure_ascii=False, indent=2))
        if action == "runtime-repair":
            if result.get("status") == "rolled_back":
                raise ActionRequired("新运行环境未通过检查，已恢复原环境；这次修复没有完成。请保留修复记录并检查原因。")
            if not result.get("runtime_ready"):
                raise ActionRequired("运行环境修复尚未完成，原消息和项目继续保留。请按修复记录处理。")
            print("固定运行环境已通过检查。没有自动重新启动服务，也没有重新发送客户任务。")
            print("需要恢复后台运行时，请选择“启用后台服务并启动”（service-install），重新登记已验证的解释器路径。")
        return 0
    if action in SERVICE_ACTIONS:
        from provisioning import managed_services
        if action in {"service-install", "service-start"}:
            from provisioning import runtime_repair
            runtime_repair.assert_start_allowed(state, role)
        if action == "service-install":
            toolkit = installer.persist_source("client")
            result = managed_services.install(state, toolkit, role)
        else:
            operation = {"service-start": managed_services.start, "service-stop": managed_services.stop,
                         "service-disable": managed_services.disable, "service-status": managed_services.status}[action]
            result = operation(state, role)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        if action in {"service-install", "service-start"}:
            if (result.get("status") != "running" or not result.get("active")
                    or (action == "service-install" and not result.get("enabled"))):
                print("已保留安装结果；需要临时前台运行时，可使用：")
                command = result.get("foreground_command")
                if command:
                    print("  " + command)
                else:
                    print("请重新打开 Red Magic 安装包，进入该角色的前台启动入口。")
                raise ActionRequired("后台服务尚未实际运行，请查看上述状态。没有把写入服务文件当成启动成功。")
            print("Red Magic 后台进程已运行；关闭当前终端不会停止它。")
            startup = result.get("startup")
            if not result.get("enabled"):
                print("这是一次手动启动；自动启动仍处于停用状态，下次开机或登录不会由本服务自动恢复。")
            elif startup == "user_login":
                print("当前配置在该系统用户登录后恢复服务；尚未启用无人登录时的开机运行。")
            elif startup in {"system_boot", "user_manager_boot"}:
                print("系统已登记开机恢复；实际断电重启仍需在目标机器验收。")
            else:
                print("已启动当前后台进程；开机恢复条件尚待核验，请查看 service-status。")
            print("进程运行不代表模型任务或公网入口已经验收。")
            if action == "service-install":
                from pathlib import Path
                import sys
                print("后台管理入口：" + shlex.join([sys.executable, "-E", "-s", str(Path(toolkit) / "oneclick.py"),
                    role, "--state-dir", str(state), "--action", "manage"]))
            from provisioning import managed_readiness
            readiness = managed_readiness.check(state, role)
            print(json.dumps({"local_application_check": readiness}, ensure_ascii=False, indent=2))
            if not readiness.get("application_ready_verified"):
                raise ActionRequired("后台进程已运行，但本地应用连接尚未核验通过。可稍后使用 health 再查；没有自动停止或重发任务。")
            print("本地应用已接受当前凭据的连接，模型与公网验收仍需另行完成。")
        elif action == "service-stop":
            print("已请求停止当前服务；原有下次登录／开机启动设置保持不变，请以上述实际状态为准。")
        elif action == "service-disable":
            print("已请求停用后台服务和自动启动；客户配置、项目与记录继续保留，请以上述状态为准。")
        if action in {"service-stop", "service-disable"} and result.get("status") == "action_required":
            raise ActionRequired("后台服务的停止或停用结果未获确认，请按状态提示处理。")
        return 0
    from provisioning import managed_maintenance
    if action == "update-enable":
        result = managed_maintenance.configure(state, installer.persist_source("client"), role)
        from provisioning import managed_runtime_updates
        result["runtime_update_policy"] = managed_runtime_updates.configure(state, role, mode="auto")
        result.update(source_cache_only=False, automatic_runtime_updates=True)
    else:
        operation = {"update-check": managed_maintenance.run, "update-status": managed_maintenance.status,
                     "update-disable": managed_maintenance.disable}[action]
        result = operation(state, role)
        if action == "update-disable":
            from provisioning import managed_runtime_updates
            result["runtime_update_policy"] = managed_runtime_updates.disable(state, role)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if result.get("automatic_runtime_updates"):
        print("仓库与运行组件分别核验；受管组件在停止或服务自身启动阶段按已验证适配器升级，保留旧代与恢复记录。")
    else:
        print("此策略当前只维护源码缓存；运行升级状态与策略另列，不把源码刷新视为运行组件已切换。")
    if action == "update-enable" and result.get("status") != "enabled":
        raise ActionRequired("定期检查尚未实际启用；配置已保留，可先使用 update-check 手动检查。")
    if action == "update-check" and (result.get("status") != "synced" or result.get("overall_status", "completed") not in {"completed", "disabled"}):
        raise ActionRequired("本次仓库检查存在失败或未完成项，请查看结果；已验证的缓存继续保留。")
    if action == "update-disable" and result.get("status") == "action_required":
        raise ActionRequired("定期检查尚未确认停用，请查看调度器状态。")
    return 0


def menu(args, installer, role):
    from easy import choose
    import sys
    if args.no_prompt or not sys.stdin.isatty():
        raise ActionRequired("请在交互终端打开后台管理菜单，或明确选择 service-status、update-check 等操作。")
    while True:
        options = [
            ("1", "启用后台服务并启动"), ("2", "查看后台服务状态"),
            ("3", "停止当前服务"), ("4", "停用服务和自动启动"),
            ("5", "启用每日仓库更新检查"), ("6", "立即检查仓库"),
            ("7", "查看更新检查结果"), ("8", "停用定期检查"),
            ("h", "检查本地应用是否可连接"), ("c", "检查固定运行环境"),
            ("r", "修复固定运行环境（需先停止服务）"),
            ("0", "返回")]
        if role == "desk":
            options.insert(0, ("d", "一键检查工作区并显示处理建议"))
            options.insert(1, ("w", "在浏览器查看运行状态与验收待办"))
            options.insert(2, ("a", "在实际机器完成五步使用验收"))
            options.insert(-1, ("i", "检查客户与系统账号的固定绑定"))
            options.insert(-1, ("u", "升级工作区界面（需先停止服务）"))
            options.insert(-1, ("v", "查看工作区界面升级状态"))
            options.insert(-1, ("b", "备份会话历史、待回传结果与整理旧记录"))
        selected = choose("Red Magic · 后台运行与仓库维护", options, default="2")
        if selected == "0":
            return 0
        if selected == "b" and role == "desk":
            from provisioning import desk_maintenance_ui
            desk_maintenance_ui.menu(args, installer)
            continue
        if selected in {"w", "a"} and role == "desk":
            installer.main((["operations", "--desk-state-dir", str(args.state_dir), "--open-browser"]
                            if selected == "w" else ["desk-acceptance", "--desk-state-dir", str(args.state_dir)]))
            continue
        action = {"1": "service-install", "2": "service-status", "3": "service-stop",
                  "4": "service-disable", "5": "update-enable", "6": "update-check",
                  "7": "update-status", "8": "update-disable", "h": "health",
                  "c": "runtime-check", "r": "runtime-repair", "i": "isolation-check",
                  "u": "interface-upgrade", "v": "upgrade-status", "d": "doctor"}[selected]
        installer.main([role, "--state-dir", str(args.state_dir), "--action", action])

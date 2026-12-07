"""Small, local Chinese forms for the existing fixed-account gateway.

The console renders only explicitly public fields. The service modules own
locks, fresh identity checks, credentials, authorization and mutation tickets.
"""
from __future__ import annotations

import re

import multiuser
import oneclick
from provisioning import easy_admin, easy_add_user
from provisioning.common import SetupError


STATES = {"active": "启用", "disabled": "停用", "pending": "待核验", "revoked": "已撤销"}
DEFAULT_LIMITS = {"daily_tokens": 200000, "monthly_cost": "20.00", "max_concurrency": 2, "rpm": 30}
LIMIT_LABELS = {"daily_tokens": "每天 token 限额", "monthly_cost": "每月美元估计费用限额",
                "max_concurrency": "同时处理的请求数", "rpm": "每分钟请求数"}


def _answer(prompt):
    try:
        value = input(prompt).strip()
    except EOFError:
        return None
    return None if value.lower() in {"q", "quit", "exit"} else value


def limits_form(current):
    print("\n直接回车保留括号内的值；任意一步输入 q 返回。费用为美元估计值。")
    result = {}
    for field, minimum, maximum in (("daily_tokens", 1, 10**12), ("monthly_cost", None, None),
                                     ("max_concurrency", 1, 100), ("rpm", 1, 60000)):
        while True:
            value = _answer(f"{LIMIT_LABELS[field]} [{current[field]}]：")
            if value is None:
                return None
            value = value or str(current[field])
            try:
                if field == "monthly_cost":
                    result[field] = multiuser.cost_value(value)
                elif re.fullmatch(r"[0-9]{1,13}", value) and minimum <= int(value) <= maximum:
                    result[field] = int(value)
                else:
                    raise ValueError()
                break
            except ValueError:
                if field == "monthly_cost":
                    print("请输入 0.01–1000000 美元，最多两位小数；输入 q 返回。")
                else:
                    print(f"请输入 {minimum}–{maximum} 的整数；输入 q 返回。")
    return result


def show_user(row, *, visible):
    print("\n用户：" + visible(row["name"]) + " · " + STATES.get(row["status"], "待检查"))
    print("固定账户：" + visible(row.get("account")))
    print("模型范围：" + visible(", ".join(row.get("models", [])), 500))
    for key, label in LIMIT_LABELS.items():
        print(label + "：" + visible(row["limits"][key]))
    print("金额是计量规则使用的估计费用，不能替代上游账单。")


def _show_preview(ticket, *, visible):
    print("\n即将修改用户：" + visible(ticket["user"]["name"]))
    print("固定账户：" + visible(ticket["before"].get("account")))
    action = ticket["action"]
    if action == "limits":
        for key, label in LIMIT_LABELS.items():
            print(label + "：" + visible(ticket["before"]["limits"][key])
                  + " → " + visible(ticket["after"]["limits"][key]))
        print("修改额度会短暂暂停该用户的新请求；已记录的用量不会清零。")
    elif action == "rotate":
        print("旧 Key 将失效。所有设备都要导入新连接文件；稳定用户身份和历史用量保留。")
        if ticket["before"]["status"] == "disabled":
            print("该用户当前停用，换 Key 后仍保持停用。")
    else:
        print("状态：" + STATES.get(ticket["before"]["status"], "待检查") + " → "
              + STATES.get(ticket["after"]["status"], "待检查"))
        if action == "disable":
            print("停止接受该用户的新请求；已经在处理的请求可能继续完成。")
        else:
            print("重新启用前会核对固定账户和授权；不会改绑其他账户。")


def export_connection(record, name, *, visible):
    print("正在核对当前 Key 和模型授权，生成新的私有连接文件……", flush=True)
    filename = easy_admin.export_connection(record, name)
    print("连接文件已生成（仅本人可读写）：\n  " + visible(filename, 1000))
    if record.get("plan", {}).get("mode") == "private":
        print("此安装使用 private 本机入口：连接文件只适用于服务器本机，远端接入尚未准备。")
        print("127.0.0.1 在另一台电脑代表那台电脑自身；需要先配置受支持的可达入口。")
    else:
        print("用于可达的公网 HTTPS 入口时，把文件交给对应用户，在其电脑菜单选择“导入管理员发来的连接文件”。")
    print("文件包含该用户的网关 Key；请通过你信任的私密方式交付。")
    return filename


def _export_after_change(record, name, *, visible):
    try:
        export_connection(record, name, visible=visible)
    except easy_admin.EasyAdminError as error:
        print("用户操作已完成，但连接文件尚未生成。")
        print("下一步：" + visible(error))
        print("处理后，回到该用户的“导出连接文件”重试。")
    except Exception:
        print("用户操作已完成，但连接文件尚未生成。请刷新用户状态后单独重试导出。")


def change_user(record, name, action, *, choose, visible, current=None):
    values = limits_form(current["limits"]) if action == "limits" else None
    if action == "limits" and values is None:
        print("已取消，额度没有修改。")
        return None
    ticket = easy_admin.preview_change(record, name, action, values)
    _show_preview(ticket, visible=visible)
    if choose("确认执行这项修改？", [("1", "确认执行"), ("0", "取消，保持原状")], default="0") != "1":
        print("已取消，没有执行这项修改。")
        return None
    result = easy_admin.apply_change(record, ticket)
    print("操作已完成。用户状态：" + STATES.get(result["user"]["status"], "待检查"))
    if result.get("connection_export_required") and result["user"]["status"] == "active":
        _export_after_change(record, name, visible=visible)
    return result


def show_usage(record, name, *, choose, visible):
    periods = {"1": ("today", "今天"), "2": ("7d", "最近 7 天"),
               "3": ("30d", "最近 30 天"), "4": ("all", "全部记录")}
    selected = choose("查看哪个时段？", [(key, label) for key, (_, label) in periods.items()] + [("0", "返回")], default="1")
    if selected not in periods:
        return None
    report = easy_admin.usage(record, name, period=periods[selected][0])
    print("\n用户 " + visible(name) + " · " + periods[selected][1])
    for key, label in (("requests", "已结算请求数"), ("successful_requests", "成功请求"),
                       ("failures", "失败请求"), ("canceled_requests", "已取消请求"),
                       ("retried_requests", "成功且发生过重试的请求"),
                       ("total_recorded_tokens", "已记录 token 总量")):
        print(label + "：" + visible(report.get(key)))
    cost = report.get("estimated_cost_usd")
    print("已知价格记录的估计费用：" + ("未知" if cost is None else "$" + visible(cost)))
    if report.get("unpriced_rows"):
        print("未定价记录数：" + visible(report["unpriced_rows"]) + "；这些记录尚未计入金额。")
    print("查询时段采用 Red Magic 网关服务的本地时间。入口拒绝和未结算请求不在这里；不能据此推算精确剩余额度。")
    print("费用估计随有效价格设置而变，不能替代供应商账单；没有记录也不证明上游没有消耗。")
    return report


def _apply_new_user(record, plan, *, visible):
    api_key = None
    if easy_add_user.needs_credential(record, plan):
        print("请提供这个用户获授权的 Anthropic Console API Key，输入时不显示；输入 q 取消。")
        try:
            api_key = oneclick.credential(None, "上游 API Key")
        except SetupError:
            print("没有读到可用的隐藏凭证，尚未提交；可在“继续未完成的新增用户”重试。")
            return None
        if api_key.lower() in {"q", "quit", "exit"}:
            print("已取消提交，原计划保留供下次继续。")
            return None
    try:
        result = easy_add_user.apply(record, plan, api_key)
    finally:
        api_key = None
    if result.get("status") == "completed":
        print("用户已创建并完成固定授权。现在生成供这个用户导入的连接文件。")
        _export_after_change(record, plan["name"], visible=visible)
    else:
        print("这项新增任务尚未完成。")
        print("下一步：" + visible(result.get("message", "保留现有记录，选择继续任务查看核验结果。")))
        print("恢复只会继续本任务；不会重建同名账户或自动启用后来停用的用户。")
    return result


def add_user(record, *, choose, visible):
    print("\n为一位用户建立固定授权。名称只能包含小写字母、数字、_、-，以字母开头。")
    while True:
        name = _answer("新用户名（1–32 位，输入 q 返回）：")
        if name is None:
            return None
        try:
            multiuser.name_ok(name)
            break
        except ValueError:
            print("名称格式不正确，请重新输入。")
    limits = limits_form(DEFAULT_LIMITS)
    if limits is None:
        return None
    print("\n将新增用户：" + visible(name))
    for key, label in LIMIT_LABELS.items():
        print(label + "：" + visible(limits[key]))
    print("下一步录入其获授权的 Console API Key，并建立固定账户绑定。")
    print("该入口不接收 Pro/Max 订阅 OAuth；新增和检查不会发送模型推理。")
    if choose("确认创建这项任务？", [("1", "确认，继续录入"), ("0", "取消")], default="0") != "1":
        return None
    plan = easy_add_user.prepare(record, name, limits)
    return _apply_new_user(record, plan, visible=visible)


def resume_new_user(record, *, choose, visible):
    items = easy_add_user.list_operations(record)
    if not items:
        print("没有待继续的新增用户任务。")
        return None
    options = [(str(i), visible(item["name"]) + " · 待核验或继续") for i, item in enumerate(items, 1)]
    selected = choose("选择原任务", [*options, ("0", "返回")])
    if selected == "0":
        return None
    plan = items[int(selected) - 1]["plan"]
    print("\n沿用原任务中的用户：" + visible(plan["name"]))
    for key, label in LIMIT_LABELS.items():
        print(label + "：" + visible(plan["limits"][key]))
    print("这些是创建计划；若用户后来改了 Key、限额或状态，恢复会保留后来设置。")
    if choose("核验并继续这个原任务？", [("1", "确认继续"), ("0", "返回")], default="0") != "1":
        return None
    return _apply_new_user(record, plan, visible=visible)


def _failure(error, *, visible):
    if isinstance(error, (easy_admin.EasyAdminError, easy_add_user.EasyAddUserError)):
        print("\n下一步：" + visible(error))
    else:
        print("\n操作尚未完成。请刷新用户状态后核验；原记录保留，错误正文和 Key 不会显示。")


def user_menu(record, selected_user, *, choose, visible):
    name, stable_id = selected_user["name"], selected_user["key_id"]
    while True:
        users = easy_admin.list_users(record)
        current = next((row for row in users if row["name"] == name), None)
        if current is None or current["key_id"] != stable_id:
            print("这个用户的稳定身份已变化，请返回用户列表重新选择。")
            return
        show_user(current, visible=visible)
        options = [("1", "查看用量")] if stable_id else []
        if current["status"] in {"active", "disabled"}:
            options += [("2", "调整额度和并发"),
                        ("3", "停用这个用户" if current["status"] == "active" else "启用这个用户"),
                        ("4", "更换网关 Key")]
        if current["status"] == "active":
            options.append(("5", "导出连接文件"))
        options.append(("0", "返回用户列表"))
        selected = choose("用户操作", options)
        if selected == "0":
            return
        try:
            if selected == "1":
                show_usage(record, name, choose=choose, visible=visible)
            elif selected == "5":
                export_connection(record, name, visible=visible)
            else:
                action = {"2": "limits", "3": "disable" if current["status"] == "active" else "enable", "4": "rotate"}[selected]
                change_user(record, name, action, choose=choose, visible=visible, current=current)
        except Exception as error:
            _failure(error, visible=visible)


def run(record, *, choose, visible):
    while True:
        users = easy_admin.list_users(record)
        print("\n当前网关：" + visible(record["target"]["gateway_root"], 1000))
        print("用户状态和额度为当前配置值。实际消耗请进入用户后查看用量。")
        options = [(str(i), visible(row["name"]) + " · " + STATES.get(row["status"], "待检查"))
                   for i, row in enumerate(users, 1)]
        options.extend([("n", "新增用户"), ("r", "继续未完成的新增用户"), ("0", "返回维护菜单")])
        selected = choose("用户管理：选择用户或操作", options)
        if selected == "0":
            return
        try:
            if selected == "n":
                add_user(record, choose=choose, visible=visible)
            elif selected == "r":
                resume_new_user(record, choose=choose, visible=visible)
            else:
                user_menu(record, users[int(selected) - 1], choose=choose, visible=visible)
        except Exception as error:
            _failure(error, visible=visible)

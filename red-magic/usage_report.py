"""Per-user reports from Magpie's *documented native CSV*, stdlib only.

The input is the stdout of ``magpie usage --csv PERIOD``. Its native exporter
is ``CSVHeader`` / ``WriteCSV`` in:
https://github.com/yetone/magpie/blob/main/internal/usage/ledger.go
(inspected 2026-11-14). Empty cost_usd means unpriced; handed_on is an attempt
whose request continued on another attempt, not an additional request.

This module deliberately does not infer a bill, reconstruct missing token
usage, read credentials, or export request bodies and upstream account names.
"""
from __future__ import annotations

import csv
import datetime as dt
from decimal import Decimal, InvalidOperation, localcontext
import io
import re


class UsageReportError(ValueError):
    """The native export cannot be safely attributed or interpreted."""


PERIODS = frozenset({"today", "7d", "30d", "all"})
TOKEN_COLUMNS = (
    "input_tokens", "output_tokens", "cache_write_tokens", "cache_read_tokens",
    "reasoning_tokens",
)
PRIMARY_TOKEN_COLUMNS = TOKEN_COLUMNS[:4]
# A whitelist is intentional. A later Magpie release adding private metadata
# to its native CSV must not silently add it to a per-user download.
SAFE_CSV_COLUMNS = (
    "time", "provider", "model", "requested_model", "served_model",
    *TOKEN_COLUMNS, "cost_usd", "duration_ms", "status", "error", "rejected",
    "tries", "handed_on", "caller_key_id", "caller_key_name",
)
REQUIRED_COLUMNS = frozenset(SAFE_CSV_COLUMNS)
MAX_CSV_BYTES = 64 * 1024 * 1024
MAX_ROWS = 1_000_000
MAX_CELL_CHARS = 65536
INTEGER_RE = re.compile(r"[0-9]{1,18}\Z")
DECIMAL_RE = re.compile(r"[0-9]{1,18}(?:\.[0-9]{1,18})?\Z")
IDENTITY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")


def _identity(value: str) -> None:
    if not isinstance(value, str) or not IDENTITY_RE.fullmatch(value):
        raise UsageReportError("Gateway Key ID 格式无效；请使用用户记录中的稳定 ID。")


def _integer(value: str, name: str, row_number: int, *, empty=False) -> int | None:
    if value == "" and empty:
        return None
    if not INTEGER_RE.fullmatch(value):
        raise UsageReportError(f"用量 CSV 第 {row_number} 行的 {name} 不是有效非负整数。")
    return int(value)


def _boolean(value: str, name: str, row_number: int) -> bool:
    # These are strconv.FormatBool values, not truthy arbitrary strings.
    if value not in {"true", "false"}:
        raise UsageReportError(f"用量 CSV 第 {row_number} 行的 {name} 不是 true/false。")
    return value == "true"


def _money(value: str, row_number: int) -> Decimal | None:
    if value == "":
        return None
    if not DECIMAL_RE.fullmatch(value):
        raise UsageReportError(f"用量 CSV 第 {row_number} 行的 cost_usd 不是有效非负小数。")
    try:
        number = Decimal(value)
    except InvalidOperation:
        raise UsageReportError(f"用量 CSV 第 {row_number} 行的 cost_usd 无法解析。") from None
    if not number.is_finite() or number < 0:
        raise UsageReportError(f"用量 CSV 第 {row_number} 行的 cost_usd 无效。")
    return number


def _checked_row(row: dict[str, str], row_number: int) -> dict:
    result = {name: row[name] for name in SAFE_CSV_COLUMNS}
    for name in ("provider", "model", "requested_model", "served_model", "caller_key_id", "caller_key_name"):
        if len(result[name]) > 1024 or any(ord(c) < 32 or ord(c) == 127 for c in result[name]):
            raise UsageReportError(f"用量 CSV 第 {row_number} 行的 {name} 含无效控制字符或过长文本。")
    try:
        timestamp = dt.datetime.fromisoformat(row["time"].replace("Z", "+00:00"))
    except ValueError:
        raise UsageReportError(f"用量 CSV 第 {row_number} 行的 time 不是有效时间。") from None
    if timestamp.tzinfo is None:
        raise UsageReportError(f"用量 CSV 第 {row_number} 行的 time 缺少时区。")
    for name in TOKEN_COLUMNS + ("duration_ms", "status"):
        result[name] = _integer(row[name], name, row_number)
    if result["status"] != 0 and not 100 <= result["status"] <= 599:
        raise UsageReportError(f"用量 CSV 第 {row_number} 行的 status 超出 HTTP 状态范围。")
    for name in ("error", "rejected", "handed_on"):
        result[name] = _boolean(row[name], name, row_number)
    result["tries"] = _integer(row["tries"], "tries", row_number, empty=True)
    result["cost_usd"] = _money(row["cost_usd"], row_number)
    # Reasoning is part of output, and cache-write TTL columns split the
    # already-recorded cache_write_tokens. Neither is added to total twice.
    result["total_recorded_tokens"] = sum(result[name] for name in PRIMARY_TOKEN_COLUMNS)
    return result


def _rows(csv_text: str, caller_key_id: str) -> list[dict]:
    _identity(caller_key_id)
    if not isinstance(csv_text, str):
        raise UsageReportError("用量导出必须为解码后的 CSV 文本。")
    if len(csv_text.encode("utf-8")) > MAX_CSV_BYTES:
        raise UsageReportError("用量 CSV 超过 64 MiB；请缩短查询时间范围。")
    if not csv_text:
        raise UsageReportError("Magpie 返回了空导出；不能把无法读取当成用量为零。")
    reader = csv.reader(io.StringIO(csv_text.removeprefix("\ufeff"), newline=""), strict=True)
    try:
        header = next(reader)
        if not header or len(header) != len(set(header)):
            raise UsageReportError("用量 CSV 表头为空或存在重复列。")
        missing = REQUIRED_COLUMNS - set(header)
        if missing:
            # Only our fixed, known column names enter the error message.
            raise UsageReportError("用量 CSV 缺少必要列：" + ", ".join(sorted(missing)) + "；请检查 Magpie 版本。")
        rows = []
        for count, cells in enumerate(reader, 1):
            if count > MAX_ROWS:
                raise UsageReportError("用量 CSV 超过允许行数；请缩短查询时间范围。")
            if len(cells) != len(header):
                raise UsageReportError(f"用量 CSV 第 {reader.line_num} 行的列数与表头不符。")
            if any(len(cell) > MAX_CELL_CHARS for cell in cells):
                raise UsageReportError(f"用量 CSV 第 {reader.line_num} 行的单元格过长。")
            row = dict(zip(header, cells))
            # Never attribute by a mutable name or a substring. Unattributed
            # records and every other tenant's rows remain outside this report.
            if row["caller_key_id"] == caller_key_id:
                rows.append(_checked_row(row, reader.line_num))
        return rows
    except (csv.Error, StopIteration):
        raise UsageReportError("Magpie 用量 CSV 结构无法解析；未生成统计结果。") from None


def _summary(rows: list[dict]) -> dict:
    final = [row for row in rows if not row["handed_on"]]
    priced = [row["cost_usd"] for row in rows if row["cost_usd"] is not None]
    with localcontext() as context:
        context.prec = 64
        cost = sum(priced, Decimal("0.000000"))
    return {
        "rows": len(rows),
        "requests": len(final),
        "failures": sum(row["error"] for row in final),
        "canceled_requests": sum(row["status"] == 499 for row in final),
        "successful_requests": sum(not row["error"] and row["status"] != 499 for row in final),
        "retried_requests": sum(not row["error"] and row["status"] != 499 and (row["tries"] or 0) > 1 for row in final),
        "handed_on_rows": len(rows) - len(final),
        "locally_rejected_requests": sum(row["rejected"] for row in final),
        **{name: sum(row[name] for row in rows) for name in TOKEN_COLUMNS},
        "total_recorded_tokens": sum(row["total_recorded_tokens"] for row in rows),
        "estimated_cost_usd": format(cost, "f") if priced else ("0.000000" if not rows else None),
        "priced_rows": len(priced),
        "unpriced_rows": len(rows) - len(priced),
        "zero_token_rows": sum(row["total_recorded_tokens"] == 0 for row in rows),
    }


def build_report(csv_text: str, caller_key_id: str, user_name: str, period: str) -> dict:
    """Return JSON-serializable totals for one stable key identity.

    PERIOD labels the window already selected by Magpie. No local timezone
    conversion or additional date filtering is applied. Costs are decimal
    strings, preserving the native CSV's six-decimal estimates without float
    arithmetic. ``None`` means every matched row has an unknown cost.
    """
    if period not in PERIODS:
        raise UsageReportError("用量时间范围必须为 today、7d、30d 或 all。")
    if not isinstance(user_name, str) or not user_name or len(user_name) > 128 or any(ord(c) < 32 or ord(c) == 127 for c in user_name):
        raise UsageReportError("用量报告的用户名无效。")
    rows = _rows(csv_text, caller_key_id)
    summary = _summary(rows)
    models: dict[tuple[str, str], list[dict]] = {}
    for row in rows:
        models.setdefault((row["provider"], row["model"]), []).append(row)
    notes = [
        "仅包含该 Gateway Key ID 的记录；密钥轮换保留 ID，因此历史连续。",
        "请求数以最终结果行计算；handed_on 重试尝试不另计请求，其记录的 token 和费用仍计入。",
        "金额为 Red Magic 网关服务当前有效价格计算的美元估算，历史价格设置改变会重算，不能代替供应商账单。",
        "token 总量仅相加输入、输出、缓存写入和缓存读取；推理 token 已包含在输出中。",
        "CSV 不提供 token 计量完整性标志；记录为 0 可能是零用量或未记录，不能据此断言没有消耗。",
        "入口拒绝、尚未结算的请求不在 Red Magic 网关服务的完成记录中；查询期采用网关服务本地时间。",
    ]
    if summary["unpriced_rows"]:
        notes.append(f"有 {summary['unpriced_rows']} 条尝试记录没有已知价格；金额仅为其余记录的小计。")
    if not rows:
        notes.append("该时间范围没有找到属于此 Key ID 的记录；这不证明上游账户没有其他用量。")
    return {
        "schema": 1,
        "user": user_name,
        "caller_key_id": caller_key_id,
        "period": period,
        "source": "magpie usage --csv",
        "currency": "USD",
        **summary,
        "by_model": [
            {"provider": provider, "model": model, **_summary(group)}
            for (provider, model), group in sorted(models.items())
        ],
        "notes": notes,
    }


def _safe_cell(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, Decimal):
        return format(value, "f")
    text = str(value)
    # Quoting by csv.writer alone does not stop spreadsheet formulas. Prefix
    # suspect textual cells, including whitespace before a formula marker.
    if text.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def filtered_csv(csv_text: str, caller_key_id: str) -> str:
    """Export only one key's safe metadata columns, with formula protection.

    Unknown prices stay empty. No host, upstream account/key identity, session,
    error message, prompt, response, or unrecognized future column is copied.
    """
    rows = _rows(csv_text, caller_key_id)
    out = io.StringIO(newline="")
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(SAFE_CSV_COLUMNS)
    for row in rows:
        writer.writerow([_safe_cell(row[name]) for name in SAFE_CSV_COLUMNS])
    return out.getvalue()

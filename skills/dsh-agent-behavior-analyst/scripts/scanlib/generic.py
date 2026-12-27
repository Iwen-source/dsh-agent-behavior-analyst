"""Fallback analysis for generic JSONL / JSON / plain-text transcripts.

The generic path can never be as precise as the DSH adapter: without a
documented envelope there is no ``isError`` flag and no callId join, so
failures are graded hard / soft and reported separately.
"""

from __future__ import annotations

import difflib
import re
from collections import Counter, defaultdict
from typing import Any, Iterable

from .model import KEEP_TEXT_CHARS, canonical, fingerprint, leaves, norm_error
from .redact import clip, redact, redact_credentials
from .rules import DEFAULTS

TOOL_KEYS = ("tool", "tool_name", "toolname", "function", "function_name", "action", "command", "cmd")
TOOL_ROLES = ("tool", "function", "observation", "tool_result", "tool_call", "tool_use")
# "name" 单独出现时含义模糊（可能是代理名、系统名），只在看起来像工具事件时才认。
NAME_IF_TOOLISH = ("name", "recipient_name")
ARGS_KEYS = ("input", "arguments", "args", "params", "parameters", "payload", "tool_input")
ROLE_KEYS = ("role", "speaker", "author", "from", "sender")
TEXT_KEYS = ("content", "text", "message", "output", "body")
STATUS_KEYS = ("status", "state", "ok", "success", "iserror", "is_error", "error", "error_code")

SOFT_ERROR_PATTERNS = re.compile(
    r"^\s*(?:\W{0,3})(?:error|failed|failure|exception|traceback|fatal|denied|"
    r"no such file|not found|timed out|timeout|cannot|can't|unable|invalid|"
    r"失败|报错|异常|错误|拒绝|超时|无效|不存在|无法)",
    re.I,
)

USER_ROLES = ("user", "human")


def _first(fields, keys):
    for key in keys:
        if fields.get(key) not in (None, ""):
            return fields[key]
    return None


def _hard_failure(fields):
    """Only explicit status fields count; text is never a hard failure."""
    for key in ("iserror", "is_error"):
        value = fields.get(key)
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.strip().lower() in ("true", "false"):
            return value.strip().lower() == "true"
    for key in ("ok", "success"):
        value = fields.get(key)
        if isinstance(value, bool) and not value:
            return True
    status = fields.get("status") or fields.get("state")
    if isinstance(status, str) and status.strip().lower() in (
            "error", "failed", "failure", "timeout", "cancelled", "aborted", "denied"):
        return True
    for key in ("error", "error_code"):
        value = fields.get(key)
        if value not in (None, "", False, 0, "0", "none", "null"):
            return True
    return False


def _soft_mention(fields):
    for key in TEXT_KEYS:
        value = fields.get(key)
        if not isinstance(value, str):
            continue
        if SOFT_ERROR_PATTERNS.match(value.strip()[:200]):
            return True
    return False


def analyse_generic(
    events: Iterable[dict[str, Any]],
    top: int = 12,
    *,
    mask_credentials: bool = False,
    thresholds: dict[str, Any] | None = None,
) -> dict[str, Any]:
    th = dict(DEFAULTS)
    th.update({k: v for k, v in (thresholds or {}).items() if k in th})
    calls = []
    user_turns = []
    soft_mentions = []
    types = Counter()
    events = list(events)
    for event in events:
        if isinstance(event, dict) and isinstance(event.get("type"), str):
            types[event["type"]] += 1

    for index, event in enumerate(events, start=1):
        if not isinstance(event, dict):
            continue
        line = event.get("_line", index)
        fields = leaves(event)
        tool = _first(fields, TOOL_KEYS)
        role = str(_first(fields, ROLE_KEYS) or "").lower()
        text = _first(fields, TEXT_KEYS)
        if tool is None:
            name = _first(fields, NAME_IF_TOOLISH)
            toolish = (role in TOOL_ROLES
                       or any(key in fields for key in ARGS_KEYS)
                       or any(key in fields for key in STATUS_KEYS))
            if name and toolish:
                tool = name
        hard = _hard_failure(fields)
        soft = (not hard) and _soft_mention(fields)
        if soft:
            snippet = text or event
            if mask_credentials:
                snippet = redact(snippet, clean_text=redact_credentials)
            soft_mentions.append({"line": line, "text": clip(str(snippet), 160)})

        if tool:
            name = clip(str(tool), 60)
            args = _first(fields, ARGS_KEYS)
            displayed_args = args
            if mask_credentials:
                displayed_args = redact(args, clean_text=redact_credentials)
            args_text = canonical(displayed_args) if displayed_args is not None else ""
            raw_text = str(text or "")
            error_text = redact(raw_text, clean_text=redact_credentials) if mask_credentials else raw_text
            calls.append({"line": line, "name": name,
                          "fp": fingerprint(name, args),
                          "args": clip(args_text, 200),
                          "error_text": clip(error_text, 400),
                          "hard": hard, "soft": soft,
                          "size": len(raw_text)})
        elif role in USER_ROLES and text:
            # 与 dsh 适配器同规矩：先脱敏再截断，chars 记原文长度。
            raw_user = str(text)
            clean_user = redact(raw_user, clean_text=redact_credentials) if mask_credentials else raw_user
            user_turns.append({"line": line, "text": clean_user[:KEEP_TEXT_CHARS],
                               "chars": len(raw_user)})

    per_tool = {}
    biggest = {"line": None, "seq": None, "tool": None, "chars": 0}
    result_sizes = []
    for call in calls:
        stat = per_tool.setdefault(call["name"], {"name": call["name"], "calls": 0,
                                                 "errors": 0, "sizes": []})
        stat["calls"] += 1
        stat["sizes"].append(call["size"])
        result_sizes.append(call["size"])
        if call["size"] > biggest["chars"]:
            biggest = {"line": call["line"], "seq": None,
                       "tool": call["name"], "chars": call["size"]}
        if call["hard"]:
            stat["errors"] += 1
    tools = sorted(per_tool.values(), key=lambda s: (-s["calls"], s["name"]))
    for stat in tools:
        stat["paired"] = stat["calls"]
        stat["error_pct"] = round(100.0 * stat["errors"] / stat["calls"], 1) if stat["calls"] else 0.0
        del stat["sizes"]

    groups = defaultdict(list)
    for call in calls:
        groups[(call["name"], call["fp"])].append(call)
    loops = []
    for (name, _fp), items in groups.items():
        if len(items) < 2:
            continue
        loops.append({"name": name, "count": len(items),
                      "errors": sum(1 for item in items if item["hard"]),
                      "first_line": items[0]["line"], "last_line": items[-1]["line"],
                      "turn": None, "args": items[0]["args"],
                      "all_failed": all(item["hard"] for item in items)})
    loops.sort(key=lambda row: (-row["count"], row["name"]))

    hard_errors = [call for call in calls if call["hard"]]
    clusters = []
    # 聚类键用"错误正文"而不是调用参数：同一参数失败与不同参数失败不是同一类故障
    # 只按错误正文聚类；正文缺失时记"未提供错误信息"，绝不回退到参数——
    # 参数相同的两次失败未必是同一个错误，按参数聚类会把不同故障合并成一条。
    keys = (norm_error(call.get("error_text") or "<未提供错误信息>") for call in hard_errors)
    for norm, count in Counter(keys).most_common(30):
        if norm:
            clusters.append({"count": count, "error": clip(norm, 220)})

    sizes = sorted(result_sizes)
    users = [{"line": user["line"], "turn": None,
              "chars": user.get("chars") or len(user["text"]),
              "text": clip(user["text"], 300)} for user in user_turns]

    # 与 dsh.py 一致：用 SequenceMatcher 处理纯中文无空格重复句，并保留原文摘录。
    repeats = []
    seen = []
    for user in user_turns:
        key = re.sub(r"\s+", "", user["text"]).lower()[:1500]
        if len(key) >= 12:
            matcher = difflib.SequenceMatcher(None, key, "")
            for line, other, other_text in seen[-50:]:
                matcher.set_seq2(other)
                if matcher.real_quick_ratio() < 0.80 or matcher.quick_ratio() < 0.80:
                    continue
                ratio = matcher.ratio()
                if ratio >= 0.80:
                    repeats.append({
                        "from_line": line, "to_line": user["line"],
                        "from_text": clip(other_text, 140),
                        "to_text": clip(user["text"], 140),
                        "similarity": round(ratio, 2),
                    })
                    break
            seen.append((user["line"], key, user["text"]))

    adequacy_reasons = []
    if len(events) < 20:
        adequacy_reasons.append("事件数 < 20")
    if len(calls) < 3:
        adequacy_reasons.append("工具调用 < 3")
    verdict = "insufficient" if adequacy_reasons else "ok"

    hard_total = len(hard_errors)
    signals = []
    if calls and hard_total / len(calls) >= th.get("error_rate_high", 0.15):
        min_calls = th.get("min_calls_rate", 20)
        if len(calls) >= min_calls:
            signals.append({"severity": "hard", "dimension": "工具效率",
                            "label": "显式失败状态偏多", "line": None,
                            "note": "%d/%d 条工具事件带失败状态" % (hard_total, len(calls))})
        else:
            signals.append({"severity": "soft", "dimension": "工具效率",
                            "label": "显式失败状态偏多", "line": None,
                            "note": "%d/%d 条工具事件带失败状态（样本 %d < %d，仅软信号）"
                            % (hard_total, len(calls), len(calls), min_calls)})
    for loop in loops[:5]:
        if loop["count"] >= th.get("loop_hard", 2) and loop["all_failed"]:
            signals.append({
                "severity": "hard",
                "dimension": "无效重试",
                "label": "同一工具调用重复", "line": loop["first_line"],
                "note": "%s ×%d" % (loop["name"], loop["count"]),
            })
        elif loop["count"] >= th.get("loop_soft", 3):
            signals.append({
                "severity": "soft",
                "dimension": "工具效率",
                "label": "同一工具调用重复", "line": loop["first_line"],
                "note": "%s ×%d" % (loop["name"], loop["count"]),
            })
    if soft_mentions:
        signals.append({"severity": "soft", "dimension": "工具效率",
                        "label": "返回体疑似报错（文本信号）", "line": soft_mentions[0]["line"],
                        "note": "共 %d 条，只作复核线索" % len(soft_mentions)})

    return {
        "format": "generic",
        "session": {},
        "model": {},
        "counts": {
            "events": len(events), "llm_calls": 0,
            "tool_calls": len(calls), "tool_errors": hard_total,
            "paired": len(calls), "unpaired": 0,
            "error_pct": round(100.0 * hard_total / len(calls), 1) if calls else 0.0,
            "steps": 0, "turns": 0,
            "result_bytes_median": sizes[len(sizes) // 2] if sizes else 0,
            "result_bytes_p95": sizes[int(round(0.95 * (len(sizes) - 1)))] if sizes else 0,
            "system_prompt_chars": 0,
        },
        "event_types": [{"type": key, "count": count} for key, count in types.most_common()],
        "adequacy": {"events": len(events), "tool_calls": len(calls),
                     "turns": 0, "llm_calls": 0,
                     "verdict": verdict, "reasons": adequacy_reasons},
        "integrity": {"event_types": 0, "seq_breaks": 0, "results_without_call": 0,
                      "calls_without_result": 0, "duplicate_results": 0,
                      "bad_arguments": 0, "missing_expected": []},
        "tools": tools, "tools_all": tools,
        "ptc": {"calls": 0, "roots": 0, "errors": 0, "tools": []},
        "usage": {"samples": 0, "prompt_max": 0, "prompt_median": 0,
                  "hit_pct": 0.0, "context_window": 0, "peak_pct": None},
        "largest_result": biggest,
        "turns": [], "turn_reasons": {}, "peak_jumps": [],
        "retries": [], "retry_count": 0, "attempt_errors": [],
        "approvals": [], "approval_count": 0, "approval_rejected": 0,
        "compactions": [], "prunes": [],
        "jobs": [], "job_failed": [], "subagents": [], "delegation_calls": [],
        "users": users, "user_count": len(users), "user_repeats": repeats,
        "constraints": [],
        "loops": loops, "loop_count": len(loops),
        "serial": {"one_call_steps": 0, "serial_runs": 0, "examples": []},
        "error_clusters": clusters,
        "gaps": [], "read_repeats": [],
        "soft_mentions": soft_mentions,
        "signals": signals,
    }

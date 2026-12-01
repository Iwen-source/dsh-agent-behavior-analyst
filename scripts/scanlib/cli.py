"""Command line entry point.

    dsh-log-scan <source> [--format md|json] [--out FILE] [--top N]
    dsh-log-scan <dir> --list
    dsh-log-scan <source> --check
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from itertools import chain
from pathlib import Path

from . import __version__
from .dsh import DshAnalyser
from .generic import analyse_generic
from .model import event_meta, iter_events, looks_like_dsh
from .reader import open_text
from .redact import redact, redact_str
from .render import human_bytes, render_json, render_markdown, table
from .rules import DEFAULTS, evaluate

SESSION_SUFFIXES = {".zstd", ".zst", ".jsonl", ".json", ".log", ".txt", ".gz"}
DETECT_SAMPLE = 50
LIST_LIMIT = 200


class ScanError(RuntimeError):
    pass


SESSION_NAMES = ("session.v4.jsonl.zstd", "session.v4.jsonl", "session.jsonl.zstd",
                 "session.jsonl", "session.v4.json", "session.json")


def resolve_dir_source(path):
    """目录 → 目录里的会话文件。DSH 的会话目录名是 session-xxxx，直接传目录很自然。"""
    for name in SESSION_NAMES:
        candidate = Path(path) / name
        if candidate.is_file():
            return str(candidate)
    found = sorted(Path(path).glob("*.jsonl*")) + sorted(Path(path).glob("*.json"))
    if len(found) > 1:
        names = "、".join(item.name for item in found[:8])
        raise ScanError("目录里有 %d 份候选日志，无法确定扫哪一份：%s。"
                        "请指定其中一个文件，或先用 --list 看各会话概况"
                        % (len(found), names))
    if found:
        return str(found[0])
    raise ScanError("目录里没有会话文件：%s（用 --list 看目录，或指定到 session.v4.jsonl.zstd）" % path)


def scan(src, top=12, thresholds=None, children=None, link=False, *, mask_credentials=False):
    """Analyse one source. Returns (report, evaluation, meta)."""
    if src != "-" and Path(src).is_dir():
        src = resolve_dir_source(src)
    # 阈值只有一个来源：rules.DEFAULTS。这里补全，信号表与规则表才不会各用一套默认值。
    merged = dict(DEFAULTS)
    merged.update({k: v for k, v in (thresholds or {}).items() if k in merged})
    thresholds = merged
    started = time.time()
    meta = {"path": "<stdin>" if src == "-" else str(src), "bytes": 0}
    with open_text(src) as (handle, info):
        meta.update({k: v for k, v in info.items() if k != "source"})
        meta["syntax"] = None
        meta["bad_lines"] = 0
        if src != "-":
            try:
                meta["bytes"] = Path(src).stat().st_size
            except OSError:
                meta["bytes"] = 0
        iterator = iter_events(handle, meta)
        head = []
        for event in iterator:
            head.append(event)
            if len(head) >= DETECT_SAMPLE:
                break
        if looks_like_dsh(head):
            analyser = DshAnalyser(mask_credentials=mask_credentials)
            for event in head:
                analyser.feed(event)
            for event in iterator:
                analyser.feed(event)
            report = analyser.report(top=top, thresholds=thresholds, children=children)
        else:
            report = analyse_generic(chain(head, iterator), top=top,
                                     mask_credentials=mask_credentials)
    if link:
        try:
            children = link_children(src, report)
            report["children"] = children
            report["delegation"]["children_linked"] = len(children)
            total = round(sum(float(row.get("duration_s") or 0) for row in children), 1)
            span = (report.get("session") or {}).get("span_s")
            report["delegation"]["child_time_s"] = total
            report["delegation"]["parent_span_s"] = span
            report["delegation"]["child_time_pct"] = round(100.0 * total / span, 1) if span else None
            child_turns = sum(int(row.get("turns") or 0) for row in children)
            # 父会话的 counts 只统计本文件里的事件，子代理是独立文件，不能从里面减。
            # 减法会把“父 1 轮 + 子 6 轮”报成“父会话没记 turn/start”。
            parent_turns = int(report["counts"]["turns"])
            report["delegation"]["turns"] = parent_turns
            report["delegation"]["child_turns"] = child_turns
            report["delegation"]["turns_total"] = parent_turns + child_turns
            if not children:
                report["delegation"]["link_note"] = (
                    "同目录下没有找到子会话文件（没有首行 parentSession 指向本会话的会话）。"
                    "本部署可能把子代理记在日志内（subagent/descriptor、job/settled），"
                    "第五维按日志内事件评估，不要据此判“没用子代理”。")
        except OSError as exc:
            report["delegation"]["link_note"] = "关联子会话失败：%s" % exc
    report["format_detail"] = {
        "mode": meta.get("mode"), "decoder": meta.get("decoder"),
        "syntax": meta.get("syntax"), "bad_lines": meta.get("bad_lines", 0),
    }
    evaluation = evaluate(report, thresholds)
    meta["elapsed_s"] = round(time.time() - started, 3)
    meta["generated_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
    meta["top"] = top
    return report, evaluation, meta


def mask_paths(text):
    """把文本里的绝对路径整体替换成 <path>，用于确实要对外分享的报告。

    报告里的路径通常包在反引号里（表格单元格、证据锚点），也可能裸在句子里。
    先处理反引号内的，再处理不带空格的裸路径——带空格的 Windows 路径只能靠反引号识别，
    这也是报告模板坚持给路径加反引号的原因。
    """
    def _quoted(match):
        inner = match.group(1)
        if re.match(r"(?:[A-Za-z]:[\\/]|\\\\|/)", inner):
            return "<path>"
        return match.group(0)

    text = re.sub(r"`([^`\n]+)`", _quoted, text)
    text = re.sub(r"[A-Za-z]:[\\/][^\s\"'`;,|)]+", "<path>", text)
    text = re.sub(r"\\\\[^\s\"'`;,|)]+", "<path>", text)
    return re.sub(r"/(?:home|Users|mnt|opt|srv|var|tmp)/[^\s\"'`;,|)]+", "<path>", text)


def mask_path(value, keep=2):
    r"""把绝对路径压成 `盘符\...\末两级`，用于可直接分享的自检输出。"""
    text = str(value or "")
    if not text:
        return text
    parts = [part for part in text.replace("/", "\\").split("\\") if part]
    if len(parts) <= keep + 1:
        return text
    head = parts[0].rstrip(":") + ":\\" if len(parts[0]) == 2 and parts[0][1] == ":" else parts[0] + "\\"
    return head + "...\\" + "\\".join(parts[-keep:])


def check(src, mask=False):
    """Integrity self-check: what the reader saw and what is missing."""
    if str(src) != "-" and Path(src).is_dir():
        raise ScanError("--check 只接受单个日志文件；目录请用 --list 先看各会话概况")
    report, evaluation, meta = scan(src, top=0)
    integrity = report.get("integrity") or {}
    rows = [
        ["文件", mask_path(meta["path"]) if mask else meta["path"]],
        ["大小", "—" if str(src) == "-" else human_bytes(meta["bytes"])],
        ["解码", meta.get("decoder")],
        ["语法", meta.get("syntax")],
        ["格式", report["format"]],
        ["事件", report["counts"]["events"]],
        ["坏行", meta.get("bad_lines", 0)],
        ["工具调用", report["counts"]["tool_calls"]],
        ["未配对调用", integrity.get("calls_without_result", 0)],
        ["在途调用", integrity.get("in_flight", 0)],
        ["重复结果", integrity.get("duplicate_results", 0)],
        ["seq 回退", integrity.get("seq_breaks", 0)],
        ["缺事件", "、".join(integrity.get("missing_expected") or []) or "无"],
        ["参数非法", integrity.get("bad_arguments", 0)],
        ["样本判定", (report.get("adequacy") or {}).get("verdict")],
    ]
    problems = []
    if not report["counts"]["events"]:
        problems.append("没有读到任何事件")
    if meta.get("bad_lines"):
        problems.append("%d 行 JSON 解析失败" % meta["bad_lines"])
    if integrity.get("missing_expected"):
        problems.append("缺少事件：" + "、".join(integrity["missing_expected"]))
    if (report.get("adequacy") or {}).get("verdict") == "insufficient":
        problems.append("样本不足，不能下行为结论")
    return table(["项", "值"], rows), problems


def count_files(target):
    path = Path(target)
    if path.is_file():
        return 1
    if not path.is_dir():
        return 0
    return sum(1 for item in path.rglob("*")
               if item.is_file() and item.suffix.lower() in SESSION_SUFFIXES)


def collect_files(target):
    path = Path(target)
    if path.is_file():
        return [path]
    if not path.is_dir():
        raise ScanError("路径不存在：%s" % path)
    files = [item for item in path.rglob("*")
             if item.is_file() and item.suffix.lower() in SESSION_SUFFIXES]
    files.sort(key=lambda item: item.stat().st_mtime, reverse=True)
    return files[:LIST_LIMIT]


def _display_name(path):
    """DSH 的日志都叫 session.v4.jsonl.zstd，用会话目录名更有辨识度。

    会话目录有两种：`session-<uuid>`（主会话/继续会话）与裸 `<uuid>`（子代理，
    origin=spawn）。两种都要取目录名，否则整列全是同一个文件名。
    """
    if path.name.startswith("session.v4."):
        folder = path.parent.name
        for prefix in ("session-", "sess-"):
            if folder.startswith(prefix):
                return folder[:16]
        if len(folder) >= 8:  # 裸 uuid 目录：子代理会话
            return folder[:8]
    return path.name


def quick_row(path):
    try:
        report, _evaluation, meta = scan(str(path), top=1)
    except (OSError, RuntimeError, ValueError) as exc:
        return {"name": _display_name(path), "error": str(exc)[:80]}
    counts = report["counts"]
    reasons = report.get("turn_reasons") or {}
    aborted = reasons.get("aborted", 0)
    retries = report.get("retry_count", 0)
    calls = counts["tool_calls"]
    # 病灶分 = 每 100 次调用的加权病灶数，再乘"活跃度阻尼"：
    # 只有 30 个事件、0 次调用的短会话不该因为 2 次重试排到 966 事件、8.5% 失败的会话前面。
    weighted = counts["tool_errors"] + retries * 2 + aborted * 3
    activity = min(1.0, calls / 50.0)
    score = weighted / float(max(20, min(calls, 200))) * 100 * activity
    return {
        "name": _display_name(path), "path": str(path),
        "bytes": meta["bytes"], "events": counts["events"],
        "tools": calls, "error_pct": counts["error_pct"],
        "retries": retries, "aborted": aborted,
        "cache": (report.get("usage") or {}).get("hit_pct", 0),
        "compactions": len(report.get("compactions") or []),
        "score": round(score, 1),
    }


def list_sessions(target):
    files = collect_files(target)
    rows = []
    broken = []
    started = time.time()
    for path in files:
        row = quick_row(path)
        if row.get("error"):
            broken.append(row)
        else:
            rows.append(row)
    rows.sort(key=lambda row: -row["score"])
    body = table(
        ["会话文件", "大小", "事件", "工具", "失败率", "重试", "中止", "缓存", "压缩", "病灶分"],
        [[row["name"][:34], human_bytes(row["bytes"]), row["events"], row["tools"],
          "%s%%" % row["error_pct"], row["retries"], row["aborted"],
          "%s%%" % row["cache"], row["compactions"], row["score"]] for row in rows],
        ["l", "r", "r", "r", "r", "r", "r", "r", "r", "r"],
    )
    if broken:
        body += "\n\n无法读取：\n\n" + table(["文件", "原因"],
                                            [[row["name"], row["error"]] for row in broken])
    total = count_files(target)
    body += ("\n\n共 %d 个文件，本次显示 %d 个（%d 个可读），耗时 %.2f s。"
             "病灶分 =（失败 + 重试×2 + 中止轮×3）÷ max(20, 调用数) × 100 × min(1, 调用数/50)；"
             "后一项是活跃度阻尼，避免只有几次调用的短会话靠少量重试登顶。"
             % (total, len(files), len(rows), time.time() - started))
    if total > len(files):
        body += "\n\n注意：只扫描了最近的 %d 个文件；要看更早的会话，请把目录或文件直接传给扫描器。" % len(files)
    return body


CHILD_WINDOW_MS = 300_000   # 父子会话时间相邻性：±5 分钟
HEAD_EVENTS = 8


def _head_meta(path):
    """只读前几条事件：session 头（含 parentSession/origin）与 subagent/descriptor。"""
    try:
        with open_text(str(path)) as (handle, _info):
            head, descriptor = {}, None
            for index, event in enumerate(iter_events(handle, {})):
                etype, data, _seq, _ts = event_meta(event)
                if etype == "session":
                    head = {"session": data.get("id"), "parent": data.get("parentSession"),
                            "origin": data.get("origin"),
                            "depth": data.get("delegationDepth"),
                            "created_at": data.get("createdAt")}
                elif etype == "subagent/descriptor":
                    descriptor = data
                if descriptor is not None or index >= HEAD_EVENTS:
                    break
            head["descriptor"] = descriptor
            return head
    except (OSError, RuntimeError, ValueError):
        return {}


def _child_stats(path):
    """子会话的轻量指标：轮次、工具调用、失败、耗时。不建整份报告，避免为关联付全量扫描成本。"""
    turns = calls = errors = 0
    first_ts = last_ts = None
    call_ids = set()
    try:
        with open_text(str(path)) as (handle, _info):
            for event in iter_events(handle, {}):
                etype, data, _seq, ts = event_meta(event)
                if ts:
                    first_ts = ts if first_ts is None else min(first_ts, ts)
                    last_ts = ts if last_ts is None else max(last_ts, ts)
                if etype == "turn/start":
                    turns += 1
                elif etype == "tool/call":
                    calls += 1
                    if data.get("callId"):
                        call_ids.add(data["callId"])
                elif etype == "tool/result":
                    message = data.get("message") or {}
                    if message.get("isError") and message.get("toolCallId") in call_ids:
                        errors += 1
    except (OSError, RuntimeError, ValueError):
        return {}
    duration = None
    if first_ts and last_ts:
        duration = round((last_ts - first_ts) / 1000.0, 1)
    return {"turns": turns, "tool_calls": calls, "tool_errors": errors,
            "duration_s": duration}


def link_children(path, report):
    """把子代理会话关联到父会话。

    关联优先级：**子会话首行的 `parentSession`**（确定性）> label 命中 > 时间相邻（±5 分钟）。
    子代理会话是独立文件，父会话里只有发起调用、没有子会话的事件；同 workspace 并发
    多个父会话时，只有 parentSession 能保证不串号。
    """
    folder = Path(path).parent
    workspace = folder.parent
    parent_id = (report.get("session") or {}).get("id")
    spawns = [call for call in (report.get("delegation_calls") or []) if call.get("spawn")]
    if not workspace.is_dir():
        return []
    children = []
    for candidate in workspace.iterdir():
        if not candidate.is_dir() or candidate.name == folder.name:
            continue
        log = None
        for name in ("session.v4.jsonl.zstd", "session.v4.jsonl", "session.jsonl"):
            if (candidate / name).is_file():
                log = candidate / name
                break
        if log is None:
            continue
        head = _head_meta(log)
        if not head.get("descriptor"):
            continue
        label = str(head["descriptor"].get("label") or "")
        matched, delta = None, None
        parent_created = (report.get("session") or {}).get("created_at")
        if parent_id and head.get("parent") == parent_id:
            matched = "parentSession"
            # 时间差统一口径：子会话创建 − 父会话创建（秒）。父会话没有 createdAt 时留空。
            if head.get("created_at") and parent_created:
                delta = max(0, head["created_at"] - parent_created)
        if matched is None:
            for call in spawns:
                if label and len(label) >= 4 and label in (call.get("args") or ""):
                    matched = "label"
                    break
        if matched is None and head.get("created_at"):
            for call in spawns:
                if not call.get("ts"):
                    continue
                gap = abs(head["created_at"] - call["ts"])
                if gap <= CHILD_WINDOW_MS and (delta is None or gap < delta):
                    matched, delta = "time", gap
        if matched is None:
            continue
        row = {
            "session": candidate.name, "label": label,
            "mode": head["descriptor"].get("mode"),
            "origin": head.get("origin"), "created_at": head.get("created_at"),
            "matched": matched,
            "delta_s": None if delta is None else round(delta / 1000.0, 1),
        }
        row.update(_child_stats(log))
        children.append(row)
    children.sort(key=lambda row: row.get("created_at") or 0)
    return children


def _need_number(key, value):
    """校验一个阈值：数字类型 + 合理范围（比例 0–1、计数/毫秒正整数）。"""
    default = DEFAULTS[key]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ScanError("配置项 %s 需要数字，收到 %s（%s）"
                        % (key, json.dumps(value, ensure_ascii=False)[:40], type(value).__name__))
    if isinstance(default, float):
        number = float(value)
        if not 0 <= number <= 1:
            raise ScanError("配置项 %s 是比例，取值应在 [0, 1] 之间（60%% 写成 0.6），收到 %r"
                            % (key, value))
        return number
    number = int(value)
    if number != value or number <= 0:
        raise ScanError("配置项 %s 需要正整数，收到 %r" % (key, value))
    return number


def load_config(path):
    if not path:
        return {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except OSError as exc:
        raise ScanError("读不到配置文件 %s：%s" % (path, exc.strerror or exc))
    except ValueError as exc:
        raise ScanError("配置文件不是合法 JSON（%s）：%s" % (path, exc))
    if not isinstance(data, dict):
        raise ScanError("配置文件必须是 JSON 对象，例如 {\"error_rate_high\": 0.2}")
    unknown = [key for key in data
               if key not in DEFAULTS and key not in ("top", "thresholds")
               and not key.startswith("_")]
    if unknown:
        raise ScanError(
            "配置文件里有未知阈值：%s\n可用键：%s"
            % (", ".join(sorted(unknown)), ", ".join(sorted(DEFAULTS))))
    for key in [item for item in data if item in DEFAULTS]:
        data[key] = _need_number(key, data[key])
    if "top" in data:
        top = data["top"]
        if isinstance(top, bool) or not isinstance(top, int) or top < 1:
            raise ScanError("配置项 top 需要 ≥1 的整数，收到 %r" % (top,))
    thresholds = data.get("thresholds")
    if thresholds is not None:
        if not isinstance(thresholds, dict):
            raise ScanError("thresholds 需要 JSON 对象，例如 {\"context_pct_medium\": 0.5}")
        unknown = [key for key in thresholds if key not in DEFAULTS and not key.startswith("_")]
        if unknown:
            raise ScanError("thresholds 里有未知阈值：%s" % ", ".join(sorted(unknown)))
        for key in list(thresholds):
            if key in DEFAULTS:
                thresholds[key] = _need_number(key, thresholds[key])
    return data


def build_parser():
    parser = argparse.ArgumentParser(
        prog="dsh-log-scan",
        description="分析 AI Agent 会话日志，产出带日志锚点的行为诊断。",
    )
    parser.add_argument("source", nargs="?", help="日志文件、目录，或 - 表示 stdin")
    parser.add_argument("--format", choices=("md", "json"), default="md")
    parser.add_argument("--out", help="写入文件而不是 stdout")
    parser.add_argument("--top", type=_positive_int, default=12,
                        help="每节最多显示多少行（默认 12，必须 ≥1）")
    parser.add_argument("--list", action="store_true", help="目录模式下先做多会话体检")
    parser.add_argument("--check", action="store_true", help="只做完整性自检")
    parser.add_argument("--link-subagents", action="store_true",
                        help="关联同一 workspace 下的子代理会话（独立日志文件）")
    parser.add_argument("--config", help="JSON 配置文件：{top, thresholds}")
    parser.add_argument("--no-redact", action="store_true", help="关闭脱敏（不建议）")
    parser.add_argument("--redact-paths", action="store_true",
                        help="把报告里的绝对路径换成 <path>（对外分享时用）")
    parser.add_argument("--no-timestamp", action="store_true",
                        help="报告里不写扫描时间/耗时，便于两次运行做 diff")
    parser.add_argument("--version", action="version", version="%(prog)s " + __version__)
    return parser


def _positive_int(text):
    try:
        value = int(text)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError("需要一个整数：%r" % (text,))
    if value < 1:
        raise argparse.ArgumentTypeError("必须 ≥1（0 会让所有表格变空）")
    return value


def main(argv=None):
    # 必须在 parse_args 之前统一编码：argparse 的 --help / 报错也走这两个流，
    # Windows 上是 cp936，重定向到管道时父进程按 UTF-8 解码会得到乱码。
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.source:
        parser.error("需要指定日志文件、目录或 -（--list 也必须给一个目录）")

    def clean_text(text):
        text = redact_str(text)
        return mask_paths(text) if args.redact_paths else text

    json_report = args.format == "json" and not (args.list or args.check)
    try:
        config = load_config(args.config)
        top = int(config.get("top", args.top))
        thresholds = dict(config.get("thresholds") or {})
        thresholds.update({k: v for k, v in config.items() if k in DEFAULTS})

        if args.list:
            text = "# 多会话体检\n\n" + list_sessions(args.source)
            code = 0
        elif args.check:
            body, problems = check(args.source, mask=not args.no_redact)
            text = "# 日志完整性自检\n\n" + body
            if problems:
                text += "\n\n**问题**\n\n" + "\n".join("- " + problem for problem in problems)
                code = 2
            else:
                text += "\n\n无阻断性问题。"
                code = 0
        else:
            report, evaluation, meta = scan(args.source, top=top,
                                            thresholds=thresholds,
                                            link=args.link_subagents,
                                            mask_credentials=not args.no_redact)
            if not args.no_redact:
                redactor = clean_text if json_report else redact_str
                report, evaluation, meta = redact((report, evaluation, meta), clean_text=redactor)
            if json_report:
                text = render_json(report, evaluation, meta)
            else:
                text = render_markdown(report, evaluation, meta,
                                       no_timestamp=args.no_timestamp)
            code = 0
        if not args.no_redact and not json_report:
            text = clean_text(text)
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
            sys.stderr.write("已写入 %s（%d 字符）\n" % (args.out, len(text)))
        else:
            sys.stdout.write(text)
            if not text.endswith("\n"):
                sys.stdout.write("\n")
        return code
    except TypeError as exc:
        sys.stderr.write("出错：数据类型不对（%s）。请检查 --config 里的阈值是否为数字\n" % exc)
        return 1
    except (OSError, RuntimeError, ValueError) as exc:
        sys.stderr.write("出错：%s\n" % exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Command line entry point.

    dsh-log-scan <source> [--format md|json] [--out FILE] [--top N]
    dsh-log-scan <dir> --list
    dsh-log-scan <source> --check
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from itertools import chain
from pathlib import Path

from . import __version__
from .dsh import DshAnalyser
from .generic import analyse_generic
from .model import event_meta, iter_events, looks_like_dsh
from .reader import open_text
from .redact import redact_str
from .render import human_bytes, render_json, render_markdown, table
from .rules import DEFAULTS, evaluate

SESSION_SUFFIXES = {".zstd", ".zst", ".jsonl", ".json", ".log", ".txt", ".gz"}
DETECT_SAMPLE = 50
LIST_LIMIT = 200


class ScanError(RuntimeError):
    pass


def scan(src, top=12, thresholds=None, children=None, link=False):
    """Analyse one source. Returns (report, evaluation, meta)."""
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
            analyser = DshAnalyser()
            for event in head:
                analyser.feed(event)
            for event in iterator:
                analyser.feed(event)
            report = analyser.report(top=top, thresholds=thresholds, children=children)
        else:
            report = analyse_generic(chain(head, iterator), top=top)
    if link:
        try:
            children = link_children(src, report)
            report["children"] = children
            report["delegation"]["children_linked"] = len(children)
        except OSError:
            pass
    report["format_detail"] = {
        "mode": meta.get("mode"), "decoder": meta.get("decoder"),
        "syntax": meta.get("syntax"), "bad_lines": meta.get("bad_lines", 0),
    }
    evaluation = evaluate(report, thresholds)
    meta["elapsed_s"] = round(time.time() - started, 3)
    meta["generated_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
    meta["top"] = top
    return report, evaluation, meta


def check(src):
    """Integrity self-check: what the reader saw and what is missing."""
    if str(src) != "-" and Path(src).is_dir():
        raise ScanError("--check 只接受单个日志文件；目录请用 --list 先看各会话概况")
    report, evaluation, meta = scan(src, top=0)
    integrity = report.get("integrity") or {}
    rows = [
        ["文件", meta["path"]],
        ["大小", human_bytes(meta["bytes"])],
        ["解码", meta.get("decoder")],
        ["语法", meta.get("syntax")],
        ["格式", report["format"]],
        ["事件", report["counts"]["events"]],
        ["坏行", meta.get("bad_lines", 0)],
        ["工具调用", report["counts"]["tool_calls"]],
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
    # 病灶分按"每 100 次调用的病灶数"归一化，避免长会话仅凭体量排到前面；
    # 再给小于分母下限的会话加 20% 的分母下限，防止 2 次调用 1 次失败就登顶。
    score = (counts["tool_errors"] + retries * 2 + aborted * 3) / float(max(20, calls)) * 100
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
             "病灶分 =（失败 + 重试×2 + 中止轮×3）÷ max(20, 调用数) × 100，长会话不再靠体量占位。"
             % (total, len(files), len(rows), time.time() - started))
    if total > len(files):
        body += "\n\n注意：只扫描了最近的 %d 个文件；要看更早的会话，请把目录或文件直接传给扫描器。" % len(files)
    return body


CHILD_WINDOW_MS = 300_000   # 父子会话时间相邻性：±5 分钟
HEAD_EVENTS = 8


def _head_meta(path):
    """只读前几条事件：session 的 createdAt 与 subagent/descriptor。"""
    try:
        with open_text(str(path)) as (handle, _info):
            created, descriptor = None, None
            for index, event in enumerate(iter_events(handle, {})):
                etype, data, _seq, _ts = event_meta(event)
                if etype == "session":
                    created = data.get("createdAt")
                elif etype == "subagent/descriptor":
                    descriptor = data
                if descriptor is not None or index >= HEAD_EVENTS:
                    break
            return {"created_at": created, "descriptor": descriptor}
    except (OSError, RuntimeError, ValueError):
        return {}


def link_children(path, report):
    """把同一 workspace 目录下的子代理会话关联到父会话。

    子代理会话是独立文件，父会话里只有 subagent 调用、没有子会话的事件；
    关联依据（报告里会写明用的是哪条）：label 命中 > 时间相邻（±5 分钟）。
    """
    folder = Path(path).parent
    workspace = folder.parent
    spawns = [call for call in (report.get("delegation_calls") or []) if call.get("spawn")]
    if not workspace.is_dir() or not spawns:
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
        children.append({
            "session": candidate.name, "label": label,
            "mode": head["descriptor"].get("mode"),
            "created_at": head.get("created_at"), "matched": matched,
            "delta_s": None if delta is None else round(delta / 1000.0, 1),
        })
    children.sort(key=lambda row: row.get("created_at") or 0)
    return children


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
    return data


def build_parser():
    parser = argparse.ArgumentParser(
        prog="dsh-log-scan",
        description="分析 AI Agent 会话日志，产出带日志锚点的行为诊断。",
    )
    parser.add_argument("source", help="日志文件、目录，或 - 表示 stdin")
    parser.add_argument("--format", choices=("md", "json"), default="md")
    parser.add_argument("--out", help="写入文件而不是 stdout")
    parser.add_argument("--top", type=int, default=12, help="每节最多显示多少行（默认 12）")
    parser.add_argument("--list", action="store_true", help="目录模式下先做多会话体检")
    parser.add_argument("--check", action="store_true", help="只做完整性自检")
    parser.add_argument("--link-subagents", action="store_true",
                        help="关联同一 workspace 下的子代理会话（独立日志文件）")
    parser.add_argument("--config", help="JSON 配置文件：{top, thresholds}")
    parser.add_argument("--no-redact", action="store_true", help="关闭脱敏（不建议）")
    parser.add_argument("--version", action="version", version="%(prog)s " + __version__)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass
    try:
        config = load_config(args.config)
        top = int(config.get("top", args.top))
        thresholds = dict(config.get("thresholds") or {})
        thresholds.update({k: v for k, v in config.items() if k in DEFAULTS})

        if args.list:
            text = "# 多会话体检\n\n" + list_sessions(args.source)
            code = 0
        elif args.check:
            body, problems = check(args.source)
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
                                            link=args.link_subagents)
            if args.format == "json":
                text = render_json(report, evaluation, meta)
            else:
                text = render_markdown(report, evaluation, meta)
            code = 0
        if not args.no_redact:
            text = redact_str(text) if isinstance(text, str) else text
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
            sys.stderr.write("已写入 %s（%d 字符）\n" % (args.out, len(text)))
        else:
            sys.stdout.write(text)
            if not text.endswith("\n"):
                sys.stdout.write("\n")
        return code
    except (OSError, RuntimeError, ValueError) as exc:
        sys.stderr.write("出错：%s\n" % exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

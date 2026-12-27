"""Command line entry point.

    dsh-log-scan <source> [--format md|json] [--out FILE] [--top N]
    dsh-log-scan <dir> --list
    dsh-log-scan <source> --check
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from itertools import chain
from pathlib import Path
from typing import Any, Sequence

from . import __version__
from . import reader as _reader
from .adapters import STRUCTURED_FORMATS, adapt_events, detect_format
from .dsh import DshAnalyser
from .generic import analyse_generic
from .model import EventInputLimitError, event_meta, iter_events
from .reader import ReaderError, open_text
from .redact import redact, redact_str
from .render import human_bytes, render_json, render_markdown, table
from .rules import DEFAULTS, evaluate

SESSION_SUFFIXES = {".zstd", ".zst", ".jsonl", ".json", ".log", ".txt", ".gz"}
DETECT_SAMPLE = 50
LIST_LIMIT = 200
CONFIG_LIMIT = 1024 * 1024


class ScanError(RuntimeError):
    def __init__(self, message, *, code="SOURCE"):
        super().__init__(message)
        self.code = code


def _diagnostic_error(exc):
    if isinstance(exc, ScanError):
        return exc.code, str(exc)
    if isinstance(exc, (ReaderError, EventInputLimitError)):
        return "READ", str(exc)
    if isinstance(exc, FileNotFoundError):
        return "SOURCE", "找不到指定的日志文件。"
    if isinstance(exc, PermissionError):
        return "READ", "没有权限读取指定的日志。"
    if isinstance(exc, OSError):
        return "READ", "无法读取指定的日志，请检查文件及访问权限。"
    return "DATA", "日志包含无法处理的数据，请用 --check 核对输入。"


SESSION_NAMES = ("session.v4.jsonl.zstd", "session.v4.jsonl", "session.jsonl.zstd",
                 "session.jsonl", "session.v4.json", "session.json",
                 "transcript.jsonl", "transcript_full.jsonl")


def _resolve_in_root(path, root):
    """Return the actual path only if it stays under the resolved root."""
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    return resolved if resolved.is_relative_to(root) else None


def _session_file(path, root):
    resolved = _resolve_in_root(path, root)
    # Keep implicit selection on ordinary files. Explicit paths can still use links.
    return resolved if resolved == path and resolved.is_file() else None


def resolve_dir_source(path: str | os.PathLike[str]) -> str:
    """目录 → 目录里的会话文件。DSH 的会话目录名是 session-xxxx，直接传目录很自然。"""
    root = Path(path).resolve(strict=True)
    for name in SESSION_NAMES:
        candidate = _session_file(root / name, root)
        if candidate is not None:
            return str(candidate)
    found = []
    for pattern in ("*.jsonl*", "*.json"):
        for path in sorted(root.glob(pattern)):
            candidate = _session_file(path, root)
            if candidate is not None and candidate not in found:
                found.append(candidate)
    if len(found) > 1:
        raise ScanError("目录里有 %d 份候选日志，无法确定扫哪一份。"
                        "请指定其中一个文件，或先用 --list 看各会话概况" % len(found))
    if found:
        return str(found[0])
    raise ScanError("目录里没有会话文件可自动读取（用 --list 看目录，或指定到 session.v4.jsonl.zstd）")


def scan(
    src: str | os.PathLike[str],
    top: int = 12,
    thresholds: dict[str, Any] | None = None,
    children: list[dict[str, Any]] | None = None,
    link: bool = False,
    *,
    mask_credentials: bool = True,
    allow_external_decompressors: bool = False,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Analyse one source. Returns (report, evaluation, meta)."""
    src = str(src)
    link_source: str | Path = src
    if src != "-" and Path(src).is_dir():
        directory = Path(src)
        src = resolve_dir_source(directory)
        link_source = directory / Path(src).name
    # 阈值只有一个来源：rules.DEFAULTS。这里补全，信号表与规则表才不会各用一套默认值。
    merged = dict(DEFAULTS)
    merged.update({k: v for k, v in (thresholds or {}).items() if k in merged})
    thresholds = merged
    started = time.time()
    meta = {"path": "<stdin>" if src == "-" else str(src), "bytes": 0}
    with open_text(src, allow_external_decompressors=allow_external_decompressors) as (handle, info):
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
        fmt = detect_format(head, src)
        if fmt in STRUCTURED_FORMATS:
            analyser = DshAnalyser(mask_credentials=mask_credentials)
            stream = chain(head, iterator) if fmt == "dsh-v4" else adapt_events(fmt, chain(head, iterator), source_path=src)
            for event in stream:
                analyser.feed(event)
            report = analyser.report(top=top, thresholds=thresholds, children=children)
            report["format"] = fmt
        else:
            report = analyse_generic(chain(head, iterator), top=top,
                                     mask_credentials=mask_credentials,
                                     thresholds=thresholds)
    if link:
        report.setdefault("delegation", {})
        if report.get("format") == "generic":
            report["delegation"]["link_note"] = (
                "已跳过子代理关联：当前日志为 generic 通用/纯文本格式，"
                "不包含 session id 与 workspace 语义。")
        else:
            try:
                children = link_children(
                    link_source, report,
                    allow_external_decompressors=allow_external_decompressors)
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
                        "同目录下没有找到子会话文件（无可确认或推断的关联）。"
                        "本部署可能把子代理记在日志内（subagent/descriptor、job/settled），"
                        "第五维按日志内事件评估，不要据此判“没用子代理”。")
            except OSError:
                report["delegation"]["link_note"] = "无法读取相邻会话目录，请检查目录及访问权限。"
    report["format_detail"] = {
        "mode": meta.get("mode"), "decoder": meta.get("decoder"),
        "syntax": meta.get("syntax"), "bad_lines": meta.get("bad_lines", 0),
    }
    evaluation = evaluate(report, thresholds)
    meta["elapsed_s"] = round(time.time() - started, 3)
    meta["generated_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
    meta["top"] = top
    if mask_credentials:
        report, evaluation, meta = redact(
            (report, evaluation, meta), clean_text=redact_str
        )
    return report, evaluation, meta


_WIN_SEG_BS = r"[^\s\\\"'`;,|)<>\x00:]+"
_WIN_SEG_FS = r"[^\s\\/\"'`;,|)<>\x00:]+"
_WIN_STEM_BS = r"[^\s\\\"'`;,|)<>\x00:.]+"
_WIN_STEM_FS = r"[^\s\\/\"'`;,|)<>\x00:.]+"
_WIN_FILE_BS = (
    r"(?:" + _WIN_STEM_BS + r"(?: " + _WIN_STEM_BS + r"){0,6}\.[A-Za-z0-9]{1,8}(?=[\s\"'`;,|)<>\x00:]|$)"
    r"|[^\s\"'`;,|)<>\x00]*)"
)
_WIN_FILE_FS = (
    r"(?:" + _WIN_STEM_FS + r"(?: " + _WIN_STEM_FS + r"){0,6}\.[A-Za-z0-9]{1,8}(?=[\s\"'`;,|)<>\x00:]|$)"
    r"|[^\s\"'`;,|)<>\x00]+)"
)
_QUOTED_PATH_RE = re.compile(r"(?i)^(?:file://|[A-Za-z]:[\\/]|\\\\|/[^/\s]+/)")
_STANDALONE_PATH_RE = re.compile(
    r"(?i)^(?:"
    r"file://[^\r\n]+"
    r"|[A-Za-z]:[\\/][^\r\n\u4e00-\u9fff]*"
    r"|\\\\[^\s\\/\r\n]+\\[^\r\n\u4e00-\u9fff]*"
    r"|/(?:[^/\s\r\n:]+/)+[^/\s\r\n:]*"
    r")$"
)


def _is_standalone_path(text: str) -> bool:
    """Return True only when ``text`` is a pure standalone path (not prose/command/error)."""
    if not text or "\n" in text or "\r" in text:
        return False
    if re.search(r":\d+[:\s]", text) or ": " in text:
        return False
    return bool(_STANDALONE_PATH_RE.match(text))


def mask_paths(text: str) -> str:
    """把文本里的绝对路径整体替换成 <path>，用于确实要对外分享的报告。

    先保护非 file:// 的 scheme://host URL，再处理引号内路径、file:// URL、
    Windows 盘符路径（含未加引号空格目录与文件名）、UNC 路径及 POSIX 绝对路径。
    """
    urls = []

    def _stash_url(match):
        value = match.group(0)
        if value.lower().startswith("file://"):
            return value
        token = "\x00__URL_%d__\x00" % len(urls)
        urls.append(value)
        return token

    def _quoted(match):
        inner = match.group(2)
        # Skip single-segment slash commands like `/plan` or `/compact` and
        # error snippets like `/app/main.py:42: SyntaxError` (handled inline below).
        if _QUOTED_PATH_RE.match(inner) and not re.search(r":\d+[:\s]", inner):
            return "<path>"
        return match.group(0)

    text = re.sub(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s\"'`;,|)<>\]]+", _stash_url, text)
    text = re.sub(r"""(?P<quote>[`"'])([^`"'\n]+)(?P=quote)""", _quoted, text)
    text = re.sub(
        r"(?i)\bfile://(?:/?[A-Za-z]:[\\/](?:[^\s\\/\"'`;,|)<>\x00:]+(?: [^\s\\/\"'`;,|)<>\x00:]+){0,6}[\\/])*"
        + _WIN_FILE_FS
        + r"|[^\s\"'`;,|)<>\x00\]]+)",
        "<path>",
        text,
    )
    text = re.sub(
        r"(?<![A-Za-z0-9_])[A-Za-z]:\\(?:" + _WIN_SEG_BS + r"(?: " + _WIN_SEG_BS + r"){0,6}\\)*" + _WIN_FILE_BS,
        "<path>",
        text,
    )
    text = re.sub(
        r"(?<![A-Za-z0-9_])[A-Za-z]:/(?:" + _WIN_SEG_FS + r"(?: " + _WIN_SEG_FS + r"){0,6}/)*" + _WIN_FILE_FS,
        "<path>",
        text,
    )
    text = re.sub(
        r"\\\\[^\s\\/\"'`;,|)<>\x00]+(?:\\(?:" + _WIN_SEG_BS + r"(?: " + _WIN_SEG_BS + r"){0,6}\\)*" + _WIN_FILE_BS + r")?",
        "<path>",
        text,
    )
    # POSIX paths, including space-containing segments. A space is only
    # consumed inside a segment when a ``/`` or a file extension follows the
    # space-joined words, so prose after a path (``/etc/hosts are dirs``)
    # and slash commands (``/plan do the thing``) stay readable.
    posix_seg = r"[^\s/\"'`;,|)<>\x00:]+"
    posix_stem = r"[^\s/\"'`;,|)<>\x00:.]+"
    posix_file = (
        r"(?:" + posix_stem + r"(?: " + posix_stem + r"){0,6}\.[A-Za-z0-9]{1,8}"
        r"(?=[\s\"'`;,|)<>\x00:]|$)|" + posix_seg + r")"
    )
    posix_dir = posix_seg + r"(?: " + posix_seg + r"){0,6}/"
    text = re.sub(
        r"(?<![A-Za-z0-9_./:-])/(?:home|Users|Volumes|etc|root|mnt|opt|srv|var|tmp|usr|private|Library|Applications|System|proc|sys|run)/"
        r"(?:" + posix_dir + r")*" + posix_file,
        "<path>",
        text,
    )
    text = re.sub(
        r"(?<![A-Za-z0-9_./:-])/(?:" + posix_dir + r")+" + posix_file,
        "<path>",
        text,
    )
    for index, url in enumerate(urls):
        text = text.replace("\x00__URL_%d__\x00" % index, url)
    return text


def mask_path(value: Any, keep: int = 2) -> str:
    r"""把绝对路径压成 `盘符\...\末两级`，用于可直接分享的自检输出。"""
    text = str(value or "")
    if not text:
        return text
    parts = [part for part in text.replace("/", "\\").split("\\") if part]
    if len(parts) <= keep + 1:
        return text
    head = parts[0].rstrip(":") + ":\\" if len(parts[0]) == 2 and parts[0][1] == ":" else parts[0] + "\\"
    return head + "...\\" + "\\".join(parts[-keep:])


def _diagnostic_path_variants(paths):
    """Return exact spellings of user-supplied paths for stderr redaction."""
    variants = set()
    for value in paths:
        if not value or str(value) == "-":
            continue
        text = str(value)
        variants.add(text)
        variants.add(os.path.normpath(text))
        variants.add(os.path.abspath(text))
        variants.add(text.replace("\\", "/"))
        variants.add(text.replace("/", "\\"))
    return sorted((item for item in variants if item), key=len, reverse=True)


def _redact_diagnostic_paths(text, paths=(), *, redact_paths=False):
    """Apply --redact-paths to stderr confirmations and exception messages.

    Exact user-supplied source/output/config paths are replaced first, so
    arbitrary roots and paths containing spaces are covered even when the
    generic absolute-path patterns in ``mask_paths`` would not match them.
    """
    text = str(text)
    if not redact_paths:
        return redact_str(text)
    # Replace exact user-supplied paths before credential/user redaction.
    # Otherwise redact_str rewrites e.g. C:\Users\alice to C:\Users\[USER],
    # after which the exact path no longer matches and a space-containing
    # filename can survive the generic mask.
    for variant in _diagnostic_path_variants(paths):
        text = re.sub(
            r"(?<![\w.-])" + re.escape(variant) + r"(?![\w.-])",
            "<path>",
            text,
        )
    return mask_paths(redact_str(text))


def check(
    src: str | os.PathLike[str],
    mask: bool = False,
    *,
    redact_paths: bool = False,
    allow_external_decompressors: bool = False,
) -> tuple[str, list[str]]:
    """Integrity self-check: what the reader saw and what is missing."""
    if str(src) != "-" and Path(src).is_dir():
        raise ScanError("--check 只接受单个日志文件；目录请用 --list 先看各会话概况")
    report, evaluation, meta = scan(src, top=0, allow_external_decompressors=allow_external_decompressors)
    integrity = report.get("integrity") or {}
    displayed_path = meta["path"]
    if str(src) != "-":
        if redact_paths:
            displayed_path = "<path>"
        elif mask:
            displayed_path = mask_path(displayed_path)
    rows = [
        ["文件", displayed_path],
        ["大小", "—" if str(src) == "-" else human_bytes(meta["bytes"])],
        ["解码", meta.get("decoder")],
        ["语法", meta.get("syntax")],
        ["格式", report["format"]],
        ["事件", report["counts"]["events"]],
        ["坏行", meta.get("bad_lines", 0)],
        ["工具调用", report["counts"]["tool_calls"]],
        ["未配对调用", integrity.get("calls_without_result", 0)],
        ["结果无调用", integrity.get("results_without_call", 0)],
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
    if integrity.get("seq_breaks"):
        problems.append("%d 处 seq 回退" % integrity["seq_breaks"])
    if integrity.get("missing_expected"):
        problems.append("缺少事件：" + "、".join(integrity["missing_expected"]))
    if integrity.get("calls_without_result"):
        problems.append("%d 个工具调用没有结果" % integrity["calls_without_result"])
    if integrity.get("results_without_call"):
        problems.append("%d 条结果找不到对应调用" % integrity["results_without_call"])
    if integrity.get("duplicate_results"):
        problems.append("%d 条重复结果" % integrity["duplicate_results"])
    if integrity.get("bad_arguments"):
        problems.append("%d 个工具调用参数非法" % integrity["bad_arguments"])
    if (report.get("adequacy") or {}).get("verdict") == "insufficient":
        problems.append("样本不足，不能下行为结论")
    return table(["项", "值"], rows), problems


def _iter_session_files(target):
    path = Path(target)
    if path.is_file():
        yield path  # 用户显式指定文件
        return
    if not path.is_dir():
        raise ScanError("日志路径不存在或无法读取")
    root = path.resolve(strict=True)
    for directory, subdirs, names in os.walk(root):
        folder = Path(directory)
        # 剪除链接目录，避免 Windows junction、别名和循环扩大自动扫描范围。
        subdirs[:] = [name for name in subdirs
                      if _resolve_in_root(folder / name, root) == folder / name]
        for name in names:
            path = folder / name
            if path.suffix.lower() in SESSION_SUFFIXES:
                candidate = _session_file(path, root)
                if candidate is not None:
                    yield candidate


def count_files(target):
    if not Path(target).exists():
        return 0
    return len(set(_iter_session_files(target)))


def collect_files(target):
    files = list(dict.fromkeys(_iter_session_files(target)))

    def mtime(item):
        try:
            return item.stat().st_mtime
        except OSError:  # 扫描与排序之间被删除/改名：跳过，不拖垮整批体检
            return 0

    files.sort(key=mtime, reverse=True)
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
    if path.name in ("transcript.jsonl", "transcript_full.jsonl"):
        parts = path.parts
        for idx, part in enumerate(parts):
            if part == "brain" and idx + 1 < len(parts):
                return parts[idx + 1][:12]
    return path.name


def quick_row(path, *, allow_external_decompressors=False):
    try:
        report, _evaluation, meta = scan(
            str(path), top=1, allow_external_decompressors=allow_external_decompressors)
    except (OSError, RuntimeError, ValueError, TypeError) as exc:
        code, reason = _diagnostic_error(exc)
        return {"name": _display_name(path), "error": "[%s] %s" % (code, reason)}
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


def list_sessions(target: str | os.PathLike[str], *, allow_external_decompressors: bool = False) -> str:
    files = collect_files(target)
    rows = []
    broken = []
    started = time.time()
    for path in files:
        row = quick_row(path, allow_external_decompressors=allow_external_decompressors)
        if row.get("error"):
            broken.append(row)
        else:
            rows.append(row)
    rows.sort(key=lambda row: (-row["score"], row["name"], row["path"]))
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
             "病灶分 =（失败 + 重试×2 + 中止轮×3）÷ max(20, min(调用数, 200)) × 100 × min(1, 调用数/50)；"
             "后一项是活跃度阻尼，避免只有几次调用的短会话靠少量重试登顶。"
             % (total, len(files), len(rows), time.time() - started))
    if total > len(files):
        body += "\n\n注意：只扫描了最近的 %d 个文件；要看更早的会话，请把目录或文件直接传给扫描器。" % len(files)
    return body


CHILD_WINDOW_MS = 300_000   # 父子会话时间相邻性：±5 分钟
HEAD_EVENTS = 8


def _head_meta(path, *, allow_external_decompressors=False):
    """只读前几条事件：session 头（含 parentSession/origin）与 subagent/descriptor。"""
    try:
        with open_text(str(path), allow_external_decompressors=allow_external_decompressors) as (handle, _info):
            head, descriptor = {}, None
            for index, event in enumerate(iter_events(handle, {})):
                etype, data, _seq, _ts = event_meta(event)
                if etype == "session":
                    if head:
                        return {}  # 多个会话起点使描述符归属不明确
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


def _child_stats(path, *, allow_external_decompressors=False):
    """子会话的轻量指标：轮次、工具调用、失败、耗时。不建整份报告，避免为关联付全量扫描成本。"""
    turns = calls = errors = 0
    first_ts = last_ts = None
    call_ids = set()
    try:
        with open_text(str(path), allow_external_decompressors=allow_external_decompressors) as (handle, _info):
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
                    message = data.get("message") if isinstance(data.get("message"), dict) else data
                    records = (data,) if message is data else (message, data)
                    cid = next(
                        (record.get(key) for record in records
                         for key in ("toolCallId", "callId") if record.get(key) is not None),
                        None,
                    )
                    flags = [record["isError"] for record in records
                             if "isError" in record and type(record["isError"]) is bool]
                    is_err = bool(flags) and all(flag is True for flag in flags)
                    if is_err and cid in call_ids:
                        errors += 1
    except (OSError, RuntimeError, ValueError):
        return {}
    duration = None
    if first_ts and last_ts:
        duration = round((last_ts - first_ts) / 1000.0, 1)
    return {"turns": turns, "tool_calls": calls, "tool_errors": errors,
            "duration_s": duration}


def link_children(path, report, *, allow_external_decompressors=False):
    """把子代理会话关联到父会话。

    优先使用子会话记录的 parentSession。仅在该字段缺失时按标签或时间推断。
    """
    if str(path) == "-":
        return []
    requested_folder = Path(path).parent
    workspace = requested_folder.parent.resolve(strict=True)
    folder = _resolve_in_root(requested_folder, workspace)
    parent_id = (report.get("session") or {}).get("id")
    spawns = [call for call in (report.get("delegation_calls") or []) if call.get("spawn")]
    if folder is None or workspace == folder:
        return []
    children = []
    for candidate in workspace.iterdir():
        if candidate == folder or _resolve_in_root(candidate, workspace) != candidate or not candidate.is_dir():
            continue
        log = None
        for name in ("session.v4.jsonl.zstd", "session.v4.jsonl", "session.jsonl"):
            log = _session_file(candidate / name, candidate)
            if log is not None:
                break
        if log is None:
            continue
        head = _head_meta(log, allow_external_decompressors=allow_external_decompressors)
        if not head.get("descriptor"):
            continue
        recorded_parent = head.get("parent")
        if recorded_parent is not None and (not parent_id or recorded_parent != parent_id):
            continue
        label = str(head["descriptor"].get("label") or "")
        matched, delta = None, None
        parent_created = (report.get("session") or {}).get("created_at")
        if recorded_parent is not None:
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
        row.update(_child_stats(log, allow_external_decompressors=allow_external_decompressors))
        children.append(row)
    children.sort(key=lambda row: row.get("created_at") or 0)
    return children


def _need_number(key, value):
    """校验一个阈值：数字类型 + 合理范围（比例 0–1、计数/毫秒正整数）。"""
    default = DEFAULTS[key]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ScanError("配置项 %s 需要数字。" % key, code="CONFIG")
    if isinstance(default, float):
        if not 0 <= value <= 1:
            raise ScanError("配置项 %s 是比例，取值应在 [0, 1] 之间（60%% 写成 0.6）。" % key, code="CONFIG")
        return float(value)
    if value <= 0 or (isinstance(value, float) and not value.is_integer()):
        raise ScanError("配置项 %s 需要正整数。" % key, code="CONFIG")
    if value > 1_000_000_000:
        # Counts/chars/milliseconds beyond this only disable a rule silently
        # (e.g. an extra block of zeros); treat it as a config mistake.
        raise ScanError("配置项 %s 过大（上限 1000000000）。" % key, code="CONFIG")
    return int(value)


def load_config(path: str | os.PathLike[str] | None) -> dict[str, Any]:
    if not path:
        return {}
    _reader.reject_windows_ads_path(path)
    try:
        with open(path, "rb") as handle:
            raw = handle.read(CONFIG_LIMIT + 1)
    except OSError as exc:
        raise ScanError("读不到配置文件，请检查文件及访问权限。", code="CONFIG") from exc
    if len(raw) > CONFIG_LIMIT:
        raise ScanError("配置文件超过 1 MiB。", code="CONFIG")
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except (ValueError, RecursionError) as exc:
        raise ScanError("配置文件不是合法 JSON，请使用 UTF-8 编码。", code="CONFIG") from exc
    if not isinstance(data, dict):
        raise ScanError("配置文件必须是 JSON 对象。", code="CONFIG")
    if any(key not in DEFAULTS and key not in ("top", "thresholds") and not key.startswith("_") for key in data):
        raise ScanError("配置文件里有未知阈值。可用键：%s" % ", ".join(sorted(DEFAULTS)), code="CONFIG")
    for key in [item for item in data if item in DEFAULTS]:
        data[key] = _need_number(key, data[key])
    if "top" in data:
        top = data["top"]
        if isinstance(top, bool) or not isinstance(top, int) or top < 1 or top > _TOP_MAX:
            raise ScanError("配置项 top 需要 1–%d 的整数。" % _TOP_MAX, code="CONFIG")
    thresholds = data.get("thresholds")
    if thresholds is not None:
        if not isinstance(thresholds, dict):
            raise ScanError("thresholds 需要 JSON 对象。", code="CONFIG")
        if any(key not in DEFAULTS and not key.startswith("_") for key in thresholds):
            raise ScanError("thresholds 里有未知阈值。可用键：%s" % ", ".join(sorted(DEFAULTS)), code="CONFIG")
        for key in list(thresholds):
            if key in DEFAULTS:
                thresholds[key] = _need_number(key, thresholds[key])
    # L-04: high/medium pairs must keep their order against the effective
    # (defaults-merged) values, or the severity tiers silently invert.
    effective = dict(DEFAULTS)
    effective.update(thresholds or {})
    effective.update({k: v for k, v in data.items() if k in DEFAULTS})
    for medium, high in (("error_rate_medium", "error_rate_high"),
                         ("context_pct_medium", "context_pct_high")):
        if effective[medium] > effective[high]:
            raise ScanError(
                "配置项 %s 不能大于 %s（分级语义会倒置）。" % (medium, high),
                code="CONFIG")
    return data


_MISSING_SOURCE = "需要指定日志文件、目录或 -（--list 也必须给一个目录）"
_TOP_TYPE = "需要一个整数"
_TOP_RANGE = "必须 ≥1（0 会让所有表格变空）"
_TOP_MAX = 10000
_TOP_TOO_BIG = "必须 ≤%d（报告行数不需要更大）" % _TOP_MAX
_JSON_MODE = "--check/--list 只支持 Markdown 输出"
_MODE_CONFLICT = "--check、--list、--link-subagents 不能组合使用，请只选一种模式"


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse 的错误可能拼入用户传入的参数，只展示可信的用法提示。
        hints = (_MISSING_SOURCE, _TOP_TYPE, _TOP_RANGE, _TOP_TOO_BIG,
                 _JSON_MODE, _MODE_CONFLICT)
        reason = next((hint for hint in hints if message.endswith(hint)), "命令参数有误，请查看 --help。")
        super().error("[USAGE] " + reason)


def build_parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(
        prog="dsh-log-scan",
        description="分析 AI Agent 会话日志，产出带日志锚点的行为诊断。",
    )
    parser.add_argument("source", nargs="?", help="日志文件、目录，或 - 表示 stdin")
    parser.add_argument("--format", choices=("md", "json"), default="md")
    parser.add_argument("--out", help="写入文件而不是 stdout")
    parser.add_argument("--top", type=_positive_int, default=None,
                        help="每节最多显示多少行（默认 12，1–10000）")
    parser.add_argument("--list", action="store_true", help="目录模式下先做多会话体检")
    parser.add_argument("--check", action="store_true", help="只做完整性自检")
    parser.add_argument("--link-subagents", action="store_true",
                        help="关联同一 workspace 下的子代理会话（独立日志文件）")
    parser.add_argument("--config", help="JSON 配置文件：{top, thresholds}")
    parser.add_argument("--redact-paths", action="store_true",
                        help="遮盖报告和终端提示里的路径（对外分享时用）")
    parser.add_argument("--no-timestamp", action="store_true",
                        help="报告里不写扫描时间/耗时，便于两次运行做 diff")
    parser.add_argument("--allow-external-decompressors", action="store_true",
                        help="允许回退调用系统 PATH 中的外部 zstd 解压器（node/zstd/7z），默认关闭")
    parser.add_argument("--allow-outside-session-roots", action="store_true",
                        help="允许在五个受支持客户端默认会话目录之外执行目录枚举/子代理关联，默认关闭")
    parser.add_argument("--version", action="version", version="%(prog)s " + __version__)
    return parser


def _strip_win_extended_prefix(text):
    """Strip Windows \\\\?\\ extended-length prefix so path comparisons stay canonical."""
    if os.name != "nt":
        return text
    if text.startswith("\\\\?\\"):
        rest = text[4:]
        if rest[:4].upper() == "UNC\\":
            return "\\\\" + rest[4:]
        if len(rest) >= 2 and rest[0].isalpha() and rest[1] == ":":
            return rest
    return text


def _norm_fs_path(path):
    raw = _strip_win_extended_prefix(str(path))
    resolved = _strip_win_extended_prefix(os.path.realpath(raw))
    return Path(os.path.normcase(resolved))


def default_session_roots() -> tuple[Path, ...]:
    """返回五个受支持客户端（DSH / Claude Code / Codex / WorkBuddy / Antigravity）的默认会话根路径。"""
    home = Path.home()
    candidates = [
        home / ".dsh" / "sessions",
        home / ".claude" / "projects",
        home / ".codex" / "sessions",
        home / ".workbuddy" / "projects",
        home / ".gemini" / "antigravity" / "brain",
    ]
    for env_key, subdir in (
        ("DSH_HOME", "sessions"),
        ("CLAUDE_CONFIG_DIR", "projects"),
        ("CODEX_HOME", "sessions"),
        ("WORKBUDDY_HOME", "projects"),
    ):
        value = os.environ.get(env_key)
        if value:
            candidates.append(Path(value) / subdir)
    roots = []
    seen = set()
    for item in candidates:
        norm = _norm_fs_path(item)
        if norm not in seen:
            seen.add(norm)
            roots.append(norm)
    return tuple(roots)


def is_within_session_roots(
    src: str | os.PathLike[str], roots: Sequence[str | os.PathLike[str]] | None = None
) -> bool:
    """检查路径（解析符号链接后）是否落在任一受支持客户端的默认会话根下。"""
    if str(src) == "-":
        return True
    target = _norm_fs_path(src)
    allowed = default_session_roots() if roots is None else tuple(_norm_fs_path(r) for r in roots)
    return any(target == root or root in target.parents for root in allowed)


_ADS_PATH_ERROR_MESSAGE = getattr(
    _reader,
    "ADS_PATH_ERROR_MESSAGE",
    "不支持 Windows NTFS 备用数据流（ADS）路径。",
)


def _is_windows_ads_path(path_value):
    """检测 Windows NTFS 备用数据流（ADS）路径；优先复用 reader.is_windows_ads_path。"""
    detector = getattr(_reader, "is_windows_ads_path", None)
    if detector is not None:
        return bool(detector(path_value))
    if os.name != "nt":
        return False
    text = os.fspath(path_value)
    if not text or text == "-":
        return False
    rest = text
    if rest.startswith("\\\\?\\UNC\\") or rest.startswith("\\\\?\\unc\\"):
        rest = rest[8:]
    elif rest.startswith(("\\\\?\\", "\\\\.\\")):
        rest = rest[4:]
    if len(rest) >= 2 and rest[0].isalpha() and rest[1] == ":":
        rest = rest[2:]
    return ":" in rest


def _check_path_policy(source, *, is_list=False, is_link=False, allow_outside=False):
    """执行路径白名单策略：始终拦截 Windows NTFS ADS，拦截会话根外自动枚举，放行显式单文件并给出 stderr 提示。"""
    if str(source) != "-" and _is_windows_ads_path(source):
        return 2, "出错 [PATH_POLICY]：%s\n" % _ADS_PATH_ERROR_MESSAGE
    if str(source) == "-" or allow_outside:
        return None, None
    path = Path(source)
    try:
        is_dir = path.is_dir()
    except OSError:
        is_dir = False

    if is_list or is_dir:
        if not is_within_session_roots(source):
            return 2, (
                "出错 [PATH_POLICY]：目录枚举目标不在五个受支持客户端的默认会话目录"
                "（~/.dsh/sessions、~/.claude/projects、~/.codex/sessions、"
                "~/.workbuddy/projects、~/.gemini/antigravity/brain 及对应环境变量根目录）内，已拒绝枚举。"
                "若确需枚举外部目录，请显式传入 --allow-outside-session-roots。\n"
            )
        if not is_link:
            return None, None

    if is_link:
        resolved_source = _norm_fs_path(source)
        abs_source = Path(os.path.abspath(_strip_win_extended_prefix(str(source))))
        if is_dir:
            workspaces = (resolved_source.parent, _norm_fs_path(abs_source.parent))
        else:
            workspaces = (resolved_source.parent.parent, _norm_fs_path(abs_source.parent.parent))
        if not is_within_session_roots(resolved_source) or any(
            not is_within_session_roots(ws) for ws in workspaces
        ):
            return 2, (
                "出错 [PATH_POLICY]：--link-subagents 需要遍历的 workspace 不在五个受支持客户端的默认会话目录"
                "（~/.dsh/sessions、~/.claude/projects、~/.codex/sessions、"
                "~/.workbuddy/projects、~/.gemini/antigravity/brain 及对应环境变量根目录）内，已拒绝枚举。"
                "若确需在外部目录关联子代理，请显式传入 --allow-outside-session-roots。\n"
            )
        return None, None

    if not is_within_session_roots(source):
        return None, "提示：该路径不在默认会话根下，请确认来源。\n"
    return None, None


def _same_file(first, second):
    """True when two paths name the same file (symlink/hardlink/spelling)."""
    try:
        return os.path.samefile(first, second)
    except OSError:
        # One side does not exist yet: fall back to canonical path spelling,
        # which still catches ``./s.jsonl`` vs ``s.jsonl`` style aliases.
        return _norm_fs_path(first) == _norm_fs_path(second)


def _out_conflicts_with_inputs(source, out, config, *, is_list=False, is_link=False):
    """H-01: the report must never overwrite the log/config it was made from.

    Covers the explicit source file, the session file a directory resolves
    to (plus sibling candidates in that directory), every file ``--list``
    would read, linked child session files, and ``--config``.
    """
    if not out:
        return False
    inputs = []
    if config:
        inputs.append(config)
    if str(source) != "-":
        path = Path(source)
        try:
            is_dir = path.is_dir()
        except OSError:
            is_dir = False
        if is_dir and is_list:
            try:
                inputs.extend(_iter_session_files(source))
            except (OSError, RuntimeError):
                inputs.append(source)
        elif is_dir:
            try:
                inputs.extend(
                    child for pattern in ("*.jsonl*", "*.json")
                    for child in path.glob(pattern) if child.is_file())
            except OSError:
                pass
            if not inputs:
                inputs.append(source)
        else:
            inputs.append(source)
            if is_link:
                try:
                    workspace = path.resolve().parent.parent
                    for sibling in workspace.iterdir():
                        if sibling.is_dir():
                            inputs.extend(
                                sibling / name for name in SESSION_NAMES
                                if (sibling / name).is_file())
                except OSError:
                    pass
    return any(_same_file(out, item) for item in inputs)


def _positive_int(text):
    try:
        value = int(text)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(_TOP_TYPE)
    if value < 1:
        raise argparse.ArgumentTypeError(_TOP_RANGE)
    if value > _TOP_MAX:
        raise argparse.ArgumentTypeError(_TOP_TOO_BIG)
    return value


def main(argv: Sequence[str] | None = None) -> int:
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
        parser.error(_MISSING_SOURCE)
    if args.format == "json" and (args.list or args.check):
        parser.error(_JSON_MODE)
    # L-02: conflicting modes used to silently drop one flag, so a script
    # could believe a self-check ran when only --list did. Refuse instead.
    if (args.check and args.list) or (
            args.link_subagents and (args.check or args.list)):
        parser.error(_MODE_CONFLICT)
    diagnostic_paths = (args.source, args.out, args.config)

    def clean_text(text):
        text = redact_str(text)
        return mask_paths(text) if args.redact_paths else text

    def clean_diagnostic(text):
        return _redact_diagnostic_paths(
            text, diagnostic_paths, redact_paths=args.redact_paths)

    policy_code, policy_msg = _check_path_policy(
        args.source,
        is_list=args.list,
        is_link=args.link_subagents and not args.list and not args.check,
        allow_outside=args.allow_outside_session_roots,
    )
    if policy_msg:
        sys.stderr.write(clean_diagnostic(policy_msg))
    if policy_code is not None:
        return policy_code
    for extra_path in (args.out, args.config):
        if extra_path and _is_windows_ads_path(extra_path):
            sys.stderr.write(clean_diagnostic(
                "出错 [PATH_POLICY]：%s\n" % _ADS_PATH_ERROR_MESSAGE))
            return 2
    if _out_conflicts_with_inputs(
            args.source, args.out, args.config,
            is_list=args.list, is_link=args.link_subagents):
        sys.stderr.write(clean_diagnostic(
            "出错 [OUTPUT]：--out 与输入日志或配置文件是同一文件，"
            "已拒绝写入以免覆盖原始日志。\n"))
        return 2

    def clean_report_text(text):
        # Only collapse standalone pure-path strings; keep slash commands
        # (`/plan ...`) and error messages (`/app/main.py:42: SyntaxError`) intact.
        if args.redact_paths and _is_standalone_path(text):
            return "<path>"
        return clean_text(text)

    json_report = args.format == "json" and not (args.list or args.check)
    try:
        config = load_config(args.config)
        top = args.top if args.top is not None else int(config.get("top", 12))
        thresholds = dict(config.get("thresholds") or {})
        thresholds.update({k: v for k, v in config.items() if k in DEFAULTS})

        if args.list:
            text = "# 多会话体检\n\n" + list_sessions(
                args.source, allow_external_decompressors=args.allow_external_decompressors)
            code = 0
        elif args.check:
            body, problems = check(
                args.source, mask=True, redact_paths=args.redact_paths,
                allow_external_decompressors=args.allow_external_decompressors)
            text = "# 日志完整性自检\n\n" + body
            if problems:
                text += "\n\n**问题**\n\n" + "\n".join("- " + problem for problem in problems)
                code = 2
            else:
                text += "\n\n无阻断性问题。"
                code = 0
        else:
            report, evaluation, meta = scan(
                args.source, top=top,
                thresholds=thresholds,
                link=args.link_subagents,
                mask_credentials=True,
                allow_external_decompressors=args.allow_external_decompressors)
            if args.redact_paths:
                if meta.get("path") and meta["path"] != "<stdin>":
                    meta["path"] = "<path>"
                session_obj = report.get("session")
                if isinstance(session_obj, dict) and session_obj.get("cwd"):
                    session_obj["cwd"] = "<path>"
            report, evaluation, meta = redact((report, evaluation, meta), clean_text=clean_report_text)
            if json_report:
                text = render_json(report, evaluation, meta,
                                   no_timestamp=args.no_timestamp)
            else:
                text = render_markdown(report, evaluation, meta,
                                       no_timestamp=args.no_timestamp)
            code = 0
        if not json_report:
            text = clean_text(text)
        if args.out:
            # Re-check at write time: the target may have been created or
            # swapped for a link to the source while the scan was running.
            if _out_conflicts_with_inputs(
                    args.source, args.out, args.config,
                    is_list=args.list, is_link=args.link_subagents):
                sys.stderr.write(clean_diagnostic(
                    "出错 [OUTPUT]：--out 与输入日志或配置文件是同一文件，"
                    "已拒绝写入以免覆盖原始日志。\n"))
                return 2
            try:
                Path(args.out).write_text(text, encoding="utf-8")
            except OSError as exc:
                raise ScanError("无法写入报告，请检查输出目录及访问权限。", code="OUTPUT") from exc
            destination = "<path>" if args.redact_paths else redact_str(re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", args.out))
            sys.stderr.write(clean_diagnostic("已写入 %s（%d 字符）\n" % (destination, len(text))))
        else:
            sys.stdout.write(text)
            if not text.endswith("\n"):
                sys.stdout.write("\n")
        return code
    except (OSError, RuntimeError, ValueError, TypeError) as exc:
        error_code, reason = _diagnostic_error(exc)
        sys.stderr.write(clean_diagnostic("出错 [%s]：%s\n" % (error_code, reason)))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

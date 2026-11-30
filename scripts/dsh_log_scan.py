#!/usr/bin/env python3
"""DSH 会话日志扫描器（v2）。

从 DSH / DeepSeek Harness 会话日志里抽取行为诊断基线，供 `dsh-agent-behavior-analyst`
技能使用：事件分布、工具调用与失败、PTC 扇出、重试、审批摩擦、上下文与成本、
压缩事件、后台任务、子代理、重复调用、串行步骤、时间线异常、用户干预与约束候选。

输入形态：
  * DSH 原生会话日志 `session.v4.jsonl.zstd`（多帧 zstd，脚本自动解码）
  * `.jsonl` / `.json` 导出（数组或 {"events"/"messages"/...} 包裹）
  * `.jsonl.gz` / `.gz`
  * 纯文本对话记录（按行当作事件，统计置信度低）
  * 目录（`--list` 列出每个会话的一行体检结果）
  * stdin（用 `-`）

设计原则：
  1. 不认识就不猜。字段名按候选键探测，探不到报告 unknown，不补造。
  2. 硬信号与软信号分开。`isError` / `status=failed` 才算硬失败；
     文本里出现 error 字样只算软信号，单独列出，不污染失败率。
  3. 每条可疑信号都带锚点（行号 + seq），方便回到原文确认。
  4. 输出前统一脱敏。

用法：
    python dsh_log_scan.py session.v4.jsonl.zstd
    python dsh_log_scan.py session.jsonl --format json --top 15
    python dsh_log_scan.py "~/.dsh/sessions" --list
    type log.jsonl | python dsh_log_scan.py -

依赖：仅标准库。读取 .zstd 时优先用 zstandard 包，其次 node，其次 zstd/7z 命令。
"""

from __future__ import annotations

import argparse
import collections
import difflib
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

# --------------------------------------------------------------------------- #
# 脱敏
# --------------------------------------------------------------------------- #

REDACTIONS = [
    (re.compile(r"sk-[A-Za-z0-9_\-]{8,}"), "sk-***"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{6,}"), "[JWT]"),
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]{12,}", re.I), r"\1[REDACTED]"),
    (
        re.compile(
            r"((?:api[_-]?key|apikey|access[_-]?key|token|secret|password|passwd|authorization)"
            r"\s*[:=]\s*)['\"]?([^'\"\s,;}]{6,})",
            re.I,
        ),
        r"\1[REDACTED]",
    ),
    (re.compile(r"\bAKIA[0-9A-Z]{12,}\b"), "[REDACTED]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{8,}\b"), "[REDACTED]"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"), "[REDACTED]"),
    (re.compile(r"https://(?:discord|discordapp)\.com/api/webhooks/\S+", re.I), "[WEBHOOK]"),
    (re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"), "[EMAIL]"),
    (re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"), "[PHONE]"),
    (
        re.compile(
            r"\b(?:192\.168(?:\.\d{1,3}){2}"
            r"|10(?:\.\d{1,3}){3}"
            r"|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})\b"
        ),
        "[LAN-IP]",
    ),
    # 用户名属于个人信息，报告可能公开分享；保留盘符与其余路径结构
    (re.compile(r"([A-Za-z]:\\Users\\)([^\\\s\"'|,;]+)"), r"\1[USER]"),
    (re.compile(r"(/home/)([^/\s\"'|,;]+)"), r"\1[USER]"),
]

SOFT_ERROR_PATTERNS = re.compile(
    r"^(?:error\b|failed\b|failure\b|exception\b|traceback|error:|failed:|"
    r"fatal:|denied\b|permission denied|no such file|not found|timed out|timeout\b|"
    r"失败|报错|异常|拒绝|超时|无效|不存在)",
    re.I,
)
FAIL_WORDS = re.compile(
    r"(error|failed|failure|exception|traceback|denied|timeout|timed out|invalid|refused|"
    r"失败|报错|异常|拒绝|超时|无效)",
    re.I,
)


def redact_str(value: str) -> str:
    out = value
    for pattern, repl in REDACTIONS:
        out = pattern.sub(repl, out)
    return out


def redact(value):
    """递归脱敏：字符串走正则，容器逐项递归，键名保持原样。"""
    if isinstance(value, str):
        return redact_str(value)
    if isinstance(value, list):
        return [redact(v) for v in value]
    if isinstance(value, dict):
        return {k: redact(v) for k, v in value.items()}
    return value


def clip(text, limit=200) -> str:
    text = re.sub(r"\s+", " ", str(text or "")).strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


# --------------------------------------------------------------------------- #
# 读取与解压
# --------------------------------------------------------------------------- #

NODE_ZSTD_SCRIPT = r"""
const z = require('node:zlib'), fs = require('node:fs');
const b = fs.readFileSync(process.argv[1]);
const MAGIC = Buffer.from([0x28,0xb5,0x2f,0xfd]);
const idx = []; let i = 0;
while ((i = b.indexOf(MAGIC, i)) !== -1) { idx.push(i); i += 4; }
if (!idx.length || idx[0] !== 0) { fs.writeFileSync(process.argv[2], b); process.exit(0); }
idx.push(b.length);
const parts = []; let k = 0;
while (k < idx.length - 1) {
  let end = k + 1, buf = null;
  while (end < idx.length) {
    try { buf = z.zstdDecompressSync(b.slice(idx[k], idx[end])); break; } catch (e) { end++; }
  }
  if (!buf) { console.error('frame decode failed at offset ' + idx[k]); process.exit(3); }
  parts.push(buf); k = end;
}
fs.writeFileSync(process.argv[2], Buffer.concat(parts));
"""

ZSTD_HELP = (
    "无法解码 zstd 压缩的日志。任选一种装法后重试：\n"
    "  1) pip install zstandard     （推荐，装完脚本自动使用）\n"
    "  2) 安装 Node.js 18+          （脚本会调用 node:zlib 解码多帧 zstd）\n"
    "  3) 安装 zstd 命令行 / 7-Zip   （脚本会调用 zstd -d 或 7z e -so）"
)


def _zstd_via_node(raw: bytes) -> bytes:
    node = shutil.which("node")
    if not node:
        raise RuntimeError("node 不可用")
    tmpdir = tempfile.mkdtemp(prefix="dshlog-")
    try:
        src = os.path.join(tmpdir, "in.zst")
        dst = os.path.join(tmpdir, "out.jsonl")
        with open(src, "wb") as fh:
            fh.write(raw)
        proc = subprocess.run(
            [node, "-e", NODE_ZSTD_SCRIPT, src, dst],
            capture_output=True,
            timeout=600,
        )
        if proc.returncode != 0 or not os.path.exists(dst):
            raise RuntimeError((proc.stderr or b"").decode("utf-8", "replace")[-300:] or "node 解码失败")
        with open(dst, "rb") as fh:
            return fh.read()
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def _zstd_via_cli(raw: bytes) -> bytes:
    tmpdir = tempfile.mkdtemp(prefix="dshlog-")
    try:
        src = os.path.join(tmpdir, "in.zst")
        with open(src, "wb") as fh:
            fh.write(raw)
        for exe, args in (("zstd", ["-d", "-c", src]), ("7z", ["e", "-so", src])):
            path = shutil.which(exe)
            if not path:
                continue
            proc = subprocess.run([path] + args, capture_output=True, timeout=600)
            if proc.returncode == 0 and proc.stdout:
                return proc.stdout
        raise RuntimeError("未找到 zstd / 7z 命令")
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def decompress_zstd(raw: bytes):
    """返回 (解压后字节, 解码器名)。支持 DSH 的多帧 zstd。"""
    try:
        import zstandard as zstd  # type: ignore
    except ImportError:
        zstd = None
    if zstd is not None:
        dctx = zstd.ZstdDecompressor()
        with dctx.stream_reader(io.BytesIO(raw), read_across_frames=True) as reader:
            return reader.read(), "zstandard"
    for name, fn in (("node:zlib", _zstd_via_node), ("zstd-cli", _zstd_via_cli)):
        try:
            return fn(raw), name
        except Exception:
            continue
    raise RuntimeError(ZSTD_HELP)


def decode_bytes(raw: bytes):
    """按 UTF-8 → UTF-16 → GBK 顺序尝试解码。返回 (文本, 编码名)。"""
    for enc in ("utf-8-sig", "utf-8"):
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            continue
    for enc in ("utf-16", "gb18030"):
        try:
            return raw.decode(enc), enc
        except (UnicodeDecodeError, UnicodeError):
            continue
    return raw.decode("utf-8", "replace"), "utf-8(replace)"


def load_text(src: str):
    """读取并解压日志。返回 (文本, 元信息)。"""
    if src == "-":
        raw = sys.stdin.buffer.read()
        text, enc = decode_bytes(raw)
        return text, {"source": "<stdin>", "bytes": len(raw), "decoder": "stdin", "encoding": enc}

    path = Path(os.path.expanduser(src))
    if not path.exists():
        raise FileNotFoundError(str(path))
    raw = path.read_bytes()
    decoder = "raw"
    lower = path.name.lower()
    if lower.endswith((".zst", ".zstd")):
        raw, decoder = decompress_zstd(raw)
    elif lower.endswith((".gz", ".gzip")):
        raw, decoder = gzip.decompress(raw), "gzip"
    text, enc = decode_bytes(raw)
    return text, {
        "source": str(path.resolve()),
        "bytes": len(raw),
        "decoder": decoder,
        "encoding": enc,
    }


# --------------------------------------------------------------------------- #
# 事件解析
# --------------------------------------------------------------------------- #

TYPE_KEYS = {"type", "event_type", "eventtype", "event", "kind", "phase", "event_name"}
TOOL_KEYS = {"tool", "tool_name", "toolname", "function_name", "functionname", "recipient_name"}
ARG_KEYS = {"arguments", "args", "input", "params", "tool_input"}
ROLE_KEYS = {"role", "author", "sender", "from"}
BODY_KEYS = {"content", "text", "message", "value"}
TOKEN_KEYS = {
    "total_tokens", "prompt_tokens", "input_tokens", "context_tokens",
    "token_count", "tokens", "num_tokens",
}
ERROR_STATUS = {"error", "failed", "failure", "denied", "timeout", "invalid"}
LLM_TYPES = ("llm", "assistant", "model", "response", "message", "completion")
TOOL_ROLES = ("tool", "function", "tool_result", "toolresult")


def sift(obj, depth=0):
    """摊平嵌套 dict/list，产出 (层级, 键小写, 值)，最多 6 层。"""
    if depth > 6:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield depth, str(k).lower(), v
            yield from sift(v, depth + 1)
    elif isinstance(obj, list):
        for v in obj:
            yield from sift(v, depth + 1)


def pick(obj, keys):
    """按候选键取最浅层的非空标量值。"""
    best = None
    for depth, k, v in sift(obj):
        if k in keys and isinstance(v, (str, int, float)) and str(v).strip():
            if best is None or depth < best[0]:
                best = (depth, str(v))
    return best[1] if best else ""


def load_events(text: str):
    """返回 (事件列表, 模式)。事件为 {"line": 行号, "raw": dict}。"""
    stripped = text.strip()

    if stripped.startswith("["):
        try:
            data = json.loads(stripped)
            if isinstance(data, list):
                return [
                    {"line": i + 1, "raw": e if isinstance(e, dict) else {"value": e}}
                    for i, e in enumerate(data)
                ], "json-array"
        except json.JSONDecodeError:
            pass

    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
            for key in ("events", "messages", "data", "items", "trace", "log"):
                inner = data.get(key) if isinstance(data, dict) else None
                if isinstance(inner, list):
                    return [
                        {"line": i + 1, "raw": e if isinstance(e, dict) else {"value": e}}
                        for i, e in enumerate(inner)
                    ], "json-object:%s" % key
            return [{"line": 1, "raw": data}], "json-object"
        except json.JSONDecodeError:
            pass

    events = []
    bad = 0
    for lineno, line in enumerate(text.splitlines(), 1):
        line = line.strip().lstrip("\ufeff")
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            bad += 1
            continue
        events.append({"line": lineno, "raw": obj if isinstance(obj, dict) else {"value": obj}})
    if events:
        return events, "jsonl" + ("（%d 行非 JSON 已跳过）" % bad if bad else "")

    return [
        {"line": i + 1, "raw": {"text": line}}
        for i, line in enumerate(text.splitlines())
        if line.strip()
    ], "text"


def event_meta(ev):
    raw = ev["raw"]
    etype = raw.get("type") or raw.get("event_type") or raw.get("event") or ""
    if not isinstance(etype, str) or not etype.strip():
        etype = pick(raw, TYPE_KEYS) or "unknown"
    data = raw.get("data")
    return {
        "line": ev["line"],
        "type": etype.strip(),
        "seq": raw.get("seq"),
        "ts": raw.get("time") or raw.get("timestamp") or raw.get("ts") or 0,
        "data": data if isinstance(data, dict) else {},
        "raw": raw,
    }


def looks_like_dsh(records) -> bool:
    total = len(records)
    if not total:
        return False
    slashed = sum(1 for r in records if "/" in r["type"])
    enveloped = sum(1 for r in records if isinstance(r["raw"].get("data"), dict))
    has_session = any(r["type"] == "session" for r in records)
    return has_session or (slashed / total > 0.6 and enveloped / total > 0.6)


# --------------------------------------------------------------------------- #
# 通用解析工具
# --------------------------------------------------------------------------- #

def canonical(value) -> str:
    try:
        return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return str(value)


def parse_args(value):
    """工具参数可能是 JSON 字符串或 dict。返回 (对象, 原文)。"""
    if isinstance(value, dict):
        return value, canonical(value)
    if isinstance(value, str):
        text = value.strip()
        try:
            obj = json.loads(text)
            return (obj if isinstance(obj, dict) else {"_value": obj}), text
        except (json.JSONDecodeError, ValueError):
            return {}, text
    return {}, ""


def fingerprint(tool: str, args_text: str) -> str:
    """语义指纹：能解析成 JSON 就按规范化 JSON 比，否则退化为空白归一化文本。

    这样 `{"a": 1, "b": 2}` 与 `{"b":2,"a":1}` 视为同一次调用（排查死循环必需）。
    """
    obj, _text = parse_args(args_text)
    if obj:
        normalized = canonical(obj)
    else:
        normalized = re.sub(r"\s+", " ", args_text or "").strip()
    normalized = normalized[:800]
    return hashlib.sha1(("%s|%s" % (tool, normalized)).encode("utf-8")).hexdigest()[:10]


def norm_error(text: str) -> str:
    """把易变部分抹掉，便于聚类同一类错误。"""
    out = re.sub(r"\s+", " ", str(text or "")).strip()
    out = re.sub(r"[A-Za-z]:\\[^\s\"'<>|]+", "<path>", out)
    out = re.sub(r"(?<![\w:])/(?:[\w.\-]+/){1,}[\w.\-]+", "<path>", out)
    out = re.sub(r"0x[0-9a-fA-F]+", "<hex>", out)
    out = re.sub(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", "<uuid>", out)
    out = re.sub(r"\b\d{3,}\b", "<n>", out)
    return clip(out, 120)


def is_error_text(text: str) -> bool:
    return bool(SOFT_ERROR_PATTERNS.match(str(text or "").lstrip()))


def text_of_content(content) -> str:
    """把 content（str / [{type,text}] / dict）拼成纯文本。"""
    if isinstance(content, str):
        return content
    if isinstance(content, dict):
        for key in ("text", "content", "value", "message"):
            if isinstance(content.get(key), str):
                return content[key]
        return ""
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                if isinstance(item.get("text"), str):
                    parts.append(item["text"])
                elif isinstance(item.get("content"), str):
                    parts.append(item["content"])
        return "\n".join(parts)
    return ""


# --------------------------------------------------------------------------- #
# DSH v4 专用分析
# --------------------------------------------------------------------------- #

DIMENSION_OF = {
    "tool/call": "工具",
    "tool/result": "工具",
    "tool/ptc-dispatch": "工具",
    "llm/retry": "失败",
    "turn/end": "失败",
    "assistant/attempt": "失败",
    "compaction/start": "上下文",
    "compaction/prune": "上下文",
    "approval/asked": "提示词",
    "approval/decided": "提示词",
    "subagent/descriptor": "子代理",
    "job/settled": "工具",
}


def _num(value, default=0):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _pct(part, whole):
    return round(100.0 * part / whole, 1) if whole else 0.0


def _percentile(values, q):
    if not values:
        return 0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round(q * (len(ordered) - 1)))))
    return ordered[idx]


def analyse_dsh(records, top):
    recs = [event_meta(r) if "raw" in r else r for r in records]
    recs.sort(key=lambda r: (r["line"],))
    type_counts = collections.Counter(r["type"] for r in recs)

    # ---- 会话头 -----------------------------------------------------------
    session = {}
    for r in recs:
        if r["type"] == "session":
            raw = r["raw"]
            session = {
                "id": raw.get("id"),
                "version": raw.get("version"),
                "cwd": raw.get("cwd"),
                "parent_session": raw.get("parentSession"),
                "origin": raw.get("origin"),
                "delegation_depth": raw.get("delegationDepth"),
                "agent_preset": raw.get("agentPreset"),
                "created_at": raw.get("createdAt"),
            }
            break

    context_window = None
    model = ""
    provider = ""
    tools_declared = []
    for r in recs:
        if r["type"] == "request/context":
            d = r["data"]
            if d.get("contextWindow"):
                context_window = int(_num(d["contextWindow"]))
            model = model or str(d.get("model") or "")
            provider = provider or str(d.get("provider") or "")
        elif r["type"] == "request/header" and not tools_declared:
            header = r["data"].get("header") or {}
            tools_declared = [t.get("name") for t in (header.get("tools") or []) if isinstance(t, dict)]
            cfg = header.get("config") or {}
            model = model or str(cfg.get("model") or "")
            provider = provider or str(cfg.get("provider") or "")

    # ---- 工具调用：call ↔ result 关联 -------------------------------------
    calls = collections.OrderedDict()
    ptc_calls = []
    for r in recs:
        d = r["data"]
        if r["type"] == "tool/call":
            cid = str(d.get("callId") or "")
            calls[cid or ("line%d" % r["line"])] = {
                "callId": cid,
                "name": str(d.get("name") or "unknown"),
                "line": r["line"],
                "seq": r["seq"],
                "turn": d.get("turn"),
                "step": d.get("step"),
                "ts": r["ts"],
                "args_text": d.get("arguments") if isinstance(d.get("arguments"), str) else canonical(d.get("arguments")),
                "result_line": None,
                "is_error": None,
                "out_chars": 0,
                "result_text": "",
                "duration_ms": None,
            }
        elif r["type"] == "tool/result":
            msg = d.get("message") if isinstance(d.get("message"), dict) else {}
            cid = str(d.get("toolCallId") or msg.get("toolCallId") or (d.get("source") or {}).get("callId") or "")
            body = text_of_content(msg.get("content") if msg else d.get("content"))
            is_err = msg.get("isError")
            if is_err is None:
                is_err = d.get("isError")
            target = calls.get(cid)
            if target is None:
                # 结果没有对应的调用（日志被截断 / 只有片段）
                target = calls.setdefault(cid or ("orphan%d" % r["line"]), {
                    "callId": cid, "name": "unknown", "line": r["line"], "seq": r["seq"],
                    "turn": d.get("turn"), "step": d.get("step"), "ts": r["ts"],
                    "args_text": "", "result_line": None, "is_error": None,
                    "out_chars": 0, "result_text": "", "duration_ms": None,
                })
            target["result_line"] = r["line"]
            target["is_error"] = bool(is_err) if isinstance(is_err, bool) else None
            target["out_chars"] = len(body)
            target["result_text"] = body
            if target["ts"] and r["ts"]:
                target["duration_ms"] = max(0, int(r["ts"] - target["ts"]))
        elif r["type"] == "tool/ptc-dispatch":
            ptc_calls.append({
                "root": str(d.get("rootCallId") or ""),
                "name": str(d.get("name") or "unknown"),
                "line": r["line"],
                "seq": r["seq"],
                "is_error": bool(d.get("isError")),
                "out_chars": len(text_of_content(d.get("content"))),
                "args_text": canonical(d.get("arguments")),
                "turn": d.get("turn"),
            })

    call_list = [c for c in calls.values()]
    tool_stats = collections.defaultdict(lambda: {"calls": 0, "errors": 0, "durations": [], "out_chars": 0, "arg_chars": 0})
    for c in call_list:
        st = tool_stats[c["name"]]
        st["calls"] += 1
        if c["is_error"]:
            st["errors"] += 1
        if c["duration_ms"] is not None:
            st["durations"].append(c["duration_ms"])
        st["out_chars"] += c["out_chars"]
        st["arg_chars"] += len(c["args_text"] or "")
    tools_table = []
    for name, st in sorted(tool_stats.items(), key=lambda kv: -kv[1]["calls"]):
        tools_table.append({
            "name": name,
            "calls": st["calls"],
            "errors": st["errors"],
            "error_rate": _pct(st["errors"], st["calls"]),
            "p50_ms": _percentile(st["durations"], 0.5),
            "p95_ms": _percentile(st["durations"], 0.95),
            "out_chars": st["out_chars"],
            "arg_chars": st["arg_chars"],
        })

    # ---- PTC 扇出 ---------------------------------------------------------
    fan_out = collections.Counter(p["root"] for p in ptc_calls)
    ptc_errors = sum(1 for p in ptc_calls if p["is_error"])
    ptc_by_root = collections.defaultdict(lambda: {"calls": 0, "errors": 0})
    for p in ptc_calls:
        ptc_by_root[p["root"]]["calls"] += 1
        if p["is_error"]:
            ptc_by_root[p["root"]]["errors"] += 1
    root_calls = [c for c in call_list if c["name"] in ("run_code", "run-code", "code")]
    fan_values = [fan_out.get(c["callId"], 0) for c in root_calls] if root_calls else []
    ptc_report = {
        "root_calls": len(root_calls),
        "sub_calls": len(ptc_calls),
        "sub_errors": ptc_errors,
        "error_rate": _pct(ptc_errors, len(ptc_calls)),
        "fanout_median": _percentile(fan_values, 0.5) if fan_values else 0,
        "fanout_max": max(fan_values) if fan_values else 0,
        "trivial_fanout": sum(1 for v in fan_values if v <= 1),
        "sub_tools": dict(collections.Counter(p["name"] for p in ptc_calls).most_common(top)),
    }
    ptc_tool_table = []
    for name, count in collections.Counter(p["name"] for p in ptc_calls).most_common(top):
        errs = sum(1 for p in ptc_calls if p["name"] == name and p["is_error"])
        ptc_tool_table.append({"name": name, "calls": count, "errors": errs, "error_rate": _pct(errs, count)})

    # ---- 用量与成本 -------------------------------------------------------
    usage_rows = []
    prompt_series = []
    totals = collections.Counter()
    for r in recs:
        if r["type"] != "assistant/message":
            continue
        u = r["data"].get("usage")
        if not isinstance(u, dict):
            continue
        inp = int(_num(u.get("inputTokens") or u.get("promptTokens")))
        cache_read = int(_num(u.get("cacheReadTokens") or u.get("cachedTokens")))
        cache_write = int(_num(u.get("cacheWriteTokens")))
        out = int(_num(u.get("outputTokens") or u.get("completionTokens")))
        total = int(_num(u.get("totalTokens"))) or (inp + cache_read + out)
        prompt = inp + cache_read
        totals["input"] += inp
        totals["cache_read"] += cache_read
        totals["cache_write"] += cache_write
        totals["output"] += out
        totals["total"] += total
        usage_rows.append({"line": r["line"], "seq": r["seq"], "turn": r["data"].get("turn"),
                           "step": r["data"].get("step"), "prompt": prompt, "output": out})
        prompt_series.append((r["line"], prompt))
    cache_hit = _pct(totals["cache_read"], totals["cache_read"] + totals["input"])
    growth = {}
    if prompt_series:
        values = [v for _, v in prompt_series]
        peak = max(values)
        peak_line = prompt_series[values.index(peak)][0]
        growth = {
            "metric": "prompt_tokens（input+cacheRead）",
            "samples": len(values),
            "first": values[0],
            "median": sorted(values)[len(values) // 2],
            "max": peak,
            "peak_line": peak_line,
            "last": values[-1],
            "context_window": context_window,
            "headroom": (context_window - peak) if context_window else None,
            "fill_pct": _pct(peak, context_window) if context_window else None,
        }

    # ---- 轮次与步骤 -------------------------------------------------------
    turns = []
    open_turn = None
    turn_reasons = collections.Counter()
    for r in recs:
        if r["type"] == "turn/start":
            open_turn = {"turn": r["data"].get("turn"), "line": r["line"], "start": r["ts"],
                         "steps": 0, "tool_calls": 0, "prompt_max": 0, "output": 0}
        elif r["type"] == "turn/end":
            reason = ((r["data"].get("reason") or {}).get("kind")) or "unknown"
            turn_reasons[reason] += 1
            if open_turn:
                open_turn["end_line"] = r["line"]
                open_turn["reason"] = reason
                open_turn["duration_s"] = round((r["ts"] - open_turn["start"]) / 1000.0, 1) if r["ts"] and open_turn["start"] else None
                turns.append(open_turn)
                open_turn = None
    if open_turn:
        open_turn["end_line"] = None
        open_turn["reason"] = "open"
        open_turn["duration_s"] = None
        turns.append(open_turn)

    step_ids = set()
    step_durations = []
    step_open = {}
    for r in recs:
        if r["type"] == "step/start":
            key = (r["data"].get("turn"), r["data"].get("step"))
            step_ids.add(key)
            step_open[key] = (r["ts"], r["line"])
        elif r["type"] == "step/end":
            key = (r["data"].get("turn"), r["data"].get("step"))
            if key in step_open:
                ts, _line = step_open.pop(key)
                if ts and r["ts"]:
                    step_durations.append({"turn": key[0], "step": key[1], "line": _line,
                                           "duration_s": round((r["ts"] - ts) / 1000.0, 1)})

    # 每轮/每步统计
    for t in turns:
        t["steps"] = sum(1 for (tt, _s) in step_ids if tt == t["turn"])
        t["tool_calls"] = sum(1 for c in call_list if c.get("turn") == t["turn"])
    for row in usage_rows:
        for t in turns:
            if t["turn"] == row["turn"]:
                t["prompt_max"] = max(t["prompt_max"], row["prompt"])
                t["output"] += row["output"]

    # ---- 重试与 API 错误 --------------------------------------------------
    retries = collections.Counter()
    retry_slowest = []
    for r in recs:
        if r["type"] != "llm/retry":
            continue
        d = r["data"]
        failure = d.get("failure") or {}
        code = str(failure.get("code") or "UNKNOWN")
        retries[code] += 1
        retry_slowest.append({"line": r["line"], "seq": r["seq"], "turn": d.get("turn"),
                              "step": d.get("step"), "code": code,
                              "message": clip(failure.get("message"), 120)})
    attempt_errors = []
    for r in recs:
        if r["type"] != "assistant/attempt":
            continue
        stream = r["data"].get("stream")
        chunks = []
        if isinstance(stream, dict):
            for value in stream.values():
                if isinstance(value, list):
                    chunks.extend(value)
        elif isinstance(stream, list):
            chunks = stream
        for item in chunks:
            chunk = item.get("chunk") if isinstance(item, dict) else None
            if isinstance(chunk, dict) and chunk.get("type") == "finish":
                kind = (chunk.get("reason") or {}).get("kind")
                if kind and kind != "stop":
                    failure = (chunk.get("reason") or {}).get("failure") or {}
                    attempt_errors.append({"line": r["line"], "seq": r["seq"],
                                           "kind": kind,
                                           "message": clip(failure.get("message"), 160)})

    # ---- 审批 -------------------------------------------------------------
    asked = {}
    approvals = []
    for r in recs:
        if r["type"] == "approval/asked":
            d = r["data"]
            asked[str(d.get("id"))] = {"id": d.get("id"), "line": r["line"], "ts": r["ts"],
                                       "tool": d.get("toolName") or d.get("tool") or "?",
                                       "reason": clip(redact_str(str(d.get("reason") or "")), 180)}
        elif r["type"] == "approval/decided":
            d = r["data"]
            item = asked.pop(str(d.get("id")), {"id": d.get("id"), "line": r["line"], "ts": r["ts"], "tool": "?", "reason": ""})
            item["outcome"] = d.get("outcome") or "unknown"
            item["decided_line"] = r["line"]
            item["wait_s"] = round((r["ts"] - item["ts"]) / 1000.0, 1) if r["ts"] and item["ts"] else None
            approvals.append(item)
    for leftover in asked.values():
        leftover["outcome"] = "pending"
        leftover["decided_line"] = None
        leftover["wait_s"] = None
        approvals.append(leftover)
    approval_outcomes = collections.Counter(a["outcome"] for a in approvals)
    approval_tools = collections.Counter(a["tool"] for a in approvals)

    # ---- 压缩 -------------------------------------------------------------
    compactions = []
    open_compaction = {}
    prune_events = []
    for r in recs:
        if r["type"] == "compaction/start":
            open_compaction[str(r["data"].get("compactionId"))] = {"line": r["line"], "ts": r["ts"]}
        elif r["type"] == "compaction/summary":
            cid = str(r["data"].get("compactionId"))
            item = open_compaction.setdefault(cid, {"line": r["line"], "ts": r["ts"]})
            item["summary_line"] = r["line"]
            item["summary_chars"] = len(text_of_content(r["data"].get("summary")))
        elif r["type"] == "compaction/end":
            cid = str(r["data"].get("compactionId"))
            item = open_compaction.pop(cid, None)
            if item:
                item["id"] = cid
                item["end_line"] = r["line"]
                item["duration_s"] = round((r["ts"] - item["ts"]) / 1000.0, 1) if r["ts"] and item["ts"] else None
                item["summary_chars"] = item.get("summary_chars", 0)
                compactions.append(item)
        elif r["type"] == "compaction/prune":
            d = r["data"]
            prune_events.append({"line": r["line"], "seq": r["seq"],
                                 "tokens": int(_num(d.get("shadowedTokenCount")))})
    for cid, item in open_compaction.items():
        item["id"] = cid
        item["end_line"] = None
        item["duration_s"] = None
        item["summary_chars"] = item.get("summary_chars", 0)
        compactions.append(item)

    # ---- 后台任务 ---------------------------------------------------------
    jobs = collections.OrderedDict()
    for r in recs:
        d = r["data"]
        if r["type"] == "job/registered":
            jid = str(d.get("jobId") or "")
            jobs[jid] = {"jobId": jid, "kind": d.get("kind"), "label": clip(d.get("label"), 80),
                         "line": r["line"], "started": _num(d.get("startedAt") or r["ts"])}
        elif r["type"] == "job/settled":
            jid = str(d.get("jobId") or "")
            job = jobs.setdefault(jid, {"jobId": jid, "kind": d.get("kind"), "label": clip(d.get("label"), 80),
                                        "line": r["line"], "started": _num(d.get("startedAt"))})
            job["status"] = d.get("status") or "unknown"
            job["settled_line"] = r["line"]
            finished = _num(d.get("finishedAt") or r["ts"])
            job["duration_s"] = round((finished - job["started"]) / 1000.0, 1) if finished and job["started"] else None
    job_status = collections.Counter(j.get("status", "open") for j in jobs.values())
    job_kinds = collections.Counter(str(j.get("kind")) for j in jobs.values())

    # ---- 子代理 -----------------------------------------------------------
    subagents = []
    for r in recs:
        if r["type"] in ("subagent/descriptor", "subagent/catalog"):
            d = r["data"]
            subagents.append({
                "line": r["line"],
                "mode": d.get("mode"),
                "label": clip(d.get("label"), 80),
                "provider": d.get("provider") or d.get("agentProvider"),
                "model": d.get("agentModel"),
                "depth": d.get("delegationDepth") or d.get("depth"),
            })
    sub_names = {"subagent", "subagent_fork", "de_session", "de_subagent", "task", "agent"}
    delegation_calls = [c for c in call_list if c["name"].lower() in sub_names]
    inbox_splices = [r for r in recs if r["type"] == "agent/inbox/spliced"]

    # ---- 轮次归属（user/message 通常不带 turn，用 turn/start·turn/end 推断）----
    # 顺序有两种：DSH 里可能是 [turn/start, user/message]，也可能把用户消息排在
    # turn/start 之前；turn/end 之后的消息属于下一轮。先正向填，再对空白回填下一轮。
    turn_of_line = {}
    current_turn = None
    for r in recs:
        if r["type"] == "turn/start":
            current_turn = r["data"].get("turn")
        elif r["type"] == "turn/end":
            current_turn = None
        turn_of_line[r["line"]] = current_turn
    upcoming = None
    for r in reversed(recs):
        if r["type"] == "turn/start":
            upcoming = r["data"].get("turn")
        if turn_of_line[r["line"]] is None and upcoming is not None:
            turn_of_line[r["line"]] = upcoming

    # ---- 用户消息 / 约束 / 重复 ------------------------------------------
    users = []
    for r in recs:
        if r["type"] not in ("user/message",):
            continue
        d = r["data"]
        content = d.get("content")
        images = 0
        if isinstance(content, list):
            images = sum(1 for c in content if isinstance(c, dict) and c.get("type") == "image")
        body = text_of_content(content)
        stripped = body.lstrip()
        if stripped.startswith("<system-reminder>"):
            kind = "注入"
        elif re.match(r"^Agent\s+\S+\s+sent a message", stripped, re.I):
            kind = "代理消息"
        else:
            kind = "用户"
        users.append({"line": r["line"], "seq": r["seq"],
                      "turn": d.get("turn") if d.get("turn") is not None else turn_of_line.get(r["line"]),
                      "kind": kind,
                      "images": images, "text": clip(redact_str(body), 220), "_text": body})
    user_repeats = []
    candidates = [u for u in users if len(u["_text"].strip()) >= 20][:200]
    for i in range(len(candidates)):
        for j in range(i + 1, len(candidates)):
            a = re.sub(r"\s+", " ", candidates[i]["_text"].strip())
            b = re.sub(r"\s+", " ", candidates[j]["_text"].strip())
            if abs(len(a) - len(b)) > max(len(a), len(b)) * 0.5:
                continue
            ratio = difflib.SequenceMatcher(None, a[:600], b[:600]).ratio()
            if ratio >= 0.85:
                user_repeats.append({"first_line": candidates[i]["line"], "second_line": candidates[j]["line"],
                                     "ratio": round(ratio, 2), "text": clip(a, 100)})
    user_repeats = user_repeats[:top]

    constraint_re = re.compile(
        r"(禁止|不得|不要|必须|只能|一律|务必|不许|严禁|铁律|硬规则|红线|"
        r"(?<![\w-])(?:must|never|always|only)(?![\w-])|\bdo not\b|\bdon't\b)",
        re.I,
    )
    # 用户任务里的约束最值钱（铁律通常写在首条任务指令里），系统提示的样板规则其次。
    # 分源配额 + 去重，避免系统提示把上限占满。
    quotas = {"user": 18, "developer": 6, "system": 12}
    constraints = []
    seen_constraints = set()
    for source in ("user", "developer", "system"):
        taken = 0
        for r in recs:
            if r["type"] != source + "/message" or taken >= quotas[source]:
                continue
            msg = r["data"].get("message")
            body = text_of_content(msg.get("content") if isinstance(msg, dict) else r["data"].get("content"))
            if not body:
                continue
            for line in body.splitlines():
                line = line.strip()
                if len(line) < 8 or not constraint_re.search(line):
                    continue
                key = re.sub(r"\W+", "", line)[:60]
                if key in seen_constraints:
                    continue
                seen_constraints.add(key)
                constraints.append({"line": r["line"], "seq": r["seq"], "source": source,
                                    "text": clip(redact_str(line), 160)})
                taken += 1
                if taken >= quotas[source]:
                    break

    system_chars = 0
    for r in recs:
        if r["type"] in ("system/message", "developer/message"):
            msg = r["data"].get("message")
            system_chars += len(text_of_content(msg.get("content") if isinstance(msg, dict) else r["data"].get("content")))

    # ---- 重复调用 / 串行 ---------------------------------------------------
    fp_counter = collections.Counter()
    fp_meta = {}
    for c in call_list:
        fp = fingerprint(c["name"], c["args_text"])
        fp_counter[fp] += 1
        meta = fp_meta.setdefault(fp, {"tool": c["name"], "first_line": c["line"], "last_line": c["line"],
                                       "errors": 0, "args_text": c["args_text"]})
        meta["last_line"] = c["line"]
        if c["is_error"]:
            meta["errors"] += 1
    loops = []
    for fp, count in fp_counter.most_common():
        if count < 3:
            continue
        meta = fp_meta[fp]
        loops.append({"tool": meta["tool"], "fingerprint": fp, "count": count,
                      "errors": meta["errors"], "first_line": meta["first_line"],
                      "last_line": meta["last_line"], "args": clip(redact_str(meta["args_text"]), 120)})
        if len(loops) >= top:
            break

    # 同一路径重复读
    path_reads = collections.Counter()
    path_meta = {}
    for c in call_list:
        obj, _text = parse_args(c["args_text"])
        path = ""
        for key in ("file_path", "path", "file", "target_file"):
            if isinstance(obj.get(key), str):
                path = obj[key]
                break
        if not path:
            continue
        key = (c["name"], path)
        path_reads[key] += 1
        path_meta.setdefault(key, c["line"])
    repeated_reads = [
        {"tool": k[0], "path": clip(redact_str(k[1]), 120), "count": n, "first_line": path_meta[k]}
        for k, n in path_reads.most_common(top) if n >= 3
    ]

    # 串行步骤：每一步只有 1 个根工具调用，连续 ≥3 步同工具
    step_calls = collections.defaultdict(list)
    for c in call_list:
        step_calls[(c.get("turn"), c.get("step"))].append(c["name"])
    serial_runs = []
    streak, cur, start_key, last_key = 0, None, None, None
    for key in sorted(step_calls.keys(), key=lambda k: (k[0] or 0, k[1] or 0)):
        names = step_calls[key]
        if len(names) != 1:
            if streak >= 3:
                serial_runs.append({"tool": cur, "count": streak,
                                    "from": "%s/%s" % start_key, "to": "%s/%s" % last_key})
            streak, cur = 0, None
            continue
        name = names[0]
        if name == cur:
            streak += 1
        else:
            if streak >= 3:
                serial_runs.append({"tool": cur, "count": streak,
                                    "from": "%s/%s" % start_key, "to": "%s/%s" % last_key})
            cur, streak, start_key = name, 1, key
        last_key = key
    if streak >= 3:
        serial_runs.append({"tool": cur, "count": streak,
                            "from": "%s/%s" % start_key, "to": "%s/%s" % last_key})

    # ---- 错误聚类 ---------------------------------------------------------
    error_clusters = collections.Counter()
    error_first = {}
    for c in call_list:
        if not c["is_error"]:
            continue
        key = norm_error(c["result_text"]) or ("%s 返回 isError" % c["name"])
        error_clusters[key] += 1
        error_first.setdefault(key, (c["line"], c["name"]))
    for p in ptc_calls:
        if not p["is_error"]:
            continue
        key = "PTC:" + p["name"] + " 返回 isError"
        error_clusters[key] += 1
        error_first.setdefault(key, (p["line"], p["name"]))
    for e in attempt_errors:
        key = norm_error("LLM:" + str(e["kind"]) + " " + str(e["message"]))
        error_clusters[key] += 1
        error_first.setdefault(key, (e["line"], "llm"))
    error_table = [
        {"summary": k, "count": n, "first_line": error_first[k][0], "tool": error_first[k][1]}
        for k, n in error_clusters.most_common(top)
    ]

    # ---- 时间线异常 -------------------------------------------------------
    gaps = []
    prev = None
    for r in recs:
        ts = _num(r["ts"])
        if not ts:
            continue
        if prev and ts > prev[0]:
            delta = (ts - prev[0]) / 1000.0
            if delta >= 120:
                gaps.append({"from_line": prev[1], "to_line": r["line"], "seconds": round(delta, 1),
                             "after": prev[2], "before": r["type"]})
        prev = (ts, r["line"], r["type"])
    gaps.sort(key=lambda g: -g["seconds"])

    slow_steps = sorted(step_durations, key=lambda s: -s["duration_s"])[:top]

    # ---- 事件类型 ---------------------------------------------------------
    tool_calls_total = len(call_list)
    tool_errors = sum(1 for c in call_list if c["is_error"])
    pending_results = sum(1 for c in call_list if c["result_line"] is None)

    # ---- 样本充分性 -------------------------------------------------------
    adequacy = assess_adequacy(
        events=len(recs),
        tool_calls=tool_calls_total,
        turns=len(turns),
        has_system=system_chars > 0,
        has_usage=bool(usage_rows),
        has_results=any(c["result_line"] for c in call_list),
    )

    # ---- 待复核信号 -------------------------------------------------------
    suspects = []
    for t in tools_table:
        if t["errors"] >= 2 and t["error_rate"] >= 25:
            suspects.append({"level": "hard", "dimension": "工具", "signal": "工具失败率偏高",
                             "line": None, "detail": "%s 调用 %d 次，失败 %d 次（%.0f%%）" % (t["name"], t["calls"], t["errors"], t["error_rate"])})
    for g in loops:
        if g["errors"]:
            suspects.append({"level": "hard", "dimension": "漂移", "signal": "同参重复且失败",
                             "line": g["first_line"], "detail": "%s 同参 %d 次、其中失败 %d 次" % (g["tool"], g["count"], g["errors"])})
        else:
            suspects.append({"level": "soft", "dimension": "漂移", "signal": "同参重复调用",
                             "line": g["first_line"], "detail": "%s 同参 %d 次（需确认是否批量/分页）" % (g["tool"], g["count"])})
    for r in repeated_reads:
        suspects.append({"level": "soft", "dimension": "工具", "signal": "同一路径重复读取",
                         "line": r["first_line"], "detail": "%s 读 %s 共 %d 次" % (r["tool"], r["path"], r["count"])})
    for s in serial_runs:
        suspects.append({"level": "soft", "dimension": "工具", "signal": "连续单调用步骤",
                         "line": None, "detail": "%s 连续 %d 步串行（步骤 %s→%s）" % (s["tool"], s["count"], s["from"], s["to"])})
    for c in compactions:
        suspects.append({"level": "soft", "dimension": "上下文", "signal": "发生上下文压缩",
                         "line": c["line"], "detail": "压缩耗时 %ss，摘要 %d 字" % (c.get("duration_s"), c.get("summary_chars", 0))})
    for a in approvals:
        if a["outcome"] not in ("allowed-once", "allowed-always", "allowed"):
            suspects.append({"level": "hard", "dimension": "提示词", "signal": "审批未通过",
                             "line": a["line"], "detail": "%s 审批结果 %s：%s" % (a["tool"], a["outcome"], a["reason"])})
    for code, count in retries.most_common():
        suspects.append({"level": "hard", "dimension": "失败", "signal": "LLM 重试",
                         "line": None, "detail": "%s 重试 %d 次" % (code, count)})
    for t in turns:
        if t.get("reason") not in (None, "completed"):
            suspects.append({"level": "hard", "dimension": "失败", "signal": "轮次非正常结束",
                             "line": t.get("end_line"), "detail": "第 %s 轮结束原因：%s" % (t.get("turn"), t.get("reason"))})
    if ptc_report["trivial_fanout"]:
        suspects.append({"level": "soft", "dimension": "工具", "signal": "PTC 扇出为 1",
                         "line": None, "detail": "%d 次 run_code 只调度 0–1 个子调用（PTC 开销不划算）" % ptc_report["trivial_fanout"]})
    for rep in user_repeats:
        suspects.append({"level": "soft", "dimension": "上下文", "signal": "用户重复指令",
                         "line": rep["second_line"], "detail": "与第 %d 行相似度 %.2f：%s" % (rep["first_line"], rep["ratio"], rep["text"])})
    for g in gaps[:5]:
        suspects.append({"level": "soft", "dimension": "工具", "signal": "长间隔空转",
                         "line": g["to_line"], "detail": "第 %d→%d 行间隔 %.0fs（%s → %s）" % (g["from_line"], g["to_line"], g["seconds"], g["after"], g["before"])})

    return {
        "format": "dsh-v4",
        "session": session,
        "model": {"provider": provider, "name": model, "context_window": context_window,
                  "tools_declared": tools_declared},
        "counts": {
            "events": len(recs),
            "turns": len(turns),
            "steps": len(step_ids),
            "llm_calls": type_counts.get("assistant/message", 0),
            "tool_calls": tool_calls_total,
            "tool_errors": tool_errors,
            "tool_error_rate": _pct(tool_errors, tool_calls_total),
            "tool_results_missing": pending_results,
            "ptc_sub_calls": len(ptc_calls),
            "user_messages": len(users),
            "approvals": len(approvals),
            "compactions": len(compactions),
            "jobs": len(jobs),
            "subagents": len(subagents),
        },
        "event_types": dict(type_counts.most_common(top)),
        "adequacy": adequacy,
        "tools": tools_table,
        "ptc": ptc_report,
        "ptc_tools": ptc_tool_table,
        "usage": {
            "input": totals["input"], "cache_read": totals["cache_read"],
            "cache_write": totals["cache_write"], "output": totals["output"],
            "total": totals["total"], "cache_hit_pct": cache_hit,
            "rows": usage_rows[-1:] if usage_rows else [],
        },
        "growth": growth,
        "turns": turns,
        "turn_reasons": dict(turn_reasons),
        "retries": {"by_code": dict(retries.most_common()), "events": retry_slowest[:top]},
        "attempt_errors": attempt_errors[:top],
        "approvals": approvals[:top],
        "approval_outcomes": dict(approval_outcomes),
        "approval_tools": dict(approval_tools.most_common(top)),
        "compactions": compactions,
        "prune_events": prune_events[:top],
        "jobs": {"status": dict(job_status), "kinds": dict(job_kinds),
                 "slowest": sorted([j for j in jobs.values() if j.get("duration_s")],
                                   key=lambda j: -j["duration_s"])[:top]},
        "subagents": subagents[:top],
        "delegation_calls": [{"name": c["name"], "line": c["line"], "is_error": c["is_error"]} for c in delegation_calls[:top]],
        "inbox_splices": len(inbox_splices),
        "users": [{k: v for k, v in u.items() if k != "_text"} for u in users[:top]],
        "user_repeats": user_repeats,
        "constraints": constraints,
        "system_prompt_chars": system_chars,
        "loops": loops,
        "repeated_reads": repeated_reads,
        "serial_runs": serial_runs,
        "error_clusters": error_table,
        "idle_gaps": gaps[:top],
        "slow_steps": slow_steps,
        "suspects": suspects[:40],
    }


def assess_adequacy(events, tool_calls, turns, has_system, has_usage, has_results):
    reasons = []
    missing = []
    verdict = "ok"
    if events < 20 or tool_calls < 3 or turns < 1:
        verdict = "insufficient"
        reasons.append("事件 %d、工具调用 %d、轮次 %d，低于可诊断门槛（20 / 3 / 1）" % (events, tool_calls, turns))
    if not has_system:
        missing.append("system/developer 提示词")
        if verdict == "ok":
            verdict = "limited"
        reasons.append("没有系统提示原文，提示词维度只能推断")
    if not has_usage:
        missing.append("usage / token 字段")
        if verdict == "ok":
            verdict = "limited"
        reasons.append("没有 token 用量，成本与上下文余量无法计算")
    if not has_results:
        missing.append("工具返回体")
        if verdict == "ok":
            verdict = "limited"
        reasons.append("没有工具返回体，失败原因无法归因")
    return {"verdict": verdict, "reasons": reasons, "missing": missing,
            "events": events, "tool_calls": tool_calls, "turns": turns}


# --------------------------------------------------------------------------- #
# 通用（非 DSH）分析：保留原有能力并修正误判
# --------------------------------------------------------------------------- #

def detect_failure_generic(ev, etype, role=""):
    """返回 (hard, soft)。hard=结构化状态；soft=文本里像错误但没有结构化证据。"""
    for _depth, k, v in sift(ev):
        if k in ("status", "state", "result") and isinstance(v, str) and v.lower() in ERROR_STATUS:
            return True, False
        if k in ("ok", "success", "is_error", "iserror") and isinstance(v, bool):
            return (not v) if k in ("ok", "success") else v, False
        if k in ("error", "error_message", "errors") and v:
            return True, False
    text = json.dumps(ev, ensure_ascii=False, default=str)
    if not FAIL_WORDS.search(text):
        return False, False
    is_reply = etype.lower().startswith(LLM_TYPES) and role.lower() not in TOOL_ROLES
    if is_reply:
        return False, False
    body = ""
    for _depth, k, v in sift(ev):
        if k in ("text", "content", "output", "stdout", "stderr") and isinstance(v, str) and v.strip():
            body = v
            break
    if not body:
        body = text
    return False, is_error_text(body[:400])


def detect_tool_generic(ev):
    tool = pick(ev, TOOL_KEYS)
    if tool:
        return tool
    for _depth, _key, value in sift(ev):
        if isinstance(value, dict) and isinstance(value.get("name"), str) and value.get("name").strip():
            if "arguments" in value or "input" in value:
                return value["name"].strip()
    return ""


def analyse_generic(records, top):
    type_counts = collections.Counter(r["type"] for r in records)
    tool_counts = collections.Counter()
    tool_fail = collections.Counter()
    repeats = collections.Counter()
    spans = {}
    soft_mentions = []
    error_clusters = collections.Counter()
    error_first = {}
    suspects = []
    users = []
    token_series = []
    runs = []

    rows = []
    for r in records:
        raw = r["raw"]
        role = pick(raw, ROLE_KEYS)
        hard, soft = detect_failure_generic(raw, r["type"], role)
        tool = detect_tool_generic(raw)
        args_text = ""
        for _depth, k, v in sift(raw):
            if k in ARG_KEYS:
                args_text = canonical(v)
                break
        rows.append({"line": r["line"], "type": r["type"], "tool": tool, "args": args_text,
                     "hard": hard, "soft": soft, "raw": raw})

    last_tool = ""
    for row in rows:
        if row["tool"]:
            tool_counts[row["tool"]] += 1
            last_tool = row["tool"]
            fp = fingerprint(row["tool"], row["args"])
            repeats[fp] += 1
            span = spans.setdefault(fp, {"tool": row["tool"], "first": row["line"], "last": row["line"],
                                         "arglen": len(row["args"]), "errors": 0})
            span["last"] = row["line"]
            if row["hard"]:
                span["errors"] += 1
        if row["hard"]:
            owner = row["tool"] or last_tool or "-"
            if owner != "-":
                tool_fail[owner] += 1
            err = ""
            for _depth, k, v in sift(row["raw"]):
                if k in ("error", "error_message", "message", "detail", "stderr") and isinstance(v, str) and v.strip():
                    err = v
                    break
            key = norm_error(err) if err else norm_error(json.dumps(row["raw"], ensure_ascii=False)[:200])
            error_clusters[key] += 1
            error_first.setdefault(key, (row["line"], owner))
            if len(suspects) < 40:
                suspects.append({"level": "hard", "dimension": DIMENSION_OF.get(row["type"], "工具"),
                                 "signal": "结构化失败", "line": row["line"],
                                 "detail": "%s：%s" % (owner, key)})
        elif row["soft"]:
            if len(soft_mentions) < top:
                soft_mentions.append({"line": row["line"], "tool": row["tool"] or last_tool,
                                      "snippet": clip(redact_str(json.dumps(row["raw"], ensure_ascii=False)[:200]), 160)})
        role = pick(row["raw"], ROLE_KEYS)
        if role.lower() in ("user", "human") and len(users) < 30:
            body = ""
            for _depth, k, v in sift(row["raw"]):
                if k in BODY_KEYS and isinstance(v, str):
                    body = v
                    break
            users.append({"line": row["line"], "text": clip(redact_str(body), 180)})
        for _depth, k, v in sift(row["raw"]):
            if k in TOKEN_KEYS and isinstance(v, (int, float)) and v > 0:
                token_series.append((row["line"], int(v)))
                break

    # 连续串行调用
    streak, cur, start, last_line = 0, "", 0, 0
    for row in rows:
        if not row["tool"]:
            if row["type"].lower().startswith(LLM_TYPES) or pick(row["raw"], ROLE_KEYS).lower() in ("user", "human"):
                if streak >= 3:
                    runs.append({"tool": cur, "count": streak, "from": start, "to": last_line})
                streak, cur = 0, ""
            continue
        if row["tool"] == cur:
            streak += 1
        else:
            if streak >= 3:
                runs.append({"tool": cur, "count": streak, "from": start, "to": last_line})
            cur, streak, start = row["tool"], 1, row["line"]
        last_line = row["line"]
    if streak >= 3:
        runs.append({"tool": cur, "count": streak, "from": start, "to": last_line})

    loops = []
    for fp, count in repeats.most_common():
        if count < 3:
            continue
        span = spans[fp]
        loops.append({"tool": span["tool"], "fingerprint": fp, "count": count,
                      "errors": span["errors"], "first_line": span["first"],
                      "last_line": span["last"], "args": ""})
        if len(loops) >= top:
            break

    growth = {}
    if token_series:
        values = [v for _, v in token_series]
        peak = max(values)
        growth = {"metric": "tokens", "samples": len(values), "first": values[0],
                  "median": sorted(values)[len(values) // 2], "max": peak,
                  "peak_line": token_series[values.index(peak)][0], "last": values[-1],
                  "context_window": None, "headroom": None, "fill_pct": None}
    elif rows:
        sizes = [len(json.dumps(r["raw"], ensure_ascii=False, default=str)) for r in rows]
        cumulative = 0
        curve = []
        for s in sizes:
            cumulative += s
            curve.append(cumulative)
        growth = {"metric": "字符（逐事件累计近似）", "samples": len(sizes), "first": curve[0],
                  "median": sorted(curve)[len(curve) // 2], "max": curve[-1],
                  "peak_line": rows[-1]["line"], "last": curve[-1],
                  "context_window": None, "headroom": None, "fill_pct": None}

    tool_total = sum(tool_counts.values())
    error_table = [{"summary": k, "count": n, "first_line": error_first[k][0], "tool": error_first[k][1]}
                   for k, n in error_clusters.most_common(top)]
    tools_table = [{"name": k, "calls": v, "errors": tool_fail.get(k, 0),
                    "error_rate": _pct(tool_fail.get(k, 0), v), "p50_ms": 0, "p95_ms": 0,
                    "out_chars": 0, "arg_chars": 0}
                   for k, v in tool_counts.most_common(top)]

    adequacy = assess_adequacy(events=len(records), tool_calls=tool_total, turns=1,
                               has_system=any(pick(r["raw"], ROLE_KEYS).lower() == "system" for r in records),
                               has_usage=bool(token_series),
                               has_results=any(tool_counts))
    return {
        "format": "generic",
        "session": {},
        "model": {},
        "counts": {"events": len(records), "tool_calls": tool_total,
                   "tool_errors": sum(tool_fail.values()),
                   "tool_error_rate": _pct(sum(tool_fail.values()), tool_total),
                   "user_messages": len(users)},
        "event_types": dict(type_counts.most_common(top)),
        "adequacy": adequacy,
        "tools": tools_table,
        "ptc": {}, "ptc_tools": [], "usage": {}, "growth": growth,
        "turns": [], "turn_reasons": {}, "retries": {}, "attempt_errors": [],
        "approvals": [], "approval_outcomes": {}, "approval_tools": {},
        "compactions": [], "prune_events": [],
        "jobs": {}, "subagents": [], "delegation_calls": [], "inbox_splices": 0,
        "users": users, "user_repeats": [], "constraints": [],
        "system_prompt_chars": 0,
        "loops": loops, "repeated_reads": [], "serial_runs": runs[:top],
        "error_clusters": error_table, "idle_gaps": [], "slow_steps": [],
        "soft_mentions": soft_mentions, "suspects": suspects[:40],
    }


# --------------------------------------------------------------------------- #
# 渲染
# --------------------------------------------------------------------------- #

def table(headers, rows):
    if not rows:
        return "_（无）_\n"
    out = ["| " + " | ".join(headers) + " |",
           "| " + " | ".join("---" for _ in headers) + " |"]
    for row in rows:
        cells = []
        for c in row:
            text = "—" if c is None else str(c)
            cells.append(text.replace("|", "/").replace("\n", " "))
        out.append("| " + " | ".join(cells) + " |")
    return "\n".join(out) + "\n"


def render_md(report):
    out = ["# DSH 日志扫描报告", ""]
    meta = report.get("meta", {})
    out.append("- 来源：`%s`" % meta.get("source", "?"))
    out.append("- 解析模式：%s（%s，%s）" % (report["mode"], meta.get("decoder"), meta.get("encoding")))
    out.append("- 格式识别：%s" % report["format"])
    out.append("- 生成时间：%s" % report.get("generated_at"))

    sess = report.get("session") or {}
    if sess:
        out.append("- 会话：`%s`（v%s，来源 %s，预设 %s）" % (
            sess.get("id"), sess.get("version"), sess.get("origin") or "—",
            sess.get("agent_preset") or "—"))
        out.append("- 工作目录：`%s`" % sess.get("cwd"))
        if sess.get("parent_session"):
            out.append("- 父会话：`%s`（委派深度 %s）" % (sess.get("parent_session"), sess.get("delegation_depth")))
    model = report.get("model") or {}
    if model.get("name") or model.get("context_window"):
        out.append("- 模型：%s / %s，上下文窗口 %s" % (
            model.get("provider"), model.get("name"), model.get("context_window") or "未知"))

    counts = report.get("counts") or {}
    out.append("")
    out.append("## 1. 规模")
    out.append("")
    out.append(table(
        ["事件", "轮次", "步骤", "LLM 调用", "工具调用", "工具失败率", "PTC 子调用", "用户消息"],
        [[counts.get("events"), counts.get("turns"), counts.get("steps"), counts.get("llm_calls"),
          counts.get("tool_calls"), "%s%%" % counts.get("tool_error_rate", 0),
          counts.get("ptc_sub_calls", "—"), counts.get("user_messages")]],
    ))

    out.append("## 2. 样本充分性")
    out.append("")
    ad = report.get("adequacy") or {}
    verdict_cn = {"ok": "足够", "limited": "有限", "insufficient": "不足"}.get(ad.get("verdict"), ad.get("verdict"))
    out.append("- 结论：**%s**" % verdict_cn)
    for reason in ad.get("reasons", []):
        out.append("- %s" % reason)
    if ad.get("missing"):
        out.append("- 缺口：%s" % "、".join(ad["missing"]))

    if report.get("turns"):
        out.append("")
        out.append("## 3. 轮次概览")
        out.append("")
        out.append(table(
            ["轮", "结束原因", "步骤", "工具调用", "prompt 峰值", "输出 token", "时长 s", "结束行"],
            [[t.get("turn"), t.get("reason"), t.get("steps"), t.get("tool_calls"),
              t.get("prompt_max") or 0, t.get("output") or 0, t.get("duration_s"),
              t.get("end_line")] for t in report["turns"]],
        ))

    if report["format"] == "dsh-v4":
        out.append("")
        out.append("## 3. 事件类型分布")
        out.append("")
        out.append(table(["类型", "数量"], list(report["event_types"].items())))

    out.append("")
    out.append("## 4. 工具调用")
    out.append("")
    out.append(table(
        ["工具", "调用", "失败", "失败率", "p50 ms", "p95 ms", "返回字符", "参数字符"],
        [[t["name"], t["calls"], t["errors"], "%s%%" % t["error_rate"], t["p50_ms"], t["p95_ms"],
          t["out_chars"], t["arg_chars"]] for t in report.get("tools", [])],
    ))

    ptc = report.get("ptc") or {}
    if ptc.get("sub_calls"):
        out.append("## 5. PTC 扇出")
        out.append("")
        out.append("- run_code 调用 %d 次，共调度子调用 %d 个，失败率 %s%%" % (
            ptc.get("root_calls"), ptc.get("sub_calls"), ptc.get("error_rate")))
        out.append("- 每次扇出中位数 %s，最大 %s；扇出 ≤1 的 run_code %s 次" % (
            ptc.get("fanout_median"), ptc.get("fanout_max"), ptc.get("trivial_fanout")))
        out.append("")
        out.append(table(["子工具", "调用", "失败", "失败率"],
                         [[t["name"], t["calls"], t["errors"], "%s%%" % t["error_rate"]]
                          for t in report.get("ptc_tools", [])]))

    retries = report.get("retries") or {}
    if retries.get("by_code"):
        out.append("## 6. 失败与重试")
        out.append("")
        out.append("- LLM 重试：%s" % "，".join("%s ×%d" % (k, v) for k, v in retries["by_code"].items()))
        if report.get("turn_reasons"):
            out.append("- 轮次结束原因：%s" % "，".join("%s ×%d" % (k, v) for k, v in report["turn_reasons"].items()))
        out.append("")
        out.append(table(["重试码", "轮/步", "信息", "行"],
                         [[e["code"], "%s/%s" % (e.get("turn"), e.get("step")),
                           e.get("message"), e["line"]] for e in retries.get("events", [])]))

    if report.get("attempt_errors"):
        out.append("## 7. 流式响应异常")
        out.append("")
        out.append(table(["行", "类型", "信息"],
                         [[e["line"], e["kind"], e.get("message")] for e in report["attempt_errors"]]))

    usage = report.get("usage") or {}
    if usage.get("total"):
        out.append("## 8. 上下文与成本")
        out.append("")
        out.append("- token 合计：输入 %d / 缓存读 %d / 缓存写 %d / 输出 %d，总计 %d" % (
            usage["input"], usage["cache_read"], usage["cache_write"], usage["output"], usage["total"]))
        out.append("- 缓存命中率（cacheRead ÷ 输入+cacheRead）：**%s%%**" % usage.get("cache_hit_pct"))
        g = report.get("growth") or {}
        if g:
            out.append("- prompt 规模：首 %s → 峰值 %s（行 %s）→ 末 %s；中位数 %s" % (
                g.get("first"), g.get("max"), g.get("peak_line"), g.get("last"), g.get("median")))
            if g.get("context_window"):
                out.append("- 上下文窗口 %s，峰值占用 %s%%，余量 %s token" % (
                    g["context_window"], g.get("fill_pct"), g.get("headroom")))
        if report.get("compactions"):
            out.append("")
            out.append(table(["压缩", "行", "耗时 s", "摘要字符"],
                             [[c.get("id", "?")[:8], c["line"], c.get("duration_s"), c.get("summary_chars")]
                              for c in report["compactions"]]))
        if report.get("prune_events"):
            out.append(table(["裁剪行", "抹掉 token"], [[p["line"], p["tokens"]] for p in report["prune_events"]]))

    if report.get("approvals"):
        out.append("## 9. 审批摩擦")
        out.append("")
        out.append("- 结果分布：%s" % "，".join("%s ×%d" % (k, v) for k, v in (report.get("approval_outcomes") or {}).items()))
        out.append("")
        out.append(table(["工具", "结果", "等待 s", "原因", "行"],
                         [[a["tool"], a.get("outcome"), a.get("wait_s"), a.get("reason"), a["line"]]
                          for a in report["approvals"]]))

    jobs = report.get("jobs") or {}
    if jobs.get("status"):
        out.append("## 10. 后台任务")
        out.append("")
        out.append("- 状态：%s；类型：%s" % (
            "，".join("%s ×%d" % (k, v) for k, v in jobs["status"].items()),
            "，".join("%s ×%d" % (k, v) for k, v in jobs["kinds"].items())))
        if jobs.get("slowest"):
            out.append("")
            out.append(table(["任务", "类型", "耗时 s", "状态", "标签"],
                             [[j.get("jobId", "")[:12], j.get("kind"), j.get("duration_s"),
                               j.get("status"), j.get("label")] for j in jobs["slowest"]]))

    if report.get("subagents") or report.get("delegation_calls"):
        out.append("## 11. 子代理")
        out.append("")
        if report.get("subagents"):
            out.append(table(["行", "模式", "标签", "provider", "模型", "深度"],
                             [[s["line"], s.get("mode"), s.get("label"), s.get("provider"),
                               s.get("model"), s.get("depth")] for s in report["subagents"]]))
        if report.get("delegation_calls"):
            out.append(table(["委派工具", "行", "失败"],
                             [[c["name"], c["line"], c["is_error"]] for c in report["delegation_calls"]]))
        if report.get("inbox_splices"):
            out.append("- 子代理 inbox 注入消息：%d 条" % report["inbox_splices"])

    if report.get("users"):
        out.append("## 12. 用户消息")
        out.append("")
        out.append(table(["行", "类型", "轮", "图", "内容"],
                         [[u["line"], u.get("kind", "用户"), u.get("turn"),
                           u.get("images") or "", u.get("text")] for u in report["users"]]))

    if report.get("constraints"):
        out.append("## 13. 约束候选（供核对是否被违反）")
        out.append("")
        out.append(table(["行", "来源", "原文"],
                         [[c["line"], c["source"], c["text"]] for c in report["constraints"]]))

    if report.get("user_repeats"):
        out.append("## 14. 用户重复指令")
        out.append("")
        out.append(table(["首次行", "重复行", "相似度", "内容"],
                         [[r["first_line"], r["second_line"], r["ratio"], r["text"]]
                          for r in report["user_repeats"]]))

    out.append("## 15. 重复调用（疑似死循环）")
    out.append("")
    out.append(table(["工具", "指纹", "次数", "失败", "首次行", "末次行", "参数"],
                     [[g["tool"], g["fingerprint"], g["count"], g.get("errors", 0),
                       g["first_line"], g["last_line"], g.get("args", "")] for g in report.get("loops", [])]))

    if report.get("repeated_reads"):
        out.append("## 16. 同一路径重复读取")
        out.append("")
        out.append(table(["工具", "路径", "次数", "首次行"],
                         [[r["tool"], r["path"], r["count"], r["first_line"]] for r in report["repeated_reads"]]))

    if report.get("serial_runs"):
        out.append("## 17. 连续单调用步骤（可并行候选）")
        out.append("")
        out.append(table(["工具", "步数", "起", "止"],
                         [[r["tool"], r["count"], r["from"], r["to"]] for r in report["serial_runs"]]))

    if report.get("error_clusters"):
        out.append("## 18. 错误聚类")
        out.append("")
        out.append(table(["摘要", "次数", "首现行", "工具"],
                         [[e["summary"][:90], e["count"], e["first_line"], e["tool"]]
                          for e in report["error_clusters"]]))

    if report.get("soft_mentions"):
        out.append("## 19. 疑似错误文本（未确认，勿计入失败率）")
        out.append("")
        out.append(table(["行", "工具", "片段"],
                         [[s["line"], s.get("tool"), s.get("snippet")] for s in report["soft_mentions"]]))

    if report.get("idle_gaps"):
        out.append("## 20. 时间线长间隔")
        out.append("")
        out.append(table(["从行", "到行", "间隔 s", "之后事件"],
                         [[g["from_line"], g["to_line"], g["seconds"], g["after"]] for g in report["idle_gaps"]]))

    if report.get("slow_steps"):
        out.append("## 21. 最慢步骤")
        out.append("")
        out.append(table(["轮", "步", "行", "耗时 s"],
                         [[s["turn"], s["step"], s["line"], s["duration_s"]] for s in report["slow_steps"]]))

    out.append("## 22. 待复核信号（按维度）")
    out.append("")
    out.append(table(["级别", "维度", "信号", "行", "说明"],
                     [[s["level"], s["dimension"], s["signal"], s.get("line") or "—", s["detail"]]
                      for s in report.get("suspects", [])]))

    out.append("## 23. 说明与局限")
    out.append("")
    out.append("- 本报告只提供统计基线与嫌疑区间，每条结论都必须回到原文片段确认。")
    out.append("- `hard` = 结构化字段（isError / status / 结束原因）；`soft` = 统计或文本推断，需人工复核。")
    out.append("- 未识别的字段显示 unknown，不代表日志格式错误；DSH 字段名随版本可能变化。")
    out.append("- 文本模式（非 JSON）统计置信度低。")
    out.append("- 已自动脱敏：sk-*/Bearer/JWT/api_key/token/AKIA/gh*/xox*/AIza、邮箱、手机号、内网 IP、用户名目录。")

    # 章节是按条件渲染的，静态编号会跳号（5→8→12）；输出前按出现顺序重排
    counter = 0
    for i, line in enumerate(out):
        matched = re.match(r"^## \d+\. (.+)$", line)
        if matched:
            counter += 1
            out[i] = "## %d. %s" % (counter, matched.group(1))
    return "\n".join(out) + "\n"


def render_list(rows):
    out = ["# 会话体检清单", ""]
    out.append(table(
        ["会话", "来源", "事件", "轮次", "工具", "失败%", "重试", "压缩", "中止轮", "缓存命中%", "文件"],
        [[r["id"], r["origin"], r["events"], r["turns"], r["tool_calls"], r["error_rate"],
          r["retries"], r["compactions"], r["aborted"], r["cache_hit"], r["short"]]
         for r in rows],
    ))
    out.append("\n按“病灶分”（失败 + 重试×2 + 中止轮×3）降序排列。")
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- #
# 目录清单模式
# --------------------------------------------------------------------------- #

def quick_row(path: Path):
    text, meta = load_text(str(path))
    events, mode = load_events(text)
    if looks_like_dsh([event_meta(e) for e in events]):
        rep = analyse_dsh(events, 5)
    else:
        rep = analyse_generic([event_meta(e) for e in events], 5)
    counts = rep["counts"]
    retries = sum((rep.get("retries") or {}).get("by_code", {}).values()) if rep.get("retries") else 0
    aborted = sum(v for k, v in (rep.get("turn_reasons") or {}).items() if k != "completed")
    usage = rep.get("usage") or {}
    return {
        "id": (rep.get("session") or {}).get("id") or path.parent.name[:12],
        "origin": (rep.get("session") or {}).get("origin") or rep["format"],
        "events": counts.get("events"),
        "turns": counts.get("turns", 0),
        "tool_calls": counts.get("tool_calls", 0),
        "error_rate": counts.get("tool_error_rate", 0),
        "retries": retries,
        "compactions": counts.get("compactions", 0),
        "aborted": aborted,
        "cache_hit": usage.get("cache_hit_pct", "—"),
        "short": clip(str(path).replace(str(Path(str(path)).anchor), "")[:48], 48),
        "score": counts.get("tool_errors", 0) + retries * 2 + aborted * 3,
    }


def collect_session_files(root: Path):
    files = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        name = p.name.lower()
        if name.endswith((".jsonl.zstd", ".jsonl.zst", ".jsonl", ".json", ".jsonl.gz", ".json.gz")):
            files.append(p)
    return files


# --------------------------------------------------------------------------- #
# 入口
# --------------------------------------------------------------------------- #

def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

    ap = argparse.ArgumentParser(
        description="DSH 会话日志扫描器：输出行为诊断的统计基线与待复核信号。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("source", help="日志文件、目录，或 - 表示 stdin")
    ap.add_argument("--format", choices=["md", "json"], default="md", help="输出格式，默认 md")
    ap.add_argument("--top", type=int, default=10, help="每类最多列出的条数，默认 10")
    ap.add_argument("--out", help="写入文件而不是打印到 stdout")
    ap.add_argument("--list", action="store_true", help="目录模式：只输出每个会话的一行体检结果")
    ap.add_argument("--no-redact", action="store_true", help="关闭脱敏（仅在本地分析、绝不外传时使用）")
    args = ap.parse_args()

    if args.no_redact:
        REDACTIONS.clear()

    path = Path(os.path.expanduser(args.source)) if args.source != "-" else None
    if path is not None and not path.exists():
        print("路径不存在：%s" % path, file=sys.stderr)
        return 2

    # 目录模式
    if path is not None and path.is_dir():
        files = collect_session_files(path)
        if not files:
            print("目录里没有找到 .jsonl / .json / .jsonl.zstd 日志：%s" % path, file=sys.stderr)
            return 3
        rows = []
        for f in files:
            try:
                rows.append(quick_row(f))
            except RuntimeError as exc:
                print("跳过 %s：%s" % (f.name, exc), file=sys.stderr)
        rows.sort(key=lambda r: -r["score"])
        output = json.dumps(rows, ensure_ascii=False, indent=2) if args.format == "json" else render_list(rows)
        if args.out:
            Path(args.out).write_text(redact(output), encoding="utf-8")
            print("已写入 %s（%d 个会话）" % (args.out, len(rows)))
        else:
            print(redact(output))
        return 0

    try:
        text, meta = load_text(args.source)
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 4
    except FileNotFoundError as exc:
        print("文件不存在：%s" % exc, file=sys.stderr)
        return 2

    events, mode = load_events(text)
    if not events:
        print("未从输入中解析到任何事件，请确认导出格式。", file=sys.stderr)
        return 3

    records = [event_meta(e) for e in events]
    if looks_like_dsh(records):
        report = analyse_dsh(events, max(1, args.top))
    else:
        report = analyse_generic(records, max(1, args.top))

    report = {
        "generated_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "meta": meta,
        "mode": mode,
        **report,
    }
    report = redact(report)

    output = json.dumps(report, ensure_ascii=False, indent=2) if args.format == "json" else render_md(report)
    if args.out:
        Path(args.out).write_text(output, encoding="utf-8")
        print("已写入 %s" % args.out)
    else:
        print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())

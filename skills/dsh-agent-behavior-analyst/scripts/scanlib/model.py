"""Event normalisation and shared helpers (format agnostic)."""

from __future__ import annotations

import hashlib
import json
import re

TYPE_KEYS = {"type", "event_type", "eventtype", "event", "kind", "phase", "event_name"}
TOOL_KEYS = {"tool", "tool_name", "toolname", "function_name", "functionname", "recipient_name"}
ARG_KEYS = {"arguments", "args", "input", "params", "tool_input"}
ROLE_KEYS = {"role", "author", "sender", "from"}
BODY_KEYS = {"content", "text", "message", "value"}
TOKEN_KEYS = {
    "input_tokens", "inputtokens", "prompt_tokens", "prompttokens",
    "output_tokens", "outputtokens", "completion_tokens", "completiontokens",
    "cache_read_tokens", "cachereadtokens", "cache_write_tokens", "cachewritetokens",
    "total_tokens", "totaltokens",
}

ERROR_STATUS = {"error", "failed", "failure", "denied", "timeout", "invalid", "rejected"}
LLM_TYPES = ("llm", "assistant", "model", "response", "message", "completion")
TOOL_ROLES = ("tool", "function", "tool_result", "toolresult")

TEXT_EVENT = "text"


def sift(obj, depth=0):
    """Yield (container, key, value) for every leaf, breadth first."""
    if depth > 4 or not isinstance(obj, (dict, list)):
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                yield from sift(v, depth + 1)
            else:
                yield obj, k, v
    else:
        for item in obj:
            if isinstance(item, (dict, list)):
                yield from sift(item, depth + 1)


def leaves(obj, depth=4):
    """Lower-cased key -> first leaf value, up to ``depth`` levels deep."""
    out = {}
    for _container, key, value in sift(obj, max(0, 4 - depth)):
        out.setdefault(str(key).lower(), value)
    return out


def pick(obj, keys):
    for container, key, value in sift(obj):
        if str(key).lower() in keys:
            return value
    return None


def event_meta(ev):
    """Return (type, data, seq, time) for any event shape."""
    if not isinstance(ev, dict):
        return "", {}, None, None
    etype = ev.get("type") or pick(ev, TYPE_KEYS) or ""
    data = ev.get("data")
    if not isinstance(data, dict):
        data = ev
    seq = ev.get("seq") if isinstance(ev.get("seq"), int) else None
    ts = ev.get("time") or ev.get("timestamp") or ev.get("ts")
    if isinstance(ts, float):
        ts = int(ts * 1000) if ts < 1e11 else int(ts)
    if not isinstance(ts, int):
        ts = None
    return str(etype), data, seq, ts


def _psv(value):
    try:
        return json.loads(value)
    except Exception:
        return None


def _unwrap_object(obj):
    """If ``obj`` is a wrapper like {"events": [...]}, return the list."""
    if not isinstance(obj, dict) or "type" in obj:
        return None
    for key in ("events", "messages", "items", "trace", "log", "records"):
        value = obj.get(key)
        if isinstance(value, list) and value and isinstance(value[0], dict):
            return value
    return None


def iter_events(fh, meta=None):
    """Yield events (dicts with ``_line``) from a text stream.

    Supports JSON arrays, JSONL, a single JSON object wrapping a list, and
    plain transcripts (each line becomes a text event).
    """
    meta = meta if meta is not None else {}
    head = fh.read(1)
    while head and head.isspace():
        head = fh.read(1)
    if not head:
        meta["syntax"] = "empty"
        return
    fh.seek(0)

    if head == "[":
        try:
            data = json.loads(fh.read())
        except Exception:
            meta["syntax"] = "text"
            meta["json_error"] = "array parse failed"
            fh.seek(0)
            yield from _text_events(fh, meta)
            return
        meta["syntax"] = "json-array"
        for i, item in enumerate(data, 1):
            if isinstance(item, dict):
                item = dict(item)
                item.setdefault("_line", i)
                yield item

    else:
        first_line = fh.readline()
        first = _psv(first_line.strip()) if first_line.strip().startswith("{") else None
        if isinstance(first, dict):
            meta["syntax"] = "jsonl"
            meta["bad_lines"] = 0
            line_no = 1
            obj = first
            # 单行 JSON 对象也可能是 {"events": [...]} 这种包装体，先拆一层。
            unwrapped = _unwrap_object(obj)
            if unwrapped is not None:
                meta["syntax"] = "json-object"
                for i, item in enumerate(unwrapped, 1):
                    if isinstance(item, dict):
                        item = dict(item)
                        item.setdefault("_line", i)
                        yield item
                obj = None
            while True:
                if obj is not None:
                    if isinstance(obj, dict):
                        obj.setdefault("_line", line_no)
                        yield obj
                    elif isinstance(obj, list):
                        for item in obj:
                            if isinstance(item, dict):
                                item = dict(item)
                                item.setdefault("_line", line_no)
                                yield item
                line_no += 1
                line = fh.readline()
                while line and not line.strip():
                    line_no += 1
                    line = fh.readline()
                if not line:
                    break
                obj = _psv(line.strip())
                if obj is None:
                    meta["bad_lines"] = meta.get("bad_lines", 0) + 1
        else:
            rest = fh.read()
            whole = first_line + rest
            parsed = None
            try:
                parsed = json.loads(whole)
            except Exception:
                parsed = None
            if isinstance(parsed, dict):
                for key in ("events", "messages", "data", "items", "trace", "log", "records"):
                    if isinstance(parsed.get(key), list):
                        meta["syntax"] = "json-object:%s" % key
                        for i, item in enumerate(parsed[key], 1):
                            if isinstance(item, dict):
                                item = dict(item)
                                item.setdefault("_line", i)
                                yield item
                        return
            meta["syntax"] = "text"
            fh.seek(0)
            yield from _text_events(fh, meta)


def _text_events(fh, meta):
    meta.setdefault("text_lines", 0)
    meta.setdefault("bad_lines", 0)
    for line_no, line in enumerate(fh, 1):
        text = line.rstrip("\r\n")
        if not text.strip():
            continue
        stripped = text.strip()
        if stripped[:1] in "{[":
            # 看着像 JSON 却解析失败：这是格式问题，不是正文，必须计数而不是静默吞掉。
            try:
                json.loads(stripped)
            except ValueError:
                meta["bad_lines"] += 1
                continue
        meta["text_lines"] += 1
        role = ""
        match = re.match(r"^\s*(user|human|assistant|ai|agent|system|tool|function)\s*[:：]\s*(.*)$",
                         text, re.I)
        if match:
            role = match.group(1).lower()
            text = match.group(2)
        yield {"type": TEXT_EVENT, "role": role, "data": {"text": text}, "_line": line_no}


def looks_like_dsh(events):
    if not events:
        return False
    slash = 0
    dict_data = 0
    for ev in events:
        etype, data, _seq, _ts = event_meta(ev)
        if etype == "session":
            return True
        if "/" in etype:
            slash += 1
        if isinstance(ev.get("data"), dict):
            dict_data += 1
    n = len(events)
    return slash / n > 0.6 and dict_data / n > 0.6


def canonical(value) -> str:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except Exception:
            return " ".join(value.split())
    try:
        return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))[:2000]
    except Exception:
        return " ".join(str(value).split())[:2000]


def parse_args(value):
    if isinstance(value, (dict, list)):
        return value
    if isinstance(value, str):
        try:
            return json.loads(value)
        except Exception:
            return None
    return None


def fingerprint(tool: str, args_text) -> str:
    body = canonical(args_text) if args_text not in (None, "") else ""
    raw = "%s|%s" % (tool or "?", body)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:10]


_PATH_RE = re.compile(r"[A-Za-z]:\\[^\s\"']+|/(?:home|tmp|var|usr|opt)/[^\s\"']+")
_HEX_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
_UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
_NUM_RE = re.compile(r"\b\d{3,}\b")


def norm_error(text: str) -> str:
    s = (text or "")[:600]
    s = _PATH_RE.sub("<path>", s)
    s = _UUID_RE.sub("<id>", s)
    s = _HEX_RE.sub("<hex>", s)
    s = _NUM_RE.sub("<n>", s)
    s = " ".join(s.split())
    return s[:120]


SOFT_ERROR_PATTERNS = re.compile(
    r"^\s*(?:\W{0,3})(?:error|failed|failure|exception|traceback|fatal|denied|"
    r"no such file|not found|timed out|timeout|cannot|can't|unable|invalid|"
    r"失败|报错|异常|错误|拒绝|超时|无效|不存在|无法)",
    re.I,
)


def is_error_text(text: str) -> bool:
    if not text:
        return False
    return bool(SOFT_ERROR_PATTERNS.match(text))


def text_of_content(content) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, dict):
        for key in ("text", "content", "message"):
            value = content.get(key)
            if isinstance(value, str):
                return value
        blocks = content.get("content")
        if isinstance(blocks, list):
            return text_of_content(blocks)
        return json.dumps(content, ensure_ascii=False)[:4000]
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                if item.get("type") in ("text", "input_text", "output_text") or "text" in item:
                    parts.append(str(item.get("text", "")))
                elif item.get("type") == "image":
                    parts.append("[image]")
                else:
                    parts.append(text_of_content(item))
        return "\n".join(p for p in parts if p)
    return str(content)


def truncate(text: str, limit: int = 240) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= limit else text[:limit] + "…"

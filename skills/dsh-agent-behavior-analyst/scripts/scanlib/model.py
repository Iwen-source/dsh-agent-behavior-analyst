"""Event normalisation and shared helpers (format agnostic)."""

from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import datetime
from itertools import chain
from typing import Any, Iterator

TYPE_KEYS = {"type", "event_type", "eventtype", "event", "kind", "phase", "event_name"}
TOOL_KEYS = {"tool", "tool_name", "toolname", "function_name", "functionname", "recipient_name"}

# 报告里正文只留前 N 个字符（控体积），但字数一律按原文长度统计。
# 两处口径必须同一个常量，否则逐条字数与合计会互相打脸（v0.5.8 修）。
KEEP_TEXT_CHARS = 6000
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

# 跨客户端工具语义分类（保留展示原名，判定统一小写与别名映射）
READ_TOOLS = {
    "read", "read_file", "view", "view_file", "view_file_outline", "view_code_item",
    "cat", "grep", "grep_search", "grep_files", "glob", "find", "find_by_name",
    "ls", "list_files", "list_dir", "search",
}
READONLY_TOOLS = READ_TOOLS | {
    "read_image", "web_fetch", "webfetch", "web_search", "websearch",
    "search_web", "read_url_content", "tree", "list_resources", "read_resource",
}
WRITE_TOOLS = {
    "write", "write_file", "write_to_file", "edit", "edit_file", "multi_edit",
    "multiedit", "notebookedit", "replace_file_content", "multi_replace_file_content",
    "apply_patch", "delete", "remove", "rm", "mv", "move", "rename",
}
SHELL_TOOLS = {
    "pwsh", "run_code", "bash", "sh", "zsh", "shell", "shell_command",
    "exec_command", "local_shell", "run_command", "terminal", "cmd",
}
SPAWN_TOOLS = {
    "subagent", "subagent_fork", "task", "agent", "de_task",
    "workflow", "spawn_agent", "invoke_subagent",
}
CONTROL_TOOLS = {
    "send_message", "wait_agent", "list_agents", "manage_subagents",
    "de_session", "de_channel_send",
}
DELEGATION_TOOLS = SPAWN_TOOLS | CONTROL_TOOLS

# user/message 里混着：用户真实输入、系统注入（记忆/技能/时间提示）、代理间消息。
# 只有第一种能当"用户意图"用；其余参与统计但必须分类，否则会产出"用户重复交代"这类假结论。
USER_KIND_PATTERNS = (
    ("injected", re.compile(
        r"^\s*(?:<system-reminder>|<available_skills>|\[memsearch\]|\[bili\]|"
        r"Time sampled while preparing|A skill is a reusable set|"
        r"The user changed the|Note: the user|"
        r"以下是(?:本轮|压缩摘要|对话摘要)|以下是压缩|Conversation summary|"
        r"Summary of the conversation|本段对话的摘要|压缩摘要[：:]|可用技能)", re.I)),
    ("attachment", re.compile(r"^\s*<path>[^<]{1,400}</path>\s*<type>[^<]{1,40}</type>", re.I)),
    ("notice", re.compile(r"^\s*\[(?:background job|model changed|time sampled|working directory|"
                          r"approval|plan mode|request interrupted by user)", re.I)),
    ("agent", re.compile(r"^\s*Agent\s+\S+\s+sent a message", re.I)),
)

_ISO_TS_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})"
    r"(?:\.(\d+))?"
    r"(Z|z|[+-]\d{2}:?\d{2})?$"
)


def tool_key(name: Any) -> str:
    """Return a canonical lowercase key for tool semantic checks (preserving display names)."""
    return str(name or "").strip().lower()


def tool_in(name: Any, group: set[str]) -> bool:
    """Check whether ``name`` (or its MCP/namespace suffix) belongs to semantic ``group``."""
    key = tool_key(name)
    if not key:
        return False
    if key in group:
        return True
    for sep in (":", ".", "__"):
        if sep in key:
            suffix = key.rsplit(sep, 1)[-1]
            if suffix in group:
                return True
    return False


def classify_user_text(text: str | None) -> str:
    """Classify user/message text as user, injected, attachment, notice, or agent."""
    head = (text or "")[:600]
    for kind, pattern in USER_KIND_PATTERNS:
        if pattern.search(head):
            return kind
    return "user"


def parse_timestamp_ms(value: Any, *, allow_zero: bool = True) -> int | None:
    """Parse ISO-8601 (including Python 3.9/3.10 nanosecond fractions) or numeric epoch into ms."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        if value < 0 or (value == 0 and not allow_zero):
            return None
        if 1_000_000_000 <= value < 100_000_000_000:
            return value * 1000
        return value
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            return None
        if value < 0 or (value == 0 and not allow_zero):
            return None
        return int(value * 1000) if value < 1e11 else int(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.isdigit():
            return parse_timestamp_ms(int(text), allow_zero=allow_zero)
        match = _ISO_TS_RE.match(text)
        if match:
            date_part, time_part, frac, tz = match.groups()
            frac_norm = ("." + frac[:6].ljust(6, "0")) if frac else ""
            if tz in ("Z", "z"):
                tz_norm = "+00:00"
            elif tz and ":" not in tz:
                tz_norm = tz[:3] + ":" + tz[3:]
            else:
                tz_norm = tz or ""
            try:
                return int(datetime.fromisoformat(f"{date_part}T{time_part}{frac_norm}{tz_norm}").timestamp() * 1000)
            except (ValueError, OSError, OverflowError):
                return None
    return None

TEXT_EVENT = "text"
MAX_EVENT_LINE_CHARS = 32 * 1024 * 1024
MAX_JSON_DOCUMENT_CHARS = 64 * 1024 * 1024


class EventInputLimitError(ValueError):
    """The event parser reached its line or whole-document read limit."""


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


def event_meta(ev: Any) -> tuple[str, dict[str, Any], int | None, int | None]:
    """Return (type, data, seq, time) for any event shape."""
    if not isinstance(ev, dict):
        return "", {}, None, None
    etype = ev.get("type") or pick(ev, TYPE_KEYS) or ""
    data = ev.get("data")
    if not isinstance(data, dict):
        data = ev
    seq = ev.get("seq")
    if type(seq) is not int:
        seq = None
    raw_ts = ev.get("time")
    if raw_ts is None:
        raw_ts = ev.get("timestamp")
    if raw_ts is None:
        raw_ts = ev.get("ts")
    ts = parse_timestamp_ms(raw_ts, allow_zero=True)
    return str(etype), data, seq, ts


def _psv(value):
    try:
        return json.loads(value)
    except Exception:
        return None


def _unwrap_object(obj):
    """If ``obj`` is a wrapper like {"events": [...]}, return its key and list."""
    if not isinstance(obj, dict) or "type" in obj:
        return None
    if any(key.lower() in TYPE_KEYS or key.lower() in ROLE_KEYS for key in obj):
        return None
    for key in ("events", "messages", "items", "trace", "log", "records", "data"):
        value = obj.get(key)
        if isinstance(value, list):
            return key, value
    return None


def _numbered_lines(fh):
    for line_no, line in enumerate(iter(lambda: fh.readline(MAX_EVENT_LINE_CHARS + 1), ""), 1):
        if len(line) > MAX_EVENT_LINE_CHARS:
            raise EventInputLimitError("日志单行超过长度限制")
        if line.strip():
            yield line_no, line


def _read_document(fh):
    fh.seek(0)
    body = fh.read(MAX_JSON_DOCUMENT_CHARS + 1)
    if len(body) > MAX_JSON_DOCUMENT_CHARS:
        raise EventInputLimitError("JSON 日志文档超过长度限制")
    return _psv(body)


def _container_events(items, line=None):
    for ordinal, item in enumerate(items, 1):
        if isinstance(item, dict):
            item["_line"] = ordinal if line is None else line
            item["_ordinal"] = ordinal
            yield item


def _jsonl_events(records, meta):
    meta["syntax"] = "jsonl"
    meta["bad_lines"] = 0
    for line_no, obj in records:
        wrapper = _unwrap_object(obj)
        if wrapper is not None:
            yield from _container_events(wrapper[1], line_no)
        elif isinstance(obj, list):
            yield from _container_events(obj, line_no)
        elif isinstance(obj, dict):
            obj["_line"] = line_no
            obj.pop("_ordinal", None)
            yield obj
        elif obj is None:
            meta["bad_lines"] += 1


def iter_events(fh: Any, meta: dict[str, Any] | None = None) -> Iterator[dict[str, Any]]:
    """Yield events with parser-owned `_line` and optional `_ordinal` anchors.

    JSONL and transcripts use physical lines. For a whole JSON container,
    `_line` uses the 1-based array ordinal. A batch on one JSONL line carries
    both its physical line and the element's 1-based `_ordinal`.
    """
    meta = meta if meta is not None else {}
    fh.seek(0)
    lines = _numbered_lines(fh)
    first = next(lines, None)
    if first is None:
        meta["syntax"] = "empty"
        return

    first_no, first_line = first
    head = first_line.lstrip()[0]
    obj = _psv(first_line) if head in "[{" else None
    wrapper = _unwrap_object(obj)
    if isinstance(obj, (dict, list)):
        if wrapper is not None or isinstance(obj, list):
            next_line = next(lines, None)
            if next_line is None:
                if len(first_line) > MAX_JSON_DOCUMENT_CHARS:
                    raise EventInputLimitError("JSON 日志文档超过长度限制")
                meta["syntax"] = "json-object" if wrapper is not None else "json-array"
                yield from _container_events(wrapper[1] if wrapper is not None else obj)
                return
            lines = chain((next_line,), lines)
        records = ((line_no, _psv(line)) for line_no, line in lines)
        yield from _jsonl_events(chain(((first_no, obj),), records), meta)
        return

    if head in "[{":
        obj = _read_document(fh)
        wrapper = _unwrap_object(obj)
        if wrapper is not None:
            key, items = wrapper
            meta["syntax"] = "json-object:%s" % key
            yield from _container_events(items)
            return
        if isinstance(obj, list):
            meta["syntax"] = "json-array"
            yield from _container_events(obj)
            return
        if head == "[":
            meta["json_error"] = "array parse failed"
        # 首行截断/损坏但后续行是合法 JSONL：仍按 JSONL 解析并把首行记入 bad_lines，
        # 避免整份结构化日志退化为纯文本 generic。
        fh.seek(0)
        probe_lines = _numbered_lines(fh)
        first_again = next(probe_lines, None)
        peeked = []
        looks_jsonl = False
        for _ in range(5):
            nxt = next(probe_lines, None)
            if nxt is None:
                break
            peeked.append(nxt)
            if isinstance(_psv(nxt[1]), (dict, list)):
                looks_jsonl = True
                break
        if looks_jsonl and first_again is not None:
            meta.pop("json_error", None)
            records = ((line_no, _psv(line)) for line_no, line in chain((first_again,), peeked, probe_lines))
            yield from _jsonl_events(records, meta)
            return

    meta["syntax"] = "text"
    fh.seek(0)
    yield from _text_events(fh, meta)


def _text_events(fh, meta):
    meta.setdefault("text_lines", 0)
    meta.setdefault("bad_lines", 0)
    for line_no, line in _numbered_lines(fh):
        text = line.rstrip("\r\n")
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


def looks_like_dsh(events: list[dict[str, Any]]) -> bool:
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

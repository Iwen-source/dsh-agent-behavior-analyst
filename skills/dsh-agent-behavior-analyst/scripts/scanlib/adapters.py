"""Cross-client session log adapters.

Detects and normalises native JSONL logs from:
    - Claude Code (``~/.claude/projects/<project>/<session>.jsonl``)
    - WorkBuddy   (``~/.workbuddy/projects/<project>/<session>.jsonl``)
    - Codex CLI   (``~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl``)
    - Antigravity (``~/.gemini/antigravity/brain/<id>/.system_generated/logs/transcript.jsonl``)

Each adapter yields DSH v4-compatible normalised event dicts while preserving
the source physical line numbers (``_line``) so ``DshAnalyser``, ``rules``
(R01-R20), ``render`` and ``redact`` work unchanged without duplicating logic.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path

from .model import looks_like_dsh, text_of_content

STRUCTURED_FORMATS = ("dsh-v4", "claude-code", "workbuddy", "codex", "antigravity")

_CODEX_INJECTED_RE = re.compile(
    r"^\s*(?:<environment_context>|<permissions instructions>|"
    r"<collaboration_mode>|<AGENTS\.md|# AGENTS\.md|<user_instructions>)",
    re.I,
)
_CODEX_EXIT_CODE_RE = re.compile(r"(?:^|\n)\s*(?:Exit code|Process exited with code):\s*(-?\d+)", re.I)


def _parse_ts_ms(value):
    """Parse ISO-8601 timestamp or numeric epoch into integer milliseconds."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        num = float(value)
        if num <= 0:
            return None
        return int(num * 1000) if num < 10_000_000_000 else int(num)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.isdigit():
            return _parse_ts_ms(int(text))
        try:
            iso = text[:-1] + "+00:00" if text.endswith("Z") else text
            return int(datetime.fromisoformat(iso).timestamp() * 1000)
        except ValueError:
            return None
    return None


def _as_nonneg_int(value):
    try:
        if isinstance(value, bool):
            return 0
        num = int(float(value))
        return num if num > 0 else 0
    except (TypeError, ValueError, OverflowError):
        return 0


def _looks_like_codex(head):
    for ev in head:
        if not isinstance(ev, dict):
            continue
        etype = ev.get("type")
        if etype == "session_meta" and isinstance(ev.get("payload"), dict):
            return True
        if etype in ("response_item", "event_msg", "turn_context") and isinstance(ev.get("payload"), dict):
            payload = ev["payload"]
            if "type" in payload or "model" in payload:
                return True
    return False


def _looks_like_antigravity(head):
    agy_types = {"USER_INPUT", "PLANNER_RESPONSE", "SYSTEM_MESSAGE", "GENERIC"}
    hits = 0
    has_primary = False
    for ev in head:
        if not isinstance(ev, dict):
            continue
        etype = ev.get("type")
        if etype in agy_types and ("step_index" in ev or "created_at" in ev or "source" in ev):
            hits += 1
            if etype in ("USER_INPUT", "PLANNER_RESPONSE"):
                has_primary = True
    return has_primary and hits >= 2


def _looks_like_claude(head):
    for ev in head:
        if not isinstance(ev, dict):
            continue
        etype = ev.get("type")
        if etype not in ("user", "assistant", "system", "summary", "progress"):
            continue
        msg = ev.get("message")
        has_envelope = any(k in ev for k in ("sessionId", "parentUuid", "uuid", "isSidechain"))
        has_msg = isinstance(msg, dict) and msg.get("role") in ("user", "assistant")
        if has_envelope and (has_msg or etype in ("summary", "system")):
            return True
        if has_msg and isinstance(msg.get("content"), list):
            for block in msg["content"]:
                if isinstance(block, dict) and block.get("type") in ("tool_use", "tool_result"):
                    return True
    return False


def detect_format(head, source_path=""):
    """Return one of ``dsh-v4``, ``claude-code``, ``workbuddy``, ``codex``, ``antigravity``, or ``generic``."""
    if looks_like_dsh(head):
        return "dsh-v4"
    if _looks_like_codex(head):
        return "codex"
    if _looks_like_antigravity(head):
        return "antigravity"
    if _looks_like_claude(head):
        norm_path = str(source_path or "").replace("\\", "/").lower()
        if "/.workbuddy/" in norm_path or "workbuddy" in norm_path:
            return "workbuddy"
        return "claude-code"
    return "generic"


class _Emitter:
    """Emit normalised DSH-shaped events with strictly monotonic seq numbers."""

    def __init__(self):
        self._seq = 0

    def make(self, etype, data, *, line=None, ts=None, ordinal=None):
        self._seq += 1
        ev = {"type": etype, "seq": self._seq, "data": data}
        if ts is not None:
            ev["time"] = ts
        if line is not None:
            ev["_line"] = line
        if ordinal is not None:
            ev["_ordinal"] = ordinal
        return ev


# ---------------------------------------------------- Claude Code / WorkBuddy
def _adapt_claude(events, *, origin="claude-code"):
    emit = _Emitter()
    session_emitted = False
    turn = 0
    step = 0
    turn_open = False
    last_line = None
    last_ts = None
    compaction_seq = 0

    for raw in events:
        if not isinstance(raw, dict):
            continue
        line = raw.get("_line")
        ordinal = raw.get("_ordinal")
        ts = _parse_ts_ms(raw.get("timestamp") or raw.get("time"))
        last_line = line if line is not None else last_line
        last_ts = ts if ts is not None else last_ts

        if not session_emitted and any(k in raw for k in ("sessionId", "cwd", "version", "type")):
            session_emitted = True
            yield emit.make("session", {
                "id": raw.get("sessionId"),
                "version": raw.get("version"),
                "origin": origin,
                "cwd": raw.get("cwd"),
                "createdAt": ts,
            }, line=line, ts=ts, ordinal=ordinal)

        etype = raw.get("type")
        subtype = raw.get("subtype")

        if etype == "summary" or (etype == "system" and subtype in ("compact_boundary", "compaction")):
            compaction_seq += 1
            cid = "c-%d" % compaction_seq
            summary = raw.get("summary") or raw.get("content") or ""
            yield emit.make("compaction/start", {"compactionId": cid}, line=line, ts=ts)
            if summary:
                yield emit.make("compaction/summary", {"compactionId": cid, "summary": summary},
                                line=line, ts=ts)
            yield emit.make("compaction/end", {"compactionId": cid}, line=line, ts=ts)
            continue

        msg = raw.get("message") if isinstance(raw.get("message"), dict) else {}
        content = msg.get("content")

        if etype == "user":
            tool_results = []
            text_parts = []
            if isinstance(content, str):
                if content.strip():
                    text_parts.append(content)
            elif isinstance(content, list):
                for block in content:
                    if isinstance(block, str):
                        if block.strip():
                            text_parts.append(block)
                    elif isinstance(block, dict):
                        btype = block.get("type")
                        if btype == "tool_result":
                            tool_results.append(block)
                        elif btype == "text" and isinstance(block.get("text"), str):
                            if block["text"].strip():
                                text_parts.append(block["text"])

            for block in tool_results:
                call_id = block.get("tool_use_id") or block.get("toolCallId") or block.get("callId")
                is_err = bool(block.get("is_error") is True or block.get("isError") is True)
                yield emit.make("tool/result", {
                    "turn": turn or None,
                    "step": step or None,
                    "toolCallId": call_id,
                    "isError": is_err,
                    "content": block.get("content"),
                }, line=line, ts=ts, ordinal=ordinal)

            if text_parts:
                joined = "\n".join(text_parts)
                is_meta = bool(raw.get("isMeta") or raw.get("isCompactSummary") or raw.get("isVisibleInTranscriptOnly"))
                if not is_meta:
                    if turn_open:
                        yield emit.make("turn/end", {"turn": turn, "reason": {"kind": "completed"}},
                                        line=line, ts=ts)
                    turn += 1
                    step = 0
                    turn_open = True
                    yield emit.make("turn/start", {"turn": turn}, line=line, ts=ts)
                    source_kind = "user"
                else:
                    source_kind = "injected"
                yield emit.make("user/message", {
                    "turn": turn or None,
                    "source": {"kind": source_kind},
                    "content": joined,
                }, line=line, ts=ts, ordinal=ordinal)
            continue

        if etype == "assistant":
            if not turn_open:
                turn += 1
                step = 0
                turn_open = True
                yield emit.make("turn/start", {"turn": turn}, line=line, ts=ts)

            model_name = msg.get("model")
            if isinstance(model_name, str) and model_name:
                yield emit.make("request/context", {"model": model_name, "provider": origin},
                                line=line, ts=ts)

            step += 1
            yield emit.make("step/start", {"turn": turn, "step": step}, line=line, ts=ts)

            raw_usage = msg.get("usage")
            usage = None
            if isinstance(raw_usage, dict):
                inp = _as_nonneg_int(raw_usage.get("input_tokens"))
                read = _as_nonneg_int(raw_usage.get("cache_read_input_tokens"))
                write = _as_nonneg_int(raw_usage.get("cache_creation_input_tokens"))
                out = _as_nonneg_int(raw_usage.get("output_tokens"))
                usage = {
                    "inputTokens": inp,
                    "cacheReadTokens": read,
                    "cacheWriteTokens": write,
                    "outputTokens": out,
                    "totalTokens": inp + read + write + out,
                }
            yield emit.make("assistant/message", {
                "turn": turn,
                "step": step,
                **({"usage": usage} if usage else {}),
            }, line=line, ts=ts, ordinal=ordinal)

            if isinstance(content, list):
                for idx, block in enumerate(content):
                    if isinstance(block, dict) and block.get("type") == "tool_use":
                        call_id = block.get("id") or ("claude-%s-%d" % (line or step, idx))
                        yield emit.make("tool/call", {
                            "turn": turn,
                            "step": step,
                            "callId": call_id,
                            "name": block.get("name") or "?",
                            "arguments": block.get("input"),
                        }, line=line, ts=ts, ordinal=ordinal)

    if turn_open:
        yield emit.make("turn/end", {"turn": turn, "reason": {"kind": "completed"}},
                        line=last_line, ts=last_ts)


# ------------------------------------------------------------------ Codex CLI
def _codex_output_is_error(output, payload):
    if isinstance(payload.get("is_error"), bool):
        return payload["is_error"]
    if isinstance(output, dict):
        if isinstance(output.get("is_error"), bool):
            return output["is_error"]
        if output.get("exit_code") not in (None, 0):
            return True
    if isinstance(output, str):
        stripped = output.strip()
        if stripped.startswith("{"):
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, dict):
                    meta = parsed.get("metadata") if isinstance(parsed.get("metadata"), dict) else parsed
                    if meta.get("exit_code") not in (None, 0):
                        return True
                    if parsed.get("error"):
                        return True
            except ValueError:
                pass
        match = _CODEX_EXIT_CODE_RE.search(stripped[:400])
        if match and match.group(1) != "0":
            return True
    return False


def _adapt_codex(events):
    emit = _Emitter()
    session_emitted = False
    turn = 0
    step = 0
    turn_open = False
    last_line = None
    last_ts = None
    last_user_text = None
    compaction_seq = 0
    step_has_call = False

    for raw in events:
        if not isinstance(raw, dict):
            continue
        line = raw.get("_line")
        ordinal = raw.get("_ordinal")
        ts = _parse_ts_ms(raw.get("timestamp") or raw.get("time"))
        last_line = line if line is not None else last_line
        last_ts = ts if ts is not None else last_ts
        etype = raw.get("type")
        payload = raw.get("payload") if isinstance(raw.get("payload"), dict) else {}

        if etype == "session_meta":
            session_emitted = True
            yield emit.make("session", {
                "id": payload.get("id"),
                "version": payload.get("cli_version"),
                "origin": payload.get("originator") or "codex",
                "cwd": payload.get("cwd"),
                "createdAt": _parse_ts_ms(payload.get("timestamp")) or ts,
            }, line=line, ts=ts, ordinal=ordinal)
            continue

        if not session_emitted:
            session_emitted = True
            yield emit.make("session", {"origin": "codex", "createdAt": ts}, line=line, ts=ts)

        if etype == "turn_context":
            ctx_data = {"provider": "codex"}
            if payload.get("model"):
                ctx_data["model"] = payload["model"]
            if payload.get("model_context_window"):
                ctx_data["contextWindow"] = payload["model_context_window"]
            yield emit.make("request/context", ctx_data, line=line, ts=ts)
            continue

        if etype == "event_msg":
            ptype = payload.get("type")
            if ptype == "user_message":
                text = text_of_content(payload.get("message") or payload.get("text"))
                if turn_open:
                    yield emit.make("turn/end", {"turn": turn, "reason": {"kind": "completed"}},
                                    line=line, ts=ts)
                turn += 1
                step = 0
                step_has_call = False
                turn_open = True
                last_user_text = text.strip()
                yield emit.make("turn/start", {"turn": turn}, line=line, ts=ts)
                yield emit.make("user/message", {
                    "turn": turn,
                    "source": {"kind": "user"},
                    "content": text,
                }, line=line, ts=ts, ordinal=ordinal)
            elif ptype == "task_started":
                if not turn_open:
                    turn += 1
                    step = 0
                    step_has_call = False
                    turn_open = True
                    yield emit.make("turn/start", {"turn": turn}, line=line, ts=ts)
                if payload.get("model_context_window"):
                    yield emit.make("request/context", {
                        "contextWindow": payload["model_context_window"],
                        "provider": "codex",
                    }, line=line, ts=ts)
            elif ptype in ("task_complete", "turn_aborted"):
                if turn_open:
                    reason_kind = "aborted" if ptype == "turn_aborted" else "completed"
                    yield emit.make("turn/end", {"turn": turn, "reason": {"kind": reason_kind}},
                                    line=line, ts=ts)
                    turn_open = False
                    step_has_call = False
            elif ptype == "context_compacted":
                compaction_seq += 1
                cid = "c-%d" % compaction_seq
                summary = payload.get("summary") or payload.get("message") or ""
                yield emit.make("compaction/start", {"compactionId": cid}, line=line, ts=ts)
                if summary:
                    yield emit.make("compaction/summary", {"compactionId": cid, "summary": summary},
                                    line=line, ts=ts)
                yield emit.make("compaction/end", {"compactionId": cid}, line=line, ts=ts)
            elif ptype == "token_count":
                info = payload.get("info") if isinstance(payload.get("info"), dict) else {}
                if info.get("model_context_window"):
                    yield emit.make("request/context", {
                        "contextWindow": info["model_context_window"],
                        "provider": "codex",
                    }, line=line, ts=ts)
                last_usage = info.get("last_token_usage")
                if isinstance(last_usage, dict):
                    raw_in = _as_nonneg_int(last_usage.get("input_tokens"))
                    cached = _as_nonneg_int(last_usage.get("cached_input_tokens"))
                    # OpenAI/Codex input_tokens includes cached_input_tokens.
                    non_cached = max(0, raw_in - cached)
                    out = (_as_nonneg_int(last_usage.get("output_tokens"))
                           + _as_nonneg_int(last_usage.get("reasoning_output_tokens")))
                    total = _as_nonneg_int(last_usage.get("total_tokens")) or (non_cached + cached + out)
                    if not turn_open:
                        turn += 1
                        step = 0
                        turn_open = True
                        yield emit.make("turn/start", {"turn": turn}, line=line, ts=ts)
                    step += 1
                    step_has_call = False
                    yield emit.make("step/start", {"turn": turn, "step": step}, line=line, ts=ts)
                    yield emit.make("assistant/message", {
                        "turn": turn,
                        "step": step,
                        "usage": {
                            "inputTokens": non_cached,
                            "cacheReadTokens": cached,
                            "cacheWriteTokens": 0,
                            "outputTokens": out,
                            "totalTokens": total,
                        },
                    }, line=line, ts=ts, ordinal=ordinal)
            continue

        if etype == "response_item":
            ptype = payload.get("type")
            if ptype == "message":
                role = payload.get("role")
                text = text_of_content(payload.get("content"))
                if role == "user":
                    if _CODEX_INJECTED_RE.match(text):
                        yield emit.make("user/message", {
                            "turn": turn or None,
                            "source": {"kind": "injected"},
                            "content": text,
                        }, line=line, ts=ts, ordinal=ordinal)
                    elif text.strip() and text.strip() != last_user_text:
                        if turn_open:
                            yield emit.make("turn/end", {"turn": turn, "reason": {"kind": "completed"}},
                                            line=line, ts=ts)
                        turn += 1
                        step = 0
                        step_has_call = False
                        turn_open = True
                        last_user_text = text.strip()
                        yield emit.make("turn/start", {"turn": turn}, line=line, ts=ts)
                        yield emit.make("user/message", {
                            "turn": turn,
                            "source": {"kind": "user"},
                            "content": text,
                        }, line=line, ts=ts, ordinal=ordinal)
                elif role == "assistant":
                    if not turn_open:
                        turn += 1
                        step = 0
                        turn_open = True
                        yield emit.make("turn/start", {"turn": turn}, line=line, ts=ts)
                    step += 1
                    step_has_call = False
                    yield emit.make("step/start", {"turn": turn, "step": step}, line=line, ts=ts)
                    yield emit.make("assistant/message", {"turn": turn, "step": step},
                                    line=line, ts=ts, ordinal=ordinal)
            elif ptype in ("function_call", "custom_tool_call"):
                if not turn_open:
                    turn += 1
                    step = 0
                    turn_open = True
                    yield emit.make("turn/start", {"turn": turn}, line=line, ts=ts)
                if step == 0 or not step_has_call:
                    step += 1
                    step_has_call = True
                    yield emit.make("step/start", {"turn": turn, "step": step}, line=line, ts=ts)
                call_id = payload.get("call_id") or payload.get("id") or ("codex-%s" % (line or step))
                args = payload.get("arguments") if "arguments" in payload else payload.get("input")
                yield emit.make("tool/call", {
                    "turn": turn,
                    "step": step,
                    "callId": call_id,
                    "name": payload.get("name") or "?",
                    "arguments": args,
                }, line=line, ts=ts, ordinal=ordinal)
            elif ptype in ("function_call_output", "custom_tool_call_output"):
                step_has_call = False
                call_id = payload.get("call_id") or payload.get("id")
                output = payload.get("output")
                yield emit.make("tool/result", {
                    "turn": turn or None,
                    "step": step or None,
                    "toolCallId": call_id,
                    "isError": _codex_output_is_error(output, payload),
                    "content": output,
                }, line=line, ts=ts, ordinal=ordinal)

    if turn_open:
        yield emit.make("turn/end", {"turn": turn, "reason": {"kind": "completed"}},
                        line=last_line, ts=last_ts)


# --------------------------------------------------------------- Antigravity
def _extract_agy_session_id(source_path):
    if not source_path or source_path == "-":
        return None
    parts = Path(str(source_path)).parts
    for idx, part in enumerate(parts):
        if part == "brain" and idx + 1 < len(parts):
            return parts[idx + 1]
    return None


def _adapt_antigravity(events, *, source_path=""):
    emit = _Emitter()
    session_emitted = False
    turn = 0
    step = 0
    turn_open = False
    last_line = None
    last_ts = None
    last_status = None
    pending_calls = []  # FIFO queue of callIds emitted by PLANNER_RESPONSE

    for raw in events:
        if not isinstance(raw, dict):
            continue
        line = raw.get("_line")
        ordinal = raw.get("_ordinal")
        ts = _parse_ts_ms(raw.get("created_at") or raw.get("timestamp") or raw.get("time"))
        last_line = line if line is not None else last_line
        last_ts = ts if ts is not None else last_ts
        etype = raw.get("type")
        status = str(raw.get("status") or "").upper()
        last_status = status or last_status

        if not session_emitted:
            session_emitted = True
            yield emit.make("session", {
                "id": _extract_agy_session_id(source_path),
                "origin": "antigravity",
                "createdAt": ts,
            }, line=line, ts=ts, ordinal=ordinal)

        if etype == "USER_INPUT":
            if turn_open:
                yield emit.make("turn/end", {"turn": turn, "reason": {"kind": "completed"}},
                                line=line, ts=ts)
            turn += 1
            step = 0
            turn_open = True
            pending_calls.clear()
            yield emit.make("turn/start", {"turn": turn}, line=line, ts=ts)
            yield emit.make("user/message", {
                "turn": turn,
                "source": {"kind": "user"},
                "content": raw.get("content") or "",
            }, line=line, ts=ts, ordinal=ordinal)
            continue

        if etype == "SYSTEM_MESSAGE":
            yield emit.make("user/message", {
                "turn": turn or None,
                "source": {"kind": "injected"},
                "content": raw.get("content") or "",
            }, line=line, ts=ts, ordinal=ordinal)
            continue

        if etype == "PLANNER_RESPONSE":
            if not turn_open:
                turn += 1
                step = 0
                turn_open = True
                yield emit.make("turn/start", {"turn": turn}, line=line, ts=ts)

            model_name = raw.get("model")
            if isinstance(model_name, str) and model_name:
                yield emit.make("request/context", {"model": model_name, "provider": "antigravity"},
                                line=line, ts=ts)

            step += 1
            yield emit.make("step/start", {"turn": turn, "step": step}, line=line, ts=ts)

            # In Antigravity transcript.jsonl, input_tokens is non-cached input
            # and cache_read_tokens is cached prompt tokens (additive, same as DSH v4).
            inp = _as_nonneg_int(raw.get("input_tokens"))
            read = _as_nonneg_int(raw.get("cache_read_tokens"))
            write = _as_nonneg_int(raw.get("cache_write_tokens"))
            out = _as_nonneg_int(raw.get("output_tokens"))
            usage = None
            if inp or read or write or out:
                usage = {
                    "inputTokens": inp,
                    "cacheReadTokens": read,
                    "cacheWriteTokens": write,
                    "outputTokens": out,
                    "totalTokens": inp + read + write + out,
                }
            yield emit.make("assistant/message", {
                "turn": turn,
                "step": step,
                **({"usage": usage} if usage else {}),
            }, line=line, ts=ts, ordinal=ordinal)

            tool_calls = raw.get("tool_calls")
            if isinstance(tool_calls, list):
                step_idx = raw.get("step_index", step)
                for idx, tc in enumerate(tool_calls):
                    if not isinstance(tc, dict):
                        continue
                    call_id = tc.get("id") or ("agy-%s-%d" % (step_idx, idx))
                    pending_calls.append(call_id)
                    yield emit.make("tool/call", {
                        "turn": turn,
                        "step": step,
                        "callId": call_id,
                        "name": tc.get("name") or "?",
                        "arguments": tc.get("args") if "args" in tc else tc.get("arguments"),
                    }, line=line, ts=ts, ordinal=ordinal)
            continue

        if etype == "GENERIC" and pending_calls:
            # Each tool call in Antigravity produces one GENERIC step (DONE / ERROR / RUNNING for async).
            call_id = pending_calls.pop(0)
            is_err = status in ("ERROR", "FAILED", "CANCELLED", "ABORTED")
            yield emit.make("tool/result", {
                "turn": turn or None,
                "step": step or None,
                "toolCallId": call_id,
                "isError": is_err,
                "content": raw.get("content") or "",
            }, line=line, ts=ts, ordinal=ordinal)

    if turn_open:
        reason_kind = "aborted" if last_status in ("CANCELLED", "ABORTED") else "completed"
        yield emit.make("turn/end", {"turn": turn, "reason": {"kind": reason_kind}},
                        line=last_line, ts=last_ts)


def adapt_events(fmt, events, *, source_path=""):
    """Normalise a stream of raw events from ``fmt`` into DSH v4 event dicts."""
    if fmt in ("claude-code", "workbuddy"):
        return _adapt_claude(events, origin=fmt)
    if fmt == "codex":
        return _adapt_codex(events)
    if fmt == "antigravity":
        return _adapt_antigravity(events, source_path=source_path)
    return events

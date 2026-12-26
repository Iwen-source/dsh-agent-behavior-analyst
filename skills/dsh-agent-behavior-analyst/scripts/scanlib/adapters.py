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
from pathlib import Path
from typing import Any, Iterable

from .model import classify_user_text, looks_like_dsh, parse_timestamp_ms, text_of_content

STRUCTURED_FORMATS = ("dsh-v4", "claude-code", "workbuddy", "codex", "antigravity")

_CODEX_INJECTED_RE = re.compile(
    r"^\s*(?:<environment_context>|<permissions instructions>|"
    r"<collaboration_mode>|<AGENTS\.md|# AGENTS\.md|<user_instructions>)",
    re.I,
)
_CODEX_HEAD_EXIT_RE = re.compile(r"^(?:Exit code|Process exited with code):\s*(-?\d+)(?:\r?\n|$)", re.I)
_CODEX_STRUCTURED_EXIT_RE = re.compile(r"(?:^|\n)Exit code:\s*(-?\d+)\r?\nWall time:", re.I)
_CODEX_TAIL_EXIT_RE = re.compile(r"(?:^|\n)(?:Exit code|Process exited with code):\s*(-?\d+)\s*$", re.I)
_CLAUDE_INTERRUPTED_RE = re.compile(r"^\s*\[Request interrupted by user\b", re.I)


def _parse_ts_ms(value: Any) -> int | None:
    """Parse ISO-8601 timestamp or numeric epoch into integer milliseconds."""
    return parse_timestamp_ms(value, allow_zero=False)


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


def detect_format(head: list[dict[str, Any]], source_path: str = "") -> str:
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
def _claude_usage(raw_usage):
    if not isinstance(raw_usage, dict):
        return None
    inp = _as_nonneg_int(raw_usage.get("input_tokens"))
    read = _as_nonneg_int(raw_usage.get("cache_read_input_tokens"))
    write = _as_nonneg_int(raw_usage.get("cache_creation_input_tokens"))
    out = _as_nonneg_int(raw_usage.get("output_tokens"))
    return {
        "inputTokens": inp,
        "cacheReadTokens": read,
        "cacheWriteTokens": write,
        "outputTokens": out,
        "totalTokens": inp + read + write + out,
    }


def _adapt_claude(events, *, origin="claude-code"):
    emit = _Emitter()
    session_emitted = False
    turn = 0
    step = 0
    turn_open = False
    last_line = None
    last_ts = None
    compaction_seq = 0

    # Streamed assistant chunks sharing one message.id belong to a single LLM
    # call and a single step; hold the assistant/message until the id changes
    # or a non-assistant event arrives so usage is never double-counted.
    active_msg_id = None
    active_msg_turn = None
    active_msg_step = None
    pending_msg_usage = None
    pending_msg_meta = None

    def flush_assistant():
        nonlocal active_msg_id, active_msg_turn, active_msg_step, pending_msg_usage, pending_msg_meta
        if pending_msg_meta is None:
            return None
        p_line, p_ts, p_ord = pending_msg_meta
        ev = emit.make("assistant/message", {
            "turn": active_msg_turn,
            "step": active_msg_step,
            **({"usage": pending_msg_usage} if pending_msg_usage else {}),
        }, line=p_line, ts=p_ts, ordinal=p_ord)
        active_msg_id = None
        active_msg_turn = None
        active_msg_step = None
        pending_msg_usage = None
        pending_msg_meta = None
        return ev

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

        if etype != "assistant":
            flushed = flush_assistant()
            if flushed is not None:
                yield flushed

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
                if _CLAUDE_INTERRUPTED_RE.match(joined):
                    if turn_open:
                        yield emit.make("turn/end", {"turn": turn, "reason": {"kind": "aborted"}},
                                        line=line, ts=ts)
                        turn_open = False
                    yield emit.make("user/message", {
                        "turn": turn or None,
                        "content": joined,
                    }, line=line, ts=ts, ordinal=ordinal)
                    continue
                is_meta = bool(raw.get("isMeta") or raw.get("isCompactSummary") or raw.get("isVisibleInTranscriptOnly"))
                classified = "injected" if is_meta else classify_user_text(joined)
                if classified == "user":
                    if turn_open:
                        yield emit.make("turn/end", {"turn": turn, "reason": {"kind": "completed"}},
                                        line=line, ts=ts)
                    turn += 1
                    step = 0
                    turn_open = True
                    yield emit.make("turn/start", {"turn": turn}, line=line, ts=ts)
                    yield emit.make("user/message", {
                        "turn": turn or None,
                        "source": {"kind": "user"},
                        "content": joined,
                    }, line=line, ts=ts, ordinal=ordinal)
                elif is_meta:
                    yield emit.make("user/message", {
                        "turn": turn or None,
                        "source": {"kind": "injected"},
                        "content": joined,
                    }, line=line, ts=ts, ordinal=ordinal)
                else:
                    # Leave source unset so DshAnalyser classifies attachment/notice/agent/injected accurately.
                    yield emit.make("user/message", {
                        "turn": turn or None,
                        "content": joined,
                    }, line=line, ts=ts, ordinal=ordinal)
            continue

        if etype == "assistant":
            msg_id = msg.get("id")
            if not isinstance(msg_id, str) or not msg_id.strip():
                msg_id = None
            same_stream_msg = (msg_id is not None and msg_id == active_msg_id and turn_open)

            if not same_stream_msg:
                flushed = flush_assistant()
                if flushed is not None:
                    yield flushed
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
                usage = _claude_usage(msg.get("usage"))
                if msg_id is not None:
                    active_msg_id = msg_id
                    active_msg_turn = turn
                    active_msg_step = step
                    pending_msg_usage = usage
                    pending_msg_meta = (line, ts, ordinal)
                else:
                    yield emit.make("assistant/message", {
                        "turn": turn,
                        "step": step,
                        **({"usage": usage} if usage else {}),
                    }, line=line, ts=ts, ordinal=ordinal)
            else:
                usage = _claude_usage(msg.get("usage"))
                if usage is not None:
                    pending_msg_usage = usage
                pending_msg_meta = (line, ts, ordinal)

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

    flushed = flush_assistant()
    if flushed is not None:
        yield flushed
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
        head = stripped[:400]
        head_match = _CODEX_HEAD_EXIT_RE.match(head) or _CODEX_STRUCTURED_EXIT_RE.search(head)
        if head_match:
            return head_match.group(1) != "0"
        tail = stripped[-400:]
        tail_match = _CODEX_TAIL_EXIT_RE.search(tail)
        if tail_match:
            return tail_match.group(1) != "0"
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
    # Track current step lifecycle so token_count, assistant message, and tool
    # calls in the same model step do not inflate step/llm_calls counts.
    step_active = False
    step_has_assistant = False
    step_has_usage = False
    pending_assistant_meta = None
    last_usage_sig = None

    def flush_pending_assistant():
        nonlocal pending_assistant_meta, step_has_assistant
        if pending_assistant_meta is None:
            return None
        p_turn, p_step, p_line, p_ts, p_ord = pending_assistant_meta
        pending_assistant_meta = None
        step_has_assistant = True
        return emit.make("assistant/message", {"turn": p_turn, "step": p_step},
                         line=p_line, ts=p_ts, ordinal=p_ord)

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
                flushed = flush_pending_assistant()
                if flushed is not None:
                    yield flushed
                text = text_of_content(payload.get("message") or payload.get("text"))
                if turn_open:
                    yield emit.make("turn/end", {"turn": turn, "reason": {"kind": "completed"}},
                                    line=line, ts=ts)
                turn += 1
                step = 0
                step_active = False
                step_has_assistant = False
                step_has_usage = False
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
                    step_active = False
                    step_has_assistant = False
                    step_has_usage = False
                    turn_open = True
                    yield emit.make("turn/start", {"turn": turn}, line=line, ts=ts)
                if payload.get("model_context_window"):
                    yield emit.make("request/context", {
                        "contextWindow": payload["model_context_window"],
                        "provider": "codex",
                    }, line=line, ts=ts)
            elif ptype in ("task_complete", "turn_aborted"):
                flushed = flush_pending_assistant()
                if flushed is not None:
                    yield flushed
                if turn_open:
                    reason_kind = "aborted" if ptype == "turn_aborted" else "completed"
                    yield emit.make("turn/end", {"turn": turn, "reason": {"kind": reason_kind}},
                                    line=line, ts=ts)
                    turn_open = False
                    step_active = False
                    step_has_assistant = False
                    step_has_usage = False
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
                    raw_out = _as_nonneg_int(last_usage.get("output_tokens"))
                    reasoning = _as_nonneg_int(last_usage.get("reasoning_output_tokens"))
                    raw_total = _as_nonneg_int(last_usage.get("total_tokens"))
                    usage_sig = (raw_in, cached, raw_out, reasoning, raw_total)
                    if usage_sig == last_usage_sig:
                        continue
                    last_usage_sig = usage_sig
                    # OpenAI/Codex input_tokens includes cached_input_tokens;
                    # Responses API output_tokens normally includes reasoning_output_tokens
                    # unless total_tokens explicitly equals input + output + reasoning.
                    non_cached = max(0, raw_in - cached)
                    if raw_total and raw_total == raw_in + raw_out + reasoning:
                        out = raw_out + reasoning
                    else:
                        out = max(raw_out, reasoning)
                    total = raw_total or (non_cached + cached + out)
                    if not turn_open:
                        turn += 1
                        step = 0
                        turn_open = True
                        yield emit.make("turn/start", {"turn": turn}, line=line, ts=ts)
                    if not step_active or step_has_usage:
                        flushed = flush_pending_assistant()
                        if flushed is not None:
                            yield flushed
                        step += 1
                        step_active = True
                        step_has_assistant = False
                        step_has_usage = False
                        yield emit.make("step/start", {"turn": turn, "step": step}, line=line, ts=ts)
                    pending_assistant_meta = None
                    step_has_assistant = True
                    step_has_usage = True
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
                        flushed = flush_pending_assistant()
                        if flushed is not None:
                            yield flushed
                        if turn_open:
                            yield emit.make("turn/end", {"turn": turn, "reason": {"kind": "completed"}},
                                            line=line, ts=ts)
                        turn += 1
                        step = 0
                        step_active = False
                        step_has_assistant = False
                        step_has_usage = False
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
                    if not step_active:
                        step += 1
                        step_active = True
                        step_has_assistant = False
                        step_has_usage = False
                        yield emit.make("step/start", {"turn": turn, "step": step}, line=line, ts=ts)
                    if not step_has_assistant and pending_assistant_meta is None:
                        pending_assistant_meta = (turn, step, line, ts, ordinal)
            elif ptype in ("function_call", "custom_tool_call"):
                if not turn_open:
                    turn += 1
                    step = 0
                    turn_open = True
                    yield emit.make("turn/start", {"turn": turn}, line=line, ts=ts)
                if not step_active:
                    flushed = flush_pending_assistant()
                    if flushed is not None:
                        yield flushed
                    step += 1
                    step_active = True
                    step_has_assistant = False
                    step_has_usage = False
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
                flushed = flush_pending_assistant()
                if flushed is not None:
                    yield flushed
                step_active = False
                step_has_assistant = False
                step_has_usage = False
                call_id = payload.get("call_id") or payload.get("id")
                output = payload.get("output")
                yield emit.make("tool/result", {
                    "turn": turn or None,
                    "step": step or None,
                    "toolCallId": call_id,
                    "isError": _codex_output_is_error(output, payload),
                    "content": output,
                }, line=line, ts=ts, ordinal=ordinal)

    flushed = flush_pending_assistant()
    if flushed is not None:
        yield flushed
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
    last_turn_status = None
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

        if not session_emitted:
            session_emitted = True
            yield emit.make("session", {
                "id": _extract_agy_session_id(source_path),
                "origin": "antigravity",
                "createdAt": ts,
            }, line=line, ts=ts, ordinal=ordinal)

        if etype == "USER_INPUT":
            if turn_open:
                prev_reason = "aborted" if last_turn_status in ("CANCELLED", "ABORTED") else "completed"
                yield emit.make("turn/end", {"turn": turn, "reason": {"kind": prev_reason}},
                                line=line, ts=ts)
            turn += 1
            step = 0
            turn_open = True
            last_turn_status = None
            pending_calls.clear()
            yield emit.make("turn/start", {"turn": turn}, line=line, ts=ts)
            yield emit.make("user/message", {
                "turn": turn,
                "source": {"kind": "user"},
                "content": raw.get("content") or "",
            }, line=line, ts=ts, ordinal=ordinal)
            continue

        last_turn_status = status or last_turn_status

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

        if etype == "GENERIC":
            # Skip intermediate async statuses so FIFO matching stays aligned.
            if status in ("RUNNING", "PENDING", "IN_PROGRESS"):
                continue
            explicit_id = (
                raw.get("call_id")
                or raw.get("tool_call_id")
                or raw.get("callId")
                or raw.get("toolCallId")
            )
            if explicit_id:
                call_id = explicit_id
                if call_id in pending_calls:
                    pending_calls.remove(call_id)
            elif pending_calls:
                call_id = pending_calls.pop(0)
            else:
                continue
            is_err = status in ("ERROR", "FAILED", "CANCELLED", "ABORTED")
            yield emit.make("tool/result", {
                "turn": turn or None,
                "step": step or None,
                "toolCallId": call_id,
                "isError": is_err,
                "content": raw.get("content") or "",
            }, line=line, ts=ts, ordinal=ordinal)

    if turn_open:
        reason_kind = "aborted" if last_turn_status in ("CANCELLED", "ABORTED") else "completed"
        yield emit.make("turn/end", {"turn": turn, "reason": {"kind": reason_kind}},
                        line=last_line, ts=last_ts)


def adapt_events(
    fmt: str, events: Iterable[dict[str, Any]], *, source_path: str = ""
) -> Iterable[dict[str, Any]]:
    """Normalise a stream of raw events from ``fmt`` into DSH v4 event dicts."""
    if fmt in ("claude-code", "workbuddy"):
        return _adapt_claude(events, origin=fmt)
    if fmt == "codex":
        return _adapt_codex(events)
    if fmt == "antigravity":
        return _adapt_antigravity(events, source_path=source_path)
    return events

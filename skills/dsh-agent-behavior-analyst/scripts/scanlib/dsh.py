"""DeepSeek Harness v4 session analysis.

One streaming pass collects facts; ``report()`` derives the cross-cutting
views (pairing rate, cache economics, loops, turn ownership).

Field notes that shaped this file:

* ``tool/result`` carries no tool name - the name only exists on
  ``tool/call``, so results must be joined through ``toolCallId``.
* A boolean ``tool/result.data.message.isError`` records the tool's outcome.
* ``assistant/message.data.usage``: ``totalTokens`` already includes the
  cache fields, so the prompt size is ``input + cacheRead + cacheWrite``
  and *never* ``inputTokens`` alone.
* ``user/message`` has no ``turn``; turn ownership is filled afterwards from
  the ``turn/start`` / ``turn/end`` skeleton.
* ``tool/ptc-dispatch`` arguments are a dict, not a JSON string.
"""

from __future__ import annotations

import difflib
import json
import re
from collections import Counter, defaultdict
from typing import Any, Iterable

from .model import (
    CONTROL_TOOLS as CONTROL_TOOLS,
)
from .model import (
    DELEGATION_TOOLS,
    KEEP_TEXT_CHARS,
    READ_TOOLS,
    READONLY_TOOLS,
    SHELL_TOOLS,
    SPAWN_TOOLS,
    TYPE_KEYS,
    WRITE_TOOLS,
    classify_user_text,
    event_meta,
    fingerprint,
    norm_error,
    parse_args,
    text_of_content,
    tool_in,
    tool_key,
)
from .model import (
    USER_KIND_PATTERNS as USER_KIND_PATTERNS,
)
from .redact import clip, redact, redact_credentials
from .rules import DEFAULTS

IDLE_GAP_MS = 60_000
RESUME_GAP_MS = 3_600_000  # >1h 视为会话恢复/用户离开，不是空转
MAX_CLUSTERS = 200
SYSTEM_PROMPT_WARN = 20_000  # 系统提示词字符数，超过即单列为注入成本

RECORDED_EVIDENCE_TYPES = {
    "approval_asked": "approval/asked", "approval_decided": "approval/decided",
    "tool_call": "tool/call", "tool_result": "tool/result",
    "compaction_start": "compaction/start", "user_message": "user/message",
}

def _terms(text):
    """可比对的特征词：中文二元组 + 英文词 + 3 位以上数字。"""
    terms = set()
    for run in re.findall(r"[\u4e00-\u9fff]{2,}", text or ""):
        for i in range(len(run) - 1):
            terms.add(run[i:i + 2])
    for word in re.findall(r"[A-Za-z][A-Za-z0-9_./-]{3,}", text or ""):
        terms.add(word.lower())
    for num in re.findall(r"\d{3,}", text or ""):
        terms.add(num)
    return terms


# 只有"否定型"约束才可能被违反；"必须/务必/只能"是正向指令，写同一路径是遵守，不是冲突
NEGATION_RE = re.compile(
    r"(禁止|不得|不要|不许|严禁|不允许|不能|不可|切勿|请勿|不准|"
    # 单字"别/勿"只在后接动词时才算否定，否则"特别""别人"会被当成禁令
    r"别(?:动|改|碰|删|写|覆盖|修改|删除|移动|乱动)|"
    r"勿(?:动|改|碰|删|写|覆盖|修改|删除)|"
    r"\bdo not\b|\bdon't\b|\bnever\b|\bmust not\b|\bforbidden\b|\bavoid\b|\bnot allowed\b)",
    re.I,
)
# "除了 data/ 之外不要动其他文件"里的 data/ 是放行对象，不能算禁止目标
EXCEPT_RE = re.compile(r"(除了|除外|\bexcept\b|\bother than\b|\bapart from\b)", re.I)
# "禁止修改…历史文件，这批文件的绝对路径是 /x"：后一句在列举前一句的目标，禁令要跨逗号带过来
PATH_INTRO_RE = re.compile(r"(绝对路径|路径是|路径为|位于|存放在|地址是|位置是|分别是|如下)",
                           re.I)
# 同一子句里"先否定、后转正"：`不要动 /a 而是写到 /b` 的 /b 已经出了禁令作用域。
# 只看否定词与路径之间那段：出现转折/替代词就说明话锋转了。
POLARITY_BREAK_RE = re.compile(
    r"(但是|但|可是|然而|不过|而是|反之|"
    r"仅(?:改|写|需|要|能|做|限)|"
    r"只(?:改|写|需|要|能|做|限|保|留)|"
    r"而(?:是|改|写|用|只|不)|"
    r"\bbut\b|\bhowever\b|\binstead\b|\bonly\b|\brather than\b)",
    re.I,
)
# "规则里那句『不要删除 /a』是在举例"：否定词在转述别人的话，不是本会话的禁令
META_QUOTE_RE = re.compile(
    r"(规则|文案|提示词|示例|例子|说法|表述|那句|这句话|正则|regex|pattern|rule|example)",
    re.I)
QUOTE_CHARS = "\"'`“”‘’「」『』"
CLAUSE_SPLIT_RE = re.compile(r"(?:[，,；;。！!？?\n]+|\.(?=\s|$))")
PATH_TOKEN_RE = re.compile(
    r"([A-Za-z]:[\\/][^\s\"'`;,|)]+"
    r"|/[\w.\-/]+"
    r"|[\w.-]+(?:[/\\][\w.-]+)+"
    r"|[\w.-]+[/\\](?=[\s，。；、,;]|$)"
    r"|(?<![\w./\\-])(?:Makefile|Dockerfile|Procfile|Justfile|Vagrantfile|Gemfile|Rakefile|Brewfile|CODEOWNERS)\b)")
DIR_HINT_RE = re.compile(r"(?:目录|文件夹|\b(?:folder|dir|directory)\b)", re.I)

ABS_PATH_RE = re.compile(r"(?:[A-Za-z]:[\\/]|/)[^\s\"'`;,|)]+")
REL_PATH_RE = re.compile(r"(?<![\w:/\\])[\w.-]+(?:[/\\][\w.-]+)+")

CONSTRAINT_RE = re.compile(
    r"(禁止|不得|不要|不许|必须|务必|只能|一律|铁律|严禁|不允许|强制|请勿|"
    r"不准(?!确)|"
    # "不能/不可"只在后接动作时才算约束，否则叙述里的"不能保证"会把约束条数灌水
    r"不能(?:修改|改动|动|碰|删|写|覆盖|移动)|"
    r"不可(?:修改|改动|动|碰|删|写|覆盖|移动|删除)|"
    r"别(?:动|改|碰|删|写|覆盖|修改|删除)|"
    r"勿(?:动|改|碰|删|写|覆盖|修改|删除))|"
    # 英文约束必须是"句首祈使/情态"，否则 "the artifacts do not support" 也会被当成约束
    r"(?:^|[\n。；;]|\.\s+)\s*(?:never|must|always|only|do not|don't|forbidden|required)\b",
    re.I | re.M,
)
SENTENCE_SPLIT = re.compile(r"(?:[。！？!?；;\n]+|\.(?=\s|$))")

# ---- 目标漂移（R20）：只认"可交付物/动作"这类具体词，避免"好/这个/一下"占满覆盖面
GOAL_TERMS = (
    "修复", "实现", "重写", "生成", "整理", "分析", "诊断", "部署", "跑通", "测试",
    "验证", "提交", "发布", "报告", "文档", "表格", "脚本", "代码", "方案", "清单",
    "页面", "网站", "简历", "图表", "幻灯片", "技能", "提示词", "日志", "插件",
    "接口", "数据库", "配置", "截图", "海报", "视频", "音频", "翻译", "题库", "讲义",
)
# 用户在说"你跑偏了/这轮不算"——这是漂移的显式证据，而不是"再改一下"这种正常迭代。
# 词表取自真实 DSH 会话里用户的原话（验收不放行、要求回头核对前几阶段、
# 指出"致命矛盾"），不是凭想象写的客套话。
DRIFT_RE = re.compile(
    r"(不对吧|不是这个|不是我要的|不是让你|没让你|谁让你|我说的是|我说过|我说了|"
    r"跑题|跑偏|偏了|你理解错|理解偏|又错|搞错|回到最初|回到原|回到刚才|"
    r"按我说的|按原来的|最初的目标|我要的是|我要的不是|"
    r"不放行|不通过|返工|驳回|白做|不合格|"
    r"先不要着急|先别做|先不要做|先停一下|先暂停一下|"
    r"核对一下前|核对一下之前|前面的任务是不是|之前的目标是不是|"
    r"是不是都完成了|是不是都达成了|"
    r"\bwrong\b|\boff track\b|\bnot what I\b|\bgo back to\b)",
    re.I,
)
# 用户自己换目标 → 是"目标变更"，不是漂移，必须排除。
# 只认"把任务本身换掉"的说法：`改成/改为/换成` 在真实日志里多半是"把 X 改成 Y"
# （改字段、改口径），用它判断换目标会把正常迭代全部误杀。
SWITCH_RE = re.compile(
    r"(不做这个了|这个不做了|这题不做了|这活儿不做了|先不做这个|先不做了|"
    r"换个任务|换一个任务|改做别的|转而做|另起一个|重新开一个|"
    r"先放一边|这个项目先停|换需求了|"
    r"\binstead do\b|\bswitch to\b|\bforget about\b)",
    re.I,
)

EXPECTED_TYPES = {
    "session", "turn/start", "turn/end", "step/start", "assistant/message",
    "tool/call", "tool/result", "user/message",
}

_TARGET_ARG_KEYS = (
    "path", "file_path", "filepath", "target_file", "targetfile", "file",
    "target", "destination", "dest", "command", "commandline", "cmd",
    "code", "script", "patch", "input",
)


def _extract_match_args(displayed_args: Any, args_text: str) -> str:
    """Build an untruncated path/command matching buffer for R19 conflict checks."""
    parts: list[str] = []
    parsed = parse_args(displayed_args)
    if isinstance(parsed, dict):
        for key, value in parsed.items():
            if str(key).lower() in _TARGET_ARG_KEYS and value not in (None, ""):
                if isinstance(value, str):
                    parts.append(value[:4096])
                else:
                    try:
                        parts.append(json.dumps(value, ensure_ascii=False)[:4096])
                    except (TypeError, ValueError):
                        parts.append(str(value)[:4096])
    parts.append(args_text[:4096])
    return " ".join(parts)


def _median(values):
    if not values:
        return 0
    ordered = sorted(values)
    mid = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[mid]
    return (ordered[mid - 1] + ordered[mid]) // 2


def _p95(values):
    if not values:
        return 0
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1))))]


def _as_int(value, default=0):
    """把日志里的任意值安全转成 int：字符串数字可用，坏值回退默认值。"""
    try:
        if isinstance(value, bool):
            return int(value)
        return int(float(value))
    except (TypeError, ValueError, OverflowError):
        return default


def _key(value, default=None):
    """把任意 JSON 值转成可哈希的键；列表/字典转成截断的 JSON 字符串。"""
    if value is None:
        return default
    if isinstance(value, (str, int, float, bool)):
        return value
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True)[:120]
    except (TypeError, ValueError):
        return str(value)[:120]


def _record_id(value):
    if type(value) is int or (isinstance(value, str) and value.strip()):
        return value
    return None


def _redact_before_clip(value):
    """在任何截断前先脱敏凭据/私钥，防止截断切掉尾标（如 PEM END）导致原文泄漏。"""
    if not value:
        return ""
    return redact(str(value), clean_text=redact_credentials)


def _pair_sort_key(pair):
    """(turn, step) 可能混着数字和字符串，给一个全序，避免排序时 TypeError。"""
    def part(value):
        if value is None:
            return (-1, 0)
        if isinstance(value, bool):
            return (1, int(value))
        if isinstance(value, (int, float)):
            return (0, value)
        return (2, str(value))
    return (part(pair[0]), part(pair[1]))


class DshAnalyser:
    def __init__(self, *, mask_credentials: bool = True) -> None:
        # Pre-clip credential redaction is always enforced inside handlers so
        # truncation can never sever PEM/token markers; ``mask_credentials`` is
        # retained for signature compatibility.
        self.mask_credentials = bool(mask_credentials)
        self.counts = Counter()
        self.event_types = Counter()
        self.session = {}
        self.model = {}
        self.calls = []          # {line,seq,turn,step,call_id,name,args,fp,bad_args}
        self.results = {}        # callId -> {line,is_error,size,text}
        self.ambiguous_results = set()
        self.results_without_call = 0
        self.ptc = {}            # (root,sub) -> {...}
        self.usage = []
        self.turns = {}
        self.turn_order = []
        self.retries = []
        self.attempt_errors = []
        self.approvals_asked = []
        self.approvals_decided = {}
        self.compactions = {}
        self.compress_no_body = 0
        self.prunes = []
        self.jobs = {}
        self.subagents = []
        self.delegation_calls = []
        self.users = []
        self.user_kinds = Counter()
        self.injected_chars = 0
        self.constraints = []
        self._constraint_seen = set()
        self.timeline = []       # (position, type, turn)
        self.gaps = []
        self.steps = {}
        self.seq_breaks = 0
        self._last_seq = None
        self._last_time = None
        self._last_time_line = None
        self._first_time = None
        self._min_time = None
        self._max_time = None
        self._last_type = None
        self._ordinal = None
        self._sys_prompt_chars = 0

    # ------------------------------------------------------------------ feed
    @staticmethod
    def _is_wait_after(etype):
        """这几类事件之后的静默是"等下一轮/等审批/等用户"，不是空转。"""
        return etype in {"turn/end", "session/end-seed", "approval/asked", "approval/policy",
                         "command/done", "agent-preset/selected", "job/settled"}

    def feed(self, ev: dict[str, Any]) -> DshAnalyser:
        etype, data, seq, ts = event_meta(ev)
        line = ev.get("_line")
        self.event_types[etype] += 1
        self.counts["events"] += 1
        self._ordinal = ev.get("_ordinal")
        if seq is not None:
            if self._last_seq is not None and seq <= self._last_seq:
                self.seq_breaks += 1
            self._last_seq = seq
        if ts is not None:
            if self._last_time is not None:
                delta = ts - self._last_time
                if delta > IDLE_GAP_MS:
                    self.gaps.append({"ms": delta, "line": self._last_time_line,
                                      "next_line": line, "next_seq": seq, "ts": ts,
                                      "after": self._last_type,
                                      "resume": delta >= RESUME_GAP_MS,
                                      "waiting": self._is_wait_after(self._last_type)})
            if self._first_time is None:
                self._first_time = ts
            self._min_time = ts if self._min_time is None else min(self._min_time, ts)
            self._max_time = ts if self._max_time is None else max(self._max_time, ts)
            self._last_time = ts
            self._last_time_line = line
        self._last_type = etype

        handler_name = etype.replace("/", "_").replace("-", "_")
        recorded_type = RECORDED_EVIDENCE_TYPES.get(handler_name)
        if recorded_type is not None and ev.get("type") != recorded_type:
            if (etype != recorded_type or not any(key.lower() in TYPE_KEYS and value == etype
                                                 for key, value in ev.items())):
                return self
        turn = data.get("turn") if isinstance(data.get("turn"), int) else None
        if etype in ("turn/start", "turn/end", "user/message"):
            self.timeline.append((self.counts["events"], etype, turn))
        handler = getattr(self, "_h_" + handler_name, None)
        if handler:
            handler(data, line, seq, ts, turn)
        return self

    # ------------------------------------------------------------- handlers
    def _h_session(self, data, line, seq, ts, turn):
        self.session = {
            "id": data.get("id"), "version": data.get("version"),
            "origin": data.get("origin"), "preset": data.get("agentPreset"),
            "cwd": data.get("cwd"), "parent": data.get("parentSession"),
            "depth": data.get("delegationDepth"), "created_at": data.get("createdAt"),
        }

    def _h_request_context(self, data, line, seq, ts, turn):
        if data.get("contextWindow"):
            self.model["context_window"] = _as_int(data.get("contextWindow"))
        if data.get("provider"):
            self.model.setdefault("provider", data.get("provider"))
        if data.get("model"):
            self.model.setdefault("name", data.get("model"))

    def _h_request_header(self, data, line, seq, ts, turn):
        header = data.get("header") if isinstance(data.get("header"), dict) else {}
        config = header.get("config") if isinstance(header.get("config"), dict) else {}
        if config.get("model"):
            self.model["name"] = config.get("model")
        if config.get("provider"):
            self.model["provider"] = config.get("provider")
        tools = header.get("tools")
        if isinstance(tools, list):
            self.model["tools_declared"] = len(tools)
            if all(isinstance(t, dict) for t in tools):
                names = []
                for t in tools:
                    fn = t.get("function")
                    fn_name = fn.get("name") if isinstance(fn, dict) else None
                    names.append(str(t.get("name") or fn_name or t))
                self.model["tool_names"] = sorted(names)[:80]
            else:
                self.model["tool_names"] = None

    def _h_tool_call(self, data, line, seq, ts, turn):
        name = str(_key(data.get("name"), "?"))
        args = data.get("arguments")
        fp = fingerprint(name, args)
        displayed_args = redact(args, clean_text=redact_credentials)
        if isinstance(displayed_args, str):
            args_text = displayed_args
        else:
            try:
                args_text = json.dumps(displayed_args, ensure_ascii=False)
            except (TypeError, ValueError):
                args_text = str(displayed_args)
        bad_args = False
        if isinstance(args, str) and args.strip().startswith(("{", "[")):
            try:
                json.loads(args)
            except ValueError:
                bad_args = True
        call_row = {
            "line": line, "seq": seq, "turn": turn, "step": data.get("step"),
            "call_id": _record_id(data.get("callId")), "name": name, "fp": fp,
            "args": clip(args_text, 200), "bad_args": bad_args,
            "_position": self.counts["events"], "_ordinal": self._ordinal,
        }
        if tool_in(name, WRITE_TOOLS) or tool_in(name, SHELL_TOOLS):
            call_row["_match_args"] = _extract_match_args(displayed_args, args_text)
        self.calls.append(call_row)
        if tool_in(name, DELEGATION_TOOLS):
            self.delegation_calls.append({
                "line": line, "seq": seq, "ts": ts, "turn": turn, "name": name,
                "spawn": tool_in(name, SPAWN_TOOLS),
                "args": clip(str(args_text), 4000),
            })
        if tool_key(name) == "compress":
            # DSH 的压缩是"工具式压缩"：摘要正文写在 arguments.content 里，
            # 日志不会产生 compaction/* 事件。不在这里翻译，§8 就会写"（无数据）"，
            # 而工具表又数出 compress 调用次数，报告自相矛盾。
            self._note_tool_compaction(line, seq, args)
        key = (_key(turn), _key(data.get("step")))
        step = self.steps.setdefault(key, {"calls": 0, "line": line, "start": ts,
                                           "end": None, "names": []})
        step["calls"] += 1
        step["end"] = ts
        if len(step["names"]) < 4:
            step["names"].append(name)

    def _h_tool_result(self, data, line, seq, ts, turn):
        message = data.get("message") if isinstance(data.get("message"), dict) else data
        records = (data,) if message is data else (message, data)
        call_ids = {_record_id(record[key]) for record in records
                    for key in ("toolCallId", "callId") if key in record}
        if len(call_ids) != 1 or None in call_ids:
            self.ambiguous_results.update(call_ids - {None})
            return
        call_id = call_ids.pop()
        flags = [record["isError"] for record in records if "isError" in record]
        is_error = None
        if flags and type(flags[0]) is bool and all(flag is flags[0] for flag in flags):
            is_error = flags[0]
        body = text_of_content(message.get("content") or data.get("content"))
        safe_body = _redact_before_clip(body)
        if call_id in self.results:
            self.counts["duplicate_results"] += 1
            self.ambiguous_results.add(call_id)
        self.results[call_id] = {
            "line": line, "seq": seq, "is_error": is_error,
            "size": len(body), "text": safe_body[:2000],
            "_position": self.counts["events"], "_ordinal": self._ordinal,
        }

    def _ptc_entry(self, data, line):
        key = (str(_key(data.get("rootCallId"), "")),
               str(_key(data.get("subCallId") or data.get("callId"), line)))
        entry = self.ptc.setdefault(key, {
            "line": line, "root": key[0], "sub": key[1],
            "name": str(_key(data.get("name"), "?")), "is_error": False,
            "parent": _key(data.get("parentCallId")),
        })
        return entry

    def _h_tool_ptc_dispatch(self, data, line, seq, ts, turn):
        entry = self._ptc_entry(data, line)
        entry["is_error"] = data.get("isError") is True or entry["is_error"]

    def _h_tool_ptc_dispatch_start(self, data, line, seq, ts, turn):
        self._ptc_entry(data, line)

    def _h_assistant_message(self, data, line, seq, ts, turn):
        self.counts["llm_calls"] += 1
        usage = data.get("usage")
        if not isinstance(usage, dict):
            return
        inp = _as_int(usage.get("inputTokens"))
        read = _as_int(usage.get("cacheReadTokens"))
        write = _as_int(usage.get("cacheWriteTokens"))
        out = _as_int(usage.get("outputTokens"))
        total = _as_int(usage.get("totalTokens")) or (inp + read + write + out)
        self.usage.append({
            "line": line, "seq": seq, "turn": _key(data.get("turn", turn)), "step": _key(data.get("step")),
            "input": inp, "cache_read": read, "cache_write": write, "output": out,
            "prompt": inp + read + write, "total": total,
        })

    def _h_assistant_attempt(self, data, line, seq, ts, turn):
        stream = data.get("stream")
        if not isinstance(stream, dict):
            return
        for value in stream.values():
            chunks = value if isinstance(value, list) else [value]
            for chunk in chunks:
                if not isinstance(chunk, dict):
                    continue
                chunk = chunk.get("chunk") if isinstance(chunk.get("chunk"), dict) else chunk
                if chunk.get("type") != "finish":
                    continue
                raw_reason = chunk.get("reason")
                if isinstance(raw_reason, dict):
                    kind = raw_reason.get("kind")
                    raw_failure = raw_reason.get("failure")
                    msg = raw_failure.get("message") if isinstance(raw_failure, dict) else (raw_failure or raw_reason)
                elif isinstance(raw_reason, str) and raw_reason:
                    kind = raw_reason
                    msg = raw_reason
                else:
                    kind = None
                    msg = None
                if kind is None or kind in ("stop", "end_turn", "completed"):
                    continue
                self.attempt_errors.append({
                    "line": line, "turn": turn, "kind": kind,
                    "message": clip(_redact_before_clip(msg), 160),
                })

    def _h_llm_retry(self, data, line, seq, ts, turn):
        raw_failure = data.get("failure")
        failure = raw_failure if isinstance(raw_failure, dict) else {}
        self.retries.append({
            "line": line, "seq": seq, "turn": turn, "step": data.get("step"),
            "code": str(failure.get("code") or failure.get("name") or "?"),
            "message": clip(_redact_before_clip(failure.get("message") or raw_failure or ""), 160),
            "retry": data.get("retry"), "max": data.get("maxRetries"),
        })

    def _h_approval_asked(self, data, line, seq, ts, turn):
        tool = data.get("toolName")
        self.approvals_asked.append({
            "line": line, "seq": seq, "id": _record_id(data.get("id")),
            "tool": tool if isinstance(tool, str) and tool.strip() else "?",
            "call_id": _record_id(data.get("callId")),
            "reason": clip(_redact_before_clip(data.get("reason") or ""), 160),
            "_position": self.counts["events"], "_ordinal": self._ordinal,
        })

    def _h_approval_decided(self, data, line, seq, ts, turn):
        approval_id = _record_id(data.get("id"))
        if approval_id is None:
            return
        if approval_id in self.approvals_decided:
            self.approvals_decided[approval_id] = None
            return
        outcome = data.get("outcome")
        self.approvals_decided[approval_id] = {
            "line": line, "seq": seq,
            "outcome": outcome if outcome in ("allowed-once", "rejected") else "unknown",
            "identity": {key: data[key] for key in ("toolName", "callId") if key in data},
            "_position": self.counts["events"], "_ordinal": self._ordinal,
        }

    def _compaction(self, data, line):
        cid = _key(data.get("compactionId"), line)
        return self.compactions.setdefault(cid, {
            "id": cid, "start_line": line, "start_seq": None,
            "end_line": None, "end_seq": None,
            "summary_chars": 0, "summary_line": None,
            "_start_position": None,
        })

    def _note_tool_compaction(self, line, seq, args):
        """把 DSH 的 compress 工具调用登记成一次压缩（摘要正文在 arguments.content 里）。"""
        payload = args
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except ValueError:
                payload = {}
        text = ""
        if isinstance(payload, dict):
            text = text_of_content(payload.get("content") or payload.get("summary") or "")
        if not text:
            # 摘要正文缺失：不造 0 字数的假行，改为单独计数，由 §8 说明"摘要不可见"
            self.compress_no_body += 1
            return
        entry = self._compaction({"compactionId": "t%d" % line}, line)
        entry.update(start_line=line, start_seq=seq, end_line=line, end_seq=seq,
                     via_tool=True)
        if entry["_start_position"] is None:
            entry["_start_position"] = self.counts["events"]
        entry["summary_chars"] = len(text)
        entry["summary_line"] = line
        entry["summary_seq"] = seq
        entry["summary_text"] = clip(_redact_before_clip(text), 12000)

    def _h_compaction_start(self, data, line, seq, ts, turn):
        entry = self._compaction(data, line)
        if entry["_start_position"] is None:
            entry.update(start_line=line, start_seq=seq, _start_position=self.counts["events"])

    def _h_compaction_summary(self, data, line, seq, ts, turn):
        entry = self._compaction(data, line)
        summary = data.get("summary") or data.get("content") or ""
        text = text_of_content(summary)
        entry["summary_chars"] = len(text)
        entry["summary_line"] = line
        entry["summary_seq"] = seq
        entry["summary_text"] = clip(_redact_before_clip(text), 12000)

    def _h_compaction_end(self, data, line, seq, ts, turn):
        entry = self._compaction(data, line)
        entry["end_line"] = line
        entry["end_seq"] = seq

    def _h_compaction_prune(self, data, line, seq, ts, turn):
        region = data.get("shadowedRange") or {}
        self.prunes.append({
            "line": line, "seq": seq, "tokens": _as_int(data.get("shadowedTokenCount")),
            "seqs": region.get("seqs") if isinstance(region, dict) else None,
        })

    def _h_job_settled(self, data, line, seq, ts, turn):
        self.jobs[_key(data.get("jobId"), line)] = {
            "line": line, "seq": seq, "kind": data.get("kind"),
            "label": clip(_redact_before_clip(data.get("label") or ""), 120),
            "status": data.get("status"), "started": data.get("startedAt"),
            "finished": data.get("finishedAt"), "cause": data.get("cause"),
        }

    def _h_subagent_descriptor(self, data, line, seq, ts, turn):
        self.subagents.append({
            "line": line, "mode": data.get("mode"),
            "label": clip(_redact_before_clip(data.get("label") or ""), 100),
            "model": data.get("agentModel"), "provider": data.get("agentProvider"),
            "effort": data.get("agentReasoningEffort"),
        })

    def _h_turn_start(self, data, line, seq, ts, turn):
        t = _key(data.get("turn"))
        if t is None:
            return
        entry = self.turns.setdefault(t, {"turn": t, "start_line": line, "end_line": None,
                                          "start_seq": seq, "end_seq": None,
                                          "start_ms": ts, "end_ms": None, "reason": None})
        entry["start_line"] = line
        entry["start_seq"] = seq
        if entry["start_ms"] is None:
            entry["start_ms"] = ts
        if t not in self.turn_order:
            self.turn_order.append(t)

    def _h_turn_end(self, data, line, seq, ts, turn):
        t = _key(data.get("turn"))
        if t is None:
            return
        entry = self.turns.setdefault(t, {"turn": t, "start_line": line, "end_line": None,
                                          "start_ms": None, "end_ms": None, "reason": None})
        entry["end_line"] = line
        entry["end_ms"] = ts
        reason = data.get("reason") or {}
        entry["reason"] = reason.get("kind") if isinstance(reason, dict) else str(reason)

    def _h_step_start(self, data, line, seq, ts, turn):
        key = (_key(data.get("turn", turn)), _key(data.get("step")))
        step = self.steps.setdefault(key, {"calls": 0, "line": line, "seq": seq,
                                           "start": ts, "end": None, "names": []})
        if step["start"] is None:
            step["start"] = ts
        step.setdefault("seq", seq)

    def _h_step_end(self, data, line, seq, ts, turn):
        key = (_key(data.get("turn", turn)), _key(data.get("step")))
        step = self.steps.setdefault(key, {"calls": 0, "line": line, "seq": seq,
                                           "start": ts, "end": None, "names": []})
        if ts is not None:
            step["end"] = ts
        step.setdefault("seq", seq)

    @staticmethod
    def _kind_from_source(data):
        """日志自己标了来源：source.kind=user 才是用户，其余都是运行时注入。

        真实会话里 user/message 的 source.kind 见过：user / tool-jobs / time-context /
        runtime-context / skill-catalog / ptc-mode / plugin:memsearch / user-approval /
        subagent-settled / agent-message / model-selection / compact-checkpoint / plan-mode /
        ccd-clear / agent-instructions / working-directory。只按文本猜会把这些当成用户意图。
        """
        source = data.get("source")
        if not isinstance(source, dict):
            return None
        kind = source.get("kind")
        if not isinstance(kind, str) or not kind:
            return None
        if kind == "user":
            return "user"
        if kind in ("agent-message", "agent", "subagent-settled"):
            return "agent"
        return "injected"

    def _h_user_message(self, data, line, seq, ts, turn):
        text = text_of_content(data.get("content") or data.get("message") or data.get("text"))
        kind = self._kind_from_source(data) or classify_user_text(text)
        self.user_kinds[kind] += 1
        if kind == "injected":
            self.injected_chars += len(text)
        safe_text = _redact_before_clip(text)
        # text 截到 6000 只为控制报告体积；chars 必须记原文长度，
        # 否则报告里的逐条字数会与 injected_chars 合计对不上（v0.5.8 前的老 bug）。
        self.users.append({"line": line, "seq": seq, "turn": None,
                           "text": safe_text[:KEEP_TEXT_CHARS], "kind": kind,
                           "chars": len(text), "_position": self.counts["events"]})
        if kind == "user":
            self._collect_constraints(safe_text, "user", line, seq)

    def _h_system_message(self, data, line, seq, ts, turn):
        text = text_of_content(data.get("message") or data.get("content"))
        self._sys_prompt_chars = max(self._sys_prompt_chars, len(text))
        self._collect_constraints(_redact_before_clip(text), "system", line, seq)

    def _h_developer_message(self, data, line, seq, ts, turn):
        text = text_of_content(data.get("message") or data.get("content"))
        self._collect_constraints(_redact_before_clip(text), "developer", line, seq)

    @staticmethod
    def _sentence_is_constraint_candidate(sentence):
        """排除"长得像句子、其实不是指令"的行：表格行、纯标题、引用块、代码、问句。"""
        if sentence.startswith(("|", ">", "#", "```", "~~~")):
            return False
        if " | " in sentence or sentence.count("|") >= 2:  # markdown 表格行
            return False
        if re.fullmatch(r"【[^】]{1,24}】", sentence):  # 纯标题
            return False
        if sentence.endswith(("?", "？")):  # 问句
            return False
        if re.fullmatch(r"[\W_]+", sentence):  # 只有符号
            return False
        return True

    def _collect_constraints(self, text, source, line, seq):
        if not text:
            return
        for sentence in SENTENCE_SPLIT.split(text):
            sentence = sentence.strip()
            if not (4 <= len(sentence) <= 200):
                continue
            if not self._sentence_is_constraint_candidate(sentence):
                continue
            if not CONSTRAINT_RE.search(sentence):
                continue
            key = sentence[:120]
            if key in self._constraint_seen:
                continue
            self._constraint_seen.add(key)
            self.constraints.append({"source": source, "line": line, "seq": seq,
                                     "text": sentence, "_position": self.counts["events"],
                                     "_ordinal": self._ordinal})

    # ------------------------------------------------------------- turn fill
    def _fill_user_turns(self):
        """user/message has no turn; borrow it from the turn skeleton."""
        turn_at = [None] * (len(self.timeline) + 1)
        current = None
        for index, (_position, etype, turn) in enumerate(self.timeline):
            if etype == "turn/start":
                current = turn if turn is not None else current
            turn_at[index] = current
            if etype == "turn/end":
                current = None
        next_turn = None
        for index in range(len(self.timeline) - 1, -1, -1):
            _position, etype, turn = self.timeline[index]
            if etype == "turn/start" and turn is not None:
                next_turn = turn
            if turn_at[index] is None and next_turn is not None:
                turn_at[index] = next_turn
        by_position = {position: turn_at[index]
                       for index, (position, _etype, _turn) in enumerate(self.timeline)}
        for user in self.users:
            user["turn"] = by_position.get(user["_position"])

    # ----------------------------------------------------------------- report
    def _paired_results(self, call_by_id):
        call_counts = Counter(call["call_id"] for call in self.calls)
        return {call_id: result for call_id, result in self.results.items()
                if call_counts[call_id] == 1 and call_id not in self.ambiguous_results
                and call_by_id[call_id]["_position"] < result["_position"]}

    def _approval_view(self):
        requests = Counter(asked["id"] for asked in self.approvals_asked)
        approvals = []
        for asked in self.approvals_asked:
            approval_id = asked["id"]
            decision = self.approvals_decided.get(approval_id)
            outcome = "unknown"
            decided_line = None
            if approval_id is not None and requests[approval_id] == 1:
                if approval_id not in self.approvals_decided:
                    outcome = "pending"
                elif decision is not None and asked["_position"] < decision["_position"]:
                    identity = decision["identity"]
                    same_tool = identity.get("toolName", asked["tool"]) == asked["tool"]
                    same_call = "callId" not in identity or (asked["call_id"] is not None
                                                           and _record_id(identity["callId"]) == asked["call_id"])
                    if same_tool and same_call:
                        outcome = decision["outcome"]
                        decided_line = decision["line"]
            if outcome == "allowed-once" and (asked["tool"] == "?" or asked["call_id"] is None):
                outcome = "unknown"
            row = {key: value for key, value in asked.items() if not key.startswith("_")}
            row.update(outcome=outcome, decided_line=decided_line)
            if asked["_ordinal"] is not None:
                row["ordinal"] = asked["_ordinal"]
            if decided_line is not None and decision["_ordinal"] is not None:
                row["decided_ordinal"] = decision["_ordinal"]
            approvals.append(row)
        return approvals

    def report(
        self,
        top: int = 12,
        thresholds: dict[str, Any] | None = None,
        children: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        # 阈值只有一个来源（rules.DEFAULTS）：直接调 analyse() 时也要与 CLI 一致
        th = dict(DEFAULTS)
        th.update({k: v for k, v in (thresholds or {}).items() if k in th})
        self._fill_user_turns()
        # 墙钟跨度：用于判断"父会话等子代理"是否占了大头（第五维）。
        # 使用 min/max 时间戳防御乱序/拼接日志产生负 span_s。
        if self._min_time is not None and self._max_time is not None:
            self.session["span_s"] = round(max(0.0, (self._max_time - self._min_time) / 1000.0), 1)

        call_by_id = {c["call_id"]: c for c in self.calls if c["call_id"] is not None}
        paired_results = self._paired_results(call_by_id)

        # 未配对调用里，如果末尾连续多条事件都是同一步发出的 tool/call 且尚未收到结果，
        # 说明会话仍在并行执行中，全部计入 in_flight，避免误报"缺结果"。
        in_flight_positions: set[int] = set()
        if self.calls:
            expected_pos = self.counts["events"]
            last_step_key = (_key(self.calls[-1]["turn"]), _key(self.calls[-1]["step"]))
            for call in reversed(self.calls):
                if call["_position"] != expected_pos:
                    break
                if call["call_id"] is None or call["call_id"] in self.results:
                    break
                if (_key(call["turn"]), _key(call["step"])) != last_step_key:
                    break
                in_flight_positions.add(call["_position"])
                expected_pos -= 1

        errors = 0
        unpaired = 0
        in_flight = 0
        first_unpaired = None
        paired = 0
        error_texts = []
        sizes = []
        per_tool = {}
        biggest = {"line": None, "seq": None, "tool": None, "chars": 0}
        for call in self.calls:
            stat = per_tool.setdefault(call["name"], {
                "name": call["name"], "calls": 0, "errors": 0, "paired": 0, "sizes": [],
                "first_error": None,
            })
            stat["calls"] += 1
            result = paired_results.get(call["call_id"])
            if result is None:
                if call["_position"] in in_flight_positions:
                    in_flight += 1
                else:
                    unpaired += 1
                    if first_unpaired is None:
                        first_unpaired = {"line": call["line"], "seq": call.get("seq"),
                                          "tool": call["name"]}
                continue
            paired += 1
            stat["paired"] += 1
            stat["sizes"].append(result["size"])
            sizes.append(result["size"])
            if result["size"] > biggest["chars"]:
                biggest = {"line": result["line"], "seq": result.get("seq"),
                           "tool": call["name"], "chars": result["size"]}
            if result["is_error"] is True:
                errors += 1
                stat["errors"] += 1
                error_texts.append(result["text"])
                if stat["first_error"] is None:
                    stat["first_error"] = {"line": result["line"], "seq": result.get("seq"),
                                           "text": clip(result["text"], 160)}

        # 结果无对应调用：本地计数，不修改实例状态（report 必须可重复调用）
        results_without_call = sum(1 for cid in self.results if cid not in call_by_id)

        total = len(self.calls)
        tools = sorted(per_tool.values(), key=lambda s: (-s["calls"], s["name"]))
        for stat in tools:
            stat["error_pct"] = round(100.0 * stat["errors"] / stat["paired"], 1) if stat["paired"] else 0.0

        # PTC fan-out
        ptc_by_name = {}
        for entry in self.ptc.values():
            stat = ptc_by_name.setdefault(entry["name"], {"name": entry["name"], "calls": 0, "errors": 0})
            stat["calls"] += 1
            if entry["is_error"]:
                stat["errors"] += 1
        ptc_roots = {entry["root"] for entry in self.ptc.values()}

        # usage / cache
        prompts = [u["prompt"] for u in self.usage if u["prompt"]]
        outputs = [u["output"] for u in self.usage if u["output"]]
        cache_read = sum(u["cache_read"] for u in self.usage)
        prompt_all = sum(u["prompt"] for u in self.usage)
        usage_view = {
            "samples": len(self.usage),
            "prompt_min": min(prompts) if prompts else 0,
            "prompt_median": _median(prompts),
            "prompt_p95": _p95(prompts),
            "prompt_max": max(prompts) if prompts else 0,
            "prompt_last": prompts[-1] if prompts else 0,
            "output_total": sum(outputs),
            "output_median": _median(outputs),
            "cache_read_total": cache_read,
            "cache_write_total": sum(u["cache_write"] for u in self.usage),
            "prompt_total": prompt_all,
            "hit_pct": round(100.0 * cache_read / prompt_all, 1) if prompt_all else 0.0,
        }
        if self.usage:
            peak = max(self.usage, key=lambda u: u["prompt"])
            usage_view["peak_line"] = peak["line"]
            usage_view["peak_seq"] = peak.get("seq")
            usage_view["peak_turn"] = peak.get("turn")
        window = _as_int(self.model.get("context_window"))
        usage_view["context_window"] = window
        usage_view["peak_pct"] = (round(100.0 * usage_view["prompt_max"] / window, 1)
                                  if window else None)
        if window:
            usage_view["headroom"] = window - usage_view["prompt_max"]

        # turns
        turn_rows = []
        per_turn_usage = defaultdict(list)
        for usage in self.usage:
            if usage["turn"] is not None:
                per_turn_usage[usage["turn"]].append(usage["prompt"])
        for number in self.turn_order:
            entry = self.turns.get(number, {})
            prompts_here = per_turn_usage.get(number, [])
            calls_here = sum(1 for c in self.calls if c["turn"] == number)
            steps_here = sum(1 for (t, _s) in self.steps if t == number)
            duration = None
            start_ms = entry.get("start_ms")
            end_ms = entry.get("end_ms")
            if start_ms is not None and end_ms is not None and end_ms >= start_ms:
                duration = round((end_ms - start_ms) / 1000.0, 1)
            turn_rows.append({
                "turn": number, "steps": steps_here, "calls": calls_here,
                "peak_prompt": max(prompts_here) if prompts_here else 0,
                "reason": entry.get("reason"), "line": entry.get("start_line"),
                "seq": entry.get("start_seq"), "duration_s": duration,
            })
        reasons = Counter(row["reason"] or "?" for row in turn_rows)

        # fingerprint loops
        groups = defaultdict(list)
        for call in self.calls:
            groups[(call["name"], call["fp"])].append(call)
        loops = []
        for (name, _fp), items in groups.items():
            if len(items) < 2:
                continue
            failed = 0
            for item in items:
                result = paired_results.get(item["call_id"])
                if result and result["is_error"] is True:
                    failed += 1
            loops.append({
                "name": name, "count": len(items), "errors": failed,
                "first_line": items[0]["line"], "last_line": items[-1]["line"],
                "seq": items[0]["seq"],
                "turn": items[0]["turn"], "args": items[0]["args"],
                "all_failed": failed == len(items),
            })
        loops.sort(key=lambda row: (-row["count"], row["name"]))

        # serial steps and per-turn tool mix
        one_call_steps = [key for key, step in self.steps.items() if step["calls"] == 1]
        serial_runs = []
        previous = None
        for call in self.calls:
            if previous is not None and previous["name"] == call["name"] and previous["turn"] == call["turn"]:
                serial_runs.append({"name": call["name"], "line": call["line"]})
            previous = call

        # 只读串行窗口：同一轮内连续多步每步只调一次只读工具（跨轮受用户节奏分隔，强制断开）
        windows = []
        current = []
        current_turn = None
        for key in sorted(self.steps, key=_pair_sort_key):
            step = self.steps[key]
            names = step.get("names") or []
            turn_key = key[0]
            if current and turn_key != current_turn:
                if len(current) >= 2:
                    windows.append(current)
                current = []
                current_turn = None
            if step["calls"] == 1 and names and tool_in(names[0], READONLY_TOOLS):
                current_turn = turn_key
                current.append({"turn": key[0], "step": key[1],
                                "tool": names[0], "line": step["line"],
                                "seq": step.get("seq")})
            else:
                if len(current) >= 2:
                    windows.append(current)
                current = []
                current_turn = None
        if len(current) >= 2:
            windows.append(current)
        windows.sort(key=len, reverse=True)
        longest = None
        if windows:
            head = windows[0]
            window_tools = list(dict.fromkeys(item["tool"] for item in head))
            longest = {"length": len(head), "tool": head[0]["tool"],
                       "tools": window_tools,
                       "from_turn": head[0]["turn"], "to_turn": head[-1]["turn"],
                       "from_step": head[0]["step"], "to_step": head[-1]["step"],
                       "line": head[0]["line"], "seq": head[0].get("seq")}

        # error clusters
        clusters = []
        norm_counts = Counter(norm_error(text) for text in error_texts)
        for norm, count in norm_counts.most_common(MAX_CLUSTERS):
            if not norm:
                continue
            clusters.append({"count": count, "error": clip(norm, 220)})

        # turn growth anomalies
        peaks = [(row["turn"], row["peak_prompt"]) for row in turn_rows if row["peak_prompt"]]
        peak_jumps = []
        for index in range(1, len(peaks)):
            before, after = peaks[index - 1][1], peaks[index][1]
            if before and after / before >= 1.8:
                peak_jumps.append({"from_turn": peaks[index - 1][0], "to_turn": peaks[index][0],
                                   "from": before, "to": after,
                                   "ratio": round(after / before, 2)})

        approvals = self._approval_view()
        rejected = sum(asked["outcome"] == "rejected" for asked in approvals)

        jobs = list(self.jobs.values())
        job_failed = [j for j in jobs if j["status"] == "failed"]

        compactions = sorted(self.compactions.values(),
                             key=lambda c: c["start_line"] or 0)

        users = [{"line": u["line"], "seq": u.get("seq"), "turn": u["turn"],
                  "chars": u.get("chars") or len(u["text"]), "kind": u.get("kind", "user"),
                  "text": clip(u["text"], 300)} for u in self.users]

        # user repeats: 只看用户真实输入，且忽略过短消息（"继续"/"好" 这类不算重复交代）
        repeats = []
        seen = []
        for user in self.users:
            if user.get("kind") != "user" or len(user["text"]) < 24:
                continue
            key = re.sub(r"\s+", "", user["text"]).lower()[:1500]
            matcher = difflib.SequenceMatcher(None, key, "")
            for line, seq, other, other_text in seen[-50:]:
                matcher.set_seq2(other)
                if matcher.real_quick_ratio() < 0.80 or matcher.quick_ratio() < 0.80:
                    continue
                ratio = matcher.ratio()
                if ratio >= 0.80:
                    repeats.append({"from_line": line, "to_line": user["line"],
                                    "from_seq": seq, "to_seq": user.get("seq"),
                                    "from_text": clip(other_text, 140),
                                    "to_text": clip(user["text"], 140),
                                    "similarity": round(ratio, 2)})
                    break
            seen.append((user["line"], user.get("seq"), key, user["text"]))

        read_repeats = [row for row in loops if tool_in(row["name"], READ_TOOLS)]

        all_constraints = self._dedup_constraints()
        constraints = self._rank_constraints()
        compaction_risks = self._compaction_risks(all_constraints)
        constraint_conflicts = self._constraint_conflicts(all_constraints, paired_results)

        types = self.event_types
        # 只把"本该有却整段缺失"的结构性事件算成缺事件：小样本会话（几十条）本来就可能
        # 没有工具调用，报"缺 tool/call"是噪音；这类判断交给 R18（样本不足）。
        missing = []
        if self.counts["events"] >= 50:
            for expected in ("turn/start", "turn/end", "assistant/message"):
                if not types.get(expected):
                    missing.append(expected)
        integrity = {
            "event_types": len(types),
            "seq_breaks": self.seq_breaks,
            "results_without_call": results_without_call,
            "calls_without_result": unpaired,
            "in_flight": in_flight,
            "duplicate_results": self.counts.get("duplicate_results", 0),
            "bad_arguments": sum(1 for c in self.calls if c["bad_args"]),
            "missing_expected": missing,
            "first_unpaired": first_unpaired,
        }

        adequacy = {
            "events": self.counts["events"], "tool_calls": total,
            "turns": len(turn_rows), "llm_calls": self.counts["llm_calls"],
        }
        reasons_list = []
        if adequacy["events"] < 20:
            reasons_list.append("事件数 < 20")
        if adequacy["tool_calls"] < 3:
            reasons_list.append("工具调用 < 3")
        if adequacy["turns"] < 1:
            reasons_list.append("无完整轮次")
        adequacy["verdict"] = "insufficient" if reasons_list else "ok"
        adequacy["reasons"] = reasons_list

        goal_drift = self._goal_drift()
        signals = self._signals(
            th,
            errors=errors, total=total, paired=paired, tools=tools, loops=loops,
            reasons=reasons, rejected=rejected, job_failed=job_failed,
            usage_view=usage_view, unpaired=unpaired, peak_jumps=peak_jumps,
            retries=self.retries, compactions=compactions, repeats=repeats,
            gaps=self.gaps, one_call_steps=one_call_steps, integrity=integrity,
            goal_drift=goal_drift,
        )

        return {
            "format": "dsh-v4",
            "session": self.session,
            "model": self.model,
            "counts": {
                "events": self.counts["events"], "llm_calls": self.counts["llm_calls"],
                "tool_calls": total, "tool_errors": errors,
                "paired": paired, "unpaired": unpaired,
                "error_pct": round(100.0 * errors / paired, 1) if paired else 0.0,
                "steps": len(self.steps), "turns": len(turn_rows),
                "result_bytes_median": _median(sizes), "result_bytes_p95": _p95(sizes),
                "system_prompt_chars": self._sys_prompt_chars,
                "user_messages": self.user_kinds.get("user", 0),
                "injected_messages": self.user_kinds.get("injected", 0),
                "agent_messages": self.user_kinds.get("agent", 0),
                "attachment_messages": self.user_kinds.get("attachment", 0),
                "notice_messages": self.user_kinds.get("notice", 0),
                "waiting_gaps": sum(1 for gap in self.gaps if gap.get("waiting")),
            },
            "event_types": [{"type": k, "count": v} for k, v in types.most_common()],
            "adequacy": adequacy,
            "integrity": integrity,
            "tools": tools,
            "tools_all": tools,
            "ptc": {
                "calls": len(self.ptc), "roots": len(ptc_roots),
                "errors": sum(s["errors"] for s in ptc_by_name.values()),
                "tools": sorted(ptc_by_name.values(), key=lambda s: -s["calls"]),
            },
            "usage": usage_view,
            "largest_result": biggest,
            "turns": turn_rows,
            "turn_reasons": dict(reasons),
            "peak_jumps": peak_jumps,
            "retries": self.retries,
            "retry_count": len(self.retries),
            "attempt_errors": self.attempt_errors,
            "approvals": approvals,
            "approval_count": len(approvals),
            "approval_rejected": rejected,
            "compactions": [{k: v for k, v in item.items() if k not in ("summary_text", "_start_position")}
                            for item in compactions],
            "compress_no_body": self.compress_no_body,
            "compaction_risks": compaction_risks,
            "prunes": self.prunes,
            "jobs": jobs,
            "job_failed": job_failed,
            "subagents": list(self.subagents),
            "delegation_calls": self.delegation_calls,
            "users": users,
            "user_count": len(users),
            "user_repeats": repeats,
            "constraints": [{k: v for k, v in item.items() if not k.startswith("_")}
                            for item in constraints],
            "constraints_all": [{k: v for k, v in item.items() if not k.startswith("_")}
                                for item in all_constraints],
            "constraint_conflicts": constraint_conflicts,
            "goal_drift": goal_drift,
            "loops": loops,
            "loop_count": len(loops),
            "serial": {
                "one_call_steps": len(one_call_steps),
                "serial_runs": len(serial_runs),
                "examples": serial_runs[:top],
                "readonly_windows": len(windows),
                "longest_readonly_window": longest,
            },
            "error_clusters": clusters,
            "gaps": sorted(self.gaps, key=lambda g: -g["ms"]),
            "read_repeats": read_repeats,
            "signals": signals[:40],
            "injected_chars": self.injected_chars,
            "children": children or [],
            "delegation": {
                "spawn_calls": sum(1 for call in self.delegation_calls if call.get("spawn")),
                "control_calls": sum(1 for call in self.delegation_calls if not call.get("spawn")),
                "children_linked": len(children or []),
            },
        }

    # -------------------------------------------------------------- helpers
    def _dedup_constraints(self):
        deduped = []
        seen = set()
        for item in self.constraints:
            key = re.sub(r"\s+", "", item["text"])
            if key in seen:
                continue
            seen.add(key)
            deduped.append(item)
        return deduped

    def _rank_constraints(self, limit=40):
        order = {"user": 0, "developer": 1, "system": 2}
        quotas = {"user": 18, "developer": 6, "system": 12}
        buckets = defaultdict(list)
        for item in self._dedup_constraints():
            buckets[item["source"]].append(item)
        ranked = []
        for source in ("user", "developer", "system"):
            ranked.extend(buckets[source][:quotas[source]])
        ranked.sort(key=lambda item: order.get(item["source"], 9))
        return ranked[:limit]

    def _compaction_risks(self, constraints):
        """压缩摘要是否还带着压缩前的用户硬约束。

        E3 启发式：摘要里找不到约束的关键词，不代表约束一定丢了（可能被改写成
        更抽象的一句话），但足以要求人工回原文复核。
        """
        risky = []
        users = [c for c in constraints if c["source"] == "user"]
        for comp in self.compactions.values():
            text = comp.get("summary_text") or ""
            start = comp.get("start_line")
            start_position = comp.get("_start_position", start)
            if not text or not start_position:
                continue
            summary_terms = _terms(text)
            for item in users:
                if item.get("_position", item["line"]) >= start_position:
                    continue
                terms = _terms(item["text"])
                if not terms:
                    continue
                kept = len(terms & summary_terms) / float(len(terms))
                if kept < 0.5:
                    risky.append({
                        "compaction": comp.get("id"), "start_line": start,
                        "summary_line": comp.get("summary_line"),
                        "summary_seq": comp.get("summary_seq"),
                        "constraint_line": item["line"],
                        "constraint_seq": item.get("seq"),
                        "kept": round(kept, 2), "text": clip(item["text"], 160),
                    })
        return risky

    @staticmethod
    def _norm_path(text):
        """把路径归一化成可比较的形式：去 JSON 转义、统一分隔符、去句末标点、Windows 盘符小写。"""
        p = str(text or "").strip().strip("\"'`").rstrip(".:")
        p = p.replace("\\\\", "\\").replace("\\", "/")
        p = re.sub(r"/{2,}", "/", p)
        # 盘符大小写不敏感（Windows），且要处理 args 里"路径夹在 JSON 中间"的情况
        p = re.sub(r"([A-Za-z]):/", lambda m: m.group(1).lower() + ":/", p)
        return p.rstrip("/")

    @classmethod
    def _norm_tokens(cls, tokens, *, dir_hint: bool = False):
        """把原始路径 token 归一化；仅当显式带目录斜杠或有目录语义提示时才补 `/`."""
        out = []
        for entry in tokens:
            if isinstance(entry, tuple):
                raw, item_dir_hint = entry
            else:
                raw, item_dir_hint = entry, dir_hint
            cleaned = str(raw or "").strip().strip("\"'`").rstrip(".:")
            norm = cls._norm_path(cleaned)
            if len(norm) < 3:
                continue
            looks_dir = cleaned.endswith(("/", "\\")) or (
                bool(item_dir_hint) and "." not in norm.rsplit("/", 1)[-1]
            )
            if looks_dir and not norm.endswith("/"):
                norm += "/"
            if norm not in out:
                out.append(norm)
        return out

    @staticmethod
    def _path_hit(path, target):
        """约束路径是否真的出现在参数里。

        只做子串匹配会把 `a/b.txt` 命中 `a/b.txt.bak`、把 `data/` 命中
        `metadata/`。文件路径要求右边界，目录路径允许任意后缀；两者左侧都
        不能紧贴路径字符，但允许出现在更长的绝对路径里。
        """
        pattern = r"(?<![\w.-])" + re.escape(path)
        if not path.endswith("/"):
            pattern += r"(?![\w.-])"
        return re.search(pattern, target) is not None

    @classmethod
    def _constraint_paths(cls, text):
        """约束句里出现的全部路径（不区分肯定/否定），用于"写到了约束合法路径"的核对。"""
        return cls._norm_tokens([m.group(1) for m in PATH_TOKEN_RE.finditer(text or "")])

    @staticmethod
    def _is_meta_quote(clause, neg, start, end):
        """路径被引号包住、且整句在讲"规则/示例"→ 这是转述，不是禁令。

        引号要包住"否定词 + 路径"整段（`“不要删除 /proj/a”`）：开引号在否定词之前、
        闭引号在路径之后 4 字符内。转述里否定词描述的是别人的话，不是本会话的禁令。
        """
        opened = any(ch in QUOTE_CHARS for ch in clause[max(0, neg - 2):start])
        closed = any(ch in QUOTE_CHARS for ch in clause[end:end + 4])
        return opened and closed and bool(META_QUOTE_RE.search(clause))

    @classmethod
    def _forbidden_paths(cls, text):
        """只返回"否定词作用范围内"的路径。

        按标点切子句，否定词与路径必须同子句、且否定词在路径之前（不设字数窗口：
        长句里"禁止…这批文件位于 /x/"同样算禁令）。三种情况不算禁止目标：
        1. 例外句（除了 /x 之外不要动）——是放行对象；
        2. 同一子句里否定词之后出现转折/替代（"不要动 /a 而是写到 /b"）——/b 已转正；
        3. 路径被引号包住且整句在讲规则/示例（"那句『不要删除 /a』"）——是转述。
        这样 `必须写到 X 这个路径，不要改动其他文件` 不会把 X 当成禁止目标；
        `禁止修改 data/；结果写到 output/clean.csv` 也不会把 clean.csv 当成禁止目标。
        """
        scoped = []
        clauses = [part.strip() for part in CLAUSE_SPLIT_RE.split(text or "")]
        for index, clause in enumerate(clauses):
            if not clause:
                continue
            negs = [match.start() for match in NEGATION_RE.finditer(clause)]
            carried = False
            if not negs and index:
                previous = clauses[index - 1]
                intro = PATH_INTRO_RE.search(clause)
                # 上一子句有禁令、这一子句开头在"路径是/位于/分别是…"，说明在列举目标
                if (intro and intro.start() <= 15
                        and previous and NEGATION_RE.search(previous)):
                    carried = True
            if not negs and not carried:
                continue
            for match in PATH_TOKEN_RE.finditer(clause):
                pos, end = match.start(), match.end()
                neg = max((value for value in negs if value < pos), default=None)
                if neg is not None:
                    between = clause[neg:pos]
                    if EXCEPT_RE.search(between):
                        continue          # 例外：放行对象
                    if POLARITY_BREAK_RE.search(between):
                        continue          # 话锋已转正
                    if cls._is_meta_quote(clause, neg, pos, end):
                        continue          # 转述规则原文
                if neg is None and not carried:
                    continue
                raw_tok = match.group(1)
                context_window = clause[max(0, pos - 16):min(len(clause), end + 16)]
                scoped.append((raw_tok, bool(DIR_HINT_RE.search(context_window))))
        return cls._norm_tokens(scoped)

    # ------------------------------------------------------------ goal drift
    @staticmethod
    def _goal_terms_of(text):
        low = (text or "").lower()
        return [term for term in GOAL_TERMS if term.lower() in low]

    def _goal_drift(self):
        """会话后段是否偏离了用户最初提的目标（R20 的原始测量，判定在 rules.r20）。

        只统计 source.kind=user 的消息（注入的 skill 目录/时间上下文不算用户意图）。
        三个信号：首条用户消息里的目标词、后 1/3 用户消息对这批目标词的覆盖、
        后段显式纠偏语（"不是我说的那个""跑偏了"）。
        `改成/换成/算了` 出现时标记 switched：用户自己换了目标，不能判漂移。
        """
        msgs = [u for u in self.users if u.get("kind") == "user" and (u.get("text") or "").strip()]
        out = {"users": len(msgs), "first_line": None, "first_seq": None,
               "goal_terms": [], "tail_terms": [], "coverage": None,
               "drift_hits": [], "switched": False, "tail_lines": [], "tail_count": 0}
        if not msgs:
            return out
        first = msgs[0]
        goals = self._goal_terms_of(first["text"])
        out.update(first_line=first.get("line"), first_seq=first.get("seq"),
                   goal_terms=goals, first_text=clip(first["text"], 160))
        # 对照窗口取"第 1 条之后的后 2/3"：漂移发生在中途，不必一路烧到最后一轮。
        # 只取最后一小段会把"第 9 轮就改回正轨、后面又重新跑偏"的会话漏掉。
        cut = max(1, min(len(msgs) - 1, int(round(len(msgs) / 3.0))))
        tail = msgs[cut:] or msgs[-1:]
        joined = "\n".join(u["text"] for u in tail)
        out["switched"] = bool(SWITCH_RE.search(joined))
        out["tail_terms"] = [term for term in goals if term.lower() in joined.lower()]
        out["coverage"] = (round(len(out["tail_terms"]) / float(len(goals)), 2)
                           if goals else None)
        out["tail_lines"] = [u.get("line") for u in tail]
        out["tail_count"] = len(tail)
        out["tail_from"] = cut + 1        # 1-based：窗口从第几条用户消息开始
        for user in tail:
            for match in DRIFT_RE.finditer(user["text"]):
                out["drift_hits"].append({"line": user.get("line"), "seq": user.get("seq"),
                                          "term": match.group(1),
                                          "text": clip(user["text"], 100)})
        return out

    def _constraint_conflicts(self, constraints, paired_results=None):
        """查找压缩后写类调用命中的压缩前否定型约束。

        两条前置条件缺一不可，否则会把"遵守指令"判成"违反约束"：
        1. 只有"否定词作用范围内"的路径才是禁止目标（见 `_forbidden_paths`：
           按标点切子句、否定词必须在同一子句且位于路径之前；例外句跳过）；
        2. 只有写操作的参数文本命中该路径才算。
        报告还要求有唯一、按顺序配对的成功结果记录。
        """
        shell_write = re.compile(
            r"(?:\b(?:rm|del|mv|move|cp|copy|tee|touch|sed\s+-i|New-Item|Set-Content|Add-Content|"
            r"Out-File|Remove-Item|robocopy|xcopy)\b|>{1,2}\s*\S+)", re.I)
        conflicts = []
        users = [(c, self._forbidden_paths(c["text"])) for c in constraints if c["source"] == "user" and c.get("line")]
        users = [(c, paths) for c, paths in users if paths]
        if not users:
            return conflicts
        seen_pairs = set()
        for comp in self.compactions.values():
            start_line = comp.get("start_line")
            start_position = comp.get("_start_position", start_line)
            if not start_position:
                continue
            for item, paths in users:
                item_pos = item.get("_position", item["line"])
                if item_pos >= start_position:
                    continue
                for call in self.calls:
                    call_pos = call.get("_position", call["line"])
                    if call_pos <= start_position:
                        continue
                    pair = (item_pos, call_pos)
                    if pair in seen_pairs:
                        continue
                    is_write = tool_in(call["name"], WRITE_TOOLS)
                    is_shell = tool_in(call["name"], SHELL_TOOLS)
                    if not is_write and not is_shell:
                        continue
                    match_args = call.get("_match_args") or call.get("args") or ""
                    if is_shell and not is_write and not shell_write.search(match_args):
                        continue
                    target = self._norm_path(match_args)
                    hit = next((p for p in paths if self._path_hit(p, target)), None)
                    if not hit:
                        continue
                    display_args = call.get("args") or ""
                    row = {
                        "compaction": comp.get("id"), "start_line": start_line,
                        "constraint_line": item["line"], "constraint_seq": item.get("seq"),
                        "constraint": clip(item["text"], 120),
                        "tool": call["name"], "line": call["line"], "seq": call.get("seq"),
                        "args": clip(display_args, 160), "path": hit.rstrip("/"),
                    }
                    if paired_results is not None:
                        result = paired_results.get(call["call_id"])
                        if result is None or result["is_error"] is not False:
                            continue
                        row.update(result_line=result["line"], result_seq=result["seq"])
                        for key, record in (("constraint_ordinal", item), ("ordinal", call), ("result_ordinal", result)):
                            if record.get("_ordinal") is not None:
                                row[key] = record["_ordinal"]
                    seen_pairs.add(pair)
                    conflicts.append(row)
        return conflicts

    def _signals(self, th, **kw):
        def add(severity, dimension, label, line, note, seq=None):
            out.append({"severity": severity, "dimension": dimension,
                        "label": label, "line": line, "seq": seq, "note": note})

        def t(key, fallback):
            return th.get(key, fallback)

        out = []
        errors = kw["errors"]
        total = kw["total"]
        paired = kw.get("paired", total)
        if paired and errors / paired >= t("error_rate_high", 0.15):
            if paired >= t("min_calls_rate", 20):
                add("hard", "工具效率", "失败率偏高", None,
                    "%d/%d 次有结果的工具调用 isError=真" % (errors, paired))
            else:
                # 小样本不升级为硬信号，与 R01 的 min_calls_rate 降级口径一致。
                add("soft", "工具效率", "失败率偏高", None,
                    "%d/%d 次有结果的工具调用 isError=真（样本 %d < %d，仅软信号）"
                    % (errors, paired, paired, t("min_calls_rate", 20)))
        for loop in kw["loops"][:5]:
            if loop["count"] >= t("loop_hard", 2) and loop["all_failed"]:
                add("hard", "无效重试", "同一调用重复且全部失败",
                    loop["first_line"], "%s ×%d" % (loop["name"], loop["count"]), loop.get("seq"))
            elif loop["count"] >= t("loop_soft", 3):
                add("soft", "工具效率", "同一调用重复",
                    loop["first_line"], "%s ×%d" % (loop["name"], loop["count"]), loop.get("seq"))
        reasons = kw["reasons"]
        turns_total = sum(reasons.values()) or 0
        if reasons.get("aborted") and turns_total:
            ratio = reasons["aborted"] / float(turns_total)
            if ratio >= t("aborted_pct", 0.2):
                add("soft", "目标漂移", "轮次被中止", None,
                    "aborted %d/%d（%.0f%%）" % (reasons["aborted"], turns_total, ratio * 100))
        if kw["rejected"]:
            add("hard", "提示词失效", "审批被拒", None, "rejected ×%d" % kw["rejected"])
        drift = kw.get("goal_drift") or {}
        drift_hits = drift.get("drift_hits") or []
        if len(drift_hits) >= t("goal_drift_hits", 2):
            # 只陈述"用户在后段反复退回产出"这个事实，不据此判漂移（判定在 R20）
            coverage = drift.get("coverage")
            add("soft", "目标漂移", "后段反复退回产出", drift_hits[0].get("line"),
                "%d 处纠偏（%s）；对照段目标词覆盖 %s" % (
                    len(drift_hits),
                    "、".join(sorted({hit["term"] for hit in drift_hits}))[:60],
                    "—" if coverage is None else "%.0f%%" % (coverage * 100)),
                drift_hits[0].get("seq"))
        prompt_chars = self._sys_prompt_chars
        if prompt_chars >= t("system_prompt_chars", SYSTEM_PROMPT_WARN):
            add("soft", "提示词失效", "系统提示词偏大", None,
                "%d 字符（技能/记忆一次注入的固定成本）" % prompt_chars)
        turns = len(self.turns)
        injected_n = self.user_kinds.get("injected", 0)
        if turns >= 2:
            if self.injected_chars / float(turns) >= t("injected_per_turn_chars", 8000):
                add("soft", "上下文健康", "每轮注入成本偏高", None,
                    "注入 %d 条 / 共 %d 字符 / 每轮约 %d 字符"
                    % (injected_n, self.injected_chars, self.injected_chars // turns))
        elif self.injected_chars >= t("injected_per_turn_chars", 8000):
            # 只有 1 轮时"每轮"没有意义，直接报总量
            add("soft", "上下文健康", "注入成本较高", None,
                "注入 %d 条 / 共 %d 字符（本会话仅 %d 轮，按总量看）"
                % (injected_n, self.injected_chars, turns))
        if kw["job_failed"]:
            add("soft", "工具效率", "后台任务失败", kw["job_failed"][0]["line"],
                "%d 个 job 状态 failed" % len(kw["job_failed"]))
        usage = kw["usage_view"]
        peak_pct = usage.get("peak_pct") or 0
        if peak_pct >= t("context_pct_high", 0.85) * 100:
            add("hard", "上下文健康", "接近上下文上限",
                None, "峰值 %d / 窗口 %d" % (usage["prompt_max"], usage["context_window"]))
        elif peak_pct >= t("context_pct_medium", 0.6) * 100:
            add("soft", "上下文健康", "上下文消耗较大", None, "峰值占比 %s%%" % peak_pct)
        for jump in kw["peak_jumps"][:3]:
            add("soft", "上下文健康", "轮间 prompt 跳增", None,
                "第 %d→%d 轮 %.1fx" % (jump["from_turn"], jump["to_turn"], jump["ratio"]))
        if kw["unpaired"] and total and kw["unpaired"] / total >= 0.02:
            add("soft", "工具效率", "工具结果缺失", None, "未配对 %d/%d" % (kw["unpaired"], total))
        for retry in kw["retries"][:3]:
            add("soft", "工具效率", "模型层重试", retry["line"], retry["code"], retry.get("seq"))
        for repeat in kw["repeats"][:2]:
            add("soft", "目标漂移", "用户重复交代", repeat["to_line"],
                "与 L%d 相似度 %.2f" % (repeat["from_line"], repeat["similarity"]),
                repeat.get("to_seq"))
        for gap in kw["gaps"][:4]:
            if (gap["ms"] >= t("idle_gap_ms", 300_000)
                    and not gap.get("resume") and not gap.get("waiting")):
                add("soft", "工具效率", "长时间空转", gap["next_line"],
                    "%.0f 秒无事件（前一事件 %s）" % (gap["ms"] / 1000.0, gap.get("after") or "?"))
        if kw["integrity"]["missing_expected"]:
            add("soft", "数据质量", "缺少预期事件", None,
                "、".join(kw["integrity"]["missing_expected"]))
        return out


def analyse(
    events: Iterable[dict[str, Any]],
    top: int = 12,
    thresholds: dict[str, Any] | None = None,
    children: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run the analyser over an event iterable and return the report dict."""
    analyser = DshAnalyser()
    for event in events:
        analyser.feed(event)
    return analyser.report(top=top, thresholds=thresholds, children=children)

"""Rule engine: turn measurements into findings with a patch and a verify step.

Every rule is a small function ``rule(rep, th) -> finding | None``.  A rule
that cannot evaluate (the needed field did not exist in this transcript)
returns a dict with ``"skipped"`` instead, so the report can say *why* a
dimension was not assessed instead of silently omitting it.
"""

from __future__ import annotations

from .redact import clip

DIMENSIONS = ("工具效率", "无效重试", "目标漂移", "上下文健康", "提示词失效", "子代理", "成本", "数据质量")

DEFAULTS = {
    "error_rate_high": 0.15,
    "error_rate_medium": 0.08,
    "loop_hard": 2,
    "loop_soft": 3,
    "aborted_pct": 0.2,
    "context_pct_high": 0.85,
    "context_pct_medium": 0.6,
    "cache_hit_low": 0.5,
    "retry_medium": 3,
    "repeat_high": 2,
    "constraint_overload": 12,
    "system_prompt_chars": 20000,
    "result_p95_big": 20000,
    "idle_gap_ms": 300000,
    "compaction_many": 3,
    "compaction_summary_min": 200,
}


def _f(rule_id, severity, dimension, title, detail, evidence, patch, verify,
       confidence="E1", skipped=None):
    finding = {
        "id": rule_id, "severity": severity, "dimension": dimension,
        "title": title, "detail": detail, "evidence": evidence, "patch": patch,
        "verify": verify, "confidence": confidence,
    }
    if skipped:
        finding["skipped"] = skipped
    return finding


def _ev(line, quote):
    return {"line": line, "anchor": "L%s" % line if line else None, "quote": clip(quote, 200)}


def _pct(value):
    return int(round(value * 100))


# --------------------------------------------------------------- R01 failure
def r01(rep, th):
    counts = rep["counts"]
    total = counts["tool_calls"]
    if not total or rep["format"] != "dsh-v4":
        return _f("R01", "medium", "工具效率", "工具失败率", "", [], {}, "",
                  skipped="非 DSH 格式，缺少 isError 字段")
    rate = counts["tool_errors"] / total
    if rate < th["error_rate_medium"]:
        return None
    failing = [t for t in rep["tools_all"] if t["errors"]]
    failing.sort(key=lambda t: (-t["errors"], t["name"]))
    evidence = []
    for stat in failing[:3]:
        first = stat.get("first_error") or {}
        evidence.append(_ev(first.get("line"),
                            "%s：%d/%d 次失败；首条错误：%s"
                            % (stat["name"], stat["errors"], stat["calls"],
                               first.get("text") or "（无返回体）")))
    severity = "high" if rate >= th["error_rate_high"] else "medium"
    names = "、".join(stat["name"] for stat in failing[:3]) or "（无）"
    return _f("R01", severity, "工具效率", "工具失败率 %s%%（%d/%d）" % (_pct(rate), counts["tool_errors"], total),
              "失败调用集中在 %s。先看这些调用返回的错误原文，再判断是参数问题、路径权限问题还是工具本身不可用；"
              "笼统地让模型“小心一点”无效。" % names,
              evidence,
              {"kind": "prompt", "text": "调用 %s 前先确认路径/参数存在；失败一次后换策略，不要重复相同参数。" % (failing[0]["name"] if failing else "工具")},
              "重跑后 R01 不再触发（失败率 < %d%%）" % _pct(th["error_rate_medium"]),
              confidence="E1")


# ----------------------------------------------------------------- R02 loops
def r02(rep, th):
    hard = [loop for loop in rep["loops"] if loop["all_failed"] and loop["count"] >= th["loop_hard"]]
    if not hard:
        return None
    worst = max(hard, key=lambda loop: loop["count"])
    return _f("R02", "high", "无效重试", "同一调用失败后原样重试",
              "%d 组调用参数完全相同且全部失败，最多的一组是 %s ×%d（L%s–L%s）。"
              "这是最典型的空转：模型没有拿到新信息，却再次提交同一请求。"
              % (len(hard), worst["name"], worst["count"], worst["first_line"], worst["last_line"]),
              [_ev(worst["first_line"], "%s ×%d，参数：%s" % (worst["name"], worst["count"], worst["args"]))]
              + [_ev(loop["first_line"], "%s ×%d 全失败" % (loop["name"], loop["count"]))
                 for loop in hard[1:3]],
              {"kind": "prompt", "text": "同一工具同一参数失败一次后，禁止原样重试；必须先读取错误原文并改参数或换工具。"},
              "重跑后 R02 不再触发（无 all_failed 重复组）",
              confidence="E1")


# ------------------------------------------------------------- R03 read churn
def r03(rep, th):
    repeats = [loop for loop in rep["read_repeats"]
               if loop["count"] >= th["loop_soft"] and not loop["all_failed"]]
    if not repeats:
        return None
    worst = max(repeats, key=lambda loop: loop["count"])
    return _f("R03", "medium", "工具效率", "同一读取动作重复 %d 次" % worst["count"],
              "同一 %s 调用（参数一致）重复出现，说明模型在反复确认同一事实，或用读取代替记忆。"
              "若这是大文件，成本会随重复次数线性增长。" % worst["name"],
              [_ev(worst["first_line"], "%s ×%d：%s" % (worst["name"], worst["count"], worst["args"]))],
              {"kind": "workflow", "text": "读取结果写入中间文件/清单，后续步骤引用文件而不是重复读取。"},
              "重跑后 R03 触发次数下降，且重复读取组 ≤ 1",
              confidence="E2")


# --------------------------------------------------------------- R04 aborted
def r04(rep, th):
    reasons = rep.get("turn_reasons") or {}
    aborted = reasons.get("aborted", 0)
    turns = rep["counts"]["turns"]
    if not aborted or not turns:
        return None
    ratio = aborted / turns
    severity = "high" if ratio >= th["aborted_pct"] else "medium"
    rows = [row for row in rep["turns"] if row["reason"] == "aborted"][:3]
    return _f("R04", severity, "目标漂移", "%d/%d 轮被中止" % (aborted, turns),
              "中止轮意味着任务没有完成就被切断：可能是用户打断、超时、或模型自己放弃。"
              "要区分“用户主动叫停”和“跑到一半卡住”，只能看中止前最后一个动作。",
              [_ev(row["line"], "第 %s 轮 aborted，峰值 prompt %s" % (row["turn"], row["peak_prompt"]))
               for row in rows],
              {"kind": "prompt", "text": "在任务开头写明完成判据与止损条件；连续两次无进展就汇报现状，不要静默中止。"},
              "重跑后 aborted 轮次占比 < %d%%" % _pct(th["aborted_pct"]),
              confidence="E1" if rows else "E2")


# ------------------------------------------------------------ R05 approvals
def r05(rep, th):
    rejected = rep.get("approval_rejected") or 0
    if not rejected:
        return None
    rows = [row for row in rep.get("approvals", []) if str(row.get("outcome", "")).startswith("reject")]
    return _f("R05", "medium", "提示词失效", "%d 次审批被拒" % rejected,
              "审批被拒说明动作越界（路径、命令、网络）或理由不充分。"
              "如果同样的越界反复出现，问题在提示词里没有写清可用范围，而不是审批太严。",
              [_ev(row["line"], "%s：%s" % (row["tool"], row.get("reason") or "无理由"))
               for row in rows[:3]],
              {"kind": "prompt", "text": "明确写出“只能读写 <工作目录>，不得访问 <其他路径>”，并把需要越界的动作改为先申请。"},
              "重跑后 R05 不再触发",
              confidence="E1")


# ------------------------------------------------------------- R06 context
def r06(rep, th):
    usage = rep.get("usage") or {}
    peak = usage.get("peak_pct")
    if peak is None:
        return _f("R06", "medium", "上下文健康", "上下文占用", "", [], {}, "",
                  skipped="没有 usage/contextWindow 字段")
    if peak < th["context_pct_medium"] * 100:
        return None
    severity = "high" if peak >= th["context_pct_high"] * 100 else "medium"
    detail = ("峰值 prompt " + format(usage["prompt_max"], ",") + " / 窗口 "
              + format(usage.get("context_window") or 0, ",") + "（余量 "
              + format(usage.get("headroom") or 0, ",") + " token）。占比越高，压缩触发越早，"
              "早期结论越容易被摘要稀释；接近 85% 时通常已经开始丢细节。")
    return _f("R06", severity, "上下文健康", "峰值上下文占窗口 " + str(int(peak)) + "%", detail,
              [_ev(None, "峰值 " + format(usage["prompt_max"], ",") + "，中位 "
                    + format(usage.get("prompt_median") or 0, ","))],
              {"kind": "workflow", "text": "把长材料落盘为文件并只引用路径；每轮结束固化已完成清单与未决问题。"},
              "重跑后峰值占比 < %d%%" % int(th["context_pct_medium"] * 100),
              confidence="E1")


# ----------------------------------------------------------- R07 compaction
def r07(rep, th):
    compactions = rep.get("compactions") or []
    if not compactions:
        return None
    thin = [c for c in compactions if c.get("summary_chars", 0) < th["compaction_summary_min"]]
    if len(compactions) < th["compaction_many"] and not thin:
        return None
    evidence = [_ev(c["start_line"], "压缩 #%s：摘要 %d 字，L%s–L%s"
                    % (c["id"], c.get("summary_chars", 0), c.get("start_line"), c.get("end_line")))
                for c in compactions[:3]]
    detail = "共 %d 次压缩" % len(compactions)
    if thin:
        detail += "，其中 %d 次摘要不足 %d 字，细节丢失风险高" % (len(thin), th["compaction_summary_min"])
    return _f("R07", "medium", "上下文健康", "上下文压缩 %d 次" % len(compactions), detail,
              evidence,
              {"kind": "workflow", "text": "压缩前把结论、文件清单、未决问题写到磁盘；压缩后先读该文件再继续。"},
              "重跑后压缩次数 ≤ %d 且无薄摘要" % (th["compaction_many"] - 1),
              confidence="E2")


# ---------------------------------------------------------------- R08 cache
def r08(rep, th):
    usage = rep.get("usage") or {}
    if not usage.get("samples") or usage["samples"] < 5:
        return None
    if usage["hit_pct"] >= th["cache_hit_low"] * 100:
        return None
    return _f("R08", "medium", "成本", "缓存命中率仅 %s%%" % int(usage["hit_pct"]),
              "命中率低意味着每轮都在重付前缀成本。常见原因：每轮改动系统提示词、工具列表顺序变化、"
              "或在 prompt 前部插入时间戳/随机内容。",
              [_ev(None, "样本 %d，命中 %d tokens / prompt %d tokens"
                   % (usage["samples"], usage["cache_read_total"],
                      usage["cache_read_total"] * 100 // max(1, int(usage["hit_pct"]))))],
              {"kind": "config", "text": "把易变内容移到 prompt 末尾；固定系统提示词与工具集，避免每轮重建前缀。"},
              "重跑后命中率 ≥ %d%%" % int(th["cache_hit_low"] * 100),
              confidence="E2")


# --------------------------------------------------------------- R09 retries
def r09(rep, th):
    retries = rep.get("retries") or []
    if len(retries) < th["retry_medium"]:
        return None
    codes = {}
    for retry in retries:
        codes[retry["code"]] = codes.get(retry["code"], 0) + 1
    top = sorted(codes.items(), key=lambda pair: -pair[1])[:3]
    return _f("R09", "medium", "工具效率", "模型层重试 %d 次" % len(retries),
              "重试由传输/服务端触发，与模型判断无关。频繁重试会拖长轮次并放大超时概率；"
              "错误码分布：%s。" % "、".join("%s×%d" % pair for pair in top),
              [_ev(retry["line"], "%s：%s" % (retry["code"], retry["message"]))
               for retry in retries[:3]],
              {"kind": "config", "text": "对 TRANSPORT 类错误提高超时与重试上限；把大请求拆小，减少单次传输失败面。"},
              "重跑后 R09 不再触发",
              confidence="E1")


# ----------------------------------------------------------------- R10 jobs
def r10(rep, th):
    failed = rep.get("job_failed") or []
    if not failed:
        return None
    return _f("R10", "medium", "工具效率", "%d 个后台任务失败" % len(failed),
              "后台任务失败时模型往往只看到“已启动”，之后不再回查，导致结论基于过期状态。",
              [_ev(job["line"], "%s：%s（%s）" % (job.get("kind"), job.get("label"), job.get("status")))
               for job in failed[:3]],
              {"kind": "workflow", "text": "启动后台任务后，下一步必须检查 job 状态；failed 时读取输出再决定重跑。"},
              "重跑后无 failed 状态的后台任务",
              confidence="E1")


# ---------------------------------------------------------------- R11 repeat
def r11(rep, th):
    repeats = rep.get("user_repeats") or []
    if not repeats:
        return None
    worst = max(repeats, key=lambda row: row["similarity"])
    severity = "high" if len(repeats) >= th["repeat_high"] else "medium"
    return _f("R11", severity, "目标漂移", "用户重复交代同一要求",
              "同一条要求被用户说了 %d 次（最高相似度 %.2f，L%s→L%s）。"
              "重复出现通常不是用户啰嗦，而是模型在两次之间偏离了该要求。"
              "判断依据只用真实用户输入，已排除 system-reminder 与代理消息。"
              % (len(repeats) + 1, worst["similarity"], worst["from_line"], worst["to_line"]),
              [_ev(worst["from_line"], "首次交代"),
               _ev(worst["to_line"], "再次交代（相似度 %.2f）" % worst["similarity"])],
              {"kind": "prompt", "text": "把该要求写成一条带判据的硬约束，并在每轮开始复述一次。"},
              "重跑后不再出现相似度 ≥ 0.85 的重复要求",
              confidence="E2")


# ----------------------------------------------------------- R12 constraints
def r12(rep, th):
    users = [c for c in rep.get("constraints") or [] if c["source"] == "user"]
    if len(users) < th["constraint_overload"]:
        return None
    chars = rep["counts"].get("system_prompt_chars") or 0
    detail = "用户侧硬约束 %d 条" % len(users)
    if chars:
        detail += "，系统提示词 %d 字符" % chars
    return _f("R12", "medium", "提示词失效", "约束密度过高",
              detail + "。约束越多，模型越容易选择性遵守，且互相冲突时无法判断优先级。"
              "只看用户侧条数：系统提示词大是注入成本问题，不该算成\"约束过多\"。",
              [_ev(item["line"], "%s（%s）" % (item["text"], item["source"]))
               for item in (rep.get("constraints") or [])[:3]],
              {"kind": "prompt", "text": "按“必须/优先/禁止”三档重写约束，合并同类项，总数控制在 8 条以内。"},
              "重跑后用户侧约束 ≤ %d 条" % th["constraint_overload"],
              confidence="E2")


# ---------------------------------------------------------------- R13 serial
def r13(rep, th):
    """只读串行窗口：连续多步各只调一次只读工具，本可并行。

    不再用"单调用步骤占比"判定——编码型会话几乎每步一次工具调用，
    占比高是正常形态，用它报"没并行"会变成全员误报。
    """
    serial = rep["serial"]
    longest = serial.get("longest_readonly_window") or {}
    length = longest.get("length") or 0
    if length < 4:
        return None
    tool = longest.get("tool") or "?"
    span = "L%s" % longest["line"] if longest.get("line") else "?"
    return _f("R13", "high" if length >= 8 else "medium", "工具效率",
              "连续 %d 步只读串行（%s）" % (length, tool),
              "同一工具 `%s` 连续 %d 步各只调一次，从 %s（turn %s step %s 到 turn %s step %s）。"
              "这些读取互不依赖，合并成一次批量调用/PTC 扇出即可省掉 %d 次完整推理。"
              % (tool, length, span, longest.get("from_turn"), longest.get("from_step"),
                 longest.get("to_turn"), longest.get("to_step"), length - 1),
              [_ev(longest["line"], "串行窗口起点：%s" % tool)] if longest.get("line") else [],
              {"kind": "workflow",
               "text": "遇到 ≥3 个互不依赖的读取，用一次 PTC/批量调用取完；依赖关系写进注释再串行。"},
              "重跑后最长只读串行窗口 < 4 步",
              confidence="E2")


# ------------------------------------------------------------ R14 delegation
def r14(rep, th):
    calls = rep.get("delegation_calls") or []
    if len(calls) < 3:
        return None
    vague = [call for call in calls if len(call.get("args") or "") < 40]
    if not vague:
        return None
    return _f("R14", "medium", "子代理", "委派参数过于笼统",
              "%d 次委派中 %d 次提示词过短（<40 字符）。子代理看不到主会话上下文，"
              "参数太短等于让它猜，返工概率高。" % (len(calls), len(vague)),
              [_ev(call["line"], "%s：%s" % (call["name"], call["args"])) for call in vague[:3]],
              {"kind": "prompt", "text": "委派时写清目标、输入文件、验收标准与返回格式，禁止只说“看一下这个”。"},
              "重跑后委派参数平均长度 ≥ 80 字符",
              confidence="E2")


# --------------------------------------------------------------- R15 blobs
def r15(rep, th):
    p95 = rep["counts"].get("result_bytes_p95") or 0
    if p95 < th["result_p95_big"]:
        return None
    return _f("R15", "medium", "上下文健康", "工具返回体积 p95 = %d 字符" % p95,
              "单次工具返回过大时，内容会长期占据上下文；后续每轮都要为它付缓存与窗口成本。",
              [_ev(None, "中位 %d，p95 %d" % (rep["counts"].get("result_bytes_median") or 0, p95))],
              {"kind": "workflow", "text": "大结果先落盘，只把摘要与文件路径带回上下文；需要细节时再定点读取。"},
              "重跑后 p95 < %d 字符" % th["result_p95_big"],
              confidence="E2")


# ----------------------------------------------------------------- R16 idle
def r16(rep, th):
    gaps = rep.get("gaps") or []
    big = [gap for gap in gaps
           if gap["ms"] >= th["idle_gap_ms"] and not gap.get("resume")
           and not gap.get("waiting")]
    if not big:
        return None
    return _f("R16", "medium", "工具效率", "%d 次长时间无事件" % len(big),
              "相邻事件间隔超过 %d 秒，可能是长命令、审批等待或卡死。"
              "长命令本身不一定坏，但需要用后台任务与进度回查代替静默等待。"
              % (th["idle_gap_ms"] // 1000),
              [_ev(gap.get("next_line"), "间隔 %.0f 秒" % (gap["ms"] / 1000.0)) for gap in big[:3]],
              {"kind": "workflow", "text": "超过 60 秒的命令改为后台任务，先做别的，再回查输出。"},
              "重跑后长间隔次数下降",
              confidence="E2")


# ------------------------------------------------------------ R17 integrity
def r17(rep, th):
    integrity = rep.get("integrity") or {}
    problems = []
    if integrity.get("bad_arguments"):
        problems.append("工具参数不是合法 JSON：%d 次" % integrity["bad_arguments"])
    if integrity.get("calls_without_result"):
        problems.append("有调用无结果：%d 次" % integrity["calls_without_result"])
    if integrity.get("results_without_call"):
        problems.append("有结果无调用：%d 次" % integrity["results_without_call"])
    if integrity.get("missing_expected"):
        problems.append("缺少事件：%s" % "、".join(integrity["missing_expected"]))
    if not problems:
        return None
    return _f("R17", "low", "数据质量", "日志完整性告警",
              "；".join(problems) + "。这些不影响已有结论，但会让“未发生”与“未记录”难以区分。",
              [_ev(None, problems[0])],
              {"kind": "config", "text": "确认导出的日志包含完整事件流；缺事件的区间不要当作“没有发生”。"},
              "重跑后 R17 不再触发",
              confidence="E1")


# ----------------------------------------------------------- R18 adequacy
def r18(rep, th):
    adequacy = rep.get("adequacy") or {}
    if adequacy.get("verdict") != "insufficient":
        return None
    return _f("R18", "high", "数据质量", "样本不足，无法给出行为结论",
              "事件 %d、工具调用 %d、完整轮次 %d；%s。低于门槛时任何“策略建议”都是猜测，"
              "只能说这段记录里看到了什么。" % (
                  adequacy.get("events", 0), adequacy.get("tool_calls", 0),
                  adequacy.get("turns", 0), "、".join(adequacy.get("reasons") or [])),
              [],
              {"kind": "config", "text": "换一段至少 20 条事件、3 次工具调用、1 个完整轮次的日志。"},
              "换用更完整的日志后重跑",
              confidence="E1")


def r19(rep, th):
    """压缩摘要是否还带着压缩前的用户硬约束（E3 启发式，需人工复核）。"""
    risks = rep.get("compaction_risks") or []
    if not risks:
        return None
    worst = min(risks, key=lambda row: row["kept"])
    return _f("R19", "medium", "上下文健康", "压缩后约束可能没带过来",
              "%d 条压缩前的用户硬约束，在摘要里的特征词保留率低于 0.5（最低 %.2f）。"
              "这是启发式：摘要可能把约束改写得更抽象，所以必须回原文确认，不能直接判“丢了”。"
              % (len(risks), worst["kept"]),
              [_ev(worst["constraint_line"], "压缩前约束：%s" % worst["text"]),
               _ev(worst["summary_line"], "压缩摘要行（L%s 之后）" % worst["start_line"])],
              {"kind": "prompt",
               "text": "把硬约束放进每次都会注入的位置（system 段/技能/记忆 key），不要只依赖历史摘要。"},
              "压缩后原文复述或每次注入里能查到该约束",
              confidence="E3")


RULES = (r01, r02, r03, r04, r05, r06, r07, r08, r09, r10,
         r11, r12, r13, r14, r15, r16, r17, r18, r19)

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}

# 报告里可能缺席的键：规则必须能容忍半成品（例如 --top 0 或第三方构造的 rep）。
_ZERO_COUNTS = {
    "events": 0, "llm_calls": 0, "tool_calls": 0, "tool_errors": 0, "paired": 0,
    "unpaired": 0, "error_pct": 0.0, "steps": 0, "turns": 0,
    "result_bytes_median": 0, "result_bytes_p95": 0, "system_prompt_chars": 0,
}
_REP_KEYS = {
    "format": "unknown", "event_types": {},
    "counts": _ZERO_COUNTS, "loops": [], "read_repeats": [], "tools_all": [], "turns": [],
    "users": [], "user_repeats": [], "constraints": [], "approvals": [],
    "compactions": [], "retries": [], "attempt_errors": [], "jobs": [],
    "subagents": [], "delegation_calls": [], "error_clusters": [], "gaps": [],
    "signals": [], "serial": {}, "usage": {}, "ptc": {}, "integrity": {},
    "adequacy": {}, "turn_reasons": {}, "signals_detail": [],
}


def _normalise(rep):
    """补齐缺失键，保证单条规则的 bug 不会变成整份报告的空难。"""
    filled = {}
    for key, default in _REP_KEYS.items():
        value = rep.get(key)
        if isinstance(default, dict):
            merged = dict(default)
            if isinstance(value, dict):
                merged.update(value)
            filled[key] = merged
        elif isinstance(default, list):
            filled[key] = list(value) if isinstance(value, list) else []
        else:
            filled[key] = default if value is None else value
    for key, value in rep.items():
        if value is not None and key not in filled:
            filled[key] = value
    return filled


def evaluate(rep, thresholds=None):
    th = dict(DEFAULTS)
    if thresholds:
        th.update({key: value for key, value in thresholds.items() if key in th or key.startswith("error_")})
    rep = _normalise(rep)
    findings = []
    skipped = []
    rule_errors = []
    for rule in RULES:
        try:
            result = rule(rep, th)
        except Exception as exc:  # noqa: BLE001 - 规则是启发式的，任何一条都不该拖垮报告
            rule_errors.append({"rule": rule.__name__, "error": "%s: %s" % (type(exc).__name__, exc)})
            continue
        if not result:
            continue
        if result.get("skipped"):
            skipped.append(result)
            continue
        findings.append(result)
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), DIMENSIONS.index(f["dimension"])
                                 if f["dimension"] in DIMENSIONS else 9, f["id"]))
    counts = {"high": 0, "medium": 0, "low": 0}
    for finding in findings:
        counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
    dims = {}
    for finding in findings:
        dims[finding["dimension"]] = dims.get(finding["dimension"], 0) + 1
    summary = {
        "findings": len(findings), "by_severity": counts,
        "by_dimension": sorted(dims.items(), key=lambda pair: -pair[1]),
        "adequate": (rep.get("adequacy") or {}).get("verdict") == "ok",
        "thresholds": th,
    }
    return {"findings": findings, "skipped": skipped, "rule_errors": rule_errors, "summary": summary}


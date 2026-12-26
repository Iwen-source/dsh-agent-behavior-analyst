"""Rule engine: turn measurements into findings with a patch and a verify step.

Every rule is a small function ``rule(rep, th) -> finding | None``.  A rule
that cannot evaluate (the needed field did not exist in this transcript)
returns a dict with ``"skipped"`` instead, so the report can say *why* a
dimension was not assessed instead of silently omitting it.
"""

from __future__ import annotations

from typing import Any

from .adapters import STRUCTURED_FORMATS
from .redact import clip

DIMENSIONS = ("工具效率", "无效重试", "目标漂移", "上下文健康", "提示词失效", "子代理", "成本", "数据质量")

DEFAULTS = {
    "error_rate_high": 0.15,
    "error_rate_medium": 0.08,
    "min_calls_rate": 20,        # 比例规则的最小分母：调用太少时失败率没有统计意义
    "loop_hard": 2,
    "loop_soft": 3,
    "loop_high": 3,              # 同参失败几次才升 high；2 次只作观察项
    "aborted_pct": 0.2,
    "min_turns_abort": 10,       # 轮次太少时中止率不可评
    "context_pct_high": 0.85,
    "context_pct_medium": 0.6,
    "cache_hit_low": 0.5,
    "retry_medium": 3,
    "repeat_high": 2,
    "constraint_overload": 12,
    "system_prompt_chars": 20000,
    "injected_per_turn_chars": 8000,
    "result_p95_big": 20000,
    "idle_gap_ms": 300000,
    "compaction_many": 3,
    "compaction_summary_min": 200,
    "goal_drift_min_users": 4,   # 用户消息太少时"后段"没有意义
    "goal_drift_hits": 2,        # 显式纠偏语出现几次才认
}

# 每条规则的"根因假设"与"影响"：根因一律是假设（E3，除非规则本身能证明），
# 报告里必须带着 confidence，避免模型把猜测写成结论。
ROOT_CAUSE = {
    "R01": ("工具参数/路径/权限的试探过多，或环境不稳定；也可能是模型缺少该工具的用法约束。", "E2"),
    "R02": ("模型在同一失败上原地重试，没有换参数或换路径；通常意味着缺少'失败后先看返回体'的约束。", "E2"),
    "R03": ("同一文件反复重读：缺少'读过就记住/落盘摘要'的要求，或上下文压缩后信息丢失。", "E2"),
    "R04": ("中止多来自人工打断或超时，也可能是任务粒度太大、单轮跑太久。", "E2"),
    "R05": ("审批被拒说明动作越出授权范围，或理由写得不清楚。", "E2"),
    "R06": ("上下文增长过快：单次工具返回过大、注入内容过多，或轮次太长。", "E2"),
    "R07": ("压缩次数/摘要长度不匹配，通常发生在长会话且缺少阶段性收敛。", "E2"),
    "R08": ("缓存命中低意味着每轮都在重付全量 prompt：系统提示或历史被频繁改写。", "E2"),
    "R09": ("模型重试多来自供应商侧传输/限流，属于环境因素，不一定是提示词问题。", "E1"),
    "R10": ("后台任务失败多来自命令本身，需回到具体 job 的日志。", "E2"),
    "R11": ("用户重复交代：上一轮没有把要求落到可验收的产物上，用户不得不重述。", "E2"),
    "R12": ("约束条数过多，模型在长上下文里难以全部保持；也可能是约束被写成散文而非清单。", "E2"),
    "R13": ("连续只读串行：模型没有把互不依赖的读取合并成批量/并行调用。", "E2"),
    "R14": ("委派提示词缺少目标/输入/输出/验收四段，子代理只能自行猜测范围。", "E2"),
    "R15": ("单次工具返回体积过大：读整文件/整目录，未做截取或分页。", "E2"),
    "R16": ("长时间无事件：等待外部进程、人工审批，或任务卡在不可见的执行里。", "E3"),
    "R17": ("日志完整性异常多来自写入中断/版本差异，应先排除再解读任何比例。", "E1"),
    "R18": ("样本不足：事件/调用/轮次低于门槛，任何比例都不可靠。", "E1"),
    "R19": ("压缩摘要没覆盖关键约束，或摘要之后没有把约束重新注入。", "E2"),
    "R20": ("目标在轮次间被稀释：计划没有落盘、每轮都从对话里重新理解目标，"
            "或子任务/注入内容把注意力带离交付物。", "E3"),
}
IMPACT = {
    "R01": "失败调用直接消耗 token 与时间，失败率高时任务产出明显变慢。",
    "R02": "原地重试会把同一错误刷满上下文，并可能被误读为'在推进'。",
    "R03": "重复读取把上下文预算花在已知信息上，压缩会来得更早。",
    "R04": "中止轮不产出结果，轮次越多越容易把预算耗在未完成任务上。",
    "R05": "被拒的审批会打断执行流，也可能让代理绕过正确路径。",
    "R06": "逼近窗口上限会触发压缩，压缩可能丢约束与中间结论。",
    "R07": "压缩太频繁说明阶段性成果没有落盘，后续轮次反复重建上下文。",
    "R08": "缓存命中低直接抬高每一轮的成本。",
    "R09": "重试拉长单轮耗时，重试风暴时任务可能整轮失败。",
    "R10": "失败的 job 如果没人看，产出会缺一块却没人知道。",
    "R11": "重复交代意味着前一轮的产出不可验收，任务在原地踏步。",
    "R12": "约束难保持时，后半程容易出现'忘了最初的禁令'。",
    "R13": "串行读取拉长墙钟时间，在需要多文件比对的场景尤其明显。",
    "R14": "子代理范围不清会返工，父代理还要再收一遍。",
    "R15": "大返回体挤占上下文，压缩与截断风险同时上升。",
    "R16": "长时间无事件的会话无法判断是卡住还是在等，复盘时容易误判。",
    "R17": "完整性缺口会让所有比例失真，结论可能整体偏移。",
    "R18": "样本不足时给'策略建议'等于猜，报告可信度受损。",
    "R19": "压缩后丢掉约束，后续轮次可能直接违反最初的要求且无人察觉。",
    "R20": "漂移不产生报错，只在末尾表现为'做了很多、不是用户要的'，返工成本最高。",
}


def _f(rule_id, severity, dimension, title, detail, evidence, patch, verify,
       confidence="E1", skipped=None, root_cause=None, impact=None):
    default_cause, cause_conf = ROOT_CAUSE.get(rule_id, ("待定：需要更多证据。", "E3"))
    finding = {
        "id": rule_id, "severity": severity, "dimension": dimension,
        "title": title, "detail": detail, "evidence": evidence, "patch": patch,
        "verify": verify, "confidence": confidence,
        "root_cause": {"text": root_cause or default_cause,
                       "confidence": cause_conf if root_cause is None else confidence,
                       "hypothesis": (cause_conf if root_cause is None else confidence) != "E1"},
        "impact": impact or IMPACT.get(rule_id, ""),
    }
    if skipped:
        finding["skipped"] = skipped
    return finding


def _ev(line, quote, seq=None, ordinal=None):
    anchor = "L%s" % line if line else None
    if anchor and seq is not None:
        anchor = "%s event=%s" % (anchor, seq)
    evidence = {"line": line, "seq": seq, "anchor": anchor, "quote": clip(quote, 200)}
    if anchor and type(ordinal) is int and ordinal > 0:
        evidence.update(anchor="%s element=%s" % (anchor, ordinal), ordinal=ordinal)
    return evidence


def _pct(value):
    return int(round(value * 100))


def _generic_skip(rule_id: str, dimension: str, title: str) -> dict[str, Any]:
    return _f(rule_id, "low", dimension, title, "", [], {}, "",
              skipped="通用格式缺少对应结构化事件")


# --------------------------------------------------------------- R01 failure
def r01(rep, th):
    counts = rep["counts"]
    total = counts["tool_calls"]
    if rep["format"] not in STRUCTURED_FORMATS:
        return _f("R01", "medium", "工具效率", "工具失败率", "", [], {}, "",
                  skipped="非结构化会话格式，缺少 isError 字段")
    if not total:
        return _f("R01", "medium", "工具效率", "工具失败率", "", [], {}, "",
                  skipped="日志里没有工具调用")
    paired = counts["paired"]
    if not paired:
        return _f("R01", "medium", "工具效率", "工具失败率", "", [], {}, "",
                  skipped="工具调用均无配对结果，无法计算失败率")
    rate = counts["tool_errors"] / paired
    if rate < th["error_rate_medium"]:
        return None
    min_calls = th["min_calls_rate"]
    failing = [t for t in rep["tools_all"] if t["errors"]]
    failing.sort(key=lambda t: (-t["errors"], t["name"]))
    evidence = []
    for stat in failing[:3]:
        first = stat.get("first_error") or {}
        evidence.append(_ev(first.get("line"),
                            "%s：%d/%d 次失败；首条错误：%s"
                            % (stat["name"], stat["errors"], stat.get("paired", stat["calls"]),
                               first.get("text") or "（无返回体）"),
                            first.get("seq")))
    if paired < min_calls:
        # 样本太小时百分比不可信：最多给 medium，标题里写明分母
        severity = "medium"
    else:
        severity = "high" if rate >= th["error_rate_high"] else "medium"
    names = "、".join(stat["name"] for stat in failing[:3]) or "（无）"
    sample_note = ""
    if paired < min_calls:
        sample_note = "（样本仅 %d 次有结果调用，低于 %d，比例不作评级依据）" % (paired, min_calls)
    return _f("R01", severity, "工具效率", "工具失败率 %s%%（%d/%d）%s" % (_pct(rate), counts["tool_errors"], paired, sample_note),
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
    # 2 次失败可能是传输抖动后的正常重试：只作观察项，3 次以上才是"原地重试"
    severity = "high" if worst["count"] >= th["loop_high"] else "low"
    return _f("R02", severity, "无效重试", "同一调用失败后原样重试",
              "%d 组调用参数完全相同且全部失败，最多的一组是 %s ×%d（L%s–L%s）。"
              "这是最典型的空转：模型没有拿到新信息，却再次提交同一请求。"
              % (len(hard), worst["name"], worst["count"], worst["first_line"], worst["last_line"]),
              [_ev(worst["first_line"], "%s ×%d，参数：%s" % (worst["name"], worst["count"], worst["args"]),
                   worst.get("seq"))]
              + [_ev(loop["first_line"], "%s ×%d 全失败" % (loop["name"], loop["count"]), loop.get("seq"))
                 for loop in hard[1:3]],
              {"kind": "prompt", "text": "同一工具同一参数失败一次后，禁止原样重试；必须先读取错误原文并改参数或换工具。"},
              "重跑后 R02 不再触发（无 all_failed 重复组）",
              confidence="E1")


# ------------------------------------------------------------- R03 read churn
def r03(rep, th):
    if rep.get("format") == "generic":
        return _generic_skip("R03", "工具效率", "重复读取")
    repeats = [loop for loop in rep["read_repeats"]
               if loop["count"] >= th["loop_soft"] and not loop["all_failed"]]
    if not repeats:
        return None
    worst = max(repeats, key=lambda loop: loop["count"])
    return _f("R03", "medium", "工具效率", "同一读取动作重复 %d 次" % worst["count"],
              "同一 %s 调用（参数一致）重复出现，说明模型在反复确认同一事实，或用读取代替记忆。"
              "若这是大文件，成本会随重复次数线性增长。" % worst["name"],
              [_ev(worst["first_line"], "%s ×%d：%s" % (worst["name"], worst["count"], worst["args"]),
                   worst.get("seq"))],
              {"kind": "workflow", "text": "读取结果写入中间文件/清单，后续步骤引用文件而不是重复读取。"},
              "重跑后 R03 触发次数下降，且重复读取组 ≤ 1",
              confidence="E2")


# --------------------------------------------------------------- R04 aborted
def r04(rep, th):
    if rep.get("format") == "generic":
        return _generic_skip("R04", "目标漂移", "中止轮占比")
    turn_rows = rep.get("turns") or []
    if turn_rows:
        # 空轮（没有 LLM 调用、步骤或工具调用的中止）不计入分母，也不作为主证据
        active_turns = [
            row for row in turn_rows
            if row.get("peak_prompt") or row.get("steps") or row.get("calls")
        ]
        turns = len(active_turns)
        aborted_rows = [row for row in active_turns if row.get("reason") == "aborted"]
        aborted = len(aborted_rows)
        rows = aborted_rows[:3]
    else:
        reasons = rep.get("turn_reasons") or {}
        aborted = reasons.get("aborted", 0)
        turns = rep["counts"]["turns"]
        rows = []
    if not aborted or not turns:
        return None
    min_turns = th["min_turns_abort"]
    small_sample = turns < min_turns
    if small_sample and aborted < 2:
        return None
    ratio = aborted / turns
    if ratio < th["aborted_pct"]:
        return None
    if small_sample:
        severity = "low"
    else:
        severity = "high" if ratio >= th["aborted_pct"] * 2 and turns >= 20 else "medium"
    return _f("R04", severity, "目标漂移", "%d/%d 轮被中止" % (aborted, turns),
              "中止轮意味着任务没有完成就被切断：可能是用户打断、超时、或模型自己放弃。"
              "要区分“用户主动叫停”和“跑到一半卡住”，只能看中止前最后一个动作。"
              "（本轮 %d 次中止占 %.1f%%，门槛 %d 轮以上且 ≥ %d%% 才评级。）"
              % (aborted, ratio * 100, min_turns, _pct(th["aborted_pct"])),
              [_ev(row["line"], "第 %s 轮 aborted，峰值 prompt %s" % (row["turn"], row["peak_prompt"]),
                   row.get("seq"))
               for row in rows],
              {"kind": "prompt", "text": "在任务开头写明完成判据与止损条件；连续两次无进展就汇报现状，不要静默中止。"},
              "重跑后 aborted 轮次占比 < %d%%" % _pct(th["aborted_pct"]),
              confidence="E1" if rows else "E2")


# ------------------------------------------------------------ R05 approvals
def r05(rep, th):
    if rep.get("format") == "generic":
        return _generic_skip("R05", "提示词失效", "审批被拒")
    rejected = rep.get("approval_rejected") or 0
    if not rejected:
        return None
    rows = [row for row in rep.get("approvals", []) if str(row.get("outcome", "")).startswith("reject")]
    return _f("R05", "medium", "提示词失效", "%d 次审批被拒" % rejected,
              "审批被拒说明动作越界（路径、命令、网络）或理由不充分。"
              "如果同样的越界反复出现，问题在提示词里没有写清可用范围，而不是审批太严。",
              [_ev(row["line"], "%s：%s" % (row["tool"], row.get("reason") or "无理由"),
                    row.get("seq"))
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
    detail = ("单轮 prompt 峰值 %d token，占窗口 %.1f%%。上下文越满，模型对新信息的注意力越分散，"
              "也越容易触发压缩或截断。" % (usage.get("prompt_max") or 0, peak))
    turn_note = "（第 %s 轮）" % usage["peak_turn"] if usage.get("peak_turn") else ""
    return _f("R06", severity, "上下文健康", "上下文占用 %.1f%%" % peak, detail,
              [_ev(usage.get("peak_line"),
                   "峰值 %d token%s；窗口 %d token，余量 %d token"
                   % (usage.get("prompt_max") or 0, turn_note,
                      usage.get("context_window") or 0, usage.get("headroom") or 0),
                   usage.get("peak_seq"))],
              {"kind": "config", "text": "先把压缩/截断阈值降低到窗口的 60–70%；"
                                         "再把大段读取改为落盘+摘要，避免一次性灌满。"},
              "重跑后单轮 prompt 峰值 < 窗口的 %.0f%%" % (th["context_pct_medium"] * 100))


def r07(rep, th):
    if rep.get("format") == "generic":
        return _generic_skip("R07", "上下文健康", "压缩频次与摘要")
    compactions = rep.get("compactions") or []
    if not compactions:
        return None
    thin = [c for c in compactions if c.get("summary_chars", 0) < th["compaction_summary_min"]]
    if len(compactions) < th["compaction_many"] and not thin:
        return None
    evidence = []
    for item in (thin or compactions):
        evidence.append(_ev(item.get("summary_line"),
                            "压缩 #%s：摘要 %d 字（L%s–L%s，摘要行 L%s）"
                            % (item["id"], item.get("summary_chars", 0), item.get("start_line"),
                               item.get("end_line"), item.get("summary_line")),
                            item.get("summary_seq")))
    return _f("R07", "medium", "上下文健康",
              "压缩次数 %d，其中摘要过短 %d 次" % (len(compactions), len(thin)),
              "压缩摘要太短会丢掉后续还需要的约束与中间结论；次数太多说明单轮灌入量偏大。",
              evidence,
              {"kind": "workflow", "text": "压缩前把当前任务的目标、已确认结论、硬约束固化到"
                                           "一个持久位置（或 system），再让压缩做摘要。"},
              "重跑后摘要 < %d 字的压缩为 0 次" % th["compaction_summary_min"])


def r08(rep, th):
    usage = rep.get("usage") or {}
    if not usage.get("samples"):
        return _f("R08", "medium", "成本", "缓存命中率", "", [], {}, "",
                  skipped="没有 usage 字段")
    if usage["samples"] < 5:
        return None
    if usage["hit_pct"] >= th["cache_hit_low"] * 100:
        return None
    return _f("R08", "medium", "成本", "缓存命中率仅 %s%%" % int(usage["hit_pct"]),
              "命中率低意味着每轮都在重付前缀成本。常见原因：每轮改动系统提示词、工具列表顺序变化、"
              "或在 prompt 前部插入时间戳/随机内容。",
              [_ev(None, "样本 %d，命中 %d tokens / prompt 合计 %d tokens（命中率 %.1f%%）"
                   % (usage["samples"], usage["cache_read_total"],
                      usage.get("prompt_total") or 0, usage["hit_pct"]))],
              {"kind": "config", "text": "把易变内容移到 prompt 末尾；固定系统提示词与工具集，避免每轮重建前缀。"},
              "重跑后命中率 ≥ %d%%" % int(th["cache_hit_low"] * 100),
              confidence="E2")


# --------------------------------------------------------------- R09 retries
def r09(rep, th):
    if rep.get("format") == "generic":
        return _generic_skip("R09", "工具效率", "模型层重试")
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
              [_ev(retry["line"], "%s：%s" % (retry["code"], retry["message"]), retry.get("seq"))
               for retry in retries[:3]],
              {"kind": "config", "text": "对 TRANSPORT 类错误提高超时与重试上限；把大请求拆小，减少单次传输失败面。"},
              "重跑后 R09 不再触发",
              confidence="E1")


# ----------------------------------------------------------------- R10 jobs
def r10(rep, th):
    if rep.get("format") == "generic":
        return _generic_skip("R10", "工具效率", "后台任务失败")
    failed = rep.get("job_failed") or []
    if not failed:
        return None
    return _f("R10", "medium", "工具效率", "%d 个后台任务失败" % len(failed),
              "后台任务失败时模型往往只看到“已启动”，之后不再回查，导致结论基于过期状态。",
              [_ev(job["line"], "%s：%s（%s）" % (job.get("kind"), job.get("label"), job.get("status")),
                     job.get("seq"))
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
              [_ev(worst["from_line"], "首次交代：%s" % (worst.get("from_text") or "（原文未保留）"),
                   worst.get("from_seq")),
               _ev(worst["to_line"], "再次交代（相似度 %.2f）：%s"
                   % (worst["similarity"], worst.get("to_text") or "（原文未保留）"),
                   worst.get("to_seq"))],
              {"kind": "prompt", "text": "把该要求写成一条带判据的硬约束，并在每轮开始复述一次。"},
              "重跑后不再出现相似度 ≥ 0.80 的重复要求",
              confidence="E2")


# ----------------------------------------------------------- R12 constraints
def r12(rep, th):
    if rep.get("format") == "generic":
        return _generic_skip("R12", "提示词失效", "约束密度")
    source_constraints = rep.get("constraints_all") or rep.get("constraints") or []
    users = [c for c in source_constraints if c["source"] == "user"]
    if len(users) < th["constraint_overload"]:
        return None
    chars = rep["counts"].get("system_prompt_chars") or 0
    per_line = {}
    for item in users:
        per_line[item.get("line")] = per_line.get(item.get("line"), 0) + 1
    spec_group = max(per_line.values()) if per_line else 0
    detail = "用户侧硬约束 %d 条" % len(users)
    if chars:
        detail += "，系统提示词 %d 字符" % chars
    severity = "medium"
    title = "约束密度过高"
    if spec_group >= 8:
        severity = "low"
        title = "约束集中在同一份说明书（%d 条）" % spec_group
        detail += "（其中 %d 条来自同一条消息，更像一份任务说明书；这是规格，不是冗余约束）" % spec_group
    patch_text = "按“必须/优先/禁止”三档重写约束，合并同类项，总数控制在 8 条以内。"
    verify_text = "重跑后用户侧约束 ≤ %d 条" % th["constraint_overload"]
    if spec_group >= 8:
        patch_text = ("把这份较长的任务说明书存成文件（如 REQUIREMENTS.md）并在会话里引用，"
                      "只把当轮必须遵守的 3–5 条放进提示词；不要为了“条数达标”删掉真实需求。")
        # 说明书本来就不该按条数验收：改了存放方式，不是删需求
        verify_text = ("重跑后同一份说明书不再逐条注入：已存成文件并只引用当轮 3–5 条"
                       "（不再按条数验收）")
    return _f("R12", severity, "提示词失效", title,
              detail + "。约束越多，模型越容易选择性遵守；真正的风险是后半程漏掉其中几条，"
              "而不是这些要求本身互相矛盾。"
              "只看用户侧条数：系统提示词大是注入成本问题，不该算成\"约束过多\"。",
              [_ev(item["line"], "%s（%s）" % (item["text"], item["source"]), item.get("seq"))
               for item in users[:3]],
              {"kind": "prompt", "text": patch_text},
              verify_text,
              confidence="E2")


# ---------------------------------------------------------------- R13 serial
def r13(rep, th):
    """只读串行窗口：连续多步各只调一次只读工具，本可并行。

    不再用"单调用步骤占比"判定——编码型会话几乎每步一次工具调用，
    占比高是正常形态，用它报"没并行"会变成全员误报。
    """
    if rep.get("format") == "generic":
        return _generic_skip("R13", "工具效率", "只读串行窗口")
    serial = rep["serial"]
    if (rep.get("adequacy") or {}).get("verdict") == "insufficient":
        return _f("R13", "medium", "工具效率", "", "", [], {}, "",
                  skipped="样本不足（工具调用或轮次低于门槛），串行窗口不可评")
    longest = serial.get("longest_readonly_window") or {}
    length = longest.get("length") or 0
    if length < 4:
        return None
    tool = longest.get("tool") or "?"
    tools = longest.get("tools") or [tool]
    span = "L%s" % longest["line"] if longest.get("line") else "?"
    if len(tools) > 1:
        tool_title = "、".join(tools[:3]) + ("等" if len(tools) > 3 else "")
        tool_detail = "只读工具（%s）连续 %d 步各只调一次" % (
            "/".join("`%s`" % item for item in tools[:4]), length
        )
    else:
        tool_title = tool
        tool_detail = "同一工具 `%s` 连续 %d 步各只调一次" % (tool, length)
    return _f("R13", "high" if length >= 8 else "medium", "工具效率",
              "连续 %d 步只读串行（%s）" % (length, tool_title),
              "%s，从 %s（turn %s step %s 到 turn %s step %s）。"
              "这些读取互不依赖，合并成一次批量调用/PTC 扇出即可省掉 %d 次完整推理。"
              % (tool_detail, span, longest.get("from_turn"), longest.get("from_step"),
                 longest.get("to_turn"), longest.get("to_step"), length - 1),
              [_ev(longest["line"], "串行窗口起点：%s" % tool, longest.get("seq"))] if longest.get("line") else [],
              {"kind": "workflow",
               "text": "遇到 ≥3 个互不依赖的读取，用一次 PTC/批量调用取完；依赖关系写进注释再串行。"},
              "重跑后最长只读串行窗口 < 4 步",
              confidence="E2")


# ------------------------------------------------------------ R14 delegation
SPAWN_STRUCTURE = ("目标", "任务", "输入", "输出", "验收", "格式", "路径", "测试", "不要", "只读",
                   "goal", "input", "output", "accept", "format", "path", "test", "do not")


SPAWN_SLOTS = {
    "目标": ("目标", "任务", "要做什么", "goal", "objective", "purpose",
             "质检", "复核", "审查", "审阅", "终检", "验收", "评估", "检查",
             "审计", "复盘", "排查", "诊断", "分析", "统计", "整理", "提取"),
    "输入": ("输入", "材料", "日志", "文件", "路径", "目录", "input", "source", "读取", "参考"),
    "输出": ("输出", "产出", "返回", "格式", "报告", "结论", "表格", "字段", "清单", "output", "format", "deliverable"),
    "验收": ("验收", "标准", "测试", "至少", "不超过", "必须包含", "检查", "判定", "acceptance", "criteria", "verify", "pass"),
}


def r14(rep, th):
    """只看"发起委派"的调用；wait_agent/send_message/list_agents 是控制面，不是委派提示词。

    判据是四个槽位分别命中（目标 / 输入 / 输出 / 验收），不是"关键词袋命中 2 个"——
    后者会放过"只读看一下这个目录，输出结论 + 背景说明"这类没有目标、没有验收的提示词。
    """
    if rep.get("format") == "generic":
        return _generic_skip("R14", "子代理", "委派提示词结构")
    calls = [call for call in (rep.get("delegation_calls") or []) if call.get("spawn")]
    if len(calls) < 3:
        return None
    weak = []
    for call in calls:
        text = str(call.get("args") or "").lower()
        missing = [slot for slot, words in SPAWN_SLOTS.items()
                   if not any(word.lower() in text for word in words)]
        # 输入可以省略（默认继承上下文）；目标/输出/验收缺一不可
        hard_missing = [slot for slot in missing if slot != "输入"]
        if hard_missing:
            weak.append((call, missing, hard_missing))
    if not weak:
        return None
    severity = "medium" if any(len(hard) >= 2 for _c, _m, hard in weak) else "low"
    evidence = [_ev(call.get("line"), "%s(%s) 缺：%s"
                    % (call["name"], (call.get("args") or "")[:60].replace("\n", " "),
                       "、".join(missing)), seq=call.get("seq"))
                for call, missing, _hard in weak[:6]]
    return _f("R14", severity, "子代理", "委派提示词缺结构（%d/%d 次）" % (len(weak), len(calls)),
              "委派提示词没有把目标、输出格式与验收标准写清时，子代理只能自己猜，"
              "常见结果是返回一篇散文或做了错误的范围；父代理再花一轮返工。",
              evidence,
              {"kind": "prompt", "text": "委派模板固定四段：目标（做什么）、输入（读哪些文件/路径）、"
                                         "输出（格式/字段/长度）、验收（至少满足哪几条）。"},
              "重跑后缺目标/输出/验收的委派为 0 次",
              root_cause="委派时假设子代理共享了父代理的上下文，或认为把任务名字说出来就够了。",
              impact="子代理返工或产出不可用，父代理需要二次追问，多消耗 1–2 轮。")


def r15(rep, th):
    p95 = rep["counts"].get("result_bytes_p95") or 0
    if p95 < th["result_p95_big"]:
        return None
    biggest = rep.get("largest_result") or {}
    return _f("R15", "medium", "上下文健康", "工具返回体积 p95 = %d 字符" % p95,
              "单次工具返回过大时，内容会长期占据上下文；后续每轮都要为它付缓存与窗口成本。",
              [_ev(biggest.get("line"), "最大单次返回 %d 字符（%s）；中位 %d，p95 %d"
                   % (biggest.get("chars") or 0, biggest.get("tool") or "?",
                      rep["counts"].get("result_bytes_median") or 0, p95),
                   seq=biggest.get("seq"))],
              {"kind": "workflow", "text": "大结果先落盘，只把摘要与文件路径带回上下文；需要细节时再定点读取。"},
              "重跑后 p95 < %d 字符" % th["result_p95_big"],
              confidence="E2")


# ----------------------------------------------------------------- R16 idle
def r16(rep, th):
    if (rep.get("adequacy") or {}).get("verdict") == "insufficient":
        return _f("R16", "medium", "工具效率", "", "", [], {}, "",
                  skipped="样本不足（事件数低于门槛），静默间隔不可评")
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
              [_ev(gap.get("next_line"), "间隔 %.0f 秒" % (gap["ms"] / 1000.0), gap.get("next_seq"))
             for gap in big[:3]],
              {"kind": "workflow", "text": "超过 60 秒的命令改为后台任务，先做别的，再回查输出。"},
              "重跑后长间隔次数下降",
              confidence="E2")


# ------------------------------------------------------------ R17 integrity
def r17(rep, th):
    integrity = rep.get("integrity") or {}
    format_detail = rep.get("format_detail") or {}
    bad_lines = int(integrity.get("bad_lines") or format_detail.get("bad_lines") or 0)
    seq_breaks = int(integrity.get("seq_breaks") or 0)
    dup_results = int(integrity.get("duplicate_results") or 0)
    problems = []
    if bad_lines:
        problems.append("损坏/无法解析的行：%d 行" % bad_lines)
    if seq_breaks:
        problems.append("事件序号回退/重复：%d 处" % seq_breaks)
    if dup_results:
        problems.append("同一调用存在重复结果：%d 次" % dup_results)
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
    counts = rep.get("counts") or {}
    calls = int(counts.get("tool_calls") or 0)
    events = int(counts.get("events") or 0)
    unpaired = int(integrity.get("calls_without_result") or 0)
    ratio = (unpaired / calls) if calls else 0.0
    bad_ratio = (bad_lines / (events + bad_lines)) if (events + bad_lines) else 0.0
    # 1 条缺结果/坏行/回退只是噪声；成片缺失或异常（≥2% 或达到数量门槛）会让指标整体失真，升 medium
    severe = (
        ratio >= 0.02
        or unpaired >= 20
        or bad_lines >= 5
        or (bad_lines >= 2 and bad_ratio >= 0.02)
        or seq_breaks >= 5
        or dup_results >= 5
    )
    severity = "medium" if severe else "low"
    detail = "；".join(problems) + "。这些会让“未发生”与“未记录”难以区分"
    if unpaired:
        detail += "；未配对占调用 %.0f%%，报告里的比例可能整体偏移" % (ratio * 100)
    detail += "。"
    first = integrity.get("first_unpaired") or {}
    anchor_ev = (_ev(first.get("line"), "%s：%s" % (first.get("tool") or "调用", problems[0]),
                     first.get("seq"))
                 if first.get("line") else _ev(None, "；".join(problems)))
    return _f("R17", severity, "数据质量", "日志完整性告警",
              detail,
              [anchor_ev],
              {"kind": "config", "text": "确认导出的日志包含完整事件流；缺事件的区间不要当作“没有发生”。"},
              "重跑后 R17 不再触发",
              confidence="E1")


# ----------------------------------------------------------- R18 adequacy
def r18(rep, th):
    adequacy = rep.get("adequacy") or {}
    if adequacy.get("verdict") != "insufficient":
        return None
    return _f("R18", "low", "数据质量", "样本不足，无法给出行为结论",
              "事件 %d、工具调用 %d、完整轮次 %d；%s。低于门槛时任何“策略建议”都是猜测，"
              "只能说这段记录里看到了什么。" % (
                  adequacy.get("events", 0), adequacy.get("tool_calls", 0),
                  adequacy.get("turns", 0), "、".join(adequacy.get("reasons") or [])),
              [],
              {"kind": "config", "text": "换一段至少 20 条事件、3 次工具调用、1 个完整轮次的日志。"},
              "换用更完整的日志后重跑",
              confidence="E1")


def r19(rep, th):
    """压缩前约束与压缩后调用记录的冲突线索。

    主判据（E1）：写类调用的参数命中禁止路径，且唯一配对的后续结果记录为成功。
    辅助（E3）：摘要的特征词保留率——单独用它会近乎永真（摘要本来就会改写措辞），
    因此只在“多份摘要、全部约束都 0 保留”时才降级为 low 提示。
    """
    if rep.get("format") == "generic":
        return _generic_skip("R19", "上下文健康", "压缩后约束冲突")
    conflicts = [row for row in rep.get("constraint_conflicts") or []
                 if type(row.get("result_line")) is int and row["result_line"] > 0]
    if conflicts:
        first = conflicts[0]
        return _f("R19", "high", "上下文健康", "压缩后出现疑似违反约束的调用",
                  "日志记录了 %d 处压缩后写类调用，其参数命中压缩前约束中的禁止路径，配对结果标记为成功。"
                  "首处约束为「%s」，涉及工具 %s。"
                  % (len(conflicts), first["constraint"], first["tool"]),
                  [_ev(first["constraint_line"], "压缩前约束：%s" % first["constraint"],
                       first.get("constraint_seq"), first.get("constraint_ordinal")),
                   _ev(first["line"], "%s：%s" % (first["tool"], first["args"]),
                       first.get("seq"), first.get("ordinal")),
                   _ev(first["result_line"], "配对工具结果记录为成功（isError=false）",
                       first.get("result_seq"), first.get("result_ordinal"))],
                  {"kind": "prompt",
                   "text": "把硬约束放进每次都会注入的位置（system 段/技能/记忆 key），并在压缩后第一条动作前复述。"},
                  "压缩后不再出现与约束冲突的调用",
                  confidence="E1")
    risks = rep.get("compaction_risks") or []
    if len(risks) < 3 or any(row["kept"] > 0 for row in risks):
        return None
    return _f("R19", "low", "上下文健康", "压缩摘要可能没带约束（辅助信号）",
              "%d 条压缩前约束在摘要里的特征词保留率全为 0。摘要本就会改写措辞，"
              "这条只作提示：请回原文确认约束是否真的丢了。" % len(risks),
              [_ev(row["constraint_line"], "压缩前约束：%s" % row["text"], row.get("constraint_seq"))
             for row in risks[:3]],
              {"kind": "prompt", "text": "把硬约束固化到每次注入的位置，不要只依赖历史摘要。"},
              "压缩后仍能在注入内容里查到该约束",
              confidence="E3")


def r20(rep, th):
    """目标漂移：后段是否还在做用户最初要的东西。

    证据是两条必须同时成立的（都要求用户在**后段自己表达了不满**）：
      1. 首条用户消息的目标词（修复/报告/脚本…）在后段用户消息里**整体消失**（覆盖 0%）；
      2. 后段出现显式纠偏语（"不是我要的""跑偏了""不放行"）达到门槛次数。
    只凭"目标词变少"不报——用户主动换话题（"顺便问个别的"）与模型漂移在词频上
    长得一样，必须由用户的口头抱怨来区分；只要后段还提过任何一个目标词，就说明
    用户还在谈同一件事，那是返工（R11/R12 的范围），不是漂移。
    用户明说 `这题不做了/换成别的` 时是**目标变更**，记为跳过而不是漂移。
    """
    if rep.get("format") == "generic":
        return _generic_skip("R20", "目标漂移", "目标漂移")
    drift = rep.get("goal_drift") or {}
    users = drift.get("users") or 0
    if users < 2:
        # 只有 0–1 条用户消息：不存在"前后对照"，规则不适用（不算未评估）
        return None
    if users < th["goal_drift_min_users"]:
        return _f("R20", "low", "目标漂移", "用户消息太少，目标漂移不可评",
                  "只有 %d 条用户消息（门槛 %d）。前段目标与后段的对照需要至少几条用户消息，"
                  "否则任何'覆盖/消失'都是噪声。"
                  % (users, th["goal_drift_min_users"]),
                  [],
                  {"kind": "config",
                   "text": "要么换更长的会话复盘，要么按 R11 看'用户重复交代'这条独立信号。"},
                  "换更长的会话后重跑",
                  confidence="E1",
                  skipped="用户消息 < %d 条，目标漂移不可评" % th["goal_drift_min_users"])
    goals = drift.get("goal_terms") or []
    if not goals:
        # 用户全程没提交付物（纯提问/闲聊）：规则不适用，不算"未评估"
        return None
    if drift.get("switched"):
        return _f("R20", "low", "目标漂移", "用户中途变更了目标（不算漂移）",
                  "首条目标词：%s；但后段出现了“改成/换成/算了”这类换目标的说法，"
                  "属于需求变更，不判漂移。" % "、".join(goals),
                  [],
                  {"kind": "prompt",
                   "text": "目标变更时把旧目标从计划里划掉并写一行新目标，避免两套目标并行。"},
                  "重跑后计划文件里只剩一套当前目标",
                  confidence="E1",
                  skipped="用户在后段主动变更了目标（这题不做了/换成别的），不判漂移")
    hits = drift.get("drift_hits") or []
    coverage = drift.get("coverage")
    # coverage 必须是 0：只掉一部分不算"目标消失"。三分之一、三分之二这种中间值
    # 在真实会话里几乎全是"用户还在谈同一个交付物，只是换了说法"，报出来就是假阳性。
    if coverage is None or coverage > 0 or len(hits) < th["goal_drift_hits"]:
        return None
    severity = "medium" if len(hits) >= th["goal_drift_hits"] + 1 else "low"
    evidence = [_ev(drift.get("first_line"),
                    "最初目标（含 %s）：%s" % ("、".join(goals), drift.get("first_text") or ""),
                    drift.get("first_seq"))]
    evidence += [_ev(hit.get("line"), "后段纠偏「%s」：%s" % (hit["term"], hit["text"]),
                     hit.get("seq")) for hit in hits[:3]]
    return _f("R20", severity, "目标漂移", "后段偏离最初目标（用户已在后段纠偏）",
              "最初目标词 %s 在后段 %d 条用户消息里**一条都没再出现**（覆盖 0%%），"
              "同时后段出现 %d 处显式纠偏。这是'用户被迫把话拉回来'的可证伪痕迹，"
              "不是'任务本来就分几步'——分步执行时目标词仍会出现在用户的验收话里。"
              % ("、".join(goals), drift.get("tail_count") or 0, len(hits)),
              evidence,
              {"kind": "prompt",
               "text": "开工前把目标写成一行'交付物 + 验收判据'并落盘（如 PLAN.md），"
                       "每轮开头复述这一行；用户改口时先确认'是否替换原目标'，再动手。"},
              "重跑后末段用户消息不再出现“不是我要的/跑偏了”这类纠偏，"
              "且计划文件里的目标行与实际产出对得上",
              confidence="E2")


RULES = (r01, r02, r03, r04, r05, r06, r07, r08, r09, r10,
         r11, r12, r13, r14, r15, r16, r17, r18, r19, r20)

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}
# 规则总账用的固定 ID 全集：不依赖运行时命中了谁，保证"通过 / 跳过"可核对。
RULE_IDS = tuple("R%02d" % i for i in range(1, 21))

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
    "signals": [], "serial": {}, "usage": {}, "ptc": {}, "integrity": {}, "format_detail": {},
    "adequacy": {}, "turn_reasons": {}, "signals_detail": [],
    "compaction_risks": [], "constraint_conflicts": [],
    "goal_drift": {},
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


def evaluate(
    rep: dict[str, Any], thresholds: dict[str, Any] | None = None
) -> dict[str, Any]:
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
    errored_ids = {str(err.get("rule") or "").upper() for err in rule_errors}
    covered = {f["id"] for f in findings} | {s["id"] for s in skipped} | errored_ids
    summary = {
        "findings": len(findings), "by_severity": counts,
        "by_dimension": sorted(dims.items(), key=lambda pair: -pair[1]),
        "adequate": (rep.get("adequacy") or {}).get("verdict") == "ok",
        "thresholds": th,
        # 总账：20 条规则里命中多少、因数据不足跳过多少、静默通过多少。
        # 没有这三个数，"五维都查过了"就只能靠嘴说。
        "evaluated": len(RULES),
        "passed": len(RULES) - len(findings) - len(skipped) - len(rule_errors),
        "passed_ids": sorted(rid for rid in RULE_IDS if rid not in covered),
    }
    return {"findings": findings, "skipped": skipped, "rule_errors": rule_errors, "summary": summary}


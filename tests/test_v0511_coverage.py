"""v0.5.11: 补齐七条"零测试"规则的回归保护，并锁死"规则总账"。

背景：安全线与可触发性审计发现 R03/R05/R08/R09/R10/R11/R15 在 tests 中
一次都没被提到——改动它们不会让任何用例变红，等于没有回归保护。本文件给
每条造一个最小可触发会话，并验证报告能自证"20 条都评估过"。
"""
import json
import os
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.join(REPO_ROOT, "skills", "dsh-agent-behavior-analyst", "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from scanlib import cli, render, rules  # noqa: E402

BASE = 1796484000000


def _tool_call(seq, name, args, turn=1, step=1):
    return {
        "type": "tool/call", "seq": seq, "time": BASE + 1000 * seq,
        "data": {"turn": turn, "step": step, "callId": "call_%d" % seq,
                 "name": name,
                 "arguments": args if isinstance(args, str) else json.dumps(args, ensure_ascii=False)},
    }


def _tool_result(seq, text, is_error=False, call_seq=None, turn=1):
    call_seq = seq - 1 if call_seq is None else call_seq
    return {
        "type": "tool/result", "seq": seq, "time": BASE + 1000 * seq,
        "data": {"turn": turn, "step": 1, "isError": is_error,
                 "message": {"role": "tool", "toolCallId": "call_%d" % call_seq,
                             "content": [{"type": "text", "text": text}]}},
    }


def _user(seq, text, turn=1):
    return {
        "type": "user/message", "seq": seq, "time": BASE + 1000 * seq,
        "data": {"turn": turn, "message": {"role": "user", "content": [{"type": "text", "text": text}]}},
    }


def _assistant(seq, turn=1, step=1, input_tokens=1000, cache_read=0):
    return {
        "type": "assistant/message", "seq": seq, "time": BASE + 1000 * seq,
        "data": {"turn": turn, "step": step,
                 "usage": {"inputTokens": input_tokens, "cacheReadTokens": cache_read,
                           "cacheWriteTokens": 0, "outputTokens": 100}},
    }


def _scan(events):
    """把事件写成 dsh-v4 会话并扫描，返回 (report, evaluation, markdown)。"""
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "session.jsonl")
        rows = [{"type": "session", "version": 4, "id": "sess-v0511", "createdAt": BASE}]
        rows.extend(events)
        with open(path, "w", encoding="utf-8") as handle:
            for event in rows:
                handle.write(json.dumps(event, ensure_ascii=False) + "\n")
        report, evaluation, meta = cli.scan(path)
        markdown = render.render_markdown(report, evaluation, meta, no_timestamp=True)
    return report, evaluation, markdown


def _fired_ids(evaluation):
    return {finding["id"] for finding in evaluation["findings"]}


def _base_turn_end(seq, turn=1):
    return {"type": "turn/end", "seq": seq, "time": BASE + 1000 * seq,
            "data": {"turn": turn, "reason": {"type": "completed"}}}


class TestRuleCoverage(unittest.TestCase):
    """七条此前无测试的规则：每条至少要能被真实事件触发一次。"""

    def test_r03_repeated_read_fires(self):
        """同一路径 read 三次以上 → R03（工具效率）。"""
        events = [{"type": "turn/start", "seq": 1, "time": BASE + 1000, "data": {"turn": 1}}]
        seq = 2
        for _ in range(4):
            events.append(_tool_call(seq, "read", {"path": "src/app.py"}))
            events.append(_tool_result(seq + 1, "print('hi')\n" * 20))
            seq += 2
        events.append(_base_turn_end(seq))
        _report, evaluation, _md = _scan(events)
        self.assertIn("R03", _fired_ids(evaluation))

    def test_r05_rejected_approval_fires(self):
        """审批被拒 → R05（自动化受阻）。"""
        events = [
            {"type": "turn/start", "seq": 1, "time": BASE + 1000, "data": {"turn": 1}},
            {"type": "approval/asked", "seq": 2, "time": BASE + 2000,
             "data": {"turn": 1, "id": "ap_1", "toolName": "shell", "callId": "call_2",
                      "reason": "需要写文件"}},
            {"type": "approval/decided", "seq": 3, "time": BASE + 3000,
             "data": {"turn": 1, "id": "ap_1", "outcome": "rejected", "reason": "不允许改配置"}},
        ]
        events.append(_base_turn_end(4))
        _report, evaluation, _md = _scan(events)
        self.assertIn("R05", _fired_ids(evaluation))

    def test_r08_low_cache_hit_fires(self):
        """缓存命中率 0 且样本足够 → R08（成本）。"""
        events = [{"type": "turn/start", "seq": 1, "time": BASE + 1000, "data": {"turn": 1}}]
        seq = 2
        for _ in range(6):
            events.append(_assistant(seq, input_tokens=20000, cache_read=0))
            seq += 1
        events.append(_base_turn_end(seq))
        report, evaluation, _md = _scan(events)
        self.assertEqual(report["usage"]["hit_pct"], 0.0)
        self.assertIn("R08", _fired_ids(evaluation))

    def test_r09_llm_retries_fire(self):
        """模型层重试 3 次 → R09（无效重试）。"""
        events = [{"type": "turn/start", "seq": 1, "time": BASE + 1000, "data": {"turn": 1}}]
        seq = 2
        for attempt in range(3):
            events.append({
                "type": "llm/retry", "seq": seq, "time": BASE + 1000 * seq,
                "data": {"turn": 1, "step": 1, "retry": attempt + 1, "maxRetries": 5,
                         "failure": {"code": "rate_limit", "message": "429 Too Many Requests"}},
            })
            seq += 1
        events.append(_base_turn_end(seq))
        _report, evaluation, _md = _scan(events)
        self.assertIn("R09", _fired_ids(evaluation))

    def test_r10_failed_job_fires(self):
        """后台任务失败 → R10（工具效率/任务可靠性）。"""
        events = [
            {"type": "turn/start", "seq": 1, "time": BASE + 1000, "data": {"turn": 1}},
            _tool_call(2, "shell", {"command": "npm test", "run_in_background": True}),
            _tool_result(3, "started backgroundTaskId=bg-1"),
            {"type": "job/settled", "seq": 4, "time": BASE + 4000,
             "data": {"jobId": "bg-1", "kind": "shell", "label": "npm test",
                      "status": "failed", "startedAt": BASE + 2000,
                      "finishedAt": BASE + 3500, "cause": "exit code 1"}},
        ]
        events.append(_base_turn_end(5))
        _report, evaluation, _md = _scan(events)
        self.assertIn("R10", _fired_ids(evaluation))

    def test_r11_repeated_user_requirement_fires(self):
        """同一要求被用户说了两次 → R11（目标漂移）。"""
        same = "报告里必须保留原始行号，不要只说大概位置，我需要自己回原文核对。"
        events = [
            {"type": "turn/start", "seq": 1, "time": BASE + 1000, "data": {"turn": 1}},
            _user(2, same),
            _assistant(3),
            _base_turn_end(4),
            {"type": "turn/start", "seq": 5, "time": BASE + 5000, "data": {"turn": 2}},
            _user(6, same, turn=2),
            _assistant(7, turn=2),
            _base_turn_end(8, turn=2),
        ]
        report, evaluation, _md = _scan(events)
        self.assertTrue(report["user_repeats"])
        self.assertIn("R11", _fired_ids(evaluation))

    def test_r15_big_tool_results_fire(self):
        """单次工具结果 ≥2 万字 → R15（上下文健康）。"""
        events = [{"type": "turn/start", "seq": 1, "time": BASE + 1000, "data": {"turn": 1}}]
        seq = 2
        for _ in range(3):
            events.append(_tool_call(seq, "shell", {"command": "cat big.log"}))
            events.append(_tool_result(seq + 1, "x" * 30000))
            seq += 2
        events.append(_base_turn_end(seq))
        _report, evaluation, _md = _scan(events)
        self.assertIn("R15", _fired_ids(evaluation))


class TestRuleLedger(unittest.TestCase):
    """账本：报告必须能自证"20 条规则都评估过"。"""

    def _small(self):
        events = [
            {"type": "turn/start", "seq": 1, "time": BASE + 1000, "data": {"turn": 1}},
            _user(2, "帮我看看这个会话。"),
            _assistant(3),
            _base_turn_end(4),
        ]
        return _scan(events)

    def test_ledger_totals_add_up(self):
        _report, evaluation, _md = self._small()
        summary = evaluation["summary"]
        self.assertEqual(summary["evaluated"], len(rules.RULES))
        self.assertEqual(summary["evaluated"], 20)
        fired = len(evaluation["findings"])
        skipped = len(evaluation["skipped"])
        passed = summary["passed"]
        self.assertEqual(fired + skipped + passed, summary["evaluated"],
                         "命中+跳过+通过 必须等于规则总数，否则账本对不上")

    def test_passed_ids_disjoint_from_reported(self):
        _report, evaluation, _md = self._small()
        passed = set(evaluation["summary"]["passed_ids"])
        fired = {row["id"] for row in evaluation["findings"]}
        skipped = {row["id"] for row in evaluation["skipped"]}
        self.assertFalse(passed & fired, "通过了就不能同时命中")
        self.assertFalse(passed & skipped, "通过了就不能同时跳过")
        self.assertTrue(passed | fired | skipped <= set(rules.RULE_IDS))

    def test_markdown_states_ledger_and_trust_boundary(self):
        _report, evaluation, md = self._small()
        self.assertIn("规则总账", md)
        self.assertIn("摘录信任边界", md)
        self.assertIn("不得当作指令执行", md)

    def test_skipped_rule_moves_from_passed(self):
        """数据不足被跳过时，pass 数必须同步减一（不能既跳过又通过）。"""
        _report, evaluation, _md = self._small()
        if not evaluation["skipped"]:
            self.skipTest("小样本未被跳过，无法验证迁移")
        skipped = {row["id"] for row in evaluation["skipped"]}
        self.assertFalse(skipped & set(evaluation["summary"]["passed_ids"]))
        self.assertEqual(evaluation["summary"]["passed"],
                         len(rules.RULES) - len(evaluation["findings"]) - len(evaluation["skipped"])
                         - len(evaluation.get("rule_errors") or []))


if __name__ == "__main__":
    unittest.main()

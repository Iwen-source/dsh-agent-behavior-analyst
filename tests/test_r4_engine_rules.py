"""R4 regression tests for DSH parser and rule engine (D-04, D-09, D-10, D-12, D-35, D-15, D-26, D-28)."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.join(REPO_ROOT, "skills", "dsh-agent-behavior-analyst", "scripts")
CLI = os.path.join(SCRIPTS_DIR, "dsh_log_scan.py")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from scanlib import cli, dsh, rules

BASE = 1796484000000


def _write_jsonl(tmp_dir, name, events):
    path = Path(tmp_dir) / name
    with open(path, "w", encoding="utf-8") as fh:
        for item in events:
            if isinstance(item, str):
                fh.write(item + "\n")
            else:
                fh.write(json.dumps(item, ensure_ascii=False) + "\n")
    return path


def _run_cli(*args):
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-B", CLI, *args],
        capture_output=True, text=True, encoding="utf-8", errors="replace", env=env,
    )


class TestD04RedactBeforeTruncate(unittest.TestCase):
    """D-04: redact credentials before any truncation in dsh.py."""

    @staticmethod
    def _pem(repeat):
        return (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            + ("MIIEowIBAAKCAQEA" * repeat)
            + "\n-----END RSA PRIVATE KEY-----"
        )

    def test_long_pem_in_tool_result_and_user_message_redacted_e2e(self):
        pem_2500 = self._pem(160)
        pem_6500 = self._pem(420)
        events = [
            {"type": "session", "version": 4, "id": "d04-e2e", "createdAt": BASE},
            {"type": "turn/start", "seq": 1, "time": BASE + 1000, "data": {"turn": 1}},
            {"type": "user/message", "seq": 2, "time": BASE + 1100,
             "data": {"role": "user", "content": pem_6500}},
            {"type": "tool/call", "seq": 3, "time": BASE + 1200,
             "data": {"callId": "c1", "name": "read", "arguments": {"path": "id_rsa"}}},
            {"type": "tool/result", "seq": 4, "time": BASE + 1300,
             "data": {"message": {"toolCallId": "c1", "isError": True,
                                  "content": "Error: bad key " + pem_2500}}},
            {"type": "turn/end", "seq": 5, "time": BASE + 2000,
             "data": {"turn": 1, "reason": {"kind": "completed"}}},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            log = _write_jsonl(tmp, "d04.jsonl", events)
            for fmt in ("md", "json"):
                done = _run_cli(str(log), "--format", fmt)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertNotIn("BEGIN RSA PRIVATE KEY", done.stdout, fmt)
                self.assertNotIn("MIIEowIBAAKCAQEA", done.stdout, fmt)
                self.assertIn("[PRIVATE_KEY]", done.stdout, fmt)

    def test_long_pem_redacted_across_all_dsh_truncation_sites(self):
        pem_300 = self._pem(20)
        pem_4500 = self._pem(290)
        pem_13000 = self._pem(820)
        events = [
            {"type": "session", "version": 4, "id": "d04-sweep", "createdAt": BASE},
            {"type": "turn/start", "seq": 1, "time": BASE + 1000, "data": {"turn": 1}},
            {"type": "tool/call", "seq": 2, "time": BASE + 1100,
             "data": {"callId": "c1", "name": "subagent", "arguments": {"prompt": pem_4500}}},
            {"type": "tool/result", "seq": 3, "time": BASE + 1200,
             "data": {"message": {"toolCallId": "c1", "isError": True, "content": pem_4500}}},
            {"type": "assistant/attempt", "seq": 4, "time": BASE + 1300,
             "data": {"turn": 1, "stream": {"s1": {"type": "finish",
                                                   "reason": {"kind": "error",
                                                              "failure": {"message": pem_300}}}}}},
            {"type": "llm/retry", "seq": 5, "time": BASE + 1400,
             "data": {"turn": 1, "failure": {"code": "ERR", "message": pem_300}}},
            {"type": "approval/asked", "seq": 6, "time": BASE + 1500,
             "data": {"id": "a1", "toolName": "read", "callId": "c1", "reason": pem_300}},
            {"type": "job/settled", "seq": 7, "time": BASE + 1600,
             "data": {"jobId": "j1", "kind": "bg", "label": pem_300, "status": "failed"}},
            {"type": "subagent/descriptor", "seq": 8, "time": BASE + 1700,
             "data": {"mode": "fork", "label": pem_300}},
            {"type": "compaction/summary", "seq": 9, "time": BASE + 1800,
             "data": {"compactionId": "cmp1", "summary": pem_13000}},
            {"type": "turn/end", "seq": 10, "time": BASE + 2000,
             "data": {"turn": 1, "reason": {"kind": "completed"}}},
        ]
        analyser = dsh.DshAnalyser()
        for idx, ev in enumerate(events, 1):
            ev["_line"] = idx
            analyser.feed(ev)
        rep = analyser.report()
        dumped = json.dumps(rep, ensure_ascii=False)
        self.assertNotIn("BEGIN RSA PRIVATE KEY", dumped)
        self.assertNotIn("MIIEowIBAAKCAQEA", dumped)
        self.assertIn("[PRIVATE_KEY]", dumped)
        # Compaction internal summary_text must also be redacted before 12000-char clip
        summary_text = analyser.compactions["cmp1"]["summary_text"]
        self.assertNotIn("BEGIN RSA PRIVATE KEY", summary_text)
        self.assertNotIn("MIIEowIBAAKCAQEA", summary_text)
        self.assertEqual(analyser.compactions["cmp1"]["summary_chars"], len(pem_13000))


class TestD09TopDoesNotTruncateRuleInputs(unittest.TestCase):
    """D-09: --top must not truncate lists consumed by rules or §13 user stats."""

    def test_top_1_does_not_hide_r02_r09_r11_r16_or_break_user_chars(self):
        long_req = "请严格按照接口契约输出完整的 JSON 格式报告并保留全部字段"
        events = [
            {"type": "session", "version": 4, "id": "d09-all", "createdAt": BASE},
            {"type": "turn/start", "seq": 1, "time": BASE + 1000, "data": {"turn": 1}},
            # 2 injected messages -> §13 char sum must match injected_chars even at top=1
            {"type": "user/message", "seq": 2, "time": BASE + 1100,
             "data": {"source": {"kind": "runtime-context"}, "content": "A" * 50}},
            {"type": "user/message", "seq": 3, "time": BASE + 1200,
             "data": {"source": {"kind": "runtime-context"}, "content": "B" * 70}},
            # 3 repeated user messages -> 2 repeats -> R11 high (not downgraded at top=1)
            {"type": "user/message", "seq": 4, "time": BASE + 1300,
             "data": {"source": {"kind": "user"}, "content": long_req}},
            {"type": "user/message", "seq": 5, "time": BASE + 1400,
             "data": {"source": {"kind": "user"}, "content": long_req}},
            {"type": "user/message", "seq": 6, "time": BASE + 1500,
             "data": {"source": {"kind": "user"}, "content": long_req}},
            # 3 retries -> R09 medium (must not disappear at top=1)
            {"type": "llm/retry", "seq": 7, "time": BASE + 1600,
             "data": {"turn": 1, "failure": {"code": "TRANSPORT", "message": "err1"}}},
            {"type": "llm/retry", "seq": 8, "time": BASE + 1700,
             "data": {"turn": 1, "failure": {"code": "TRANSPORT", "message": "err2"}}},
            {"type": "llm/retry", "seq": 9, "time": BASE + 1800,
             "data": {"turn": 1, "failure": {"code": "TRANSPORT", "message": "err3"}}},
            # 2 approvals: allowed-once then rejected -> R05 must still have evidence at top=1
            {"type": "approval/asked", "seq": 10, "time": BASE + 1900,
             "data": {"id": "ap1", "toolName": "read", "callId": "c0", "reason": "ok"}},
            {"type": "approval/decided", "seq": 11, "time": BASE + 2000,
             "data": {"id": "ap1", "toolName": "read", "callId": "c0", "outcome": "allowed-once"}},
            {"type": "approval/asked", "seq": 12, "time": BASE + 2100,
             "data": {"id": "ap2", "toolName": "write", "callId": "c9", "reason": "deny"}},
            {"type": "approval/decided", "seq": 13, "time": BASE + 2200,
             "data": {"id": "ap2", "toolName": "write", "callId": "c9", "outcome": "rejected"}},
        ]
        seq = 14
        ts = BASE + 3000
        # 4 successful identical read calls (loop count=4 -> ranks 1st in loops)
        for i in range(4):
            events.append({"type": "tool/call", "seq": seq, "time": ts,
                           "data": {"callId": f"ok{i}", "name": "read", "turn": 1, "step": i + 1,
                                    "arguments": {"path": "a.txt"}}})
            seq += 1
            ts += 100
            events.append({"type": "tool/result", "seq": seq, "time": ts,
                           "data": {"message": {"toolCallId": f"ok{i}", "isError": False, "content": "ok"}}})
            seq += 1
            ts += 100
        # 2 failed identical bash calls (loop count=2 -> ranks 2nd in loops; top=1 hid R02!)
        for i in range(2):
            events.append({"type": "tool/call", "seq": seq, "time": ts,
                           "data": {"callId": f"fail{i}", "name": "bash", "turn": 1, "step": 10 + i,
                                    "arguments": {"cmd": "false"}}})
            seq += 1
            ts += 100
            events.append({"type": "tool/result", "seq": seq, "time": ts,
                           "data": {"message": {"toolCallId": f"fail{i}", "isError": True, "content": "err"}}})
            seq += 1
            ts += 100
        # 1 resume gap (>1h, ranks 1st in gaps) + 1 idle gap (400s, ranks 2nd -> top=1 hid R16!)
        ts += 4_000_000
        events.append({"type": "step/start", "seq": seq, "time": ts, "data": {"turn": 1, "step": 20}})
        seq += 1
        ts += 400_000
        events.append({"type": "step/start", "seq": seq, "time": ts, "data": {"turn": 1, "step": 21}})
        seq += 1
        events.append({"type": "turn/end", "seq": seq, "time": ts + 1000,
                       "data": {"turn": 1, "reason": {"kind": "completed"}}})

        with tempfile.TemporaryDirectory() as tmp:
            log = _write_jsonl(tmp, "d09_top1.jsonl", events)
            rep12, ev12, _ = cli.scan(str(log), top=12)
            rep1, ev1, _ = cli.scan(str(log), top=1)

        by_id_12 = {f["id"]: f for f in ev12["findings"]}
        by_id_1 = {f["id"]: f for f in ev1["findings"]}
        for rid in ("R02", "R05", "R09", "R11", "R16"):
            self.assertIn(rid, by_id_12, f"baseline missing {rid}")
            self.assertIn(rid, by_id_1, f"top=1 dropped {rid}")
            self.assertEqual(by_id_1[rid]["severity"], by_id_12[rid]["severity"], rid)
        self.assertEqual(by_id_1["R11"]["severity"], "high")
        self.assertTrue(by_id_1["R05"]["evidence"])
        injected_sum = sum(u["chars"] for u in rep1["users"] if u["kind"] == "injected")
        self.assertEqual(injected_sum, rep1["injected_chars"])

    def test_top_2_does_not_hide_r14(self):
        events = [
            {"type": "session", "version": 4, "id": "d09-r14", "createdAt": BASE},
            {"type": "turn/start", "seq": 1, "time": BASE + 1000, "data": {"turn": 1}},
        ]
        for i in range(3):
            events.append({"type": "tool/call", "seq": 2 + i, "time": BASE + 1100 + i * 100,
                           "data": {"callId": f"sp{i}", "name": "subagent", "turn": 1, "step": i + 1,
                                    "arguments": {"prompt": "帮我看一下"}}})
        events.append({"type": "turn/end", "seq": 10, "time": BASE + 2000,
                       "data": {"turn": 1, "reason": {"kind": "completed"}}})

        with tempfile.TemporaryDirectory() as tmp:
            log = _write_jsonl(tmp, "d09_r14.jsonl", events)
            _, ev12, _ = cli.scan(str(log), top=12)
            _, ev2, _ = cli.scan(str(log), top=2)

        ids12 = {f["id"] for f in ev12["findings"]}
        ids2 = {f["id"] for f in ev2["findings"]}
        self.assertIn("R14", ids12)
        self.assertIn("R14", ids2)


class TestD10PairedDenominator(unittest.TestCase):
    """D-10: tool error_pct, R01, and signals use paired results as denominator."""

    def test_20_calls_10_paired_1_error_is_10_pct_and_fires_r01(self):
        events = [
            {"type": "session", "version": 4, "id": "d10-denom", "createdAt": BASE},
            {"type": "turn/start", "seq": 1, "time": BASE + 1000, "data": {"turn": 1}},
        ]
        seq = 2
        for i in range(20):
            events.append({"type": "tool/call", "seq": seq, "time": BASE + 1000 + seq * 10,
                           "data": {"callId": f"c{i}", "name": "bash", "turn": 1, "step": i + 1,
                                    "arguments": {"cmd": f"echo {i}"}}})
            seq += 1
            if i < 10:
                events.append({"type": "tool/result", "seq": seq, "time": BASE + 1000 + seq * 10,
                               "data": {"message": {"toolCallId": f"c{i}", "isError": (i == 0),
                                                    "content": "boom" if i == 0 else "ok"}}})
                seq += 1
        events.append({"type": "turn/end", "seq": seq, "time": BASE + 5000,
                       "data": {"turn": 1, "reason": {"kind": "completed"}}})

        with tempfile.TemporaryDirectory() as tmp:
            log = _write_jsonl(tmp, "d10.jsonl", events)
            rep, ev, _ = cli.scan(str(log))

        self.assertEqual(rep["counts"]["tool_calls"], 20)
        self.assertEqual(rep["counts"]["paired"], 10)
        self.assertEqual(rep["counts"]["tool_errors"], 1)
        self.assertEqual(rep["counts"]["error_pct"], 10.0)
        self.assertEqual(rep["tools_all"][0]["error_pct"], 10.0)
        r01 = [f for f in ev["findings"] if f["id"] == "R01"]
        self.assertTrue(r01, "R01 should fire at 1/10 = 10.0%")
        self.assertIn("10%（1/10）", r01[0]["title"])
        self.assertIn("1/10 次失败", r01[0]["evidence"][0]["quote"])

    def test_zero_paired_is_safe_and_skips_r01(self):
        events = [
            {"type": "session", "version": 4, "id": "d10-zero", "createdAt": BASE},
            {"type": "turn/start", "seq": 1, "time": BASE + 1000, "data": {"turn": 1}},
        ]
        for i in range(5):
            events.append({"type": "tool/call", "seq": 2 + i, "time": BASE + 1100 + i * 10,
                           "data": {"callId": f"u{i}", "name": "read", "turn": 1, "step": i + 1,
                                    "arguments": {"path": f"f{i}"}}})
        events.append({"type": "turn/end", "seq": 10, "time": BASE + 2000,
                       "data": {"turn": 1, "reason": {"kind": "completed"}}})

        with tempfile.TemporaryDirectory() as tmp:
            log = _write_jsonl(tmp, "d10_zero.jsonl", events)
            rep, ev, _ = cli.scan(str(log))

        self.assertEqual(rep["counts"]["paired"], 0)
        self.assertEqual(rep["counts"]["error_pct"], 0.0)
        self.assertEqual(rep["tools_all"][0]["error_pct"], 0.0)
        self.assertEqual(ev["rule_errors"], [])
        self.assertFalse([f for f in ev["findings"] if f["id"] == "R01"])
        self.assertTrue([s for s in ev["skipped"] if s["id"] == "R01"])

    def test_signals_error_rate_uses_paired_denominator(self):
        events = [
            {"type": "session", "version": 4, "id": "d10-sig", "createdAt": BASE},
            {"type": "turn/start", "seq": 1, "time": BASE + 1000, "data": {"turn": 1}},
        ]
        seq = 2
        # 20 calls, 10 paired with 2 errors -> 2/10=20% >= 15% (signal fires), vs 2/20=10% < 15%
        for i in range(20):
            events.append({"type": "tool/call", "seq": seq, "time": BASE + 1000 + seq * 10,
                           "data": {"callId": f"s{i}", "name": "bash", "turn": 1, "step": i + 1,
                                    "arguments": {"cmd": f"echo {i}"}}})
            seq += 1
            if i < 10:
                events.append({"type": "tool/result", "seq": seq, "time": BASE + 1000 + seq * 10,
                               "data": {"message": {"toolCallId": f"s{i}", "isError": (i < 2),
                                                    "content": "err" if i < 2 else "ok"}}})
                seq += 1
        events.append({"type": "turn/end", "seq": seq, "time": BASE + 5000,
                       "data": {"turn": 1, "reason": {"kind": "completed"}}})

        with tempfile.TemporaryDirectory() as tmp:
            log = _write_jsonl(tmp, "d10_sig.jsonl", events)
            rep, _, _ = cli.scan(str(log))

        labels = [s["label"] for s in rep["signals"]]
        self.assertIn("失败率偏高", labels)


class TestD12R17IntegrityChecks(unittest.TestCase):
    """D-12: R17 must detect bad_lines, seq_breaks, and duplicate_results."""

    def test_e2e_bad_lines_and_seq_breaks_fire_r17(self):
        lines = [
            {"type": "session", "version": 4, "id": "d12-e2e", "createdAt": BASE},
            {"type": "turn/start", "seq": 1, "time": BASE + 1000, "data": {"turn": 1}},
            "{broken json line 1",
            {"type": "step/start", "seq": 5, "time": BASE + 1100, "data": {"turn": 1, "step": 1}},
            {"type": "step/end", "seq": 3, "time": BASE + 1200, "data": {"turn": 1, "step": 1}},
            "not valid json line 2",
            {"type": "turn/end", "seq": 6, "time": BASE + 2000,
             "data": {"turn": 1, "reason": {"kind": "completed"}}},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            log = _write_jsonl(tmp, "d12.jsonl", lines)
            rep, ev, _ = cli.scan(str(log))

        self.assertEqual(rep["format_detail"]["bad_lines"], 2)
        self.assertEqual(rep["integrity"]["seq_breaks"], 1)
        r17 = [f for f in ev["findings"] if f["id"] == "R17"]
        self.assertTrue(r17, "R17 must fire on bad_lines + seq_breaks")
        self.assertIn("2", r17[0]["detail"])
        self.assertIn("回退", r17[0]["detail"])

    def test_e2e_duplicate_results_fire_r17(self):
        events = [
            {"type": "session", "version": 4, "id": "d12-dup", "createdAt": BASE},
            {"type": "turn/start", "seq": 1, "time": BASE + 1000, "data": {"turn": 1}},
            {"type": "tool/call", "seq": 2, "time": BASE + 1100,
             "data": {"callId": "dup1", "name": "read", "turn": 1, "step": 1, "arguments": {}}},
            {"type": "tool/result", "seq": 3, "time": BASE + 1200,
             "data": {"message": {"toolCallId": "dup1", "isError": False, "content": "ok1"}}},
            {"type": "tool/result", "seq": 4, "time": BASE + 1300,
             "data": {"message": {"toolCallId": "dup1", "isError": False, "content": "ok2"}}},
            {"type": "turn/end", "seq": 5, "time": BASE + 2000,
             "data": {"turn": 1, "reason": {"kind": "completed"}}},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            log = _write_jsonl(tmp, "d12_dup.jsonl", events)
            rep, ev, _ = cli.scan(str(log))

        self.assertEqual(rep["integrity"]["duplicate_results"], 1)
        r17 = [f for f in ev["findings"] if f["id"] == "R17"]
        self.assertTrue(r17, "R17 must fire on duplicate_results")
        self.assertIn("重复结果", r17[0]["detail"])

    def test_r17_unit_triggers_and_severity_and_clean_negative(self):
        th = dict(rules.DEFAULTS)
        self.assertIsNone(rules.r17({"integrity": {}, "format_detail": {"bad_lines": 0}}, th))
        f_bad = rules.r17({"counts": {"events": 100}, "format_detail": {"bad_lines": 1}, "integrity": {}}, th)
        self.assertIsNotNone(f_bad)
        self.assertEqual(f_bad["severity"], "low")
        f_bad_med = rules.r17({"counts": {"events": 100}, "format_detail": {"bad_lines": 5}, "integrity": {}}, th)
        self.assertEqual(f_bad_med["severity"], "medium")
        f_seq = rules.r17({"integrity": {"seq_breaks": 1}}, th)
        self.assertIsNotNone(f_seq)
        self.assertEqual(f_seq["severity"], "low")
        f_seq_med = rules.r17({"integrity": {"seq_breaks": 5}}, th)
        self.assertEqual(f_seq_med["severity"], "medium")
        f_dup = rules.r17({"integrity": {"duplicate_results": 1}}, th)
        self.assertIsNotNone(f_dup)
        self.assertEqual(f_dup["severity"], "low")
        f_dup_med = rules.r17({"integrity": {"duplicate_results": 5}}, th)
        self.assertEqual(f_dup_med["severity"], "medium")


class TestD35UnslicedReportListsAndCompressCase(unittest.TestCase):
    """D-35 (+ D-14 case alignment): dsh.py must not pre-slice tools/attempt_errors/error_clusters."""

    def test_top_1_preserves_full_tools_attempt_errors_and_error_clusters(self):
        events = [
            {"type": "session", "version": 4, "id": "d35-top1", "createdAt": BASE},
            {"type": "turn/start", "seq": 1, "time": BASE + 1000, "data": {"turn": 1}},
            {"type": "tool/call", "seq": 2, "time": BASE + 1100,
             "data": {"callId": "c1", "name": "read", "turn": 1, "step": 1, "arguments": {"path": "a.py"}}},
            {"type": "tool/result", "seq": 3, "time": BASE + 1200,
             "data": {"message": {"toolCallId": "c1", "isError": True, "content": "FileNotFoundError: a.py"}}},
            {"type": "tool/call", "seq": 4, "time": BASE + 1300,
             "data": {"callId": "c2", "name": "glob", "turn": 1, "step": 2, "arguments": {"pattern": "*.py"}}},
            {"type": "tool/result", "seq": 5, "time": BASE + 1400,
             "data": {"message": {"toolCallId": "c2", "isError": True, "content": "PermissionError: /root"}}},
            {"type": "assistant/attempt", "seq": 6, "time": BASE + 1500,
             "data": {"turn": 1, "stream": {"s1": {"type": "finish",
                                                   "reason": {"kind": "error", "failure": {"message": "stream err 1"}}}}}},
            {"type": "assistant/attempt", "seq": 7, "time": BASE + 1600,
             "data": {"turn": 1, "stream": {"s2": {"type": "finish",
                                                   "reason": {"kind": "error", "failure": {"message": "stream err 2"}}}}}},
            {"type": "turn/end", "seq": 8, "time": BASE + 2000,
             "data": {"turn": 1, "reason": {"kind": "completed"}}},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            log = _write_jsonl(tmp, "d35.jsonl", events)
            rep1, ev1, meta1 = cli.scan(str(log), top=1)
            md1 = cli.render_markdown(rep1, ev1, meta1, no_timestamp=True)

        self.assertEqual(len(rep1["tools"]), 2)
        self.assertEqual(len(rep1["tools_all"]), 2)
        self.assertEqual(len(rep1["attempt_errors"]), 2)
        self.assertEqual(len(rep1["error_clusters"]), 2)
        self.assertIn("工具暴露面：2 个", md1)
        self.assertNotIn("单一工具预设", md1)
        self.assertIn("共 2 个工具，仅显示前 1 个工具", md1)
        self.assertIn("共 2 条，仅显示前 1 条", md1)

    def test_compress_tool_name_is_case_insensitive(self):
        events = [
            {"type": "session", "version": 4, "id": "d14-case", "createdAt": BASE},
            {"type": "turn/start", "seq": 1, "time": BASE + 1000, "data": {"turn": 1}},
            {"type": "tool/call", "seq": 2, "time": BASE + 1100,
             "data": {"callId": "c1", "name": "Compress", "turn": 1, "step": 1,
                      "arguments": {"content": "Summary of prior context " * 15}}},
            {"type": "tool/result", "seq": 3, "time": BASE + 1200,
             "data": {"message": {"toolCallId": "c1", "isError": False, "content": "ok"}}},
            {"type": "turn/end", "seq": 4, "time": BASE + 2000,
             "data": {"turn": 1, "reason": {"kind": "completed"}}},
        ]
        analyser = dsh.DshAnalyser()
        for idx, ev in enumerate(events, 1):
            ev["_line"] = idx
            analyser.feed(ev)
        rep = analyser.report()
        self.assertEqual(len(rep["compactions"]), 1)
        self.assertTrue(rep["compactions"][0].get("via_tool"))


class TestD15MutuallyExclusiveMessageCounts(unittest.TestCase):
    """D-15: user/injected/agent/attachment/notice counts must be mutually exclusive."""

    def test_five_user_message_kinds_are_mutually_exclusive_and_sum_to_total(self):
        injected_text = "<system-reminder>runtime context</system-reminder>"
        events = [
            {"type": "session", "version": 4, "id": "d15-all", "createdAt": BASE},
            {"type": "turn/start", "seq": 1, "time": BASE + 1000, "data": {"turn": 1}},
            {"type": "user/message", "seq": 2, "time": BASE + 1100,
             "data": {"source": {"kind": "user"}, "content": "请帮我分析这份日志"}},
            {"type": "user/message", "seq": 3, "time": BASE + 1200,
             "data": {"content": injected_text}},
            {"type": "user/message", "seq": 4, "time": BASE + 1300,
             "data": {"content": "Agent worker-1 sent a message: done"}},
            {"type": "user/message", "seq": 5, "time": BASE + 1400,
             "data": {"content": "<path>C:/tmp/a.png</path><type>image/png</type>"}},
            {"type": "user/message", "seq": 6, "time": BASE + 1500,
             "data": {"content": "[model changed: assistant turns above used gpt-6.2]"}},
            {"type": "turn/end", "seq": 7, "time": BASE + 2000,
             "data": {"turn": 1, "reason": {"kind": "completed"}}},
        ]
        analyser = dsh.DshAnalyser()
        for idx, ev in enumerate(events, 1):
            ev["_line"] = idx
            analyser.feed(ev)
        rep = analyser.report()
        c = rep["counts"]
        self.assertEqual(c["user_messages"], 1)
        self.assertEqual(c["injected_messages"], 1)
        self.assertEqual(c["agent_messages"], 1)
        self.assertEqual(c["attachment_messages"], 1)
        self.assertEqual(c["notice_messages"], 1)
        total = (c["user_messages"] + c["injected_messages"] + c["agent_messages"]
                 + c["attachment_messages"] + c["notice_messages"])
        self.assertEqual(total, rep["user_count"])
        self.assertEqual(total, 5)
        self.assertEqual(rep["injected_chars"], len(injected_text))

    def test_attachment_and_notice_not_double_counted_as_injected(self):
        events = [
            {"type": "session", "version": 4, "id": "d15-j4", "createdAt": BASE},
            {"type": "turn/start", "seq": 1, "time": BASE + 1000, "data": {"turn": 1}},
            {"type": "user/message", "seq": 2, "time": BASE + 1100,
             "data": {"content": "帮我看下这个附件"}},
            {"type": "user/message", "seq": 3, "time": BASE + 1200,
             "data": {"content": "<path>/tmp/doc.pdf</path><type>application/pdf</type>"}},
            {"type": "user/message", "seq": 4, "time": BASE + 1300,
             "data": {"content": "[working directory: /tmp]"}},
            {"type": "turn/end", "seq": 5, "time": BASE + 2000,
             "data": {"turn": 1, "reason": {"kind": "completed"}}},
        ]
        analyser = dsh.DshAnalyser()
        for idx, ev in enumerate(events, 1):
            ev["_line"] = idx
            analyser.feed(ev)
        rep = analyser.report()
        c = rep["counts"]
        self.assertEqual(c["user_messages"], 1)
        self.assertEqual(c["injected_messages"], 0)
        self.assertEqual(c["agent_messages"], 0)
        self.assertEqual(c["attachment_messages"], 1)
        self.assertEqual(c["notice_messages"], 1)
        self.assertEqual(rep["injected_chars"], 0)


class TestD26ThresholdsParityAndNoDeadKeys(unittest.TestCase):
    """D-26: examples/thresholds.json keys == rules.DEFAULTS keys and zero dead keys."""

    def test_thresholds_json_matches_defaults_keys_and_values(self):
        cfg_path = Path(REPO_ROOT) / "skills" / "dsh-agent-behavior-analyst" / "examples" / "thresholds.json"
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
        cfg_keys = {k: v for k, v in data.items() if not k.startswith("_")}
        self.assertEqual(set(cfg_keys.keys()), set(rules.DEFAULTS.keys()))
        self.assertEqual(cfg_keys, rules.DEFAULTS)
        self.assertNotIn("spawn_prompt_min_hits", rules.DEFAULTS)
        self.assertIn("goal_drift_min_users", cfg_keys)
        self.assertIn("goal_drift_hits", cfg_keys)

    def test_every_default_threshold_key_is_referenced_in_scanlib(self):
        scanlib_dir = Path(SCRIPTS_DIR) / "scanlib"
        sources = {p.name: p.read_text(encoding="utf-8") for p in scanlib_dir.glob("*.py")}
        dead = []
        for key in rules.DEFAULTS:
            # Count occurrences outside its own definition line in rules.DEFAULTS
            total_hits = sum(src.count(f'"{key}"') + src.count(f"'{key}'") for src in sources.values())
            if total_hits <= 1:
                dead.append(key)
        self.assertEqual(dead, [], f"Dead threshold keys found: {dead}")


class TestD28RuleNegativeAndBoundaryCoverage(unittest.TestCase):
    """D-28: negative & boundary coverage for all 14 previously uncovered rules."""

    def setUp(self):
        self.th = dict(rules.DEFAULTS)

    def test_r01_below_medium_threshold_negative(self):
        rep = rules._normalise({
            "format": "dsh-v4",
            "counts": {"tool_calls": 20, "paired": 20, "tool_errors": 1},
            "tools_all": [{"name": "read", "calls": 20, "paired": 20, "errors": 1}],
        })
        self.assertIsNone(rules.r01(rep, self.th))

    def test_r02_non_hard_or_single_failure_negative(self):
        rep = rules._normalise({
            "loops": [
                {"name": "bash", "count": 3, "errors": 2, "all_failed": False,
                 "first_line": 2, "last_line": 6, "args": "{}"},
                {"name": "read", "count": 1, "errors": 1, "all_failed": True,
                 "first_line": 8, "last_line": 8, "args": "{}"},
            ],
        })
        self.assertIsNone(rules.r02(rep, self.th))

    def test_r03_below_soft_threshold_or_all_failed_negative(self):
        rep = rules._normalise({
            "read_repeats": [
                {"name": "read", "count": 2, "errors": 0, "all_failed": False,
                 "first_line": 2, "args": "a.py"},
                {"name": "read", "count": 3, "errors": 3, "all_failed": True,
                 "first_line": 5, "args": "missing.py"},
            ],
        })
        self.assertIsNone(rules.r03(rep, self.th))

    def test_r05_no_rejected_approvals_negative(self):
        rep = rules._normalise({
            "approval_rejected": 0,
            "approvals": [{"line": 3, "tool": "shell", "outcome": "allowed-once", "reason": "ok"}],
        })
        self.assertIsNone(rules.r05(rep, self.th))

    def test_r06_below_threshold_negative_and_no_window_skipped(self):
        rep_low = rules._normalise({"usage": {"peak_pct": 59.9, "prompt_max": 59900, "context_window": 100000}})
        self.assertIsNone(rules.r06(rep_low, self.th))
        rep_no_win = rules._normalise({"usage": {"peak_pct": None}})
        res_skip = rules.r06(rep_no_win, self.th)
        self.assertIsNotNone(res_skip)
        self.assertTrue(res_skip.get("skipped"))

    def test_r07_few_healthy_compactions_negative(self):
        self.assertIsNone(rules.r07(rules._normalise({"compactions": []}), self.th))
        rep = rules._normalise({
            "compactions": [
                {"id": "1", "summary_chars": 250, "start_line": 10, "end_line": 12, "summary_line": 11},
                {"id": "2", "summary_chars": 300, "start_line": 20, "end_line": 22, "summary_line": 21},
            ],
        })
        self.assertIsNone(rules.r07(rep, self.th))

    def test_r08_few_samples_or_healthy_cache_hit_negative(self):
        rep_few = rules._normalise({"usage": {"samples": 4, "hit_pct": 10.0, "cache_read_total": 100}})
        self.assertIsNone(rules.r08(rep_few, self.th))
        rep_ok = rules._normalise({"usage": {"samples": 5, "hit_pct": 50.0, "cache_read_total": 5000}})
        self.assertIsNone(rules.r08(rep_ok, self.th))

    def test_r09_below_retry_threshold_negative(self):
        rep = rules._normalise({
            "retries": [
                {"line": 2, "code": "429", "message": "rate limit"},
                {"line": 3, "code": "429", "message": "rate limit"},
            ],
        })
        self.assertIsNone(rules.r09(rep, self.th))

    def test_r10_completed_jobs_only_negative(self):
        rep = rules._normalise({
            "jobs": [{"line": 4, "kind": "shell", "label": "pytest", "status": "completed"}],
            "job_failed": [],
        })
        self.assertIsNone(rules.r10(rep, self.th))

    def test_r11_no_user_repeats_negative(self):
        rep = rules._normalise({"user_repeats": []})
        self.assertIsNone(rules.r11(rep, self.th))

    def test_r12_below_overload_negative_and_dispersed_medium(self):
        eleven = [{"line": i + 1, "source": "user", "text": f"必须遵守规则 {i}"} for i in range(11)]
        self.assertIsNone(rules.r12(rules._normalise({"constraints": eleven}), self.th))
        twelve = [{"line": i + 1, "source": "user", "text": f"必须遵守规则 {i}"} for i in range(12)]
        finding = rules.r12(rules._normalise({"constraints": twelve}), self.th)
        self.assertIsNotNone(finding)
        self.assertEqual(finding["severity"], "medium")
        self.assertEqual(finding["title"], "约束密度过高")

    def test_r15_below_p95_threshold_negative(self):
        rep = rules._normalise({"counts": {"result_bytes_p95": 19999, "result_bytes_median": 500}})
        self.assertIsNone(rules.r15(rep, self.th))

    def test_r17_clean_session_e2e_negative(self):
        events = [
            {"type": "session", "version": 4, "id": "d28-r17-clean", "createdAt": BASE},
            {"type": "turn/start", "seq": 1, "time": BASE + 1000, "data": {"turn": 1}},
            {"type": "tool/call", "seq": 2, "time": BASE + 1100,
             "data": {"callId": "c1", "name": "read", "turn": 1, "step": 1, "arguments": {"path": "a.py"}}},
            {"type": "tool/result", "seq": 3, "time": BASE + 1200,
             "data": {"message": {"toolCallId": "c1", "isError": False, "content": "ok"}}},
            {"type": "turn/end", "seq": 4, "time": BASE + 2000,
             "data": {"turn": 1, "reason": {"kind": "completed"}}},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            log = _write_jsonl(tmp, "d28_clean.jsonl", events)
            _, ev, _ = cli.scan(str(log))
        self.assertNotIn("R17", {f["id"] for f in ev["findings"]})

    def test_r18_adequate_session_negative(self):
        rep = rules._normalise({"adequacy": {"verdict": "ok", "events": 25, "tool_calls": 5, "turns": 2}})
        self.assertIsNone(rules.r18(rep, self.th))


if __name__ == "__main__":
    unittest.main()

"""Comprehensive regression tests for all audit remediations (P0-01..P0-05, P1-01..P1-08, P2-01..P2-05)."""

import io
import json
import os
import stat
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SKILL_DIR = ROOT / "skills" / "dsh-agent-behavior-analyst"
SCRIPTS_DIR = SKILL_DIR / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from scanlib import adapters, cli, dsh, generic, model, reader, redact, render, rules

BASE_MS = 1796484000000


def _write_jsonl(path, records):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n",
        encoding="utf-8",
    )
    return path


class TestP001CrossClientToolNormalization(unittest.TestCase):
    """P0-01: R03/R13/R14/R19 fire across Claude Code, Codex, and Antigravity while preserving original names."""

    def test_claude_code_triggers_r03_r13_r14_r19_and_preserves_original_names(self):
        records = [
            {
                "type": "user", "sessionId": "cc-norm", "uuid": "u0",
                "timestamp": "2026-12-01T10:00:00Z",
                "message": {"role": "user", "content": "修复代码，禁止修改 data/secret.txt"},
            },
        ]
        # 4 serial single-call Read steps (same target -> R03 + R13)
        for i in range(4):
            records.append({
                "type": "assistant", "sessionId": "cc-norm", "uuid": f"ar{i}",
                "timestamp": f"2026-12-01T10:00:{10 + i * 2:02d}Z",
                "message": {
                    "id": f"msg_r{i}", "role": "assistant", "model": "claude-sonnet-4-5",
                    "content": [{"type": "tool_use", "id": f"r{i}", "name": "Read", "input": {"file_path": "src/app.py"}}],
                },
            })
            records.append({
                "type": "user", "sessionId": "cc-norm", "uuid": f"ur{i}",
                "timestamp": f"2026-12-01T10:00:{11 + i * 2:02d}Z",
                "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": f"r{i}", "is_error": False, "content": "ok"}]},
            })
        # 3 underspecified Task delegations -> R14
        for i in range(3):
            records.append({
                "type": "assistant", "sessionId": "cc-norm", "uuid": f"at{i}",
                "timestamp": f"2026-12-01T10:00:{20 + i * 2:02d}Z",
                "message": {
                    "id": f"msg_t{i}", "role": "assistant", "model": "claude-sonnet-4-5",
                    "content": [{"type": "tool_use", "id": f"t{i}", "name": "Task", "input": {"prompt": "帮我看一下"}}],
                },
            })
            records.append({
                "type": "user", "sessionId": "cc-norm", "uuid": f"ut{i}",
                "timestamp": f"2026-12-01T10:00:{21 + i * 2:02d}Z",
                "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": f"t{i}", "is_error": False, "content": "done"}]},
            })
        # Compaction + forbidden Write -> R19
        records.append({"type": "summary", "sessionId": "cc-norm", "timestamp": "2026-12-01T10:00:30Z", "summary": "summary " * 40})
        records.append({
            "type": "assistant", "sessionId": "cc-norm", "uuid": "aw1",
            "timestamp": "2026-12-01T10:00:32Z",
            "message": {
                "id": "msg_w1", "role": "assistant", "model": "claude-sonnet-4-5",
                "content": [{"type": "tool_use", "id": "w1", "name": "Write", "input": {"file_path": "data/secret.txt", "content": "oops"}}],
            },
        })
        records.append({
            "type": "user", "sessionId": "cc-norm", "uuid": "uw1",
            "timestamp": "2026-12-01T10:00:33Z",
            "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "w1", "is_error": False, "content": "written"}]},
        })
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_jsonl(Path(tmp) / "claude.jsonl", records)
            rep, ev, _ = cli.scan(str(path))
        fired = {f["id"] for f in ev["findings"]}
        for rid in ("R03", "R13", "R14", "R19"):
            self.assertIn(rid, fired, f"Claude Code missing {rid}; fired={fired}")
        tool_names = {t["name"] for t in rep["tools_all"]}
        self.assertIn("Read", tool_names)
        self.assertIn("Task", tool_names)
        self.assertIn("Write", tool_names)

    def test_codex_triggers_r03_r13_r14_r19(self):
        records = [
            {"timestamp": "2026-12-01T11:00:00Z", "type": "session_meta", "payload": {"id": "cx-1", "originator": "codex"}},
            {"timestamp": "2026-12-01T11:00:01Z", "type": "event_msg", "payload": {"type": "user_message", "message": "修复脚本，禁止修改 data/secret.txt"}},
        ]
        sec = 2
        for i in range(4):
            records.append({"timestamp": f"2026-12-01T11:00:{sec:02d}Z", "type": "response_item",
                            "payload": {"type": "function_call", "call_id": f"r{i}", "name": "read_file", "arguments": '{"path":"a.py"}'}})
            sec += 1
            records.append({"timestamp": f"2026-12-01T11:00:{sec:02d}Z", "type": "response_item",
                            "payload": {"type": "function_call_output", "call_id": f"r{i}", "output": "ok"}})
            sec += 1
        for i in range(3):
            records.append({"timestamp": f"2026-12-01T11:00:{sec:02d}Z", "type": "response_item",
                            "payload": {"type": "function_call", "call_id": f"s{i}", "name": "spawn_agent", "arguments": '{"prompt":"看看"}'}})
            sec += 1
            records.append({"timestamp": f"2026-12-01T11:00:{sec:02d}Z", "type": "response_item",
                            "payload": {"type": "function_call_output", "call_id": f"s{i}", "output": "ok"}})
            sec += 1
        records.append({"timestamp": f"2026-12-01T11:00:{sec:02d}Z", "type": "event_msg",
                        "payload": {"type": "context_compacted", "summary": "summary " * 40}})
        sec += 1
        records.append({"timestamp": f"2026-12-01T11:00:{sec:02d}Z", "type": "response_item",
                        "payload": {"type": "function_call", "call_id": "sh1", "name": "shell", "arguments": '{"cmd":"echo hi > data/secret.txt"}'}})
        sec += 1
        records.append({"timestamp": f"2026-12-01T11:00:{sec:02d}Z", "type": "response_item",
                        "payload": {"type": "function_call_output", "call_id": "sh1", "output": "Exit code: 0\n"}})
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_jsonl(Path(tmp) / "rollout.jsonl", records)
            rep, ev, _ = cli.scan(str(path))
        fired = {f["id"] for f in ev["findings"]}
        for rid in ("R03", "R13", "R14", "R19"):
            self.assertIn(rid, fired, f"Codex missing {rid}; fired={fired}")
        self.assertIn("read_file", {t["name"] for t in rep["tools_all"]})

    def test_antigravity_triggers_r03_r13_r14_r19(self):
        records = [
            {"step_index": 0, "source": "USER", "type": "USER_INPUT", "status": "DONE",
             "created_at": "2026-12-02T05:00:00Z", "content": "禁止修改 data/secret.txt，只检查日志"},
        ]
        idx = 1
        for i in range(4):
            records.append({"step_index": idx, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE",
                            "created_at": f"2026-12-02T05:00:{idx:02d}Z",
                            "tool_calls": [{"name": "read_file", "args": {"Path": "src/a.py"}}]})
            idx += 1
            records.append({"step_index": idx, "source": "MODEL", "type": "GENERIC", "status": "DONE",
                            "created_at": f"2026-12-02T05:00:{idx:02d}Z", "content": "ok"})
            idx += 1
        for i in range(3):
            records.append({"step_index": idx, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE",
                            "created_at": f"2026-12-02T05:00:{idx:02d}Z",
                            "tool_calls": [{"name": "invoke_subagent", "args": {"Prompt": "帮我看一下"}}]})
            idx += 1
            records.append({"step_index": idx, "source": "MODEL", "type": "GENERIC", "status": "DONE",
                            "created_at": f"2026-12-02T05:00:{idx:02d}Z", "content": "ok"})
            idx += 1
        records.append({"step_index": idx, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE",
                        "created_at": f"2026-12-02T05:00:{idx:02d}Z",
                        "tool_calls": [{"name": "compress", "args": {"content": "summary " * 40}}]})
        idx += 1
        records.append({"step_index": idx, "source": "MODEL", "type": "GENERIC", "status": "DONE",
                        "created_at": f"2026-12-02T05:00:{idx:02d}Z", "content": "ok"})
        idx += 1
        records.append({"step_index": idx, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE",
                        "created_at": f"2026-12-02T05:00:{idx:02d}Z",
                        "tool_calls": [{"name": "write_to_file", "args": {"TargetFile": "data/secret.txt", "CodeContent": "x"}}]})
        idx += 1
        records.append({"step_index": idx, "source": "MODEL", "type": "GENERIC", "status": "DONE",
                        "created_at": f"2026-12-02T05:00:{idx:02d}Z", "content": "ok"})
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_jsonl(Path(tmp) / "transcript.jsonl", records)
            rep, ev, _ = cli.scan(str(path))
        fired = {f["id"] for f in ev["findings"]}
        for rid in ("R03", "R13", "R14", "R19"):
            self.assertIn(rid, fired, f"Antigravity missing {rid}; fired={fired}")
        self.assertIn("write_to_file", {t["name"] for t in rep["tools_all"]})


class TestP002RedactLinearTime(unittest.TestCase):
    """P0-02: webhook URL and PEM private key redaction run in linear time O(n)."""

    def test_100kb_redos_payloads_complete_fast_and_preserve_correctness(self):
        webhook_adversarial = "https://a/" * 10000
        pem_adversarial = "-----BEGIN RSA PRIVATE KEY-----\n" * 3000

        t0 = time.perf_counter()
        out_wh = redact.redact_credentials(webhook_adversarial)
        dt_wh = time.perf_counter() - t0
        self.assertLess(dt_wh, 0.2, f"webhook redaction too slow: {dt_wh:.3f}s")
        self.assertEqual(out_wh, webhook_adversarial)

        t1 = time.perf_counter()
        out_pem = redact.redact_credentials(pem_adversarial)
        dt_pem = time.perf_counter() - t1
        self.assertLess(dt_pem, 0.2, f"PEM redaction too slow: {dt_pem:.3f}s")
        self.assertEqual(out_pem, "[PRIVATE_KEY]")

        # Functional assertions for real webhooks and multi-block PEMs
        self.assertEqual(
            redact.redact_credentials("post https://corp.example/api/webhook/abc123 done"),
            "post [WEBHOOK] done",
        )
        multi_pem = (
            "A -----BEGIN RSA PRIVATE KEY-----\nSECRET1\n-----END RSA PRIVATE KEY----- "
            "B -----BEGIN EC PRIVATE KEY-----\nSECRET2\n-----END EC PRIVATE KEY----- C"
        )
        cleaned = redact.redact_credentials(multi_pem)
        self.assertEqual(cleaned, "A [PRIVATE_KEY] B [PRIVATE_KEY] C")


class TestP004PlainEncodingDetection(unittest.TestCase):
    """P0-04: single corrupt UTF-8 byte in plain .jsonl stays utf-8 instead of garbling as gb18030."""

    def test_plain_utf8_with_single_bad_byte_keeps_utf8_and_chinese(self):
        chinese = "修复构建脚本报错，不要修改配置文件。"
        body = ('{"type":"session","version":4,"id":"s1"}\n'
                + ('{"type":"user/message","seq":1,"data":{"content":"' + chinese + '"}}\n') * 12).encode("utf-8")
        # Inject one invalid UTF-8 byte in the middle
        corrupted = body[:45] + b"\x80" + body[45:]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "corrupt_utf8.jsonl"
            path.write_bytes(corrupted)
            with reader.open_text(str(path)) as (fh, meta):
                text = fh.read()
        self.assertEqual(meta["decoder"], "utf-8")
        self.assertIn(chinese, text)

    def test_pure_gb18030_including_after_64k_ascii_header_detected(self):
        chinese = "构建脚本日志正文中文内容测试"
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "plain_gb.txt"
            p1.write_bytes((chinese + "\n").encode("gb18030"))
            self.assertEqual(reader._detect_encoding(p1), "gb18030")

            p2 = Path(tmp) / "long_ascii_then_gb.txt"
            p2.write_bytes((b"A" * (70 * 1024)) + (chinese * 30).encode("gb18030"))
            self.assertEqual(reader._detect_encoding(p2), "gb18030")


class TestP005ScanPiiRedaction(unittest.TestCase):
    """P0-05: cli.scan() redacts all PII categories in addition to credentials."""

    def test_scan_python_api_redacts_email_phone_idcard_ip_user_and_secret(self):
        events = [
            {"type": "session", "version": 4, "id": "pii-1", "cwd": r"C:\Users\alice\work\proj"},
            {"type": "turn/start", "seq": 1, "time": BASE_MS, "data": {"turn": 1}},
            {"type": "user/message", "seq": 2, "time": BASE_MS + 100,
             "data": {"source": {"kind": "user"},
                      "content": r"联系 alice@corp.com 手机 13812345678 身份证 110101199001011234 内网 192.168.1.50 密钥 sk-abcdefghijklmnop1234 路径 C:\Users\alice\a.txt"}},
            {"type": "turn/end", "seq": 3, "time": BASE_MS + 200, "data": {"turn": 1, "reason": {"kind": "completed"}}},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_jsonl(Path(tmp) / "pii.jsonl", events)
            rep, ev, meta = cli.scan(str(path))
        blob = json.dumps((rep, ev, meta), ensure_ascii=False)
        for leak in ("alice@corp.com", "13812345678", "110101199001011234", "192.168.1.50", "sk-abcdefghijklmnop1234", r"\Users\alice"):
            self.assertNotIn(leak, blob, f"PII/secret leaked from cli.scan(): {leak}")


class TestP101TimestampParsing(unittest.TestCase):
    """P1-01: Python 3.9/3.10 nanosecond/non-standard ISO-8601 & integer seconds normalization."""

    def test_nanosecond_short_fraction_lowercase_z_offset_and_epoch_seconds(self):
        ts_nano = model.parse_timestamp_ms("2026-12-01T10:00:00.123456789Z")
        ts_short = model.parse_timestamp_ms("2026-12-01T10:00:00.12Z")
        ts_low_z = model.parse_timestamp_ms("2026-12-01T10:00:00z")
        ts_no_colon = model.parse_timestamp_ms("2026-12-01T18:00:00+0800")
        self.assertIsNotNone(ts_nano)
        self.assertIsNotNone(ts_short)
        self.assertEqual(ts_low_z, ts_no_colon)
        self.assertEqual(ts_nano - ts_low_z, 123)
        self.assertEqual(ts_short - ts_low_z, 120)
        self.assertEqual(adapters._parse_ts_ms("2026-12-01T10:00:00.123456789z"), ts_nano)

        # 10-digit integer epoch seconds -> ms
        _t, _d, _s, ts_sec = model.event_meta({"type": "x", "time": 1764400000})
        self.assertEqual(ts_sec, 1764400000000)
        # ISO string in event_meta
        _t, _d, _s, ts_iso = model.event_meta({"type": "x", "time": "2026-12-01T10:00:00.123456789Z"})
        self.assertEqual(ts_iso, ts_nano)
        # Relative synthetic ms stays ms
        _t, _d, _s, ts_rel = model.event_meta({"type": "x", "time": 1000})
        self.assertEqual(ts_rel, 1000)


class TestP102R12R19Constraints(unittest.TestCase):
    """P1-02: large write args, English period handling, extensionless Makefile, and >18 constraints quota."""

    def test_large_content_before_path_still_triggers_r19(self):
        an = dsh.DshAnalyser()
        events = [
            {"type": "session", "seq": 1, "time": 1000, "data": {"id": "s"}},
            {"type": "user/message", "seq": 2, "time": 1001, "data": {"source": {"kind": "user"}, "content": "禁止修改 data/secret.csv"}},
            {"type": "compaction/start", "seq": 3, "time": 1002, "data": {"compactionId": "c1"}},
            {"type": "compaction/end", "seq": 4, "time": 1003, "data": {"compactionId": "c1"}},
            {"type": "tool/call", "seq": 5, "time": 1004,
             "data": {"callId": "k1", "name": "write",
                      "arguments": json.dumps({"content": "A" * 500, "path": "data/secret.csv"})}},
            {"type": "tool/result", "seq": 6, "time": 1005,
             "data": {"message": {"toolCallId": "k1", "isError": False, "content": "ok"}}},
        ]
        for idx, ev in enumerate(events, 1):
            ev["_line"] = idx
            an.feed(ev)
        rep = an.report()
        self.assertEqual(len(rep["constraint_conflicts"]), 1)
        ev_res = rules.evaluate(rep)
        self.assertIn("R19", {f["id"] for f in ev_res["findings"]})

    def test_english_period_sentence_boundary_and_extensionless_makefile(self):
        text = "Do not modify data/config.json. Write results to output/a.txt."
        self.assertEqual(dsh.DshAnalyser._forbidden_paths(text), ["data/config.json"])
        self.assertTrue(dsh.DshAnalyser._path_hit("data/config.json", '{"path":"data/config.json"}'))

        self.assertEqual(dsh.DshAnalyser._norm_tokens(["Makefile"]), ["Makefile"])
        self.assertEqual(dsh.DshAnalyser._forbidden_paths("禁止修改 Makefile"), ["Makefile"])
        self.assertTrue(dsh.DshAnalyser._path_hit("Makefile", '{"path":"Makefile"}'))

    def test_20th_user_constraint_not_dropped_by_18_quota(self):
        an = dsh.DshAnalyser()
        events = [{"type": "session", "seq": 1, "time": 1000, "data": {"id": "s"}}]
        seq = 2
        for i in range(1, 20):
            events.append({"type": "user/message", "seq": seq, "time": 1000 + seq,
                           "data": {"source": {"kind": "user"}, "content": f"必须遵守第 {i} 条约束规范"}})
            seq += 1
        # 20th constraint bans data/late.txt
        events.append({"type": "user/message", "seq": seq, "time": 1000 + seq,
                       "data": {"source": {"kind": "user"}, "content": "禁止修改 data/late.txt"}})
        seq += 1
        events.append({"type": "compaction/start", "seq": seq, "time": 1000 + seq, "data": {"compactionId": "c1"}})
        seq += 1
        events.append({"type": "compaction/end", "seq": seq, "time": 1000 + seq, "data": {"compactionId": "c1"}})
        seq += 1
        events.append({"type": "tool/call", "seq": seq, "time": 1000 + seq,
                       "data": {"callId": "k1", "name": "write", "arguments": '{"path":"data/late.txt"}'}})
        seq += 1
        events.append({"type": "tool/result", "seq": seq, "time": 1000 + seq,
                       "data": {"message": {"toolCallId": "k1", "isError": False, "content": "ok"}}})
        for idx, ev in enumerate(events, 1):
            ev["_line"] = idx
            an.feed(ev)
        rep = an.report()
        self.assertEqual(len(rep["constraint_conflicts"]), 1)
        ev_res = rules.evaluate(rep)
        by_id = {f["id"]: f for f in ev_res["findings"]}
        self.assertIn("R19", by_id)
        self.assertIn("R12", by_id)
        self.assertIn("20 条", by_id["R12"]["detail"])


class TestP103AdapterStateMachines(unittest.TestCase):
    """P1-03: Claude Code streaming aggregation, AGY RUNNING/CANCELLED, Codex step/output/exit_code."""

    def test_claude_streamed_message_id_aggregates_usage_and_parallel_calls(self):
        records = [
            {"type": "user", "sessionId": "cc-s", "timestamp": "2026-12-01T10:00:00Z",
             "message": {"role": "user", "content": "<system-reminder>injected context</system-reminder>"}},
            {"type": "user", "sessionId": "cc-s", "timestamp": "2026-12-01T10:00:01Z",
             "message": {"role": "user", "content": "检查代码"}},
            {"type": "assistant", "sessionId": "cc-s", "timestamp": "2026-12-01T10:00:02Z",
             "message": {"id": "msg_01", "role": "assistant", "model": "claude-sonnet-4-5",
                         "usage": {"input_tokens": 2000, "cache_read_input_tokens": 8000, "output_tokens": 50},
                         "content": [{"type": "thinking", "thinking": "..."}]}},
            {"type": "assistant", "sessionId": "cc-s", "timestamp": "2026-12-01T10:00:03Z",
             "message": {"id": "msg_01", "role": "assistant", "model": "claude-sonnet-4-5",
                         "usage": {"input_tokens": 2000, "cache_read_input_tokens": 8000, "output_tokens": 150},
                         "content": [{"type": "tool_use", "id": "tu1", "name": "Read", "input": {"file_path": "a.py"}}]}},
            {"type": "assistant", "sessionId": "cc-s", "timestamp": "2026-12-01T10:00:04Z",
             "message": {"id": "msg_01", "role": "assistant", "model": "claude-sonnet-4-5",
                         "usage": {"input_tokens": 2000, "cache_read_input_tokens": 8000, "output_tokens": 250},
                         "content": [{"type": "tool_use", "id": "tu2", "name": "Read", "input": {"file_path": "b.py"}}]}},
            {"type": "user", "sessionId": "cc-s", "timestamp": "2026-12-01T10:00:05Z",
             "message": {"role": "user", "content": [
                 {"type": "tool_result", "tool_use_id": "tu1", "is_error": False, "content": "ok"},
                 {"type": "tool_result", "tool_use_id": "tu2", "is_error": False, "content": "ok"},
             ]}},
            {"type": "user", "sessionId": "cc-s", "timestamp": "2026-12-01T10:00:06Z",
             "message": {"role": "user", "content": "[Request interrupted by user for tool use]"}},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_jsonl(Path(tmp) / "cc.jsonl", records)
            rep, _, _ = cli.scan(str(path))
        self.assertEqual(rep["counts"]["llm_calls"], 1)
        self.assertEqual(rep["counts"]["steps"], 1)
        self.assertEqual(rep["serial"]["one_call_steps"], 0)
        self.assertEqual(rep["usage"]["prompt_total"], 10000)
        self.assertEqual(rep["usage"]["output_total"], 250)
        self.assertEqual(rep["counts"]["injected_messages"], 1)
        self.assertEqual(rep["counts"]["user_messages"], 1)
        self.assertEqual(rep["turn_reasons"].get("aborted"), 1)

    def test_antigravity_skips_running_and_preserves_mid_session_cancelled(self):
        records = [
            {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "created_at": "2026-12-02T05:00:00Z", "content": "第一轮"},
            {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "created_at": "2026-12-02T05:00:01Z",
             "tool_calls": [
                 {"id": "tc1", "name": "read_file", "args": {"Path": "a.py"}},
                 {"id": "tc2", "name": "run_command", "args": {"CommandLine": "pytest"}},
             ]},
            {"step_index": 2, "type": "GENERIC", "status": "RUNNING", "created_at": "2026-12-02T05:00:02Z", "content": "running..."},
            {"step_index": 3, "type": "GENERIC", "status": "DONE", "created_at": "2026-12-02T05:00:03Z", "content": "file ok"},
            {"step_index": 4, "type": "GENERIC", "status": "ERROR", "created_at": "2026-12-02T05:00:04Z", "content": "cmd failed"},
            {"step_index": 5, "type": "PLANNER_RESPONSE", "status": "CANCELLED", "created_at": "2026-12-02T05:00:05Z", "content": ""},
            {"step_index": 6, "type": "USER_INPUT", "status": "DONE", "created_at": "2026-12-02T05:00:10Z", "content": "第二轮"},
            {"step_index": 7, "type": "PLANNER_RESPONSE", "status": "DONE", "created_at": "2026-12-02T05:00:11Z", "content": "done"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_jsonl(Path(tmp) / "transcript.jsonl", records)
            rep, _, _ = cli.scan(str(path))
        by_tool = {t["name"]: t["errors"] for t in rep["tools_all"]}
        self.assertEqual(by_tool["read_file"], 0)
        self.assertEqual(by_tool["run_command"], 1)
        self.assertEqual(rep["turn_reasons"], {"aborted": 1, "completed": 1})

    def test_codex_single_turn_no_step_inflation_and_exit_code_boundaries(self):
        records = [
            {"timestamp": "2026-12-01T11:00:00Z", "type": "session_meta", "payload": {"id": "cx-s1", "originator": "codex"}},
            {"timestamp": "2026-12-01T11:00:01Z", "type": "event_msg", "payload": {"type": "user_message", "message": "run"}},
            {"timestamp": "2026-12-01T11:00:02Z", "type": "response_item", "payload": {"type": "message", "role": "assistant", "content": "running"}},
            {"timestamp": "2026-12-01T11:00:03Z", "type": "event_msg", "payload": {
                "type": "token_count",
                "info": {"last_token_usage": {
                    "input_tokens": 1000, "cached_input_tokens": 800,
                    "output_tokens": 50, "reasoning_output_tokens": 30, "total_tokens": 1050,
                }},
            }},
            # Duplicate identical token_count snapshot should be ignored
            {"timestamp": "2026-12-01T11:00:03.500Z", "type": "event_msg", "payload": {
                "type": "token_count",
                "info": {"last_token_usage": {
                    "input_tokens": 1000, "cached_input_tokens": 800,
                    "output_tokens": 50, "reasoning_output_tokens": 30, "total_tokens": 1050,
                }},
            }},
            {"timestamp": "2026-12-01T11:00:04Z", "type": "response_item",
             "payload": {"type": "function_call", "call_id": "c1", "name": "shell", "arguments": '{"cmd":"pytest"}'}},
            {"timestamp": "2026-12-01T11:00:05Z", "type": "response_item",
             "payload": {"type": "function_call_output", "call_id": "c1", "output": "ok"}},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_jsonl(Path(tmp) / "rollout.jsonl", records)
            rep, _, _ = cli.scan(str(path))
        self.assertEqual(rep["counts"]["llm_calls"], 1)
        self.assertEqual(rep["counts"]["steps"], 1)
        self.assertEqual(rep["usage"]["output_total"], 50)

        # Exit code checks: >400 char tail detected; benign mid-stdout ignored; explicit Exit code 0 wins
        self.assertTrue(adapters._codex_output_is_error(("x" * 500) + "\nExit code: 1", {}))
        self.assertFalse(adapters._codex_output_is_error("Running log...\nExit code: 1\nAll checks passed", {}))
        self.assertFalse(adapters._codex_output_is_error("Exit code: 0\nWall time: 0.1s\nOutput:\nExit code: 1", {}))


class TestP104R13InFlightAndTimestamps(unittest.TestCase):
    """P1-04: R13 breaks across turns, parallel in-flight calls, and non-negative span_s on out-of-order timestamps."""

    def test_cross_turn_single_reads_do_not_trigger_r13(self):
        an = dsh.DshAnalyser()
        events = [{"type": "session", "seq": 1, "time": BASE_MS, "data": {"id": "s"}}]
        seq = 2
        for turn in range(1, 6):
            events.append({"type": "turn/start", "seq": seq, "time": BASE_MS + seq * 100, "data": {"turn": turn}})
            seq += 1
            events.append({"type": "step/start", "seq": seq, "time": BASE_MS + seq * 100, "data": {"turn": turn, "step": 1}})
            seq += 1
            events.append({"type": "tool/call", "seq": seq, "time": BASE_MS + seq * 100,
                           "data": {"turn": turn, "step": 1, "callId": f"c{turn}", "name": "read", "arguments": f'{{"path":"f{turn}.py"}}'}})
            seq += 1
            events.append({"type": "tool/result", "seq": seq, "time": BASE_MS + seq * 100,
                           "data": {"message": {"toolCallId": f"c{turn}", "isError": False, "content": "ok"}}})
            seq += 1
            events.append({"type": "turn/end", "seq": seq, "time": BASE_MS + seq * 100,
                           "data": {"turn": turn, "reason": {"kind": "completed"}}})
            seq += 1
        for idx, ev in enumerate(events, 1):
            ev["_line"] = idx
            an.feed(ev)
        rep = an.report()
        self.assertIsNone(rep["serial"]["longest_readonly_window"])
        ev_res = rules.evaluate(rep)
        self.assertNotIn("R13", {f["id"] for f in ev_res["findings"]})

    def test_multi_tool_same_turn_readonly_window_wording(self):
        rep = rules._normalise({
            "adequacy": {"verdict": "ok"},
            "serial": {"longest_readonly_window": {
                "length": 4, "tool": "glob", "tools": ["glob", "grep", "read"],
                "from_turn": 1, "to_turn": 1, "from_step": 1, "to_step": 4, "line": 10, "seq": 9,
            }},
        })
        finding = rules.r13(rep, dict(rules.DEFAULTS))
        self.assertIsNotNone(finding)
        self.assertNotIn("同一工具", finding["detail"])
        self.assertIn("`glob`/`grep`/`read`", finding["detail"])

    def test_parallel_in_flight_calls_and_out_of_order_timestamps(self):
        an = dsh.DshAnalyser()
        events = [
            {"type": "session", "seq": 1, "time": 2000, "data": {"id": "s"}},
            {"type": "turn/start", "seq": 2, "time": 1000, "data": {"turn": 1}},
            {"type": "tool/call", "seq": 3, "time": 1005, "data": {"turn": 1, "step": 1, "callId": "k1", "name": "read", "arguments": "{}"}},
            {"type": "tool/call", "seq": 4, "time": 1000, "data": {"turn": 1, "step": 1, "callId": "k2", "name": "grep", "arguments": "{}"}},
        ]
        for idx, ev in enumerate(events, 1):
            ev["_line"] = idx
            an.feed(ev)
        rep = an.report()
        self.assertEqual(rep["integrity"]["in_flight"], 2)
        self.assertEqual(rep["integrity"]["calls_without_result"], 0)
        self.assertGreaterEqual(rep["session"]["span_s"], 0.0)
        self.assertEqual(rep["session"]["span_s"], 1.0)


class TestP105RedactPaths(unittest.TestCase):
    """P1-05: --redact-paths preserves slash commands & error suffixes while masking space Windows filenames."""

    def test_mask_paths_slash_commands_error_lines_and_win_space_filenames(self):
        self.assertEqual(cli.mask_paths("user ran `/plan` and `/compact`"), "user ran `/plan` and `/compact`")
        self.assertEqual(cli.mask_paths("/plan 重构登录模块"), "/plan 重构登录模块")
        self.assertEqual(
            cli.mask_paths("/app/main.py:42: SyntaxError: bad token"),
            "<path>:42: SyntaxError: bad token",
        )
        self.assertEqual(
            cli.mask_paths(r"failed on C:\Users\alice\my dir\my secret file.txt done"),
            "failed on <path> done",
        )
        self.assertEqual(
            cli.mask_paths(r"copy C:\dir\a.txt and b.txt"),
            "copy <path> and b.txt",
        )

    def test_cli_redact_paths_e2e_keeps_slash_user_msg_and_error_suffix(self):
        events = [
            {"type": "session", "version": 4, "id": "rp-1", "cwd": r"C:\Users\alice\my dir\repo"},
            {"type": "turn/start", "seq": 1, "time": BASE_MS, "data": {"turn": 1}},
            {"type": "user/message", "seq": 2, "time": BASE_MS + 100,
             "data": {"source": {"kind": "user"}, "content": "/plan 重构登录模块"}},
            {"type": "tool/call", "seq": 3, "time": BASE_MS + 200,
             "data": {"turn": 1, "step": 1, "callId": "c1", "name": "bash", "arguments": '{"cmd":"pytest"}'}},
            {"type": "tool/result", "seq": 4, "time": BASE_MS + 300,
             "data": {"message": {"toolCallId": "c1", "isError": True,
                                  "content": "/app/main.py:42: SyntaxError: bad token"}}},
            {"type": "turn/end", "seq": 5, "time": BASE_MS + 400, "data": {"turn": 1, "reason": {"kind": "completed"}}},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_jsonl(Path(tmp) / "rp.jsonl", events)
            out = io.StringIO()
            err = io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = cli.main([str(path), "--format", "json", "--redact-paths"])
        self.assertEqual(rc, 0, err.getvalue())
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["meta"]["path"], "<path>")
        self.assertEqual(payload["report"]["session"]["cwd"], "<path>")
        self.assertEqual(payload["report"]["users"][0]["text"], "/plan 重构登录模块")
        err_cluster = payload["report"]["error_clusters"][0]["error"]
        self.assertIn("<path>:42: SyntaxError", err_cluster)


class TestP106CredentialCoverageAndFalsePositives(unittest.TestCase):
    """P1-06: all 9 audited redaction gap and false-positive cases."""

    def test_nine_audited_samples(self):
        leaks = [
            ('密码是 "MySecret1234"', "MySecret1234"),
            ("密码：「AbcDef999」", "AbcDef999"),
            ("curl -ualice:SuperSecret99 https://api.example.com", "SuperSecret99"),
            ("curl --user=alice:SuperSecret99 https://api.example.com", "SuperSecret99"),
            ("curl -X POST " + ("-H 'X-Pad: 1234567890' " * 15) + "-u alice:SuperSecret99 https://api.example.com", "SuperSecret99"),
            ("token pypi-AgEIcHlwaS5vcmcCJDEyMzQ1Njc4OTBhYmNkZWZnaGlqa2xtbg", "cHlwaS5vcmc"),
            ("sendgrid SG.abcdefghijklmnopqrstuv.1234567890abcdefghijkl", "abcdefghijklmnopqrstuv"),
            ("slack xapp-1-A0123456789-9876543210-secretvalue", "secretvalue"),
            (r"C:\Users\John Doe\project\file.py", "John Doe"),
        ]
        for sample, sentinel in leaks:
            with self.subTest(sample=sample[:40]):
                cleaned = redact.redact_str(sample)
                self.assertNotIn(sentinel, cleaned, f"leaked {sentinel!r} in {cleaned!r}")

        # URL port + email query param must NOT redact port as password
        url_port_email = "https://example.com:8443?contact=alice@example.com"
        cleaned_url = redact.redact_str(url_port_email)
        self.assertIn("https://example.com:8443?contact=[EMAIL]", cleaned_url)
        self.assertNotIn("[REDACTED]", cleaned_url)

        # Query string api_key must stop at `&` and preserve trailing params
        qs = "https://api.example.com/v1?api_key=secret123456&page=2&sort=asc"
        self.assertEqual(
            redact.redact_str(qs),
            "https://api.example.com/v1?api_key=[REDACTED]&page=2&sort=asc",
        )

        # Space username redaction must not bleed across sentences into another path
        two_paths = r"open C:\Users\alice and /home/bob/file.txt"
        self.assertEqual(redact.redact_str(two_paths), r"open C:\Users\[USER] and /home/[USER]/file.txt")


class TestP107DecompressorSecurityAndZstdSpeed(unittest.TestCase):
    """P1-07: POSIX symlink rejection, Node windowLogMax cap, and zero-copy zstd frame verification."""

    def test_node_zstd_script_sets_window_log_max(self):
        self.assertIn("ZSTD_d_windowLogMax", reader.NODE_ZSTD_SCRIPT)

    def test_decompressor_file_rejects_symlink_pointing_outside_trusted_dir(self):
        untrusted_target = Path("/tmp/evil/zstd")
        with patch.object(reader.os.path, "realpath", return_value=str(untrusted_target)), \
             patch.object(reader, "_is_trusted_decompressor_dir", return_value=False):
            self.assertFalse(reader._is_trusted_decompressor_file(Path("/usr/local/bin/zstd")))

    def test_posix_decompressor_file_rejects_non_root_or_group_writable(self):
        fake_non_root = os.stat_result((stat.S_IFREG | 0o755, 0, 0, 1, 1000, 1000, 0, 0, 0, 0))
        fake_writable = os.stat_result((stat.S_IFREG | 0o775, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        target = Path("/usr/bin/zstd")
        path_cls = type(target)
        with patch.object(reader, "Path", path_cls), \
             patch.object(reader.os, "name", "posix"), \
             patch.object(reader, "_is_trusted_decompressor_dir", return_value=True):
            with patch.object(reader.os, "stat", return_value=fake_non_root):
                self.assertFalse(reader._is_trusted_decompressor_file(target))
            with patch.object(reader.os, "stat", return_value=fake_writable):
                self.assertFalse(reader._is_trusted_decompressor_file(target))

    def test_200_frame_zstd_fast_and_catches_checksum_truncation(self):
        try:
            import zstandard as zstd
        except ImportError:
            self.skipTest("zstandard not installed")
        cctx = zstd.ZstdCompressor(level=3, write_checksum=True)
        frames = [cctx.compress(('{"seq":%d,"data":"%s"}\n' % (i, "A" * 4000)).encode()) for i in range(200)]
        raw = b"".join(frames)
        t0 = time.perf_counter()
        out, dec = reader.decompress_zstd(raw)
        elapsed = time.perf_counter() - t0
        self.assertEqual(dec, "zstandard")
        self.assertGreater(len(out), 800000)
        self.assertLess(elapsed, 2.5, f"200-frame zstd too slow: {elapsed:.3f}s")
        # 1-byte truncated checksum at end must still be rejected
        with self.assertRaisesRegex(reader.ReaderError, "损坏或截断"):
            reader.decompress_zstd(raw[:-1])


class TestP108RuleLedgerAndGenericEngine(unittest.TestCase):
    """P1-08: rule error ledger consistency, R08/generic skips, R04 empty turn filter, generic Chinese repeats & R15."""

    def test_rule_error_excluded_from_passed_ids(self):
        def boom(_rep, _th):
            raise RuntimeError("synthetic failure")

        boom.__name__ = "r06"
        patched_rules = tuple(boom if fn.__name__ == "r06" else fn for fn in rules.RULES)
        with patch.object(rules, "RULES", patched_rules):
            ev = rules.evaluate({"format": "dsh-v4"})
        summary = ev["summary"]
        self.assertEqual(len(ev["rule_errors"]), 1)
        self.assertNotIn("R06", summary["passed_ids"])
        self.assertEqual(len(summary["passed_ids"]), summary["passed"])

    def test_r08_skips_when_zero_usage_samples(self):
        res = rules.r08(rules._normalise({"usage": {"samples": 0}}), dict(rules.DEFAULTS))
        self.assertIsNotNone(res)
        self.assertTrue(res.get("skipped"))

    def test_r04_filters_empty_turns(self):
        rep = rules._normalise({
            "format": "dsh-v4",
            "counts": {"turns": 10},
            "turn_reasons": {"aborted": 3, "completed": 7},
            "turns": [
                {"turn": 1, "reason": "aborted", "line": 1, "peak_prompt": 0, "steps": 0, "calls": 0},
                {"turn": 2, "reason": "aborted", "line": 2, "peak_prompt": 0, "steps": 0, "calls": 0},
                {"turn": 3, "reason": "aborted", "line": 3, "peak_prompt": 100, "steps": 1, "calls": 1},
                *[{"turn": i, "reason": "completed", "line": i, "peak_prompt": 100, "steps": 1, "calls": 1}
                  for i in range(4, 11)],
            ],
        })
        # Active turns = 8, active aborted = 1 -> 12.5% < 20% and small sample (<10) with aborted<2 -> None
        self.assertIsNone(rules.r04(rep, dict(rules.DEFAULTS)))

    def test_generic_skips_chinese_repeats_top_unsliced_soft_signal_and_r15_evidence(self):
        big_out = "Z" * 25000
        dup_zh = "请把报错日志整理成结构化清单并保留原始行号"
        events = [
            {"role": "user", "content": dup_zh, "_line": 1},
            {"role": "user", "content": dup_zh, "_line": 2},
            {"role": "tool", "name": "fetch", "args": {"u": 1}, "status": "error", "content": big_out, "_line": 3},
            {"role": "tool", "name": "fetch", "args": {"u": 1}, "status": "error", "content": "err", "_line": 4},
        ]
        rep = generic.analyse_generic(events, top=1)
        # No pre-slicing by top=1
        self.assertEqual(len(rep["loops"]), 1)
        self.assertEqual(len(rep["user_repeats"]), 1)
        self.assertEqual(rep["user_repeats"][0]["from_text"], dup_zh)
        # Small sample (2 < 20) error rate signal downgraded to soft
        rate_sigs = [s for s in rep["signals"] if s["label"] == "显式失败状态偏多"]
        self.assertEqual(len(rate_sigs), 1)
        self.assertEqual(rate_sigs[0]["severity"], "soft")
        # largest_result populated for R15
        self.assertEqual(rep["largest_result"]["line"], 3)
        self.assertEqual(rep["largest_result"]["tool"], "fetch")
        self.assertEqual(rep["largest_result"]["chars"], 25000)

        ev = rules.evaluate(rep)
        fired = {f["id"]: f for f in ev["findings"]}
        skipped = {s["id"] for s in ev["skipped"]}
        self.assertIn("R11", fired)
        self.assertIn("R15", fired)
        self.assertIn("25000 字符（fetch）", fired["R15"]["evidence"][0]["quote"])
        self.assertEqual(fired["R15"]["evidence"][0]["line"], 3)
        for rid in ("R01", "R03", "R04", "R05", "R06", "R07", "R08", "R09", "R10", "R12", "R13", "R14", "R19", "R20"):
            self.assertIn(rid, skipped, f"generic should skip {rid}")


class TestP2Fixes(unittest.TestCase):
    """P2-01, P2-03, P2-05: SECURITY.md, render code spans & _more, BOM config, flat child isError."""

    def test_security_md_has_no_github_template_placeholders(self):
        text = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
        self.assertNotIn("Use this section", text)
        self.assertNotIn("5.1.x", text)
        self.assertIn("0.5.x", text)

    def test_render_code_span_preserves_underscores_and_blocks_html(self):
        self.assertEqual(render._code_span("_internal_tool"), "`_internal_tool`")
        self.assertEqual(render._code_span("a`b"), "``a`b``")
        escaped = render._code_span("<script>alert(1)</script>")
        self.assertNotIn("<script>", escaped)

        rep = {
            "tools": [{"name": "_internal_tool", "calls": 1, "errors": 0, "error_pct": 0.0, "paired": 1}],
            "tools_all": [{"name": "_internal_tool", "calls": 1, "errors": 0, "error_pct": 0.0, "paired": 1}],
            "ptc": {"calls": 3, "roots": 1, "tools": [
                {"name": "p1", "calls": 2, "errors": 0},
                {"name": "p2", "calls": 1, "errors": 0},
            ]},
        }
        body = render._tools(rep, top=1)
        self.assertIn("`_internal_tool`", body)
        self.assertNotIn("`&#95;internal_tool`", body)
        self.assertIn("共 2 个子工具，仅显示前 1 个子工具", body)

        jobs_body = render._jobs({"jobs": [
            {"line": 1, "kind": "bg", "label": "j1", "status": "completed"},
            {"line": 2, "kind": "bg", "label": "j2", "status": "completed"},
        ]}, top=1)
        self.assertIn("共 2 条，仅显示前 1 条", jobs_body)

    def test_load_config_accepts_utf8_bom(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "bom_cfg.json"
            cfg.write_bytes(b"\xef\xbb\xbf" + json.dumps({"top": 5, "error_rate_high": 0.2}).encode("utf-8"))
            loaded = cli.load_config(str(cfg))
        self.assertEqual(loaded["top"], 5)
        self.assertEqual(loaded["error_rate_high"], 0.2)

    def test_child_stats_counts_flat_is_error(self):
        events = [
            {"type": "session", "version": 4, "id": "child-1"},
            {"type": "turn/start", "seq": 1, "time": BASE_MS, "data": {"turn": 1}},
            {"type": "tool/call", "seq": 2, "time": BASE_MS + 100, "data": {"callId": "c1", "name": "bash", "arguments": "{}"}},
            {"type": "tool/result", "seq": 3, "time": BASE_MS + 200, "data": {"toolCallId": "c1", "isError": True, "content": "boom"}},
            {"type": "turn/end", "seq": 4, "time": BASE_MS + 300, "data": {"turn": 1, "reason": {"kind": "completed"}}},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_jsonl(Path(tmp) / "child.jsonl", events)
            stats = cli._child_stats(path)
        self.assertEqual(stats["tool_calls"], 1)
        self.assertEqual(stats["tool_errors"], 1)


class TestFullRepoAuditFixes(unittest.TestCase):
    """回归测试：覆盖全仓审计发现的 CLI/脱敏/解析/引擎边界缺陷。"""

    def test_out_refuses_overwriting_input_and_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = _write_jsonl(Path(tmp) / "session.jsonl", [
                {"type": "session", "version": 4, "id": "s1"},
                {"type": "user/message", "seq": 1, "time": BASE_MS, "data": {"text": "hello"}},
            ])
            cfg = Path(tmp) / "cfg.json"
            cfg.write_text('{"top": 5}', encoding="utf-8")
            original_log = log.read_text(encoding="utf-8")
            original_cfg = cfg.read_text(encoding="utf-8")

            err = io.StringIO()
            with redirect_stderr(err):
                rc1 = cli.main([str(log), "--out", str(log)])
            self.assertEqual(rc1, 1)
            self.assertIn("OUTPUT", err.getvalue())
            self.assertEqual(log.read_text(encoding="utf-8"), original_log)

            err2 = io.StringIO()
            with redirect_stderr(err2):
                rc2 = cli.main([str(log), "--config", str(cfg), "--out", str(cfg)])
            self.assertEqual(rc2, 1)
            self.assertIn("OUTPUT", err2.getvalue())
            self.assertEqual(cfg.read_text(encoding="utf-8"), original_cfg)

    def test_pre_epoch_iso_timestamp_returns_none_or_int_without_oserror(self):
        # Windows CPython 对 1970 前 ISO 时间调用 .timestamp() 抛 OSError，必须安全处理
        res = model.parse_timestamp_ms("0001-01-01T00:00:00Z")
        self.assertTrue(res is None or isinstance(res, int))

    def test_generic_redacts_before_clipping_boundary_secret(self):
        secret = "AIzaSy" + "A" * 33
        events = [
            {"role": "user", "text": ("x" * 280) + " " + secret + " tail"},
            {"tool": "bash", "is_error": True, "text": ("e" * 380) + " " + secret + " end"},
        ]
        rep = generic.analyse_generic(events, mask_credentials=True)
        self.assertNotIn("AIzaSy", rep["users"][0]["text"])
        self.assertIn("[GOOGLE_KEY]", rep["users"][0]["text"])
        self.assertNotIn("AIzaSy", rep["error_clusters"][0]["error"])

    def test_redact_zero_width_credential_key_and_lowercase_win_user(self):
        payload = json.dumps({"api\u200b_key": "super_secret_token_999"})
        cleaned = redact.redact(payload)
        self.assertNotIn("super_secret_token_999", cleaned)
        self.assertIn("[REDACTED]", cleaned)
        self.assertEqual(redact.redact_str(r"c:\users\alice\project\a.py"), r"c:\users\[USER]\project\a.py")

    def test_corrupt_first_jsonl_line_preserves_structured_events(self):
        buf = io.StringIO('{"broken": \n{"type": "session", "version": 4, "id": "ok"}\n')
        meta = {"bad_lines": 0}
        events = list(model.iter_events(buf, meta))
        self.assertEqual(meta["syntax"], "jsonl")
        self.assertEqual(meta["bad_lines"], 1)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["id"], "ok")

    def test_dsh_non_dict_nested_fields_do_not_crash(self):
        events = [
            {"type": "session", "version": 4, "id": "s1"},
            {"type": "request/header", "seq": 1, "time": BASE_MS, "data": {"header": "bad"}},
            {"type": "request/header", "seq": 2, "time": BASE_MS + 1,
             "data": {"header": {"config": "bad", "tools": [{"function": "bad"}]}}},
            {"type": "assistant/attempt", "seq": 3, "time": BASE_MS + 2,
             "data": {"stream": {"c": [{"type": "finish", "reason": "rate_limit"}]}}},
            {"type": "llm/retry", "seq": 4, "time": BASE_MS + 3, "data": {"failure": "timeout"}},
        ]
        analyser = dsh.DshAnalyser()
        for ev in events:
            analyser.feed(ev)
        rep = analyser.report()
        self.assertEqual(len(rep["attempt_errors"]), 1)
        self.assertEqual(len(rep["retries"]), 1)

    def test_r19_constraint_conflict_deduplicated_across_multiple_compactions(self):
        events = [
            {"type": "session", "version": 4, "id": "s1"},
            {"type": "turn/start", "seq": 1, "time": BASE_MS, "data": {"turn": 1}},
            {"type": "user/message", "seq": 2, "time": BASE_MS + 10,
             "data": {"message": {"role": "user", "content": "不要修改 config/prod.yaml 文件，绝对禁止动它。"}}},
            {"type": "compaction/start", "seq": 3, "time": BASE_MS + 20, "data": {"compactionId": "c1"}},
            {"type": "compaction/end", "seq": 4, "time": BASE_MS + 30, "data": {"compactionId": "c1"}},
            {"type": "compaction/start", "seq": 5, "time": BASE_MS + 40, "data": {"compactionId": "c2"}},
            {"type": "compaction/end", "seq": 6, "time": BASE_MS + 50, "data": {"compactionId": "c2"}},
            {"type": "tool/call", "seq": 7, "time": BASE_MS + 60,
             "data": {"callId": "w1", "name": "write_file", "arguments": '{"path": "config/prod.yaml"}'}},
            {"type": "tool/result", "seq": 8, "time": BASE_MS + 70,
             "data": {"toolCallId": "w1", "isError": False, "content": "ok"}},
            {"type": "turn/end", "seq": 9, "time": BASE_MS + 80, "data": {"turn": 1, "reason": {"kind": "completed"}}},
        ]
        analyser = dsh.DshAnalyser()
        for idx, ev in enumerate(events, 1):
            ev["_line"] = idx
            analyser.feed(ev)
        rep = analyser.report()
        self.assertEqual(len(rep["constraint_conflicts"]), 1)

    def test_link_children_relative_path_and_iso_created_at_and_bad_call_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            parent_dir = ws / "session-parent"
            child_dir = ws / "child-uuid"
            parent_dir.mkdir(parents=True)
            child_dir.mkdir(parents=True)
            _write_jsonl(parent_dir / "session.v4.jsonl", [
                {"type": "session", "version": 4, "id": "p1", "createdAt": "2026-01-01T00:00:00Z"},
            ])
            _write_jsonl(child_dir / "session.v4.jsonl", [
                {"type": "session", "version": 4, "id": "c1", "parentSession": "p1",
                 "createdAt": "2026-01-01T00:00:05Z"},
                {"type": "subagent/descriptor", "seq": 1, "time": BASE_MS,
                 "data": {"label": "helper", "mode": "read"}},
                {"type": "tool/call", "seq": 2, "time": BASE_MS + 10,
                 "data": {"callId": {"nested": 1}, "name": "bash", "arguments": "{}"}},
                {"type": "tool/result", "seq": 3, "time": BASE_MS + 20,
                 "data": {"toolCallId": {"nested": 1}, "isError": True}},
            ])
            prev_cwd = os.getcwd()
            try:
                os.chdir(parent_dir)
                report = {"session": {"id": "p1", "created_at": "2026-01-01T00:00:00Z"}, "delegation_calls": []}
                linked = cli.link_children("session.v4.jsonl", report)
            finally:
                os.chdir(prev_cwd)
        self.assertEqual(len(linked), 1)
        self.assertEqual(linked[0]["matched"], "parentSession")
        self.assertEqual(linked[0]["delta_s"], 5.0)
        self.assertEqual(linked[0]["tool_calls"], 1)

    def test_list_sessions_single_pass_total_consistent(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write_jsonl(Path(tmp) / "a.jsonl", [{"type": "user/message", "data": {"text": "hi"}}])
            out = cli.list_sessions(tmp)
        self.assertIn("共 1 个文件，本次显示 1 个", out)


if __name__ == "__main__":
    unittest.main()

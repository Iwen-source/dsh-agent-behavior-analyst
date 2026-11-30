#!/usr/bin/env python3
"""dsh_log_scan.py 的回归测试（只用标准库）。

运行：
    python -m unittest discover -s tests -v
"""

import importlib.util
import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("dsh_log_scan", ROOT / "scripts" / "dsh_log_scan.py")
scan = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(scan)

EXAMPLE = ROOT / "examples" / "sample_session.v4.jsonl"


def analyse_file(path):
    text, meta = scan.load_text(str(path))
    events, mode = scan.load_events(text)
    records = [scan.event_meta(e) for e in events]
    if scan.looks_like_dsh(records):
        return scan.analyse_dsh(events, 10), "dsh-v4"
    return scan.analyse_generic(records, 10), "generic"


def analyse_text(text):
    events, mode = scan.load_events(text)
    records = [scan.event_meta(e) for e in events]
    if scan.looks_like_dsh(records):
        return scan.analyse_dsh(events, 10)
    return scan.analyse_generic(records, 10)


class DshExampleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report, cls.fmt = analyse_file(EXAMPLE)

    def test_format_detected(self):
        self.assertEqual(self.fmt, "dsh-v4")

    def test_session_header(self):
        self.assertEqual(self.report["session"]["id"], "session-example-0001")
        self.assertEqual(self.report["model"]["context_window"], 128000)

    def test_counts(self):
        counts = self.report["counts"]
        self.assertEqual(counts["events"], 40)
        self.assertEqual(counts["turns"], 2)
        self.assertEqual(counts["tool_calls"], 5)
        self.assertEqual(counts["tool_errors"], 4)
        self.assertEqual(counts["tool_error_rate"], 80.0)

    def test_call_result_join_by_call_id(self):
        tools = {t["name"]: t for t in self.report["tools"]}
        self.assertEqual(tools["glob"]["errors"], 3)
        self.assertEqual(tools["read"]["calls"], 1)
        # 关键回归：read 的返回体里出现 "handle_error()" 字样，但没有 isError，
        # 不能被算成失败（旧版脚本正是靠关键词判失败，这里必须为 0）。
        self.assertEqual(tools["read"]["errors"], 0)

    def test_loop_candidate(self):
        loops = self.report["loops"]
        self.assertEqual(len(loops), 1)
        self.assertEqual(loops[0]["tool"], "glob")
        self.assertEqual(loops[0]["count"], 3)
        self.assertEqual(loops[0]["errors"], 3)

    def test_usage_and_cache(self):
        usage = self.report["usage"]
        self.assertEqual(usage["input"], 27000)
        self.assertEqual(usage["cache_read"], 76100)
        self.assertGreater(usage["cache_hit_pct"], 70)
        self.assertEqual(self.report["growth"]["context_window"], 128000)

    def test_compaction(self):
        compactions = self.report["compactions"]
        self.assertEqual(len(compactions), 1)
        self.assertEqual(compactions[0]["summary_chars"], 98)

    def test_approval_outcome(self):
        self.assertEqual(self.report["approval_outcomes"].get("rejected"), 1)
        self.assertEqual(self.report["approvals"][0]["tool"], "pwsh")

    def test_retry_and_abort(self):
        self.assertEqual(self.report["retries"]["by_code"].get("TRANSPORT"), 1)
        self.assertEqual(self.report["turn_reasons"].get("aborted"), 1)

    def test_job_failed(self):
        self.assertEqual(self.report["jobs"]["status"].get("failed"), 1)

    def test_user_repeat_detected(self):
        repeats = self.report["user_repeats"]
        self.assertEqual(len(repeats), 1)
        self.assertEqual(repeats[0]["first_line"], 4)
        self.assertEqual(repeats[0]["second_line"], 36)

    def test_constraints_user_first(self):
        constraints = self.report["constraints"]
        self.assertTrue(constraints)
        self.assertEqual(constraints[0]["source"], "user")
        self.assertIn("禁止修改 data/", constraints[0]["text"])

    def test_user_turn_inferred(self):
        turns = [u["turn"] for u in self.report["users"]]
        self.assertEqual(turns, [1, 2])

    def test_suspects_have_anchors(self):
        hard = [s for s in self.report["suspects"] if s["level"] == "hard"]
        self.assertTrue(hard)
        anchored = [s for s in hard if s.get("line")]
        self.assertTrue(anchored)

    def test_render_md_sections_sequential(self):
        md = scan.render_md(dict(self.report, meta={"source": "x", "decoder": "raw", "encoding": "utf-8"},
                                 mode="jsonl", generated_at="now"))
        numbers = [int(line.split(".")[0][3:]) for line in md.splitlines() if line.startswith("## ")]
        self.assertEqual(numbers, list(range(1, len(numbers) + 1)))


class GenericLogTest(unittest.TestCase):
    def test_structured_failure_detected(self):
        lines = [
            {"type": "user_message", "role": "user", "content": "please fix"},
            {"type": "tool_call", "tool": "read_file", "arguments": {"path": "a.txt"}},
            {"type": "tool_result", "tool": "read_file", "status": "error",
             "error": "ENOENT: no such file"},
            {"type": "tool_call", "tool": "read_file", "arguments": {"path": "a.txt"}},
            {"type": "tool_result", "tool": "read_file", "status": "error",
             "error": "ENOENT: no such file"},
            {"type": "tool_call", "tool": "read_file", "arguments": {"path": "a.txt"}},
            {"type": "tool_result", "tool": "read_file", "status": "error",
             "error": "ENOENT: no such file"},
        ]
        report = analyse_text("\n".join(json.dumps(x, ensure_ascii=False) for x in lines))
        self.assertEqual(report["format"], "generic")
        self.assertEqual(report["counts"]["tool_errors"], 3)
        self.assertEqual(report["loops"][0]["tool"], "read_file")

    def test_benign_error_word_not_failure(self):
        lines = [
            {"type": "tool_result", "role": "tool", "tool": "read_file",
             "content": "def handle_error(exc):\n    print('error handling')\n"},
        ]
        report = analyse_text("\n".join(json.dumps(x) for x in lines))
        self.assertEqual(report["counts"]["tool_errors"], 0)

    def test_error_prefix_is_soft_only(self):
        lines = [
            {"type": "tool_result", "role": "tool", "tool": "read_file",
             "content": "Error: file not found: a.txt"},
        ]
        report = analyse_text("\n".join(json.dumps(x) for x in lines))
        self.assertEqual(report["counts"]["tool_errors"], 0)
        self.assertEqual(len(report["soft_mentions"]), 1)

    def test_text_mode(self):
        report = analyse_text("line one\nline two\nline three")
        self.assertEqual(report["format"], "generic")
        self.assertEqual(report["counts"]["events"], 3)


class AdequacyTest(unittest.TestCase):
    def test_insufficient_sample(self):
        lines = [{"type": "tool_call", "tool": "read_file", "arguments": {"path": "a"}}]
        report = analyse_text(json.dumps(lines[0]))
        self.assertEqual(report["adequacy"]["verdict"], "insufficient")

    def test_example_is_ok(self):
        report, _ = analyse_file(EXAMPLE)
        self.assertEqual(report["adequacy"]["verdict"], "ok")


class RedactionTest(unittest.TestCase):
    def test_secrets_are_masked(self):
        raw = (
            "key sk-abcdef1234567890 and Bearer abcdefghijklmnop1234, "
            "api_key=supersecretvalue, mail dev@example.com, phone 13800138000, "
            "host 192.168.1.20, path C:\\Users\\alice\\secrets.txt"
        )
        out = scan.redact_str(raw)
        for leak in ("sk-abcdef", "abcdefghijklmnop1234", "supersecretvalue",
                     "dev@example.com", "13800138000", "192.168.1.20", "alice"):
            self.assertNotIn(leak, out)
        self.assertIn("[REDACTED]", out)
        self.assertIn("[EMAIL]", out)
        self.assertIn("C:\\Users\\[USER]\\secrets.txt", out)

    def test_plain_text_untouched(self):
        text = "第 42 行 read_file 返回 ENOENT"
        self.assertEqual(scan.redact_str(text), text)

    def test_report_is_redacted(self):
        report, _ = analyse_file(EXAMPLE)
        report = dict(report, meta={"source": "x"}, mode="jsonl")
        rendered = json.dumps(scan.redact(report), ensure_ascii=False)
        self.assertNotIn("lenovo", rendered)


class HelperTest(unittest.TestCase):
    def test_norm_error_collapses_volatile_parts(self):
        a = scan.norm_error("Error: ENOENT /tmp/a1b2/x.txt at 0xdeadbeef line 12345")
        b = scan.norm_error("Error: ENOENT /home/zz/y.txt at 0xfeedface line 98765")
        self.assertEqual(a, b)

    def test_fingerprint_stable_across_whitespace(self):
        a = scan.fingerprint("read", '{"path":  "a.txt"}')
        b = scan.fingerprint("read", '{"path":"a.txt"}')
        self.assertEqual(a, b)

    def test_json_array_input(self):
        events, mode = scan.load_events(json.dumps([{"type": "a"}, {"type": "b"}]))
        self.assertEqual(mode, "json-array")
        self.assertEqual(len(events), 2)

    def test_jsonl_skips_broken_lines(self):
        events, mode = scan.load_events('{"type":"a"}\n\nnot json\n{"type":"b"}')
        self.assertEqual(len(events), 2)

    def test_clip(self):
        self.assertEqual(len(scan.clip("x" * 300, 50)), 50)


if __name__ == "__main__":
    unittest.main(verbosity=2)

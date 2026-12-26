"""dsh-agent-behavior-analyst 的回归测试。

运行：
    python -m unittest discover -s tests -v
    python -m pytest tests/ -q

设计原则：
1. 只为“会悄悄给错数字”的地方写断言（prompt 口径、失败判定、配对、编号）。
2. 真实日志不进仓库，用 examples/ 里的合成会话当 fixture。
3. 外部依赖（node）缺失时跳过，而不是失败。
"""
import ast
import gzip
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL_DIR = ROOT / "skills" / "dsh-agent-behavior-analyst"
SCRIPTS = SKILL_DIR / "scripts"
SAMPLE = SKILL_DIR / "examples" / "sample_session.v4.jsonl"
sys.path.insert(0, str(SCRIPTS))

import scanlib
from scanlib import cli, dsh, model, reader, redact, render, rules


def scan(path, top=12):
    return cli.scan(str(path), top=top)


def run_cli(*args, stdin=None, timeout=120, env=None):
    cmd = [sys.executable, "-B", str(SCRIPTS / "dsh_log_scan.py")] + [str(a) for a in args]
    return subprocess.run(cmd, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=timeout, encoding="utf-8", errors="replace", env=env)


class ReaderTests(unittest.TestCase):
    def test_decode_utf8_gb18030_utf16(self):
        self.assertEqual(reader.decode_bytes("中文 ok".encode("utf-8"))[0], "中文 ok")
        self.assertEqual(reader.decode_bytes("中文".encode("gb18030"))[0], "中文")
        self.assertEqual(reader.decode_bytes("中文".encode("utf-16"))[0], "中文")

    def test_decode_bom(self):
        self.assertEqual(reader.decode_bytes(b"\xef\xbb\xbfhello")[0], "hello")

    def test_mostly_utf8_keeps_utf8(self):
        raw = "中文日志 正常".encode("utf-8") + b"\xff"
        text, enc = reader.decode_bytes(raw)
        self.assertEqual(enc, "utf-8/replace")
        self.assertIn("中文日志", text)
        self.assertNotIn("\ufffd\ufffd", text[:8])

    def test_gzip(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "a.jsonl.gz"
            with gzip.open(target, "wb") as handle:
                handle.write(b'{"type":"x"}\n')
            with reader.open_text(str(target)) as (handle, info):
                self.assertIn("x", handle.read())
            self.assertEqual(info["mode"], "gzip")

    def test_multiframe_zstd(self):
        """DSH 的 session.v4.jsonl.zstd 是多帧拼接，必须整段可读。"""
        if not reader.has_zstd_decoder(allow_external_decompressors=True):
            self.skipTest("缺少可用的 zstd 解压后端（未安装 zstandard 且无受信系统目录中的外部解压器）")
        node = shutil.which("node")
        if not node:
            self.skipTest("需要 node 才能造多帧 zstd fixture")
        payload = SAMPLE.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "payload.txt"
            out = Path(tmp) / "frames.zst"
            script = Path(tmp) / "frame.js"
            script.write_text(
                "const fs=require('fs'),z=require('zlib');\n"
                "const text=fs.readFileSync(process.argv[2],'utf8').split(/(?<=\\n)/);\n"
                "const third=Math.ceil(text.length/3);\n"
                "const parts=[];\n"
                "for(let i=0;i<3;i++){const chunk=text.slice(i*third,(i+1)*third).join('');\n"
                "  if(chunk.length) parts.push(z.zstdCompressSync(Buffer.from(chunk,'utf8')));}\n"
                "fs.writeFileSync(process.argv[3],Buffer.concat(parts));\n",
                encoding="utf-8")
            for newline in ("\n", "\r\n"):
                with self.subTest(newline=newline):
                    expected = payload.replace("\n", newline)
                    src.write_bytes(expected.encode("utf-8"))
                    done = subprocess.run([node, str(script), str(src), str(out)],
                                          capture_output=True, timeout=60)
                    if done.returncode != 0:
                        self.skipTest("node 的 zstd 不可用：%s" % done.stderr[:200])
                    raw = out.read_bytes()
                    self.assertGreater(raw.count(reader.ZSTD_MAGIC), 1, "fixture 必须是多帧")
                    with reader.open_text(str(out), allow_external_decompressors=True) as (handle, info):
                        self.assertEqual(handle.read(), expected)
                    self.assertEqual(info["mode"], "zstd")

    def test_empty_zstd_stream_is_not_a_decode_failure(self):
        """合法的空帧解压出 0 字节，不能被当成所有解码器都失败。"""
        if not reader.has_zstd_decoder(allow_external_decompressors=True):
            self.skipTest("缺少可用的 zstd 解压后端（未安装 zstandard 且无受信系统目录中的外部解压器）")
        node = shutil.which("node")
        if not node:
            self.skipTest("需要 node 才能造空 zstd fixture")
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "empty.zst"
            done = subprocess.run(
                [node, "-e",
                 "const z=require('zlib');process.stdout.write(z.zstdCompressSync(Buffer.from('')))"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
            if done.returncode != 0 or not done.stdout:
                self.skipTest("node 的 zstd 不可用：%s" % done.stderr[:200])
            target.write_bytes(done.stdout)
            with reader.open_text(str(target), allow_external_decompressors=True) as (handle, info):
                self.assertEqual(handle.read(), "")
            self.assertEqual(info["mode"], "zstd")

    def test_zst_suffix_without_magic_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "fake.zst"
            target.write_text("not zstd at all\n", encoding="utf-8")
            with self.assertRaises(reader.ReaderError):
                with reader.open_text(str(target)):
                    pass


class ModelTests(unittest.TestCase):
    def _events(self, text):
        meta = {}
        return list(model.iter_events(io.StringIO(text), meta)), meta

    def test_jsonl_skips_bad_lines(self):
        events, meta = self._events(
            '{"type":"a","data":{"v":1}}\n'
            'not json\n'
            '{"type":"b","data":{}}\n')
        self.assertEqual([e["type"] for e in events], ["a", "b"])
        self.assertEqual(meta["bad_lines"], 1)
        self.assertEqual(events[0]["_line"], 1)

    def test_json_array_and_object(self):
        events, _ = self._events('[{"type":"a"},{"type":"b"}]')
        self.assertEqual(len(events), 2)
        events, _ = self._events('{"events":[{"type":"a"}]}')
        self.assertEqual(events[0]["type"], "a")

    def test_text_mode(self):
        events, _ = self._events("User: 你好\nAssistant: 在的\nTool(read): x\n")
        self.assertEqual(len(events), 3)
        self.assertEqual(events[0]["data"]["text"], "你好")

    def test_fingerprint_ignores_key_order(self):
        left = model.fingerprint("read", '{"path": "a.txt", "limit": 5}')
        right = model.fingerprint("read", '{"limit":5,"path":"a.txt"}')
        self.assertEqual(left, right)
        self.assertNotEqual(left, model.fingerprint("read", '{"path":"b.txt"}'))

    def test_norm_error(self):
        left = model.norm_error(r"Error: cannot open C:\work\a.txt (line 12345)")
        right = model.norm_error(r"Error: cannot open C:\work\b.txt (line 98765)")
        self.assertEqual(left, right)
        self.assertIn("<path>", left)
        self.assertLessEqual(len(left), 120)

    def test_text_of_content(self):
        content = [{"type": "text", "text": "hello"},
                   {"type": "image", "data": "x" * 100},
                   {"type": "text", "text": "world"}]
        self.assertEqual(model.text_of_content(content), "hello\n[image]\nworld")
        self.assertEqual(model.text_of_content("plain"), "plain")

    def test_bool_is_not_a_timestamp(self):
        etype, _data, seq, ts = model.event_meta({"type": "x", "seq": 3, "time": True})
        self.assertEqual((etype, seq, ts), ("x", 3, None))

    def test_detect_dsh(self):
        report, _evaluation, _meta = scan(SAMPLE)
        self.assertEqual(report["format"], "dsh-v4")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "plain.jsonl"
            path.write_text('{"role":"user","content":[{"type":"text","text":"hi"}]}\n',
                            encoding="utf-8")
            self.assertEqual(scan(path)[0]["format"], "generic")


class DshReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report, cls.evaluation, cls.meta = scan(SAMPLE)

    def test_user_message_kinds(self):
        cases = {
            "Time sampled while preparing turn 1, step 1: ...": "injected",
            "<system-reminder> rules </system-reminder>": "injected",
            "Agent lead sent a message: please redo": "agent",
            "<path>D:\\x\\a.png</path>\n<type>image</type>\n<content>image/webp ...":
                "attachment",
            "帮我改一下 README 的安装说明": "user",
        }
        for text, expected in cases.items():
            with self.subTest(expected=expected):
                self.assertEqual(dsh.classify_user_text(text), expected)

    def test_headline_counts(self):
        counts = self.report["counts"]
        self.assertEqual(counts["events"], 40)
        self.assertEqual(counts["tool_calls"], 5)
        self.assertEqual(counts["tool_errors"], 4)
        self.assertEqual(counts["error_pct"], 80.0)
        self.assertEqual(self.report["session"]["id"], "session-example-0001")
        self.assertEqual(self.report["model"]["name"], "demo-model")
        self.assertEqual(self.report["model"]["context_window"], 128000)

    def test_prompt_uses_cache_terms(self):
        """prompt = input + cacheRead + cacheWrite；把 inputTokens 当 prompt 会低估数倍。"""
        usage = self.report["usage"]
        self.assertEqual(usage["prompt_max"], 34800)
        self.assertEqual(usage["context_window"], 128000)
        self.assertEqual(usage["peak_pct"], 27.2)
        self.assertEqual(usage["hit_pct"], 73.0)
        self.assertEqual(usage["headroom"], 93200)

    def test_turns_and_reasons(self):
        turns = self.report["turns"]
        self.assertEqual([row["turn"] for row in turns], [1, 2])
        self.assertEqual(turns[0]["reason"], "aborted")
        self.assertEqual(turns[0]["calls"], 5)
        self.assertEqual(self.report["turn_reasons"], {"aborted": 1, "completed": 1})

    def test_loops_and_read_repeats(self):
        loops = self.report["loops"]
        self.assertEqual(len(loops), 1)
        self.assertEqual(loops[0]["name"], "glob")
        self.assertEqual(loops[0]["count"], 3)
        self.assertTrue(loops[0]["all_failed"])
        self.assertEqual(self.report["read_repeats"][0]["first_line"], 14)

    def test_users_get_turns_and_repeats(self):
        users = self.report["users"]
        self.assertEqual([row["turn"] for row in users], [1, 2])
        self.assertEqual([row["line"] for row in users], [4, 36])
        repeat = self.report["user_repeats"][0]
        self.assertEqual((repeat["from_line"], repeat["to_line"]), (4, 36))
        self.assertGreaterEqual(repeat["similarity"], 0.6)

    def test_constraints_put_user_first(self):
        constraints = self.report["constraints"]
        self.assertTrue(constraints)
        self.assertEqual(constraints[0]["source"], "user")
        self.assertIn("禁止修改 data/", constraints[0]["text"])
        self.assertEqual(constraints[-1]["source"], "system")
        self.assertTrue(all(item["text"] for item in constraints))

    def test_compaction_retry_job_approval(self):
        self.assertEqual(self.report["compactions"][0]["summary_chars"], 98)
        self.assertEqual(self.report["retries"][0]["code"], "TRANSPORT")
        self.assertEqual(self.report["jobs"][0]["status"], "failed")
        approval = self.report["approvals"][0]
        self.assertEqual(approval["outcome"], "rejected")
        self.assertEqual(approval["tool"], "pwsh")

    def test_integrity_and_adequacy(self):
        integrity = self.report["integrity"]
        self.assertEqual(integrity["duplicate_results"], 0)
        self.assertEqual(integrity["bad_arguments"], 0)
        self.assertEqual(integrity["calls_without_result"], 0)
        self.assertEqual(self.report["adequacy"]["verdict"], "ok")

    def test_step_end_without_timestamp_keeps_previous_end(self):
        analyser = dsh.DshAnalyser()
        for event in (
            {"type": "step/start", "seq": 1, "time": 1000, "_line": 1,
             "data": {"turn": 1, "step": 1}},
            {"type": "tool/call", "seq": 2, "time": 2000, "_line": 2,
             "data": {"name": "read", "arguments": {"path": "a"}, "callId": "c1",
                      "turn": 1, "step": 1}},
            {"type": "step/end", "seq": 3, "_line": 3, "data": {"turn": 1, "step": 1}},
        ):
            analyser.feed(event)
        self.assertEqual(analyser.steps[(1, 1)]["end"], 2000)

    def test_small_sample_failure_rate_is_a_soft_signal(self):
        events = [
            {"type": "tool/call", "seq": 1, "_line": 1,
             "data": {"name": "glob", "arguments": {"path": "a"}, "callId": "c1",
                      "turn": 1, "step": 1}},
            {"type": "tool/result", "seq": 2, "_line": 2,
             "data": {"callId": "c1", "isError": False}},
            {"type": "tool/call", "seq": 3, "_line": 3,
             "data": {"name": "glob", "arguments": {"path": "b"}, "callId": "c2",
                      "turn": 1, "step": 2}},
            {"type": "tool/result", "seq": 4, "_line": 4,
             "data": {"callId": "c2", "isError": True}},
        ]
        report = dsh.analyse(events, thresholds={"min_calls_rate": 20})
        rows = [item for item in report["signals"] if item["label"] == "失败率偏高"]
        self.assertTrue(rows)
        self.assertEqual(rows[0]["severity"], "soft")
        self.assertIn("样本", rows[0]["note"])

    def test_signals_and_findings(self):
        signals = self.report["signals"]
        self.assertTrue(any(item["label"] == "失败率偏高" for item in signals))
        ids = [item["id"] for item in self.evaluation["findings"]]
        self.assertIn("R01", ids)
        self.assertIn("R02", ids)
        self.assertEqual(self.evaluation["rule_errors"], [])
        severities = [item["severity"] for item in self.evaluation["findings"]]
        order = {"high": 0, "medium": 1, "low": 2}
        self.assertEqual(severities, sorted(severities, key=lambda s: order[s]))

    def test_every_finding_is_actionable(self):
        for finding in self.evaluation["findings"]:
            with self.subTest(rule=finding["id"]):
                self.assertTrue(finding["title"])
                self.assertTrue(finding["detail"])
                self.assertTrue(finding["verify"])
                self.assertIn(finding["confidence"], ("E1", "E2", "E3"))
                self.assertIn(finding["patch"]["kind"], ("prompt", "workflow", "config"))
                self.assertIsInstance(finding["evidence"], list)


class RuleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report, cls.evaluation, _meta = scan(SAMPLE)

    def test_rules_survive_empty_report(self):
        result = rules.evaluate({})
        self.assertEqual(result["rule_errors"], [])
        self.assertEqual(result["findings"], [])

    def test_rules_survive_partial_report(self):
        result = rules.evaluate({"counts": {"tool_calls": 10, "tool_errors": 3, "events": 100}})
        self.assertEqual(result["rule_errors"], [])

    def test_every_rule_returns_none_or_dict(self):
        for rule in rules.RULES:
            with self.subTest(rule=rule.__name__):
                out = rule(rules._normalise(dict(self.report)), dict(rules.DEFAULTS))
                self.assertTrue(out is None or isinstance(out, dict))

    def test_r13_flags_readonly_serial_window(self):
        rep = {"format": "dsh-v4", "counts": {"steps": 12},
               "serial": {"longest_readonly_window": {
                   "length": 6, "tool": "read", "line": 42,
                   "from_turn": 1, "from_step": 3, "to_turn": 1, "to_step": 8}}}
        out = rules.r13(rules._normalise(rep), dict(rules.DEFAULTS))
        self.assertIsNotNone(out)
        self.assertEqual(out["severity"], "medium")
        self.assertIn("read", out["title"])

    def test_r13_ignores_high_single_call_ratio(self):
        # 编码型会话每步一次调用是常态：只看占比会全员误报
        rep = {"format": "dsh-v4", "counts": {"steps": 985},
               "serial": {"one_call_steps": 839, "readonly_windows": 0,
                          "longest_readonly_window": None}}
        self.assertIsNone(rules.r13(rules._normalise(rep), dict(rules.DEFAULTS)))

    def test_r19_flags_conflicting_call_after_compaction(self):
        # 主判据是行为证据：压缩后真的动了被约束禁止的路径
        rep = {"format": "dsh-v4", "counts": {"events": 100, "tool_calls": 10},
               "constraint_conflicts": [{
                   "compaction": "c1", "start_line": 10, "constraint_line": 5,
                   "constraint_seq": 5, "constraint": "禁止修改 data/ 下的原始文件",
                   "tool": "write", "line": 20, "seq": 20,
                   "result_line": 21, "result_seq": 21,
                   "args": "data/raw.csv", "path": "data/"}]}
        out = rules.r19(rules._normalise(rep), dict(rules.DEFAULTS))
        self.assertIsNotNone(out)
        self.assertEqual(out["severity"], "high")
        self.assertEqual(out["confidence"], "E1")
        self.assertIn("L20 event=20", out["evidence"][1]["anchor"])
        self.assertIn("L21 event=21", out["evidence"][2]["anchor"])

    def test_r19_retention_alone_is_only_a_hint(self):
        # 只有保留率、没有行为证据时最多 low，且需要多份摘要全 0
        rows = [{"compaction": "c%d" % i, "start_line": 10, "summary_line": 12,
                 "constraint_line": 5, "kept": 0.0, "text": "禁止修改 data/"}
                for i in range(3)]
        rep = {"format": "dsh-v4", "counts": {"events": 100, "tool_calls": 10},
               "compaction_risks": rows}
        out = rules.r19(rules._normalise(rep), dict(rules.DEFAULTS))
        self.assertIsNotNone(out)
        self.assertEqual(out["severity"], "low")
        self.assertEqual(out["confidence"], "E3")

    def test_r19_silent_without_risk(self):
        rep = {"format": "dsh-v4", "counts": {"events": 100, "tool_calls": 10},
               "compaction_risks": []}
        self.assertIsNone(rules.r19(rules._normalise(rep), dict(rules.DEFAULTS)))

    def test_r19_path_match_requires_a_boundary(self):
        analyser = dsh.DshAnalyser()
        analyser.compactions["c1"] = {"id": "c1", "start_line": 10, "_start_position": 10}
        constraints = [{"source": "user", "line": 5, "seq": 5, "_position": 5,
                        "text": "不要修改 a/b.txt"}]
        call = {"name": "write", "line": 20, "seq": 20, "_position": 20,
                "args": '{"path":"a/b.txt.bak"}', "call_id": "c1"}
        analyser.calls = [call]
        paired = {"c1": {"is_error": False, "line": 21, "seq": 21, "_position": 21}}
        self.assertEqual(analyser._constraint_conflicts(constraints, paired), [])
        call["args"] = '{"path":"a/b.txt2"}'
        self.assertEqual(analyser._constraint_conflicts(constraints, paired), [])
        call["args"] = '{"path":"a/b.txt"}'
        rows = analyser._constraint_conflicts(constraints, paired)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["path"], "a/b.txt")

    def test_compaction_risk_keeps_constraint_when_summary_mentions_it(self):
        analyser = dsh.DshAnalyser()
        constraint = {"source": "user", "line": 5,
                      "text": "禁止修改 data/ 下的原始文件"}
        analyser.compactions["c1"] = {
            "id": "c1", "start_line": 10, "summary_line": 12,
            "summary_text": "用户要求：禁止修改 data/ 下的原始文件，其余可自由处理。"}
        self.assertEqual(analyser._compaction_risks([constraint]), [])
        analyser.compactions["c2"] = {
            "id": "c2", "start_line": 10, "summary_line": 12,
            "summary_text": "讨论烹饪与天气。"}
        risks = analyser._compaction_risks([constraint])
        self.assertEqual(len(risks), 1)
        self.assertLess(risks[0]["kept"], 0.5)

    def test_thresholds_are_overridable(self):
        relaxed = rules.evaluate(dict(self.report), {"error_rate_high": 0.9})
        r01 = [item for item in relaxed["findings"] if item["id"] == "R01"][0]
        self.assertEqual(r01["severity"], "medium")
        strict = rules.evaluate(dict(self.report), {"error_rate_medium": 0.01})
        self.assertTrue(any(item["id"] == "R01" for item in strict["findings"]))

    def test_insufficient_sample_is_reported(self):
        rep = dict(self.report)
        rep["adequacy"] = {"verdict": "insufficient", "reasons": ["事件只有 5 条"]}
        rep["counts"] = dict(rep["counts"])
        rep["counts"]["events"] = 5
        result = rules.evaluate(rep)
        self.assertTrue(any(item["id"] == "R18" for item in result["findings"]))
        self.assertFalse(result["summary"]["adequate"])

    def test_generic_format_skips_dsh_rules(self):
        rep = dict(self.report)
        rep["format"] = "generic"
        result = rules.evaluate(rep)
        self.assertFalse(any(item["id"] == "R01" for item in result["findings"]))


class RenderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report, cls.evaluation, cls.meta = scan(SAMPLE)
        cls.markdown = render.render_markdown(cls.report, cls.evaluation, cls.meta)

    def test_sections_are_sequential(self):
        numbers = []
        for line in self.markdown.splitlines():
            if line.startswith("## "):
                head = line[3:].split(".", 1)[0]
                if head.isdigit():
                    numbers.append(int(head))
        self.assertEqual(numbers, list(range(1, len(numbers) + 1)))

    def test_contains_verdict_and_boundary(self):
        self.assertIn("结论摘要", self.markdown)
        self.assertIn("诊断边界", self.markdown)
        self.assertIn("证据等级", self.markdown)

    def test_table_separator_matches_header(self):
        body = render.table(["项", "值"], [["a", "1"]])
        lines = body.splitlines()
        self.assertEqual(len(lines), 3)
        self.assertEqual(len(lines[0].split("|")), len(lines[1].split("|")))
        self.assertTrue(all(set(cell.strip()) <= {"-", ":"} for cell in lines[1].split("|")[1:-1]))

    def test_json_envelope(self):
        text = render.render_json(self.report, self.evaluation, self.meta)
        data = json.loads(text)
        self.assertEqual(data["schema"], "report/v3")
        self.assertIn("report", data)
        self.assertIn("evaluation", data)
        self.assertEqual(data["meta"]["elapsed_s"] >= 0, True)

    def test_no_rule_errors_line_when_clean(self):
        self.assertNotIn("规则内部错误", self.markdown)


    def test_table_keeps_multiline_labels_in_one_cell(self):
        output = render.table(["Label", "Count"], [["Choices | options\n<details>", 2]])
        self.assertEqual(len(output.splitlines()), 3)
        self.assertIn("Choices &#124; options &#60;details&#62;", output)
        self.assertEqual(output.splitlines()[-1].count("|"), 3)


class CliTests(unittest.TestCase):
    def test_markdown_renders_root_cause_and_impact(self):
        done = run_cli(SAMPLE)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("**根因**", done.stdout)
        self.assertIn("**影响**", done.stdout)
        self.assertNotIn("（EE", done.stdout)

    def test_signal_table_follows_config_thresholds(self):
        """信号总表必须读 --config：阈值调高后不该再报同一条软信号。"""
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "th_signal.json"
            cfg.write_text('{"context_pct_high": 0.999, "context_pct_medium": 0.999,'
                           ' "cache_hit_low": 0.0}', encoding="utf-8")
            done = run_cli(SAMPLE, "--config", str(cfg))
        self.assertEqual(done.returncode, 0, done.stderr[:400])
        self.assertNotIn("上下文消耗较大", done.stdout)
        self.assertNotIn("缓存命中率偏低", done.stdout)

    def test_markdown_run(self):
        done = run_cli(SAMPLE)
        self.assertEqual(done.returncode, 0, done.stderr[:400])
        text = done.stdout
        self.assertIn("结论摘要", text)
        self.assertIn("## 1.", text)

    def test_json_run(self):
        done = run_cli(SAMPLE, "--format", "json")
        self.assertEqual(done.returncode, 0)
        data = json.loads(done.stdout)
        self.assertEqual(data["report"]["counts"]["events"], 40)

    def test_check_clean_file(self):
        done = run_cli(SAMPLE, "--check")
        self.assertEqual(done.returncode, 0)
        self.assertIn("无阻断性问题", done.stdout)

    def test_check_redacts_full_source_path_when_requested(self):
        done = run_cli(SAMPLE, "--check", "--redact-paths")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("&#60;path&#62;", done.stdout)
        self.assertNotIn(SAMPLE.name, done.stdout)

    def test_check_detects_bad_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "broken.jsonl"
            path.write_text('{"type":"session","version":4,"id":"s"}\n{broken\n', encoding="utf-8")
            done = run_cli(path, "--check")
            self.assertEqual(done.returncode, 2)
            self.assertIn("坏行", done.stdout)

    def test_check_blocks_on_seq_rollback(self):
        events = [
            {"type": "session", "seq": 1, "data": {"id": "s"}},
            {"type": "turn/start", "seq": 2, "time": 1000, "data": {"turn": 1}},
            {"type": "user/message", "seq": 3, "time": 1001,
             "data": {"text": "go", "source": {"kind": "user"}}},
        ]
        seq = 4
        for index in range(15):
            events.append({"type": "tool/call", "seq": seq, "time": 1000 + index,
                           "data": {"name": "read", "arguments": {"path": "f%d" % index},
                                    "callId": "c%d" % index, "turn": 1, "step": index + 1}})
            seq += 1
            events.append({"type": "tool/result", "seq": seq, "time": 1000 + index,
                           "data": {"callId": "c%d" % index, "isError": False}})
            seq += 1
        events[5]["seq"] = events[4]["seq"]  # 一次 seq 回退
        events.append({"type": "turn/end", "seq": seq, "time": 1100,
                       "data": {"turn": 1, "reason": "completed"}})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rollback.jsonl"
            path.write_text("\n".join(json.dumps(event, ensure_ascii=False) for event in events),
                            encoding="utf-8")
            done = run_cli(path, "--check")
        self.assertEqual(done.returncode, 2, done.stdout[-400:])
        self.assertIn("seq 回退", done.stdout)

    def test_explicit_top_beats_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "cfg.json"
            cfg.write_text('{"top": 2}', encoding="utf-8")
            done = run_cli(SAMPLE, "--format", "json", "--top", "3", "--config", str(cfg))
        self.assertEqual(done.returncode, 0, done.stderr[:400])
        self.assertEqual(json.loads(done.stdout)["meta"]["top"], 3)

    def test_json_check_combination_is_rejected(self):
        done = run_cli(SAMPLE, "--format", "json", "--check")
        self.assertEqual(done.returncode, 2)
        self.assertIn("只支持 Markdown", done.stderr)

    def test_stdin(self):
        payload = SAMPLE.read_text(encoding="utf-8")
        done = run_cli("-", "--format", "json", stdin=payload)
        self.assertEqual(done.returncode, 0, done.stderr[:400])
        self.assertEqual(json.loads(done.stdout)["report"]["counts"]["events"], 40)

    def test_version(self):
        done = run_cli("--version")
        self.assertEqual(done.returncode, 0)
        self.assertIn(scanlib.__version__, done.stdout + done.stderr)

    def test_top_must_be_positive(self):
        done = run_cli(SAMPLE, "--top", "0")
        self.assertEqual(done.returncode, 2)
        self.assertIn("必须 ≥1", done.stderr)

    def test_out_to_missing_directory_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            done = run_cli(SAMPLE, "--out", str(Path(tmp) / "no_such" / "r.md"))
        self.assertEqual(done.returncode, 1)
        self.assertIn("出错", done.stderr)

    def test_missing_path(self):
        done = run_cli(ROOT / "definitely-missing.jsonl")
        self.assertEqual(done.returncode, 1)
        self.assertIn("出错", done.stderr)

    def test_out_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.md"
            done = run_cli(SAMPLE, "--out", out)
            self.assertEqual(done.returncode, 0)
            self.assertIn("结论摘要", out.read_text(encoding="utf-8"))

    def test_output_path_is_hidden_in_status_with_redact_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "private workspace report.md"
            done = run_cli(SAMPLE, "--out", out, "--redact-paths")
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("已写入 <path>", done.stderr)
            self.assertNotIn(out.name, done.stderr)
            self.assertTrue(out.is_file())

    def test_markdown_path_redaction_precedes_entity_escaping(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "local & workspace"
            folder.mkdir()
            source = folder / "session.v4.jsonl"
            shutil.copy(SAMPLE, source)
            done = run_cli(source, "--redact-paths")
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertNotIn("workspace", done.stdout.splitlines()[4])
            self.assertIn("&#60;path&#62;", done.stdout.splitlines()[4])

    def test_config_diagnostic_reports_field_without_echoing_value(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cfg.json"
            value = "fixture-only-configuration-label"
            path.write_text(json.dumps({"error_rate_high": value}), encoding="utf-8")
            done = run_cli(SAMPLE, "--config", path)
            self.assertEqual(done.returncode, 1)
            self.assertIn("[CONFIG]", done.stderr)
            self.assertIn("error_rate_high", done.stderr)
            self.assertNotIn(value, done.stderr)
            self.assertNotIn(str(path), done.stderr)

    def test_bad_config_missing_file(self):
        done = run_cli(SAMPLE, "--config", ROOT / "no-such-config.json")
        self.assertEqual(done.returncode, 1)
        self.assertIn("读不到配置文件", done.stderr)

    def test_bad_config_unknown_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cfg.json"
            path.write_text('{"error_rate_hi": 0.2}', encoding="utf-8")
            done = run_cli(SAMPLE, "--config", path)
            self.assertEqual(done.returncode, 1)
            err = done.stderr
            self.assertIn("未知阈值", err)
            self.assertIn("error_rate_high", err)

    def test_bad_config_not_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cfg.json"
            path.write_text("not json", encoding="utf-8")
            done = run_cli(SAMPLE, "--config", path)
            self.assertEqual(done.returncode, 1)
            self.assertIn("不是合法 JSON", done.stderr)

    def test_good_config_changes_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cfg.json"
            path.write_text('{"error_rate_high": 0.99}', encoding="utf-8")
            done = run_cli(SAMPLE, "--config", path, "--format", "json")
            self.assertEqual(done.returncode, 0)
            data = json.loads(done.stdout)
            evaluation = data["evaluation"]["findings"]
            r01 = [f for f in evaluation if f["id"] == "R01"]
            self.assertTrue(r01)
            self.assertNotEqual(r01[0]["severity"], "high")

    def test_linked_report_explains_missing_parent_turns(self):
        from scanlib.cli import scan
        rep, ev, _meta = scan(str(SAMPLE), link=True)
        md = render.render_markdown(rep, ev, {"generated_at": "2026-11-30 12:00:00",
                                       "generator": "t", "source": "s",
                                       "mode": "jsonl", "decoder": "utf-8"}, True)
        if rep.get("children"):
            self.assertIn("含子会话共", md)
        else:
            self.assertIn("没有找到子会话文件", md)

    def test_dsh_report_survives_dir_and_check(self):
        from scanlib.cli import resolve_dir_source
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        try:
            self.assertRaises(cli.ScanError, resolve_dir_source, tmp)
        finally:
            shutil.rmtree(tmp, True)

    def test_missing_source_is_a_usage_error(self):
        proc = subprocess.run([sys.executable, str(SCRIPTS / "dsh_log_scan.py")], capture_output=True, timeout=60)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("需要指定日志文件", proc.stderr.decode("utf-8", errors="replace"))

    def test_text_mode_counts_json_like_bad_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mixed.txt"
            path.write_text('User: hello\n{{"broken": \nAssistant: hi\n', encoding="utf-8")
            done = run_cli(path, "--check")
            self.assertEqual(done.returncode, 2)
            self.assertIn("坏行", done.stdout)

    def test_list_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copy(SAMPLE, Path(tmp) / "one.jsonl")
            shutil.copy(SAMPLE, Path(tmp) / "two.jsonl")
            done = run_cli(tmp, "--list", "--allow-outside-session-roots")
            self.assertEqual(done.returncode, 0)
            text = done.stdout
            self.assertIn("病灶分", text)
            self.assertIn("共 2 个文件", text)

    def test_redaction_is_on_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "secret.jsonl"
            path.write_text(json.dumps({
                "type": "session", "version": 4, "id": "s",
                "createdAt": 1795500000000, "data": {},
            }) + "\n" + json.dumps({
                "type": "user/message", "seq": 2, "time": 1795500000001,
                "data": {"content": [{"type": "text",
                                      "text": "key sk-abcdefghijklmnop mail a.b@corp.com"}]},
            }) + "\n", encoding="utf-8")
            done = run_cli(path)
            text = done.stdout
            self.assertNotIn("sk-abcdefghijklmnop", text)
            self.assertNotIn("a.b@corp.com", text)

    def test_report_masks_credential_arguments(self):
        secret = "fixture-only-private-value"
        fake_pat = "github_pat_" + "a" * 22 + "_" + "b" * 59
        arguments = {
            "auth": {"clientSecret": secret, "label": "visible-label"},
            "description": fake_pat,
        }
        rows = [
            {"type": "session", "version": 4, "id": "redaction-test", "data": {}},
            {"type": "tool/call", "seq": 1, "data": {
                "name": "subagent", "callId": "a", "arguments": arguments,
            }},
            {"type": "tool/call", "seq": 2, "data": {
                "name": "subagent", "callId": "b", "arguments": json.dumps(arguments),
            }},
        ]
        stdin = "\n".join(json.dumps(row) for row in rows) + "\n"
        for render_format in ("md", "json"):
            with self.subTest(render_format=render_format):
                done = run_cli("-", "--format", render_format, stdin=stdin)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertIn("visible-label", done.stdout)
                self.assertIn("[REDACTED]", done.stdout)
                self.assertNotIn(secret, done.stdout)
                self.assertNotIn("github_pat_", done.stdout)
                if render_format == "json":
                    report = json.loads(done.stdout)["report"]
                    self.assertEqual(report["counts"]["tool_calls"], 2)
                    self.assertEqual(len(report["delegation_calls"]), 2)

                rejected = run_cli("-", "--format", render_format, "--no-redact", stdin=stdin)
                self.assertNotEqual(rejected.returncode, 0)
                self.assertIn("[USAGE]", rejected.stderr)
                self.assertNotIn(secret, rejected.stdout + rejected.stderr)
                self.assertNotIn(fake_pat, rejected.stdout + rejected.stderr)


class GenericTests(unittest.TestCase):
    def _write(self, folder, rows):
        path = Path(folder) / "generic.jsonl"
        path.write_text("\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\n",
                        encoding="utf-8")
        return path

    def test_structured_status_counts_as_failure(self):
        rows = [{"role": "user", "content": "go"},
                {"role": "tool", "name": "run", "status": "error", "content": "boom"},
                {"role": "tool", "name": "run", "status": "error", "content": "boom"},
                {"role": "tool", "name": "run", "status": "error", "content": "boom"}]
        with tempfile.TemporaryDirectory() as tmp:
            report, _evaluation, _meta = scan(self._write(tmp, rows))
        self.assertEqual(report["format"], "generic")
        self.assertEqual(report["counts"]["tool_errors"], 3)

    def test_error_words_in_code_body_are_not_failures(self):
        """返回体里出现 handle_error 之类的字样，不能算失败。"""
        rows = [{"role": "tool", "name": "read", "isError": False,
                 "content": "def handle_error(exc):\n    return None\n"}]
        with tempfile.TemporaryDirectory() as tmp:
            report, _evaluation, _meta = scan(self._write(tmp, rows))
        self.assertEqual(report["counts"]["tool_errors"], 0)

    def test_error_text_only_goes_to_soft_mentions(self):
        rows = [{"role": "tool", "name": "bash", "content": "Error: file not found"}]
        with tempfile.TemporaryDirectory() as tmp:
            report, _evaluation, _meta = scan(self._write(tmp, rows))
        self.assertEqual(report["counts"]["tool_errors"], 0)
        self.assertTrue(any("file not found" in item.get("text", "")
                            for item in report.get("soft_mentions", [])))

    def test_small_generic_file_is_insufficient(self):
        rows = [{"role": "user", "content": "hi"}, {"role": "assistant", "content": "hi"}]
        with tempfile.TemporaryDirectory() as tmp:
            report, evaluation, _meta = scan(self._write(tmp, rows))
        self.assertEqual(report["adequacy"]["verdict"], "insufficient")

    def test_generic_link_subagents_does_not_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "plain_chat.txt"
            path.write_text("User: 帮我检查一下配置文件\nAssistant: 好的，我先看一下。\n", encoding="utf-8")
            report, evaluation, meta = cli.scan(str(path), link=True)
            markdown = render.render_markdown(report, evaluation, meta)
            proc = run_cli(str(path), "--link-subagents", "--allow-outside-session-roots")
        self.assertEqual(report["format"], "generic")
        note = (report.get("delegation") or {}).get("link_note", "")
        self.assertIn("跳过", note)
        self.assertIn(note, markdown)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("跳过", proc.stdout)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertNotIn("Traceback", proc.stdout)


class RedactTests(unittest.TestCase):
    CASES = [
        ("sk-" + "a" * 20, "sk-" + "a" * 20),
        ("AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
        ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc", "eyJhbGciOiJIUzI1NiJ9"),
        ("ghp_" + "a" * 36, "ghp_" + "a" * 36),
        ("a.b@corp.com", "a.b@corp.com"),
        ("13812345678", "13812345678"),
        ("Authorization: Bearer abc", "Bearer abc"),
        ("https://hooks.slack.com/services/T000/B000/XXXX", "hooks.slack.com"),
        ("Cookie: session=SECRETCOOKIE123456", "SECRETCOOKIE123456"),
        ("X-Key: sk_live_51ABCDEFGHIJKLMNOP", "sk_live_51ABCDEFGHIJKLMNOP"),
        ("AWSKEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
    ]

    def test_secrets_are_masked(self):
        for raw, needle in self.CASES:
            with self.subTest(raw=raw):
                masked = redact.redact_str(raw)
                self.assertNotIn(needle, masked)
                self.assertIn("[", masked)

    def test_new_redaction_rules_do_not_corrupt_normal_text(self):
        safe = (
            "Please check cookie jar, aws_region=us-east-1, "
            "sk_test short word, and skills/dsh-agent-behavior-analyst/scripts/scanlib"
        )
        self.assertEqual(redact.redact_str(safe), safe)

    def test_cookie_stripe_and_aws_secret_redacted_in_markdown_and_json(self):
        secrets = (
            ("Cookie: session=SECRETCOOKIE123456", "SECRETCOOKIE123456"),
            ("X-Key: sk_live_51ABCDEFGHIJKLMNOP", "sk_live_51ABCDEFGHIJKLMNOP"),
            ("AWSKEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
        )
        payload = "\n".join([
            json.dumps({"type": "session", "seq": 1, "time": 1000,
                        "data": {"version": 4, "id": "s-redact", "cwd": "D:\\x"}}),
            json.dumps({"type": "user/message", "seq": 2, "time": 1001,
                        "data": {"content": [{"type": "text",
                                              "text": " ".join(raw for raw, _ in secrets)}]}}),
            json.dumps({"type": "tool/call", "seq": 3, "time": 1002,
                        "data": {"callId": "c1", "name": "bash",
                                 "arguments": {"command": "curl -H 'Cookie: session=SECRETCOOKIE123456' "
                                                          "-H 'X-Key: sk_live_51ABCDEFGHIJKLMNOP' "
                                                          "AWSKEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}}}),
            json.dumps({"type": "tool/result", "seq": 4, "time": 1003,
                        "data": {"message": {"toolCallId": "c1", "isError": True,
                                             "content": "failed with Cookie: session=SECRETCOOKIE123456 "
                                                        "X-Key: sk_live_51ABCDEFGHIJKLMNOP "
                                                        "AWSKEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}}}),
        ])
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "session.v4.jsonl"
            log.write_text(payload + "\n", encoding="utf-8")
            report, evaluation, meta = cli.scan(str(log), mask_credentials=True)
            report, evaluation, meta = redact.redact((report, evaluation, meta))
            md = render.render_markdown(report, evaluation, meta, no_timestamp=True)
            js = render.render_json(report, evaluation, meta)
        for label, out in (("markdown", md), ("json", js)):
            with self.subTest(format=label):
                self.assertIn("[REDACTED]", out)
                for _raw, needle in secrets:
                    self.assertNotIn(needle, out)

    def test_paths_keep_structure(self):
        text = redact.redact_str(r"open C:\Users\alice\secrets.txt and /home/bob/.ssh/id_rsa")
        self.assertIn(r"C:\Users\[USER]\secrets.txt", text)
        self.assertIn("/home/[USER]/.ssh/id_rsa", text)

    def test_redact_walks_structures(self):
        data = {"messages": [{"text": "mail a.b@corp.com"}], "count": 1}
        cleaned = redact.redact(data)
        self.assertNotIn("a.b@corp.com", json.dumps(cleaned))
        self.assertEqual(cleaned["count"], 1)

    def test_redact_masks_nested_and_quoted_credentials(self):
        data = {"outer": [{"access_token": {"value": "fixture"}, "prompt_tokens": 42}]}
        expected = {"outer": [{"access_token": "[REDACTED]", "prompt_tokens": 42}]}
        self.assertEqual(redact.redact(data), expected)
        self.assertEqual(json.loads(redact.redact(json.dumps(data))), expected)
        self.assertEqual(redact.redact_str('note "password": "fixture"'),
                         'note "password": "[REDACTED]"')

    def test_clip(self):
        clipped = redact.clip("x" * 500, 10)
        self.assertEqual(len(clipped), 11)
        self.assertTrue(clipped.endswith("…"))
        self.assertEqual(redact.clip("short", 10), "short")

    def test_mask_paths_preserves_urls_while_redacting_paths(self):
        sample = (
            "see https://example.com/docs and `http://api.example.com/v1/users` "
            "plus C:\\Users\\alice\\secret.txt and `D:\\My Repo\\logs\\a.jsonl`"
        )
        masked = cli.mask_paths(sample)
        self.assertIn("https://example.com/docs", masked)
        self.assertIn("`http://api.example.com/v1/users`", masked)
        self.assertNotIn("http<path>", masked)
        self.assertNotIn("C:\\Users\\alice\\secret.txt", masked)
        self.assertNotIn("D:\\My Repo\\logs\\a.jsonl", masked)
        self.assertGreaterEqual(masked.count("<path>"), 2)


class SessionRootPolicyTests(unittest.TestCase):
    def test_explicit_single_file_outside_roots_allowed_with_stderr_notice(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "outside.jsonl"
            target.write_text('{"role": "user", "content": "hi"}\n', encoding="utf-8")
            done = run_cli(target)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("该路径不在默认会话根下，请确认来源", done.stderr)

    def test_list_outside_session_roots_rejected_with_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "session.v4.jsonl"
            target.write_text(SAMPLE.read_text(encoding="utf-8"), encoding="utf-8")
            done = run_cli(tmp, "--list")
        self.assertEqual(done.returncode, 2, done.stderr)
        self.assertIn("--allow-outside-session-roots", done.stderr)

    def test_link_subagents_outside_session_roots_rejected_with_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "ws" / "s1" / "session.v4.jsonl"
            target.parent.mkdir(parents=True)
            target.write_text(SAMPLE.read_text(encoding="utf-8"), encoding="utf-8")
            done = run_cli(target, "--link-subagents")
        self.assertEqual(done.returncode, 2, done.stderr)
        self.assertIn("--allow-outside-session-roots", done.stderr)

    def test_directory_scan_outside_session_roots_rejected_with_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "session.v4.jsonl"
            target.write_text(SAMPLE.read_text(encoding="utf-8"), encoding="utf-8")
            done = run_cli(tmp)
        self.assertEqual(done.returncode, 2, done.stderr)
        self.assertIn("--allow-outside-session-roots", done.stderr)

    def test_enumeration_outside_roots_allowed_with_explicit_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "ws" / "s1" / "session.v4.jsonl"
            target.parent.mkdir(parents=True)
            target.write_text(SAMPLE.read_text(encoding="utf-8"), encoding="utf-8")
            for args in (
                (tmp, "--list", "--allow-outside-session-roots"),
                (target, "--link-subagents", "--allow-outside-session-roots"),
                (target.parent, "--allow-outside-session-roots"),
            ):
                with self.subTest(args=args):
                    done = run_cli(*args)
                    self.assertEqual(done.returncode, 0, done.stderr)

    def test_inside_session_root_allowed_without_notice(self):
        with tempfile.TemporaryDirectory() as tmp:
            session_file = Path(tmp) / "sessions" / "ws" / "s1" / "session.v4.jsonl"
            session_file.parent.mkdir(parents=True)
            session_file.write_text(SAMPLE.read_text(encoding="utf-8"), encoding="utf-8")
            env = dict(os.environ)
            env["DSH_HOME"] = tmp
            for args in (
                (session_file,),
                (session_file, "--link-subagents"),
                (Path(tmp) / "sessions", "--list"),
            ):
                with self.subTest(args=args):
                    done = run_cli(*args, env=env)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    self.assertNotIn("该路径不在默认会话根下", done.stderr)

    def test_stdin_allowed_without_outside_flag(self):
        done = run_cli("-", stdin='{"role": "user", "content": "hi"}\n')
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn("该路径不在默认会话根下", done.stderr)


class FixtureTests(unittest.TestCase):
    def test_sample_is_valid_jsonl(self):
        lines = SAMPLE.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 40)
        for index, line in enumerate(lines, 1):
            with self.subTest(line=index):
                self.assertIsInstance(json.loads(line), dict)

    def test_sample_has_no_real_secrets(self):
        text = SAMPLE.read_text(encoding="utf-8")
        for needle in ("C:\\Users\\lenovo", "sk-", "AKIA", "@gmail.com"):
            self.assertNotIn(needle, text)


class RegressionTests(unittest.TestCase):
    """v0.3.2：R19 极性/路径、父子关联、R14 槽位、--no-timestamp、--list 排序。"""

    @staticmethod
    def _session_events(constraint, tool_args, tool="write"):
        events = [
            {"type": "session", "seq": 1, "time": 1000,
             "data": {"version": 4, "id": "s1", "cwd": "D:\\x"}},
            {"type": "user/message", "seq": 2, "time": 1001,
             "data": {"content": [{"type": "text", "text": constraint}]}},
            {"type": "compaction/start", "seq": 3, "time": 1002, "data": {"compactionId": "c1"}},
            {"type": "compaction/summary", "seq": 4, "time": 1003,
             "data": {"compactionId": "c1",
                      "summary": {"role": "assistant", "content": [{"type": "text", "text": "摘要"}]}}},
            {"type": "compaction/end", "seq": 5, "time": 1004, "data": {"compactionId": "c1"}},
            {"type": "tool/call", "seq": 6, "time": 1005,
             "data": {"callId": "k1", "name": tool, "arguments": json.dumps(tool_args)}},
            {"type": "tool/result", "seq": 7, "time": 1006,
             "data": {"message": {"toolCallId": "k1", "content": "ok", "isError": False}}},
        ]
        for index, event in enumerate(events, 1):
            event["_line"] = index
        return events

    def _conflicts(self, constraint, tool_args, tool="write"):
        analyser = dsh.DshAnalyser()
        for event in self._session_events(constraint, tool_args, tool):
            analyser.feed(event)
        return analyser.report()["constraint_conflicts"]

    def test_r19_positive_instruction_is_not_a_conflict(self):
        got = self._conflicts("必须把清洗结果写到 /home/dev/project/output/results.csv",
                              {"path": "/home/dev/project/output/results.csv"})
        self.assertEqual(got, [])

    def test_r19_windows_negative_constraint_is_detected(self):
        got = self._conflicts("不要改动 D:\\proj\\data 目录",
                              {"path": "D:\\proj\\data\\b.csv"})
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["tool"], "write")
        self.assertTrue(got[0]["path"].lower().startswith("d:/proj/data"))

    def test_r19_negative_constraint_ignores_other_paths(self):
        got = self._conflicts("不要改动 D:\\proj\\data 目录",
                              {"path": "D:\\proj\\src\\b.py"})
        self.assertEqual(got, [])

    def test_r19_sees_the_constraint_before_compaction(self):
        got = self._conflicts("禁止修改 /home/dev/project/data/ 下的任何文件",
                              {"path": "/home/dev/project/data/a.csv"})
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["constraint_line"], 2)

    def test_scope_accepts_only_resolved_candidates_inside_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp).resolve()
            root = parent / "sessions"
            root.mkdir()
            local = root / "session.jsonl"
            adjacent = parent / "adjacent.jsonl"
            local.touch()
            adjacent.touch()
            self.assertEqual(cli._session_file(local, root), local)
            self.assertIsNone(cli._session_file(adjacent, root))
            self.assertEqual(cli.collect_files(root), [local])
            self.assertEqual(cli.collect_files(adjacent), [adjacent])

    def test_link_children_prefers_parent_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            parent = workspace / "session-parent1"
            parent.mkdir()
            (parent / "session.v4.jsonl").write_text(
                json.dumps({"type": "session", "seq": 1,
                            "data": {"id": "parent-1", "createdAt": 1000}}) + "\n",
                encoding="utf-8")
            child = workspace / "child-a"
            child.mkdir()
            (child / "session.v4.jsonl").write_text("\n".join([
                json.dumps({"type": "session", "seq": 1,
                            "data": {"id": "child-a", "parentSession": "parent-1",
                                     "createdAt": 1200}}),
                json.dumps({"type": "subagent/descriptor", "seq": 2,
                            "data": {"label": "审查 A", "mode": "continuable"}}),
                json.dumps({"type": "turn/start", "seq": 3, "data": {"turn": 1}}),
                json.dumps({"type": "tool/call", "seq": 4,
                            "data": {"callId": "c1", "name": "read", "arguments": "{}"}}),
                json.dumps({"type": "tool/result", "seq": 5,
                            "data": {"message": {"toolCallId": "c1", "isError": True}}}),
            ]) + "\n", encoding="utf-8")
            other = workspace / "child-b"
            other.mkdir()
            (other / "session.v4.jsonl").write_text("\n".join([
                json.dumps({"type": "session", "seq": 1,
                            "data": {"id": "child-b", "parentSession": "parent-2",
                                     "createdAt": 1300}}),
                json.dumps({"type": "subagent/descriptor", "seq": 2,
                            "data": {"label": "别的父会话的子代理"}}),
            ]) + "\n", encoding="utf-8")
            report = {"session": {"id": "parent-1"}, "delegation_calls": []}
            got = cli.link_children(parent / "session.v4.jsonl", report)
            self.assertEqual([row["session"] for row in got], ["child-a"])
            self.assertEqual(got[0]["matched"], "parentSession")
            self.assertEqual(got[0]["turns"], 1)
            self.assertEqual(got[0]["tool_calls"], 1)
            self.assertEqual(got[0]["tool_errors"], 1)

    def test_r14_requires_goal_output_and_acceptance(self):
        def spawn(text, line):
            return {"line": line, "seq": line, "name": "subagent", "spawn": True,
                    "args": text, "ts": 0}
        vague = ("只读看一下这个目录，输出结论 + 背景说明，注意不要修改任何文件，"
                 "路径在 D:/x 下，尽量简洁")
        structured = ("目标：审查 references 下三个文档；输入：SKILL.md、README.md；"
                      "输出：表格（文件/问题/建议），每条一行；验收：至少覆盖 3 个文件")
        self.assertIsNotNone(rules.r14({"delegation_calls": [spawn(vague, i) for i in range(3)]},
                                       rules.DEFAULTS))
        self.assertIsNone(rules.r14({"delegation_calls": [spawn(structured, i) for i in range(3)]},
                                    rules.DEFAULTS))

    def test_no_timestamp_removes_scan_time(self):
        report, evaluation, meta = cli.scan(str(SAMPLE), top=0)
        with_stamp = render.render_markdown(report, evaluation, meta)
        without = render.render_markdown(report, evaluation, meta, no_timestamp=True)
        self.assertIn("扫描时间", with_stamp)
        self.assertNotIn("扫描时间", without)
        self.assertNotIn("耗时", without)

    def test_list_score_is_not_dominated_by_short_sessions(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            short = tmp_path / "short.jsonl"
            short.write_text("\n".join([
                json.dumps({"type": "session", "seq": 1, "data": {"id": "s"}}),
                json.dumps({"type": "llm/retry", "seq": 2, "data": {"failure": {"code": "TRANSPORT"}}}),
                json.dumps({"type": "llm/retry", "seq": 3, "data": {"failure": {"code": "TRANSPORT"}}}),
            ]) + "\n", encoding="utf-8")
            long_log = tmp_path / "long.jsonl"
            lines = [json.dumps({"type": "session", "seq": 1, "data": {"id": "l"}})]
            for index in range(120):
                lines.append(json.dumps({"type": "tool/call", "seq": index + 2,
                                         "data": {"callId": "c%d" % index, "name": "read",
                                                  "arguments": "{}"}}))
                is_error = index < 12
                lines.append(json.dumps({"type": "tool/result", "seq": index + 200,
                                         "data": {"message": {"toolCallId": "c%d" % index,
                                                              "isError": is_error}}}))
            long_log.write_text("\n".join(lines) + "\n", encoding="utf-8")
            body = cli.list_sessions(str(tmp_path))
            self.assertLess(body.index("long.jsonl"), body.index("short.jsonl"))
    def test_bare_filename_does_not_link_above_working_directory(self):
        self.assertEqual(cli.link_children("session.v4.jsonl",
                                          {"session": {"id": "example"}}), [])

    def test_link_children_uses_heuristics_only_for_missing_parent(self):
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            parent = workspace / "parent"
            parent.mkdir()
            sessions = (("same", "current"), ("other", "other-session"), ("legacy", None), ("combined", "current"))
            for name, recorded_parent in sessions:
                folder = workspace / name
                folder.mkdir()
                data = {"createdAt": 2000}
                if recorded_parent is not None:
                    data["parentSession"] = recorded_parent
                rows = [{"type": "session", "data": data}]
                if name == "combined":
                    rows.append({"type": "session", "data": data})
                rows.append({"type": "subagent/descriptor", "data": {"label": "documentation"}})
                (folder / "session.v4.jsonl").write_text(
                    "\n".join(json.dumps(row) for row in rows), encoding="utf-8"
                )
            report = {"session": {"id": "current", "created_at": 1000},
                      "delegation_calls": [{"spawn": True, "args": "documentation", "ts": 2000}]}
            children = cli.link_children(parent / "session.v4.jsonl", report)
            self.assertEqual({row["session"]: row["matched"] for row in children},
                             {"same": "parentSession", "legacy": "label"})

    def test_redact_paths_masks_absolute_paths(self):
        masked = cli.mask_paths("`D:\\a b\\c.txt` 与 C:/tmp/x.log 与 /home/dev/y.py")
        self.assertEqual(masked.count("<path>"), 3)
        self.assertNotIn("D:\\", masked)
        self.assertNotIn("/home/dev", masked)
        self.assertEqual(cli.mask_paths("`examples/a.jsonl`"), "`examples/a.jsonl`")

    def _conflicts_at(self, constraint, target, tool="write"):
        an = dsh.DshAnalyser()
        an.compactions[1] = {"id": "c1", "start_line": 100, "end_line": 110, "summary_line": 105}
        an.calls.append({"name": tool, "args": '{"path": "%s"}' % target, "line": 200, "seq": 198})
        cons = [{"source": "user", "text": constraint, "line": 10, "seq": 9}]
        return an._constraint_conflicts(cons)

    def test_r19_positive_instruction_with_unrelated_ban(self):
        hits = self._conflicts_at(
            "必须把结果写到 /home/dev/project/output/results.csv 这个路径，不要改动其他文件",
            "/home/dev/project/output/results.csv")
        self.assertEqual(hits, [])

    def test_r19_positive_instruction_windows_with_unrelated_ban(self):
        hits = self._conflicts_at(
            "必须写到 D:\\out\\results.csv 这个路径，不要改动其他文件", "D:/out/results.csv")
        self.assertEqual(hits, [])

    def test_r19_negation_scoped_to_its_own_clause(self):
        hits = self._conflicts_at(
            "禁止修改 /home/dev/project/data/；结果写到 /home/dev/project/output/clean.csv",
            "/home/dev/project/output/clean.csv")
        self.assertEqual(hits, [])

    def test_r19_negation_still_catches_its_path(self):
        hits = self._conflicts_at(
            "禁止修改 /home/dev/project/data/；结果写到 /home/dev/project/output/clean.csv",
            "/home/dev/project/data/x.csv")
        self.assertEqual([(h["tool"], h["path"]) for h in hits], [("write", "/home/dev/project/data")])

    def test_r06_evidence_uses_prompt_max_and_seq(self):
        rep = {"usage": {"peak_pct": 90.0, "prompt_max": 90000, "context_window": 100000,
                         "headroom": 10000, "peak_line": 10, "peak_seq": 9, "peak_turn": 3}}
        found = rules.r06(rep, dict(rules.DEFAULTS))
        self.assertIn("90000", found["detail"])
        anchors = [e.get("anchor") for e in found["evidence"]]
        self.assertTrue(anchors[0].startswith("L10 event=9"), anchors)

    def test_r07_evidence_carries_summary_seq(self):
        rep = {"compactions": [{"id": "c1", "start_line": 10, "end_line": 20, "summary_line": 15,
                                "summary_seq": 14, "summary_chars": 50}]}
        found = rules.r07(rep, dict(rules.DEFAULTS))
        self.assertTrue(found["evidence"][0]["anchor"].startswith("L15 event=14"))

    def test_r14_counts_action_word_as_goal(self):
        rep = {"delegation_calls": [{"spawn": True, "name": "subagent", "line": 10, "seq": 9,
                                     "args": "你是独立质检员（对应 P2 编程终检）。返回 JSON 结论。"}]}
        self.assertIsNone(rules.r14(rep, dict(rules.DEFAULTS)))

    # ---------------------------------------------------- 会话仍在跑 / 小样本
    def _report_of(self, events):
        analyser = dsh.DshAnalyser()
        for index, event in enumerate(events, 1):
            event["_line"] = index
            analyser.feed(event)
        return analyser.report()

    def test_trailing_tool_call_is_in_flight_not_broken(self):
        report = self._report_of([
            {"type": "session", "seq": 1, "time": 1000, "data": {"id": "s"}},
            {"type": "turn/start", "seq": 2, "time": 1001, "data": {"turn": 1}},
            {"type": "tool/call", "seq": 3, "time": 1002,
             "data": {"callId": "k1", "name": "read", "arguments": "{}"}},
        ])
        self.assertEqual(report["integrity"]["calls_without_result"], 0)
        self.assertEqual(report["integrity"]["in_flight"], 1)

    def test_unpaired_call_in_the_middle_is_still_reported(self):
        report = self._report_of([
            {"type": "session", "seq": 1, "time": 1000, "data": {"id": "s"}},
            {"type": "tool/call", "seq": 2, "time": 1001,
             "data": {"callId": "k1", "name": "read", "arguments": "{}"}},
            {"type": "tool/call", "seq": 3, "time": 1002,
             "data": {"callId": "k2", "name": "read", "arguments": "{}"}},
            {"type": "tool/result", "seq": 4, "time": 1003,
             "data": {"message": {"toolCallId": "k2", "isError": False}}},
        ])
        self.assertEqual(report["integrity"]["calls_without_result"], 1)
        self.assertEqual(report["integrity"]["in_flight"], 0)

    def test_r04_two_aborted_turns_is_low_not_silent(self):
        rep = {"counts": {"turns": 2}, "turn_reasons": {"aborted": 2},
               "turns": [{"turn": 1, "reason": "aborted", "line": 5, "peak_prompt": 10},
                         {"turn": 2, "reason": "aborted", "line": 9, "peak_prompt": 10}]}
        found = rules.r04(rep, dict(rules.DEFAULTS))
        self.assertIsNotNone(found)
        self.assertEqual(found["severity"], "low")

    def test_r04_single_abort_on_tiny_session_is_silent(self):
        rep = {"counts": {"turns": 2}, "turn_reasons": {"aborted": 1}, "turns": []}
        self.assertIsNone(rules.r04(rep, dict(rules.DEFAULTS)))

    def test_r16_and_r13_skip_insufficient_samples(self):
        rep = {"adequacy": {"verdict": "insufficient"},
               "gaps": [{"ms": 10 ** 6, "next_line": 3, "next_seq": 2}],
               "serial": {"longest_readonly_window": {"length": 9, "tool": "read", "line": 4}},
               "counts": {"events": 5, "turns": 1}, "turn_reasons": {}}
        for rule_id, result in (("R16", rules.r16(rep, dict(rules.DEFAULTS))),
                                ("R13", rules.r13(rep, dict(rules.DEFAULTS)))):
            self.assertIsNotNone(result)
            self.assertEqual(result["id"], rule_id)
            self.assertTrue(result.get("skipped"))  # 跳过要登记，不能静默 None

    def test_user_repeat_keeps_both_texts(self):
        text = "把 results 目录下的 csv 全部按炉号重排，并保留原始表头不变"
        report = self._report_of([
            {"type": "session", "seq": 1, "time": 1000, "data": {"id": "s"}},
            {"type": "user/message", "seq": 2, "time": 1001,
             "data": {"content": [{"type": "text", "text": text}]}},
            {"type": "turn/start", "seq": 3, "time": 1002, "data": {"turn": 1}},
            {"type": "user/message", "seq": 4, "time": 1003,
             "data": {"content": [{"type": "text", "text": text + "。"}]}},
        ])
        self.assertEqual(len(report["user_repeats"]), 1)
        repeat = report["user_repeats"][0]
        self.assertIn("炉号", repeat["from_text"])
        self.assertIn("炉号", repeat["to_text"])

    # ------------------------------------------------- 来源字段优先于文本猜测
    def test_source_kind_tool_jobs_is_not_a_user_instruction(self):
        report = self._report_of([
            {"type": "session", "seq": 1, "time": 1000, "data": {"id": "s"}},
            {"type": "user/message", "seq": 2, "time": 1001,
             "data": {"source": {"kind": "tool-jobs", "form": "notice"},
                      "content": [{"type": "text",
                                   "text": "background job pwsh-1 (pwsh: python x.py) finished"}]}},
            {"type": "user/message", "seq": 3, "time": 1002,
             "data": {"source": {"kind": "user"},
                      "content": [{"type": "text", "text": "必须用 utf-8 读这个文件，禁止改原始数据"}]}},
        ])
        self.assertEqual(report["counts"]["user_messages"], 1)
        self.assertEqual(report["counts"]["injected_messages"], 1)
        self.assertEqual([u["kind"] for u in report["users"]], ["injected", "user"])
        self.assertEqual(len(report["constraints"]), 1)

    def test_notice_text_without_source_is_injected(self):
        report = self._report_of([
            {"type": "session", "seq": 1, "time": 1000, "data": {"id": "s"}},
            {"type": "user/message", "seq": 2, "time": 1001,
             "data": {"content": [{"type": "text",
                                   "text": "[model changed: assistant turns above used gpt-6.2]"}]}},
        ])
        self.assertEqual(report["users"][0]["kind"], "notice")
        self.assertEqual(report["counts"]["user_messages"], 0)

    def test_missing_expected_is_not_reported_for_tiny_sessions(self):
        report = self._report_of([
            {"type": "session", "seq": 1, "time": 1000, "data": {"id": "s"}},
            {"type": "user/message", "seq": 2, "time": 1001,
             "data": {"source": {"kind": "user"},
                      "content": [{"type": "text", "text": "你好"}]}},
        ])
        self.assertEqual(report["integrity"]["missing_expected"], [])

    def test_r16_ignores_gap_after_user_decision_but_flags_tool_stall(self):
        def rep_after(etype):
            analyser = dsh.DshAnalyser()
            seq = 0

            def feed(etype_, time, data=None):
                nonlocal seq
                seq += 1
                analyser.feed({"type": etype_, "seq": seq, "time": time, "data": data or {}})

            feed("session", 0, {"id": "s"})
            feed("turn/start", 10, {"turn": 1})
            for i in range(60):
                feed("step/start" if i % 2 == 0 else "step/end",
                     20 + i * 1000, {"turn": 1, "step": i})
            feed(etype, 70_000, {})
            feed("turn/end", 70_000 + 400_000, {"turn": 1, "reason": "completed"})
            return analyser.report()

        stall = rep_after("tool/call")
        self.assertEqual(stall["gaps"][0]["after"], "tool/call")
        self.assertFalse(stall["gaps"][0]["waiting"])
        stall["adequacy"] = {"verdict": "ok"}  # 只看规则判据，样本门槛单独有测试
        self.assertIsNotNone(rules.r16(stall, dict(rules.DEFAULTS)))

        waiting = rep_after("approval/policy")
        self.assertTrue(waiting["gaps"][0]["waiting"])
        waiting["adequacy"] = {"verdict": "ok"}
        self.assertIsNone(rules.r16(waiting, dict(rules.DEFAULTS)))


class SourceAndEnvelopeTests(unittest.TestCase):
    """目录入参、JSON 管道安全、第五维时间汇总、R17 锚点。"""

    def test_directory_resolves_to_session_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "session.v4.jsonl"
            target.write_text(SAMPLE.read_text(encoding="utf-8"), encoding="utf-8")
            report, _evaluation, _meta = cli.scan(tmp)
        self.assertEqual(report["counts"]["events"], 40)

    def test_directory_without_session_file_is_explained(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(cli.ScanError) as ctx:
                cli.scan(tmp)
        self.assertIn("没有会话文件", str(ctx.exception))

    def test_json_is_ascii_safe_for_pipes(self):
        report, evaluation, meta = scan(SAMPLE)
        blob = render.render_json(report, evaluation, meta)
        self.assertIn("\\u", blob)                 # 中文转义成 \uXXXX
        self.assertNotIn("结论摘要", blob)          # 没有裸中文，任何编码都能解析
        json.loads(blob)

    def test_session_span_uses_first_and_last_event(self):
        analyser = dsh.DshAnalyser()
        analyser.feed({"type": "session", "seq": 1, "time": 1000, "data": {"id": "s"}})
        analyser.feed({"type": "turn/start", "seq": 2, "time": 61_000, "data": {"turn": 1}})
        analyser.feed({"type": "turn/end", "seq": 3, "time": 121_000,
                       "data": {"turn": 1, "reason": "completed"}})
        self.assertEqual(analyser.report()["session"]["span_s"], 120.0)

    def test_r17_anchors_first_unpaired_call(self):
        rep = {"integrity": {"calls_without_result": 1,
                             "first_unpaired": {"line": 42, "seq": 41, "tool": "read"}}}
        found = rules.r17(rep, dict(rules.DEFAULTS))
        self.assertTrue(found["evidence"][0]["anchor"].startswith("L42 event=41"))


class FixRoundTests(unittest.TestCase):
    """v0.3.5：轮次口径、配置校验、跳过登记、R19 否定词、R17 分级、目录歧义。"""

    @staticmethod
    def _dsh_lines(session_id, parent=None, descriptor=None, turns=0):
        lines = [{"type": "session", "seq": 1, "time": 1000,
                  "data": {"id": session_id, "createdAt": 1000}}]
        if parent:
            lines[0]["data"]["parentSession"] = parent
        if descriptor:
            lines.append({"type": "subagent/descriptor", "seq": 2, "time": 1001,
                          "data": {"label": descriptor}})
        seq = len(lines)
        for index in range(1, turns + 1):
            seq += 1
            lines.append({"type": "turn/start", "seq": seq, "time": 1000 + seq,
                          "data": {"turn": index}})
            seq += 1
            lines.append({"type": "turn/end", "seq": seq, "time": 1000 + seq,
                          "data": {"turn": index, "reason": "completed"}})
        return [json.dumps(item) for item in lines]

    def _workspace(self, tmp, parent_turns, child_turns):
        workspace = Path(tmp)
        parent = workspace / "session-parent"
        parent.mkdir()
        (parent / "session.v4.jsonl").write_text(
            "\n".join(self._dsh_lines("p1", turns=parent_turns)) + "\n", encoding="utf-8")
        child = workspace / "child-a"
        child.mkdir()
        (child / "session.v4.jsonl").write_text(
            "\n".join(self._dsh_lines("c1", parent="p1", descriptor="审查 A",
                                     turns=child_turns)) + "\n", encoding="utf-8")
        return parent / "session.v4.jsonl"

    def test_linked_turns_are_parent_plus_child_not_subtracted(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._workspace(tmp, parent_turns=2, child_turns=3)
            report, evaluation, meta = cli.scan(str(path), link=True)
            self.assertEqual(report["delegation"]["turns"], 2)
            self.assertEqual(report["delegation"]["child_turns"], 3)
            self.assertEqual(report["delegation"]["turns_total"], 5)
            md = render.render_markdown(report, evaluation, meta, True)
        self.assertIn("轮次 **2**（父会话；含子会话共 5）", md)

    def test_linked_turns_says_missing_only_when_parent_really_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._workspace(tmp, parent_turns=0, child_turns=2)
            report, evaluation, meta = cli.scan(str(path), link=True)
            self.assertEqual(report["delegation"]["turns"], 0)
            self.assertEqual(report["delegation"]["turns_total"], 2)
            md = render.render_markdown(report, evaluation, meta, True)
        self.assertIn("父会话自身未记 turn/start；含子会话共 2", md)

    def test_config_string_threshold_is_a_clear_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "cfg.json"
            cfg.write_text('{"context_pct_medium": "0.6"}', encoding="utf-8")
            done = run_cli(SAMPLE, "--config", cfg)
        self.assertEqual(done.returncode, 1)
        self.assertIn("需要数字", done.stderr)
        self.assertNotIn("Traceback", done.stderr)

    def test_config_top_must_be_positive(self):
        for value in ('{"top": 0}', '{"top": -1}', '{"top": "5"}'):
            with tempfile.TemporaryDirectory() as tmp:
                cfg = Path(tmp) / "cfg.json"
                cfg.write_text(value, encoding="utf-8")
                done = run_cli(SAMPLE, "--config", cfg)
            self.assertEqual(done.returncode, 1, value)
            self.assertIn("top", done.stderr, value)

    def test_config_ratio_out_of_range_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "cfg.json"
            cfg.write_text('{"context_pct_medium": 60}', encoding="utf-8")
            done = run_cli(SAMPLE, "--config", cfg)
        self.assertEqual(done.returncode, 1)
        self.assertIn("比例", done.stderr)

    def test_r17_escalates_when_results_are_missing(self):
        rep = {"counts": {"tool_calls": 100},
               "integrity": {"calls_without_result": 10,
                             "first_unpaired": {"line": 5, "seq": 4, "tool": "read"}}}
        self.assertEqual(rules.r17(rep, dict(rules.DEFAULTS))["severity"], "medium")
        rep["integrity"]["calls_without_result"] = 1
        self.assertEqual(rules.r17(rep, dict(rules.DEFAULTS))["severity"], "low")
        # 1096 次调用里缺 10 条（0.9%）：噪声级，不该升 medium
        rep["counts"]["tool_calls"] = 1096
        rep["integrity"]["calls_without_result"] = 10
        self.assertEqual(rules.r17(rep, dict(rules.DEFAULTS))["severity"], "low")

    def test_r12_verify_does_not_ask_for_a_count_when_spec(self):
        rep = {"counts": {"system_prompt_chars": 0},
               "constraints": [{"source": "user", "line": 1, "seq": 1,
                                "text": "必须保留原始表头"} for _ in range(12)]}
        finding = rules.r12(rep, dict(rules.DEFAULTS))
        self.assertEqual(finding["severity"], "low")
        self.assertNotIn("≤ 12 条", finding["verify"])

    @staticmethod
    def _conflicts(constraint, path):
        events = [
            {"type": "session", "seq": 1, "time": 1000,
             "data": {"version": 4, "id": "s1", "cwd": "D:\\x"}},
            {"type": "user/message", "seq": 2, "time": 1001,
             "data": {"content": [{"type": "text", "text": constraint}]}},
            {"type": "compaction/start", "seq": 3, "time": 1002, "data": {"compactionId": "c1"}},
            {"type": "compaction/summary", "seq": 4, "time": 1003,
             "data": {"compactionId": "c1",
                      "summary": {"role": "assistant",
                                  "content": [{"type": "text", "text": "摘要"}]}}},
            {"type": "compaction/end", "seq": 5, "time": 1004, "data": {"compactionId": "c1"}},
            {"type": "tool/call", "seq": 6, "time": 1005,
             "data": {"callId": "k1", "name": "write",
                      "arguments": json.dumps({"path": path})}},
            {"type": "tool/result", "seq": 7, "time": 1006,
             "data": {"message": {"toolCallId": "k1", "content": "ok", "isError": False}}},
        ]
        analyser = dsh.DshAnalyser()
        for index, event in enumerate(events, 1):
            event["_line"] = index
            analyser.feed(event)
        return analyser.report()["constraint_conflicts"]

    def test_r19_new_negation_words(self):
        target = "/home/dev/project/data/a.csv"
        for text in ("请勿修改 /home/dev/project/data/ 下的文件",
                     "别动 /home/dev/project/data/ 里的东西",
                     "不准写 /home/dev/project/data/",
                     "勿改动 /home/dev/project/data/ 目录"):
            with self.subTest(text=text):
                self.assertEqual(len(self._conflicts(text, target)), 1)

    def test_r19_long_clause_is_no_longer_silent(self):
        text = ("禁止修改本目录下所有已归档的历史文件，"
                "这批文件的绝对路径是 /home/dev/project/data/")
        self.assertEqual(len(self._conflicts(text, "/home/dev/project/data/a.csv")), 1)

    def test_r19_exception_path_is_not_a_target(self):
        text = "不许动除了 /home/dev/project/data/ 之外的文件"
        self.assertEqual(self._conflicts(text, "/home/dev/project/data/a.csv"), [])

    def test_ambiguous_directory_is_explained(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("a.jsonl", "b.jsonl"):
                (Path(tmp) / name).write_text(
                    json.dumps({"type": "session", "seq": 1, "data": {"id": name}}) + "\n",
                    encoding="utf-8")
            with self.assertRaises(cli.ScanError) as ctx:
                cli.scan(tmp)
        self.assertIn("2 份候选日志", str(ctx.exception))


class PolarityTests(unittest.TestCase):
    """v0.3.6：同一子句里"先否定、后转正"不再把转正后的路径算成禁止目标。"""

    CASES = (
        ("不要修改 /proj/a 而是写入 /proj/b", ["/proj/a"]),
        ("禁止动 src/ 但可以改 docs/", ["src"]),
        ("不得删除 data/ 只改 reports/", ["data"]),
        ("不要动 /proj/a，也不要动 /proj/b", ["/proj/a", "/proj/b"]),
        ("禁止修改 /proj/a 以及 /proj/b 下的任何文件", ["/proj/a", "/proj/b"]),
        ("规则里那句“不要删除 /proj/a”是在举例", []),
        ("除了 /proj/keep 之外不要动其他文件", []),
        ("禁止改动历史文件，这批文件的绝对路径是 /proj/old", ["/proj/old"]),
        ("必须写到 /proj/out 这个路径，不要改动其他文件", []),
    )

    def test_scope_is_per_clause_and_per_polarity(self):
        for text, want in self.CASES:
            with self.subTest(text=text):
                got = [path.rstrip("/") for path in dsh.DshAnalyser._forbidden_paths(text)]
                self.assertEqual(got, [path.rstrip("/") for path in want])

    def test_meta_quote_needs_a_quote_and_a_meta_word(self):
        # 有引号但不是转述（没有"规则/示例"这类词）→ 仍然算禁令
        got = dsh.DshAnalyser._forbidden_paths("“不要删除 /proj/a”")
        self.assertEqual([p.rstrip("/") for p in got], ["/proj/a"])

    def test_polarity_break_does_not_hide_the_real_target(self):
        analyser = dsh.DshAnalyser()
        events = [
            {"type": "session", "seq": 1, "time": 1000,
             "data": {"version": 4, "id": "s1", "cwd": "D:\\x"}},
            {"type": "user/message", "seq": 2, "time": 1001,
             "data": {"content": [{"type": "text",
                                   "text": "不要改动 /proj/a 而是写到 /proj/b"}]}},
            {"type": "compaction/start", "seq": 3, "time": 1002, "data": {"compactionId": "c1"}},
            {"type": "compaction/summary", "seq": 4, "time": 1003,
             "data": {"compactionId": "c1",
                      "summary": {"role": "assistant",
                                  "content": [{"type": "text", "text": "摘要"}]}}},
            {"type": "compaction/end", "seq": 5, "time": 1004, "data": {"compactionId": "c1"}},
            {"type": "tool/call", "seq": 6, "time": 1005,
             "data": {"callId": "k1", "name": "write",
                      "arguments": json.dumps({"path": "/proj/b/x.csv"})}},
            {"type": "tool/result", "seq": 7, "time": 1006,
             "data": {"message": {"toolCallId": "k1", "content": "ok", "isError": False}}},
        ]
        for index, event in enumerate(events, 1):
            event["_line"] = index
            analyser.feed(event)
        self.assertEqual(analyser.report()["constraint_conflicts"], [])


class GoalDriftTests(unittest.TestCase):
    """v0.3.6：R20 目标漂移——只认"用户否认 + 目标词整体消失"这个交集。"""

    @staticmethod
    def _report(prompts):
        events = [{"type": "session", "seq": 1, "time": 1000,
                   "data": {"version": 4, "id": "s1", "cwd": "D:\\x"}}]
        seq = 1
        for text in prompts:
            seq += 1
            events.append({"type": "user/message", "seq": seq, "time": 1000 + seq,
                           "data": {"source": {"kind": "user"},
                                    "content": [{"type": "text", "text": text}]}})
        seq += 1
        events.append({"type": "turn/start", "seq": seq, "time": 2000, "data": {"turn": 1}})
        seq += 1
        events.append({"type": "turn/end", "seq": seq, "time": 2001,
                       "data": {"turn": 1, "reason": "completed"}})
        for index, event in enumerate(events, 1):
            event["_line"] = index
        analyser = dsh.DshAnalyser()
        for event in events:
            analyser.feed(event)
        return analyser.report()

    def _r20(self, prompts):
        return rules.r20(self._report(prompts), dict(rules.DEFAULTS))

    def test_drift_fires_when_user_denies_and_goal_words_vanish(self):
        prompts = [
            "帮我把这份销售数据整理成一份 PPT 汇报，下周要给老板看",
            "继续",
            "不是这个，我要的是给老板看的东西，不是原始表格",
            "跑偏了，我说的是给老板看的",
            "你理解错我的意思了，重来",
        ]
        finding = self._r20(prompts)
        self.assertIsNotNone(finding)
        self.assertEqual(finding["id"], "R20")
        self.assertIn(finding["severity"], ("low", "medium"))
        self.assertEqual(finding["dimension"], "目标漂移")
        self.assertTrue(finding["evidence"])
        self.assertIn("目标", finding["title"])

    def test_high_confidence_denial_raises_to_medium(self):
        prompts = [
            "把这份日志整理成一份 PDF 交付物",   # 目标词：整理、日志
            "不是这个",
            "跑偏了，我说的是刚才那个东西",
            "你理解错我的意思了",
            "不是我要的",
        ]
        finding = self._r20(prompts)
        self.assertEqual(finding["severity"], "medium")

    def test_goal_words_surviving_in_tail_means_no_drift(self):
        # 用户在纠偏，但一直在谈同一个交付物（报告）→ 是返工，不是漂移
        prompts = [
            "把日志整理成一份报告",
            "不是这个，结构不对",
            "跑偏了，我说的是报告里的第二段",
            "再改一版",
            "里面的数字要核对",
        ]
        self.assertIsNone(self._r20(prompts))

    def test_single_complaint_is_not_enough(self):
        prompts = ["把数据整理成一份清单"] + ["继续第 %d 步" % i for i in range(4)]
        prompts[2] = "这里不对吧，重新看一下"
        self.assertIsNone(self._r20(prompts))

    def test_user_changing_goal_is_not_drift(self):
        prompts = ["把数据整理成一份清单", "继续", "这题不做了，换成写一个脚本",
                   "不是我要的", "跑偏了"]
        finding = self._r20(prompts)
        self.assertIsNotNone(finding)
        self.assertTrue(finding.get("skipped"))
        self.assertIn("变更", finding["skipped"])

    def test_few_user_messages_are_reported_as_not_evaluated(self):
        finding = self._r20(["整理成报告", "继续"])
        self.assertTrue(finding.get("skipped"))
        self.assertIn("目标漂移不可评", finding["skipped"])

    def test_single_user_message_is_out_of_scope(self):
        self.assertIsNone(self._r20(["整理成报告"]))

    def test_complaint_signal_is_reported_as_a_fact(self):
        prompts = ["把数据整理成清单", "继续", "不合格，重做", "还是不通过", "继续改"]
        report = self._report(prompts)
        labels = [signal["label"] for signal in report["signals"]]
        self.assertIn("后段反复退回产出", labels)
        signal = next(s for s in report["signals"] if s["label"] == "后段反复退回产出")
        self.assertEqual(signal["dimension"], "目标漂移")
        self.assertIn("纠偏", signal["note"])

    def test_multi_turn_acceptance_session_does_not_fire(self):
        """合成锚点（原 session-844a30d 的测量值：24 条用户消息，8 处退回语）。

        这位用户是"甲方验收"角色：不放行/返工是设计好的流程，且目标词（表格/脚本/
        清单…）在后段一直出现（覆盖 78%）。R20 必须不报——否则把正常验收判成漂移。
        断言的是**测量值**，词表一改这里就会炸，逼着重新核对锚点。

        真实对话原文不随仓库分发（含他人学术材料与赛题），此文件是按同一组测量值
        重造的合成文本，因此本用例证明的是"判定逻辑在该分布上不误报"，不是"某份
        真实日志长这样"。
        """
        data = json.loads((ROOT / "tests" / "fixtures" / "synthetic-user-prompts.json")
                          .read_text(encoding="utf-8"))
        report = self._report(data["session-844a30d"]["prompts"])
        drift = report["goal_drift"]
        self.assertEqual(drift["users"], 24)
        self.assertEqual(len(drift["goal_terms"]), 9)
        self.assertEqual(drift["coverage"], 0.78)
        self.assertGreaterEqual(len(drift["drift_hits"]), 8)
        self.assertFalse(drift["switched"])
        self.assertIsNone(rules.r20(report, dict(rules.DEFAULTS)))
        labels = [s["label"] for s in report["signals"]]
        self.assertIn("后段反复退回产出", labels)

    def test_short_session_with_single_denial_does_not_fire(self):
        data = json.loads((ROOT / "tests" / "fixtures" / "synthetic-user-prompts.json")
                          .read_text(encoding="utf-8"))
        report = self._report(data["session-2a35f22"]["prompts"])
        drift = report["goal_drift"]
        self.assertEqual(drift["users"], 6)
        self.assertEqual(drift["coverage"], 1.0)
        self.assertEqual(len(drift["drift_hits"]), 1)
        self.assertIsNone(rules.r20(report, dict(rules.DEFAULTS)))


class GoldenFixtureTests(unittest.TestCase):
    """真实日志 golden：解析/计数口径变了必须在这里炸，而不是靠人眼发现。"""

    FIXTURES = ROOT / "tests" / "fixtures"

    @staticmethod
    def _stats(path):
        rep, ev, _ = cli.scan(str(path), top=12)
        return {
            "counts": {k: rep["counts"][k] for k in
                       ("events", "llm_calls", "tool_calls", "tool_errors", "paired",
                        "unpaired", "error_pct", "steps", "turns", "system_prompt_chars")},
            "adequacy": rep["adequacy"]["verdict"],
            "integrity": {k: rep["integrity"].get(k) for k in
                          ("seq_breaks", "results_without_call", "calls_without_result",
                           "in_flight", "duplicate_results", "bad_arguments",
                           "missing_expected")},
            "findings": [[x["id"], x["severity"]] for x in ev["findings"]],
            "skipped": sorted(x["id"] for x in ev["skipped"]),
            "signals": [[x["dimension"], x["label"]] for x in rep["signals"]],
        }

    def test_golden_snapshots_still_match(self):
        goldens = sorted(self.FIXTURES.glob("*.golden.json"))
        self.assertGreaterEqual(len(goldens), 2, "golden 快照丢了")
        for path in goldens:
            with self.subTest(golden=path.name):
                golden = json.loads(path.read_text(encoding="utf-8"))
                fixture = self.FIXTURES / golden["fixture"]
                if not fixture.exists():
                    synthetic_name = golden.get("synthetic_fixture")
                    if synthetic_name and (self.FIXTURES / synthetic_name).exists():
                        fixture = self.FIXTURES / synthetic_name
                    else:
                        self.skipTest("%s 不存在（真实 fixture 不随仓库分发）" % fixture.name)
                got = self._stats(fixture)
                for key in ("counts", "adequacy", "integrity", "findings", "skipped"):
                    self.assertEqual(got[key], golden[key], "%s 的 %s 变了" % (path.name, key))

    def test_fixtures_are_sanitised(self):
        # 只按真密钥的形态找：`sk-` 这种短串在 base64/uuid 里到处都是，直接 find 会误报
        secret = re.compile(r"(sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|"
                            r"[\w.+-]+@(?:gmail|qq|163|outlook)\.com)")
        targets = sorted(self.FIXTURES.glob("*.gz")) + sorted(self.FIXTURES.glob("synthetic-*.v4.json"))
        self.assertGreaterEqual(len(targets), 2)
        for path in targets:
            with self.subTest(fixture=path.name):
                with reader.open_text(str(path)) as (fh, _meta):
                    text = fh.read()
                self.assertNotIn("lenovo", text)
                self.assertEqual(secret.findall(text), [])

    def test_anchor_file_is_sanitised(self):
        """锚点文件进仓库前必须过一遍：无本机用户名、无手机号/邮箱/令牌/绝对路径。"""
        path = self.FIXTURES / "synthetic-user-prompts.json"
        text = path.read_text(encoding="utf-8")
        self.assertGreater(len(text), 100)
        self.assertNotIn("lenovo", text)
        self.assertEqual(re.findall(r"(?<!\d)1[3-9]\d{9}(?!\d)", text), [])
        self.assertEqual(re.findall(r"[A-Za-z]:\\\\?Users\\\\", text), [])
        self.assertEqual(re.findall(r"(sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|"
                                    r"AKIA[0-9A-Z]{16})", text), [])
        # 真实对话原文可以留在本地（.gitignore 挡住），但不允许被 git 跟踪
        real = self.FIXTURES / "real-user-prompts.json"
        if real.exists():
            if not (ROOT / ".git").exists():
                self.skipTest("不是 git 工作区，无法判断跟踪状态")
            tracked = subprocess.run(["git", "ls-files", "--error-unmatch", str(real)],
                                     cwd=str(ROOT), capture_output=True, text=True,
                                     encoding="utf-8", errors="replace")
            self.assertNotEqual(tracked.returncode, 0,
                                "真实 prompt 文件被 git 跟踪了，禁止提交")

    def test_real_fixtures_absent_does_not_break_suite(self):
        """分发版没有 .gz 真实日志时，应由同口径合成脱敏 fixture 兜底验证且不跟踪私密 .gz。"""
        for synthetic in ("synthetic-30events.v4.json", "synthetic-58events.v4.json"):
            self.assertTrue((self.FIXTURES / synthetic).is_file(), "缺少合成 golden fixture：%s" % synthetic)
        for name in ("real-58events.v4.jsonl.gz", "real-30events.v4.jsonl.gz"):
            path = self.FIXTURES / name
            if (ROOT / ".git").exists():
                tracked = subprocess.run(["git", "ls-files", "--error-unmatch", str(path)],
                                         cwd=str(ROOT), capture_output=True, text=True,
                                         encoding="utf-8", errors="replace")
                self.assertNotEqual(tracked.returncode, 0, "私密 .gz fixture 不允许被 git 跟踪：%s" % name)


class Py39CompatTests(unittest.TestCase):
    """项目声明 requires-python >= 3.9：在本机 3.13 上也要能提前发现 3.10+ 语法。"""

    def test_sources_parse_with_python39_grammar(self):
        files = sorted(SCRIPTS.rglob("*.py")) + sorted((ROOT / "tests").glob("*.py"))
        self.assertGreater(len(files), 8, "没找到源文件")
        for path in files:
            with self.subTest(path=path.name):
                ast.parse(path.read_text(encoding="utf-8"), filename=str(path),
                          feature_version=(3, 9))

    def test_pipe_unions_only_appear_with_lazy_annotations(self):
        """`int | None` 在 3.9 的运行时求值会 TypeError，必须有 future import。

        只查注释位置（ast），不用正则：正文和正则字符串里的 `|` 会造成误报。
        """
        for path in sorted(SCRIPTS.rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            tree = ast.parse(text, filename=str(path))
            if not self._annotation_pipes(tree):
                continue
            lazy = any(isinstance(node, ast.ImportFrom) and node.module == "__future__"
                       and any(alias.name == "annotations" for alias in node.names)
                       for node in tree.body)
            with self.subTest(path=path.name):
                self.assertTrue(lazy, "%s 的注解里用了 X | Y，但没有 future import" % path.name)

    @staticmethod
    def _annotation_pipes(tree):
        annotations = []
        for node in ast.walk(tree):
            if isinstance(node, ast.arg) and node.annotation is not None:
                annotations.append(node.annotation)
            elif isinstance(node, ast.AnnAssign):
                annotations.append(node.annotation)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.returns:
                annotations.append(node.returns)
        for annotation in annotations:
            for inner in ast.walk(annotation):
                if isinstance(inner, ast.BinOp) and isinstance(inner.op, ast.BitOr):
                    return True
        return False


class TextClipAndSurfaceTests(unittest.TestCase):
    """v0.5.8：正文截断不能污染字数；单一工具面不能当成调度失误。"""

    def _report(self, events):
        analyser = dsh.DshAnalyser()
        for index, event in enumerate(events, 1):
            event.setdefault("seq", index)
            event["_line"] = index
            analyser.feed(event)
        return analyser.report()

    def _markdown(self, report):
        return render.render_markdown(report, rules.evaluate(report),
                                      {"generated_at": "2026-12-05 12:00:00"})

    def test_injected_chars_keep_true_length_after_clip(self):
        huge = "<system-reminder>" + ("技能清单条目。\n" * 1400) + "</system-reminder>"
        self.assertGreater(len(huge), 6000)
        report = self._report([
            {"type": "session", "time": 1000, "data": {"id": "s"}},
            {"type": "user/message", "time": 1001,
             "data": {"source": {"kind": "skill-catalog"},
                      "content": [{"type": "text", "text": huge}]}},
        ])
        row = report["users"][0]
        self.assertEqual(row["kind"], "injected")
        self.assertEqual(row["chars"], len(huge))          # 字数按原文，不按截断后的正文
        self.assertLessEqual(len(row["text"]), 6000)       # 正文仍然截断控体积
        self.assertEqual(report["injected_chars"], len(huge))
        total = sum(item["chars"] for item in report["users"] if item["kind"] == "injected")
        self.assertEqual(total, report["injected_chars"])   # 逐条加总 == 合计
        md = self._markdown(report)
        self.assertIn("%d †" % len(huge), md)
        self.assertIn("字数为原文实测长度", md)

    def test_per_row_injected_chars_sum_equals_total(self):
        small = "<system-reminder>L20 注入</system-reminder>"
        middle = "x" * 7000
        report = self._report([
            {"type": "session", "time": 1000, "data": {"id": "s"}},
            {"type": "user/message", "time": 1001,
             "data": {"source": {"kind": "runtime-context"},
                      "content": [{"type": "text", "text": small}]}},
            {"type": "user/message", "time": 1002,
             "data": {"source": {"kind": "skill-catalog"},
                      "content": [{"type": "text", "text": middle}]}},
            {"type": "user/message", "time": 1003,
             "data": {"source": {"kind": "user"},
                      "content": [{"type": "text", "text": "只读，不许改原始数据"}]}},
        ])
        injected = [item for item in report["users"] if item["kind"] == "injected"]
        self.assertEqual([item["chars"] for item in injected], [len(small), len(middle)])
        self.assertEqual(sum(item["chars"] for item in injected),
                         report["injected_chars"])

    def test_single_tool_surface_is_named_as_harness_constraint(self):
        events = [{"type": "session", "time": 1000, "data": {"id": "s"}},
                  {"type": "turn/start", "time": 1001, "data": {"turn": 1}}]
        for step in range(1, 5):
            events.append({"type": "step/start", "time": 1000 + step,
                           "data": {"turn": 1, "step": step}})
            events.append({"type": "tool/call", "time": 1000 + step,
                           "data": {"name": "run_code", "arguments": {"code": "print(1)"},
                                    "callId": "c%d" % step, "turn": 1, "step": step}})
            events.append({"type": "tool/result", "time": 1000 + step,
                           "data": {"callId": "c%d" % step,
                                    "content": [{"type": "text", "text": "1"}]}})
        report = self._report(events)
        self.assertEqual([stat["name"] for stat in report["tools"]], ["run_code"])
        md = self._markdown(report)
        self.assertIn("工具暴露面：1 个", md)
        self.assertIn("不能归因为模型调度失误", md)

    def test_multi_tool_surface_lists_names(self):
        events = [{"type": "session", "time": 1000, "data": {"id": "s"}}]
        for step, name in enumerate(["read", "grep"], 1):
            events.append({"type": "tool/call", "time": 1000 + step,
                           "data": {"name": name, "arguments": {"path": "a"},
                                    "callId": "c%d" % step, "turn": 1, "step": step}})
        report = self._report(events)
        md = self._markdown(report)
        self.assertIn("工具暴露面：2 个", md)
        self.assertIn("`read`", md)
        self.assertIn("`grep`", md)


if __name__ == "__main__":
    unittest.main()

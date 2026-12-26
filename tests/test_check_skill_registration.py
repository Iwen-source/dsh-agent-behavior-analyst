"""Tests for tools/check_skill_registration.py."""
import contextlib
import datetime
import importlib.util
import io
import json
import os
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL_PATH = os.path.join(REPO_ROOT, "tools", "check_skill_registration.py")

SPEC = importlib.util.spec_from_file_location("check_skill_registration", TOOL_PATH)
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def _write_session(root, session_id, events, mtime_dt):
    session_dir = os.path.join(root, "--workspace-test--", session_id)
    os.makedirs(session_dir, exist_ok=True)
    path = os.path.join(session_dir, "session.v4.jsonl")
    with open(path, "w", encoding="utf-8") as handle:
        for ev in events:
            handle.write(json.dumps(ev, ensure_ascii=False) + "\n")
    ts = mtime_dt.timestamp()
    os.utime(path, (ts, ts))
    return path


def _catalog_event(seq, dt, skills):
    bullets = "\n".join(f"- `{name}`: desc" for name in skills)
    ev = {
        "type": "user/message",
        "seq": seq,
        "data": {
            "role": "user",
            "content": [{"type": "text", "text": f"<available_skills>\n{bullets}\n</available_skills>"}],
        },
    }
    if dt is not None:
        ev["time"] = int(dt.timestamp() * 1000)
    return ev


class TestCheckSkillRegistration(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.now = datetime.datetime(2026, 12, 5, 23, 20, 0)

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, *extra_args):
        buf = io.StringIO()
        argv = ["--sessions-root", self.root, *extra_args]
        with contextlib.redirect_stdout(buf):
            code = MOD.main(argv=argv, now=self.now)
        return code, buf.getvalue()

    def test_fresh_file_with_stale_catalog_block_returns_2(self):
        """文件 mtime 很新但 available_skills 块早于阈值时，必须返回 2 而不是 0 或 1。"""
        stale_dt = self.now - datetime.timedelta(minutes=90)
        fresh_dt = self.now - datetime.timedelta(minutes=2)
        events = [
            {"type": "session", "version": 4, "id": "session-stale-block"},
            _catalog_event(11, stale_dt, ["other-skill", "dsh-agent-behavior-analyst"]),
            {"type": "turn/end", "seq": 811, "time": int(fresh_dt.timestamp() * 1000), "data": {}},
        ]
        _write_session(self.root, "session-stale-block", events, fresh_dt)

        code, out = self._run("--since-minutes", "15")
        self.assertEqual(code, 2, out)
        self.assertIn("最近 15 分钟内无晚于阈值的 available_skills 块", out)
        self.assertIn("L2", out)
        self.assertIn(stale_dt.strftime("%Y-%m-%d %H:%M:%S"), out)

    def test_fresh_catalog_block_with_target_skill_returns_0_and_reports_anchor(self):
        """合格块命中目标技能时返回 0，且输出块 L 行号与事件时间。"""
        old_dt = self.now - datetime.timedelta(minutes=90)
        new_dt = self.now - datetime.timedelta(minutes=5)
        events = [
            {"type": "session", "version": 4, "id": "session-fresh-ok"},
            _catalog_event(10, old_dt, ["other-skill"]),
            _catalog_event(50, new_dt, ["other-skill", "dsh-agent-behavior-analyst"]),
        ]
        _write_session(self.root, "session-fresh-ok", events, new_dt)

        code, out = self._run("--since-minutes", "15")
        self.assertEqual(code, 0, out)
        self.assertIn("L3", out)
        self.assertIn(new_dt.strftime("%Y-%m-%d %H:%M:%S"), out)
        self.assertIn("判定：通过", out)

    def test_fresh_catalog_block_missing_target_skill_returns_2(self):
        """合格块存在但不含目标技能时返回 2。"""
        new_dt = self.now - datetime.timedelta(minutes=3)
        events = [
            {"type": "session", "version": 4, "id": "session-fresh-miss"},
            _catalog_event(12, new_dt, ["other-skill"]),
        ]
        _write_session(self.root, "session-fresh-miss", events, new_dt)

        code, out = self._run("--since-minutes", "15")
        self.assertEqual(code, 2, out)
        self.assertIn("L2", out)
        self.assertIn("最近一个会话看不到该技能", out)

    def test_catalog_block_without_time_is_not_counted_as_eligible(self):
        """缺少 time 字段的注入块不得绕过时间阈值。"""
        fresh_dt = self.now - datetime.timedelta(minutes=1)
        events = [
            {"type": "session", "version": 4, "id": "session-no-time"},
            _catalog_event(12, None, ["dsh-agent-behavior-analyst"]),
        ]
        _write_session(self.root, "session-no-time", events, fresh_dt)

        code, out = self._run("--since-minutes", "15")
        self.assertEqual(code, 2, out)
        self.assertIn("最近 15 分钟内无晚于阈值的 available_skills 块", out)

    def test_no_recent_session_files_still_returns_1(self):
        """时间窗口内没有任何会话文件时仍返回 1（区分无可读会话）。"""
        old_dt = self.now - datetime.timedelta(minutes=60)
        events = [
            {"type": "session", "version": 4, "id": "session-old-file"},
            _catalog_event(12, old_dt, ["dsh-agent-behavior-analyst"]),
        ]
        _write_session(self.root, "session-old-file", events, old_dt)

        code, out = self._run("--since-minutes", "15")
        self.assertEqual(code, 1, out)

    def test_injection_missing_skill_but_tool_result_quotes_it_returns_2(self):
        """真实注入不含技能 + 工具结果引用含技能 → 必须返回 2 且提示不计为注入。"""
        fresh_dt = self.now - datetime.timedelta(minutes=2)
        quoted = "<available_skills>\n- `other-skill`: x\n- `dsh-agent-behavior-analyst`: y\n</available_skills>"
        events = [
            {"type": "session", "version": 4, "id": "session-quote-false-positive"},
            _catalog_event(10, fresh_dt, ["other-skill"]),
            {
                "type": "tool/result",
                "seq": 20,
                "time": int(fresh_dt.timestamp() * 1000),
                "data": {"message": {"role": "tool", "content": [{"type": "text", "text": quoted}]}},
            },
            {
                "type": "tool/ptc-dispatch",
                "seq": 21,
                "time": int(fresh_dt.timestamp() * 1000),
                "data": {"name": "pwsh", "content": [{"type": "text", "text": quoted}]},
            },
            {
                "type": "assistant/message",
                "seq": 22,
                "time": int(fresh_dt.timestamp() * 1000),
                "data": {"role": "assistant", "content": [{"type": "text", "text": quoted}]},
            },
        ]
        _write_session(self.root, "session-quote-false-positive", events, fresh_dt)

        code, out = self._run("--since-minutes", "15")
        self.assertEqual(code, 2, out)
        self.assertIn("仅在工具结果引用中命中", out)
        self.assertIn("不计为注入", out)
        self.assertIn("L2", out)

    def test_only_reference_blocks_without_user_injection_returns_2(self):
        """只有引用块、无任何 user/message 注入 → 返回 2 并打印未找到注入块。"""
        fresh_dt = self.now - datetime.timedelta(minutes=2)
        quoted = "<available_skills>\n- `dsh-agent-behavior-analyst`: y\n</available_skills>"
        events = [
            {"type": "session", "version": 4, "id": "session-ref-only"},
            {
                "type": "tool/result",
                "seq": 15,
                "time": int(fresh_dt.timestamp() * 1000),
                "data": {"message": {"role": "tool", "content": [{"type": "text", "text": quoted}]}},
            },
        ]
        _write_session(self.root, "session-ref-only", events, fresh_dt)

        code, out = self._run("--since-minutes", "15")
        self.assertEqual(code, 2, out)
        self.assertIn("未找到注入块", out)
        self.assertIn("仅在工具结果引用中命中", out)
        self.assertIn("不计为注入", out)

    def test_multiframe_zstd_and_nanosecond_iso_timestamp(self):
        """支持多帧 .zstd 日志与 Python 3.9/3.10 纳秒/小写 z ISO-8601 时间戳。"""
        try:
            import zstandard as zstd
        except ImportError:
            self.skipTest("zstandard not installed")
        fresh_dt = self.now - datetime.timedelta(minutes=2)
        iso_nano = fresh_dt.strftime("%Y-%m-%dT%H:%M:%S.123456789")
        ev1 = {"type": "session", "version": 4, "id": "session-zstd-mf"}
        ev2 = _catalog_event(10, None, ["other-skill", "dsh-agent-behavior-analyst"])
        ev2["time"] = iso_nano
        cctx = zstd.ZstdCompressor()
        frame1 = cctx.compress((json.dumps(ev1, ensure_ascii=False) + "\n").encode("utf-8"))
        frame2 = cctx.compress((json.dumps(ev2, ensure_ascii=False) + "\n").encode("utf-8"))
        session_dir = os.path.join(self.root, "--workspace-test--", "session-zstd-mf")
        os.makedirs(session_dir, exist_ok=True)
        path = os.path.join(session_dir, "session.v4.jsonl.zstd")
        with open(path, "wb") as handle:
            handle.write(frame1 + frame2)
        ts = fresh_dt.timestamp()
        os.utime(path, (ts, ts))

        code, out = self._run("--since-minutes", "15")
        self.assertEqual(code, 0, out)
        self.assertIn("判定：通过", out)
        self.assertIn("L2", out)

        parsed_z = MOD.parse_event_time({"timestamp": "2026-12-05T15:18:00.123456789z"})
        self.assertIsNotNone(parsed_z)
        parsed_short = MOD.parse_event_time({"timestamp": "2026-12-05T15:18:00.12+0800"})
        self.assertIsNotNone(parsed_short)


if __name__ == "__main__":
    unittest.main()

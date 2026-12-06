"""Regression tests for R5 (CLI path policy & Markdown render escaping)."""

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "dsh-agent-behavior-analyst" / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from scanlib import cli, render


def _write_session_log(path, *, session_id="sess-1", parent_id=None, label=None, spawn_label=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    events = [
        {
            "type": "session",
            "version": 4,
            "id": session_id,
            "createdAt": 1796484000000,
            **({"parentSession": parent_id} if parent_id else {}),
        },
    ]
    if label:
        events.append({
            "type": "subagent/descriptor",
            "seq": 1,
            "time": 1796484000500,
            "data": {"label": label, "mode": "worker"},
        })
    events.append({"type": "turn/start", "seq": 2, "time": 1796484001000, "data": {"turn": 1}})
    if spawn_label:
        events.append({
            "type": "tool/call",
            "seq": 3,
            "time": 1796484001100,
            "data": {
                "callId": "c1",
                "name": "Agent",
                "arguments": json.dumps({"label": spawn_label}),
            },
        })
        events.append({
            "type": "tool/result",
            "seq": 4,
            "time": 1796484001200,
            "data": {"message": {"toolCallId": "c1", "isError": False, "content": "ok"}},
        })
    events.append({
        "type": "user/message",
        "seq": 5,
        "time": 1796484001300,
        "data": {"role": "user", "content": "hello from " + session_id},
    })
    events.append({
        "type": "turn/end",
        "seq": 6,
        "time": 1796484002000,
        "data": {"turn": 1, "reason": {"type": "completed"}},
    })
    with open(path, "w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, ensure_ascii=False) + "\n")


def _run_main(argv, env_extra=None):
    stdout = io.StringIO()
    stderr = io.StringIO()
    with mock.patch.dict(os.environ, env_extra or {}, clear=False):
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = cli.main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


class TestD03PathPolicy(unittest.TestCase):
    """D-03 (SEC-01): directory + --link-subagents policy bypass & Windows \\\\?\\ prefix."""

    def test_dir_mode_link_subagents_at_session_root_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            dsh_home = Path(tmp) / "fake_dsh_home"
            sessions_root = dsh_home / "sessions"
            _write_session_log(
                sessions_root / "session.jsonl",
                session_id="PARENT_AT_ROOT",
                spawn_label="secret-sibling",
            )
            sibling_outside = dsh_home / "sibling_outside_sessions"
            _write_session_log(
                sibling_outside / "session.jsonl",
                session_id="SIBLING_OUTSIDE_ROOT",
                parent_id="PARENT_AT_ROOT",
                label="secret-sibling",
            )

            rc, out, err = _run_main(
                [str(sessions_root), "--link-subagents"],
                env_extra={"DSH_HOME": str(dsh_home)},
            )
            self.assertEqual(rc, 2)
            self.assertIn("[PATH_POLICY]", err)
            self.assertNotIn("sibling_outside", out)
            self.assertNotIn("secret-sibling", out)

    def test_dir_mode_link_subagents_inside_session_root_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            dsh_home = Path(tmp) / "fake_dsh_home"
            sessions_root = dsh_home / "sessions"
            parent_dir = sessions_root / "session-parent"
            child_dir = sessions_root / "session-child"
            _write_session_log(
                parent_dir / "session.jsonl",
                session_id="PARENT_OK",
                spawn_label="child-worker",
            )
            _write_session_log(
                child_dir / "session.jsonl",
                session_id="CHILD_OK",
                parent_id="PARENT_OK",
                label="child-worker",
            )

            rc, out, err = _run_main(
                [str(parent_dir), "--link-subagents"],
                env_extra={"DSH_HOME": str(dsh_home)},
            )
            self.assertEqual(rc, 0, msg=err)
            self.assertIn("session-child", out)
            self.assertIn("child-worker", out)

    def test_dir_mode_link_subagents_rejects_outside_symlink_to_inside(self):
        with tempfile.TemporaryDirectory() as tmp:
            dsh_home = Path(tmp) / "fake_dsh_home"
            sessions_root = dsh_home / "sessions"
            parent_dir = sessions_root / "session-parent"
            _write_session_log(parent_dir / "session.jsonl", session_id="PARENT_OK")
            outside_dir = Path(tmp) / "outside_area"
            outside_dir.mkdir()
            link_path = outside_dir / "link_to_inside"

            created = False
            if os.name == "nt":
                proc = subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(link_path), str(parent_dir)],
                    capture_output=True,
                    text=True,
                )
                created = proc.returncode == 0 and link_path.exists()
            else:
                os.symlink(parent_dir, link_path)
                created = True
            if not created:
                self.skipTest("unable to create directory link/junction")

            rc, _out, err = _run_main(
                [str(link_path), "--link-subagents"],
                env_extra={"DSH_HOME": str(dsh_home)},
            )
            self.assertEqual(rc, 2)
            self.assertIn("[PATH_POLICY]", err)

    @unittest.skipUnless(os.name == "nt", "Windows extended-length prefix only applies on Windows")
    def test_windows_extended_prefix_within_and_outside_session_roots(self):
        with tempfile.TemporaryDirectory() as tmp:
            dsh_home = Path(tmp) / "fake_dsh_home"
            sessions_root = dsh_home / "sessions"
            session_dir = sessions_root / "session-aaa"
            _write_session_log(session_dir / "session.jsonl", session_id="INSIDE_EXT")
            outside_dir = Path(tmp) / "outside_secret"
            _write_session_log(outside_dir / "session.jsonl", session_id="OUTSIDE_EXT")

            ext_inside = "\\\\?\\" + str(sessions_root.resolve())
            ext_outside = "\\\\?\\" + str(outside_dir.resolve())
            ext_traversal = "\\\\?\\" + str(sessions_root.resolve()) + "\\..\\..\\outside_secret"

            with mock.patch.dict(os.environ, {"DSH_HOME": str(dsh_home)}, clear=False):
                self.assertTrue(cli.is_within_session_roots(ext_inside))
                self.assertFalse(cli.is_within_session_roots(ext_outside))
                self.assertFalse(cli.is_within_session_roots(ext_traversal))

            rc_in, out_in, err_in = _run_main(
                [ext_inside, "--list"],
                env_extra={"DSH_HOME": str(dsh_home)},
            )
            self.assertEqual(rc_in, 0, msg=err_in)
            self.assertIn("session.jsonl", out_in)

            rc_out, _out_out, err_out = _run_main(
                [ext_outside, "--list"],
                env_extra={"DSH_HOME": str(dsh_home)},
            )
            self.assertEqual(rc_out, 2)
            self.assertIn("[PATH_POLICY]", err_out)

            rc_trav, _out_t, err_t = _run_main(
                [ext_traversal, "--list"],
                env_extra={"DSH_HOME": str(dsh_home)},
            )
            self.assertEqual(rc_trav, 2)
            self.assertIn("[PATH_POLICY]", err_t)


class TestD06RenderEscaping(unittest.TestCase):
    """D-06 (SEC-04): _tools() and render.py full Markdown injection sweep."""

    EVIL_PAYLOAD = (
        "read`)\n\n## 99. INJECTED_HEADING\n"
        "[EXFIL](https://evil.example/?x=1)\n"
        "<script>alert(1)</script>(`"
    )

    def _assert_no_raw_injection(self, md):
        self.assertFalse(
            any(line.strip() == "## 99. INJECTED_HEADING" for line in md.splitlines()),
            msg="raw injected heading found in Markdown",
        )
        self.assertNotIn("<script>", md)
        self.assertNotIn("[EXFIL](https://evil.example/?x=1)", md)

    def test_tools_single_and_multi_tool_name_escaping(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_single = Path(tmp) / "single_evil_tool.jsonl"
            events = [
                {"type": "session", "version": 4, "id": "sess-inj-1", "createdAt": 1796484000000},
                {"type": "turn/start", "seq": 1, "time": 1796484001000, "data": {"turn": 1}},
                {
                    "type": "tool/call",
                    "seq": 2,
                    "time": 1796484001100,
                    "data": {"callId": "c1", "name": self.EVIL_PAYLOAD, "arguments": "{}"},
                },
                {
                    "type": "tool/result",
                    "seq": 3,
                    "time": 1796484001200,
                    "data": {"message": {"toolCallId": "c1", "isError": False, "content": "ok"}},
                },
                {"type": "turn/end", "seq": 4, "time": 1796484002000, "data": {"turn": 1, "reason": {"type": "completed"}}},
            ]
            log_single.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

            rc, md, err = _run_main([str(log_single), "--no-timestamp"])
            self.assertEqual(rc, 0, msg=err)
            self._assert_no_raw_injection(md)
            self.assertIn("&#60;script&#62;", md)
            self.assertIn("[EXFIL]&#40;https://evil.example/?x=1)", md)

            # Multi-tool branch in _tools()
            events.insert(
                4,
                {
                    "type": "tool/call",
                    "seq": 3,
                    "time": 1796484001300,
                    "data": {"callId": "c2", "name": "read_file", "arguments": "{}"},
                },
            )
            events.insert(
                5,
                {
                    "type": "tool/result",
                    "seq": 4,
                    "time": 1796484001400,
                    "data": {"message": {"toolCallId": "c2", "isError": False, "content": "ok"}},
                },
            )
            log_multi = Path(tmp) / "multi_evil_tool.jsonl"
            log_multi.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

            rc2, md2, err2 = _run_main([str(log_multi), "--no-timestamp"])
            self.assertEqual(rc2, 0, msg=err2)
            self._assert_no_raw_injection(md2)
            self.assertIn("`read_file`", md2)

    def test_render_markdown_sweep_non_table_fields_escaped(self):
        evil = self.EVIL_PAYLOAD
        rep = {
            "format": "dsh-v4",
            "session": {"id": evil, "created_at": 1796484000000},
            "model": {"name": evil, "context_window": 128000},
            "counts": {
                "events": 10,
                "tool_calls": 2,
                "tool_errors": 1,
                "error_pct": 50.0,
                "turns": 1,
                "steps": 1,
                "llm_calls": 1,
                "result_bytes_p95": 100,
                "user_messages": 1,
                "injected_messages": 0,
                "agent_messages": 0,
                "attachment_messages": 0,
                "waiting_gaps": 0,
            },
            "ptc": {"calls": 0, "roots": 0, "tools": []},
            "tools": [{"name": evil, "calls": 2, "errors": 1, "error_pct": 50.0, "paired": 2}],
            "tools_all": [{"name": evil, "calls": 2, "errors": 1, "error_pct": 50.0, "paired": 2}],
            "loops": [],
            "usage": {},
            "turns": [{"turn": 1, "steps": 1, "calls": 2, "peak_prompt": 100, "reason": evil, "duration_s": 1.0}],
            "turn_reasons": {evil: 1},
            "compactions": [],
            "approvals": [],
            "retries": [{"line": 5, "code": evil, "retry": 1, "max": 3, "message": evil}],
            "jobs": [],
            "subagents": [],
            "delegation": {"link_note": evil},
            "delegation_calls": [],
            "users": [{"line": 2, "turn": 1, "kind": "user", "chars": len(evil), "text": evil}],
            "constraints": [{"line": 2, "source": evil, "text": evil}],
            "serial": {
                "longest_readonly_window": {
                    "tool": evil,
                    "line": 2,
                    "length": 3,
                    "from_turn": 1,
                    "from_step": 1,
                    "to_turn": 1,
                    "to_step": 3,
                },
                "readonly_windows": 1,
                "one_call_steps": 1,
                "serial_runs": 1,
                "examples": [{"line": 2, "name": evil}],
            },
            "error_clusters": [{"count": 1, "error": evil}],
            "signals": [],
            "event_types": [{"type": evil, "count": 1}],
            "adequacy": {"verdict": "sufficient", "reasons": []},
            "integrity": {},
        }
        evaluation = {
            "findings": [
                {
                    "id": evil,
                    "severity": evil,
                    "dimension": evil,
                    "title": evil,
                    "detail": evil,
                    "root_cause": {"text": evil, "confidence": evil, "hypothesis": False},
                    "impact": evil,
                    "evidence": [{"anchor": evil, "quote": evil}],
                    "patch": {"kind": evil, "text": evil},
                    "verify": evil,
                }
            ],
            "skipped": [{"id": evil, "dimension": evil, "skipped": evil}],
            "rule_errors": [{"rule": evil, "error": evil}],
            "summary": {"evaluated": 1, "passed": 1, "passed_ids": [evil]},
        }
        meta = {
            "path": evil,
            "bytes": 123,
            "syntax": evil,
            "decoder": evil,
            "generated_at": evil,
            "elapsed_s": 0.1,
            "top": 12,
        }
        md = render.render_markdown(rep, evaluation, meta, no_timestamp=False)
        self._assert_no_raw_injection(md)


class TestD09RenderSlicing(unittest.TestCase):
    """D-09: render.py display slicing by top for unsliced and pre-sliced report lists."""

    def _base_rep(self, n=5):
        return {
            "format": "dsh-v4",
            "session": {"id": "sess-d09", "created_at": 1796484000000},
            "model": {"name": "test-model", "context_window": 128000},
            "counts": {
                "events": 50,
                "tool_calls": 10,
                "tool_errors": 0,
                "error_pct": 0.0,
                "turns": 2,
                "steps": 2,
                "llm_calls": 2,
                "result_bytes_p95": 100,
                "user_messages": n,
                "injected_messages": 0,
                "agent_messages": 0,
                "attachment_messages": 0,
                "waiting_gaps": 0,
            },
            "ptc": {"calls": 0, "roots": 0, "tools": []},
            "tools": [],
            "tools_all": [],
            "loops": [],
            "usage": {},
            "turns": [],
            "turn_reasons": {},
            "compactions": [],
            "approvals": [
                {"line": i, "tool": "bash", "outcome": "approved", "reason": "r%d" % i}
                for i in range(1, n + 1)
            ],
            "retries": [
                {"line": i, "code": "429", "retry": 1, "max": 3, "message": "retry-%d" % i}
                for i in range(1, n + 1)
            ],
            "jobs": [],
            "subagents": [],
            "delegation": {},
            "delegation_calls": [
                {"line": i, "name": "Agent", "spawn": True, "args": "task-%d" % i}
                for i in range(1, n + 1)
            ],
            "users": [
                {
                    "line": i,
                    "turn": 1,
                    "kind": "user",
                    "chars": render.KEEP_TEXT_CHARS + 10 if i == n else 10,
                    "text": "user-msg-%d" % i,
                }
                for i in range(1, n + 1)
            ],
            "user_repeats": [
                {"from_line": i, "to_line": i + 10, "similarity": 0.95}
                for i in range(1, n + 1)
            ],
            "constraints": [],
            "serial": {
                "longest_readonly_window": {},
                "readonly_windows": 0,
                "one_call_steps": 0,
                "serial_runs": 0,
                "examples": [],
            },
            "error_clusters": [],
            "signals": [],
            "event_types": [],
            "adequacy": {"verdict": "sufficient", "reasons": []},
            "integrity": {},
        }

    def test_unsliced_lists_sliced_by_top_and_full_truncated_count_preserved(self):
        rep = self._base_rep(n=5)
        evaluation = {"findings": [], "skipped": [], "summary": {"evaluated": 0, "passed": 0}}
        meta = {"path": "x.jsonl", "bytes": 100, "syntax": "jsonl", "decoder": "utf-8", "top": 2}

        md = render.render_markdown(rep, evaluation, meta, no_timestamp=True)

        # approvals: top 2 shown, item 5 hidden, _more shown
        self.assertIn("r1", md)
        self.assertIn("r2", md)
        self.assertNotIn("r5", md)
        # retries: top 2 shown, item 5 hidden
        self.assertIn("retry-1", md)
        self.assertIn("retry-2", md)
        self.assertNotIn("retry-5", md)
        # delegation_calls: top 2 shown, item 5 hidden
        self.assertIn("task-1", md)
        self.assertIn("task-2", md)
        self.assertNotIn("task-5", md)
        # users: top 2 shown, item 5 hidden, but truncated count (from item 5) still reported!
        self.assertIn("user-msg-1", md)
        self.assertIn("user-msg-2", md)
        self.assertNotIn("user-msg-5", md)
        self.assertIn("其中 1 条超过", md)
        # user_repeats: top 2 shown, L5 hidden
        self.assertIn("L1", md)
        self.assertIn("L2", md)
        self.assertNotIn("L15", md)
        # _more note appears for truncated tables
        self.assertIn("共 5 条，仅显示前 2 条", md)

    def test_presliced_lists_compatible_without_more_note(self):
        rep = self._base_rep(n=2)
        evaluation = {"findings": [], "skipped": [], "summary": {"evaluated": 0, "passed": 0}}
        meta = {"path": "x.jsonl", "bytes": 100, "syntax": "jsonl", "decoder": "utf-8", "top": 2}

        md = render.render_markdown(rep, evaluation, meta, no_timestamp=True)
        self.assertIn("r1", md)
        self.assertIn("r2", md)
        self.assertIn("retry-2", md)
        self.assertIn("task-2", md)
        self.assertIn("user-msg-2", md)
        self.assertNotIn("仅显示前", md)


class TestD11JsonNoTimestamp(unittest.TestCase):
    """D-11 (CORE-05): --format json --no-timestamp omits generated_at and elapsed_s."""

    def test_render_json_no_timestamp_omits_nondeterministic_meta_fields(self):
        rep = {"format": "dsh-v4", "counts": {"events": 1}}
        evaluation = {"findings": [], "skipped": [], "summary": {"evaluated": 0, "passed": 0}}
        meta = {
            "path": "sample.jsonl",
            "bytes": 42,
            "top": 12,
            "generated_at": "2026-12-06 14:00:00",
            "elapsed_s": 0.123,
        }
        raw = render.render_json(rep, evaluation, meta, no_timestamp=True)
        parsed = json.loads(raw)
        self.assertNotIn("generated_at", parsed["meta"])
        self.assertNotIn("elapsed_s", parsed["meta"])
        self.assertEqual(parsed["meta"]["path"], "sample.jsonl")
        # Caller dict is not mutated
        self.assertIn("generated_at", meta)
        self.assertIn("elapsed_s", meta)

    def test_cli_json_no_timestamp_is_byte_identical_across_runs(self):
        sample = ROOT / "skills" / "dsh-agent-behavior-analyst" / "examples" / "sample_session.v4.jsonl"
        with mock.patch("scanlib.cli.time.strftime", side_effect=["2026-01-01 00:00:01", "2026-01-01 00:00:05"]):
            with mock.patch("scanlib.cli.time.time", side_effect=[100.0, 100.123, 200.0, 200.987]):
                rc1, out1, err1 = _run_main([str(sample), "--format", "json", "--no-timestamp"])
                rc2, out2, err2 = _run_main([str(sample), "--format", "json", "--no-timestamp"])
        self.assertEqual(rc1, 0, msg=err1)
        self.assertEqual(rc2, 0, msg=err2)
        self.assertEqual(out1, out2)
        parsed = json.loads(out1)
        self.assertNotIn("generated_at", parsed["meta"])
        self.assertNotIn("elapsed_s", parsed["meta"])

    def test_cli_json_default_keeps_timestamp_fields(self):
        sample = ROOT / "skills" / "dsh-agent-behavior-analyst" / "examples" / "sample_session.v4.jsonl"
        rc, out, err = _run_main([str(sample), "--format", "json"])
        self.assertEqual(rc, 0, msg=err)
        parsed = json.loads(out)
        self.assertIn("generated_at", parsed["meta"])
        self.assertIn("elapsed_s", parsed["meta"])


class TestD13MaskPaths(unittest.TestCase):
    """D-13 (CORE-07 / SEC-10): mask_paths handles spaces, file:// URLs, and POSIX system paths."""

    def test_unquoted_windows_paths_with_spaces(self):
        self.assertEqual(
            cli.mask_paths(r"failed to open C:\Program Files\Secret Corp\key.pem now"),
            "failed to open <path> now",
        )
        self.assertEqual(
            cli.mask_paths(r"打开 D:\My Secret Folder\report.txt 查看结果"),
            "打开 <path> 查看结果",
        )
        self.assertEqual(
            cli.mask_paths(r"copy C:\Program Files\a.txt to D:\My Docs\b.txt"),
            "copy <path> to <path>",
        )
        self.assertEqual(
            cli.mask_paths("open C:/Program Files/Secret Corp/key.pem now"),
            "open <path> now",
        )

    def test_file_url_replaced_whole_without_mangling(self):
        self.assertEqual(
            cli.mask_paths("see file:///C:/Users/alice/secret.txt"),
            "see <path>",
        )
        self.assertEqual(
            cli.mask_paths("see file:///etc/nginx/secret.conf"),
            "see <path>",
        )
        self.assertEqual(
            cli.mask_paths("see `file:///C:/My Folder/secret.txt`"),
            "see <path>",
        )
        self.assertNotIn("fil<path>", cli.mask_paths("see file:///C:/Users/alice/secret.txt"))

    def test_posix_system_paths_masked_while_http_urls_preserved(self):
        self.assertEqual(cli.mask_paths("cannot read /etc/nginx/secret.conf"), "cannot read <path>")
        self.assertEqual(cli.mask_paths("cannot read /root/.aws/credentials"), "cannot read <path>")
        self.assertEqual(cli.mask_paths("cannot read /Volumes/CompanyBackup/db.sql"), "cannot read <path>")
        self.assertEqual(cli.mask_paths(r"read \\fileserver01\finance\q4.xlsx"), "read <path>")
        self.assertEqual(cli.mask_paths(r"read \\fileserver01\Shared Docs\q4.xlsx"), "read <path>")
        # Non-file URLs stay intact
        self.assertEqual(
            cli.mask_paths("see https://example.com/etc/config and /etc/shadow"),
            "see https://example.com/etc/config and <path>",
        )
        # Adjacent forward-slash Windows + POSIX paths remain distinct
        self.assertEqual(
            cli.mask_paths("`D:\\a b\\c.txt` 与 C:/tmp/x.log 与 /home/dev/y.py"),
            "<path> 与 <path> 与 <path>",
        )


class TestD14CompactionReconciliation(unittest.TestCase):
    """D-14 (CORE-08): §8 compaction table reconciles only via_tool rows, never negative diff."""

    def test_protocol_plus_tool_compaction_has_no_negative_diff(self):
        rep = {
            "compactions": [
                {"id": "p1", "start_line": 3, "end_line": 5, "summary_chars": 120, "summary_line": 4},
                {"id": "t6", "start_line": 6, "end_line": 6, "summary_chars": 120, "summary_line": 6, "via_tool": True},
            ],
            "tools_all": [{"name": "compress", "calls": 1, "errors": 0, "error_pct": 0.0, "paired": 1}],
            "compress_no_body": 0,
        }
        body = render._compaction(rep)
        self.assertIn("#p1", body)
        self.assertIn("#t6", body)
        self.assertNotIn("差额 -", body)
        self.assertNotIn("无摘要正文", body)

    def test_protocol_plus_missing_tool_body_reports_positive_diff_only(self):
        rep = {
            "compactions": [
                {"id": "p1", "start_line": 3, "end_line": 5, "summary_chars": 120, "summary_line": 4},
                {"id": "t6", "start_line": 6, "end_line": 6, "summary_chars": 120, "summary_line": 6, "via_tool": True},
            ],
            "tools_all": [
                {"name": "compress", "calls": 1, "errors": 0, "error_pct": 0.0, "paired": 1},
                {"name": "Compress", "calls": 1, "errors": 0, "error_pct": 0.0, "paired": 1},
            ],
            "compress_no_body": 1,
        }
        body = render._compaction(rep)
        self.assertIn("工具表 compress **2 次**", body)
        self.assertIn("差额 1 次无摘要正文", body)
        self.assertNotIn("差额 -", body)

    def test_cli_end_to_end_protocol_and_tool_compaction_no_negative_diff(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "comp_mix.jsonl"
            events = [
                {"type": "session", "version": 4, "id": "s-comp", "createdAt": 1796484000000},
                {"type": "turn/start", "seq": 1, "time": 1796484001000, "data": {"turn": 1}},
                {"type": "compaction/start", "seq": 2, "time": 1796484002000, "data": {"compactionId": "p1"}},
                {"type": "compaction/summary", "seq": 3, "time": 1796484003000, "data": {"compactionId": "p1", "summary": "protocol summary text"}},
                {"type": "compaction/end", "seq": 4, "time": 1796484004000, "data": {"compactionId": "p1"}},
                {
                    "type": "tool/call",
                    "seq": 5,
                    "time": 1796484005000,
                    "data": {"turn": 1, "step": 1, "callId": "c1", "name": "compress", "arguments": json.dumps({"content": "tool summary text"})},
                },
                {"type": "tool/result", "seq": 6, "time": 1796484006000, "data": {"message": {"toolCallId": "c1", "isError": False, "content": "ok"}}},
                {"type": "turn/end", "seq": 7, "time": 1796484007000, "data": {"turn": 1, "reason": {"kind": "completed"}}},
            ]
            log.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
            rc, out, err = _run_main([str(log), "--no-timestamp"])
            self.assertEqual(rc, 0, msg=err)
            self.assertIn("#p1", out)
            self.assertIn("#t6", out)
            self.assertNotIn("差额 -", out)


class TestD16NoBytecodePollution(unittest.TestCase):
    """D-16 (CORE-10 / DIST-04 / SEC-13): zero submodule .pyc pollution without -B."""

    def _copy_scripts(self, dst):
        shutil.copytree(
            SCRIPTS,
            dst,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )

    def _clean_env(self, extra=None):
        env = os.environ.copy()
        env.pop("PYTHONDONTWRITEBYTECODE", None)
        if extra:
            env.update(extra)
        return env

    def _list_pyc(self, root):
        return sorted(p.name for p in Path(root).rglob("*.pyc"))

    def test_script_entrypoint_writes_zero_pyc(self):
        with tempfile.TemporaryDirectory() as tmp:
            scripts_copy = Path(tmp) / "scripts"
            self._copy_scripts(scripts_copy)
            proc = subprocess.run(
                [sys.executable, str(scripts_copy / "dsh_log_scan.py"), "--version"],
                capture_output=True,
                text=True,
                env=self._clean_env(),
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(self._list_pyc(scripts_copy), [])

    def test_module_and_console_entrypoints_write_zero_submodule_pyc(self):
        for label, cmd_tail in (
            ("python -m scanlib", ["-m", "scanlib", "--version"]),
            ("console_script", ["-c", "from scanlib.cli import main; raise SystemExit(main(['--version']))"]),
        ):
            with self.subTest(entrypoint=label):
                with tempfile.TemporaryDirectory() as tmp:
                    scripts_copy = Path(tmp) / "scripts"
                    self._copy_scripts(scripts_copy)
                    proc = subprocess.run(
                        [sys.executable, *cmd_tail],
                        capture_output=True,
                        text=True,
                        env=self._clean_env({"PYTHONPATH": str(scripts_copy)}),
                    )
                    self.assertEqual(proc.returncode, 0, msg=proc.stderr)
                    pycs = self._list_pyc(scripts_copy)
                    submodule_pycs = [name for name in pycs if not name.startswith("__init__.")]
                    self.assertEqual(submodule_pycs, [], msg=f"{label} wrote submodule .pyc: {pycs}")


class TestD35ToolsExposureAndTopSlicing(unittest.TestCase):
    """D-35: _tools() computes exposure surface from tools_all and slices table + _more() by top."""

    def test_tools_exposure_uses_tools_all_even_when_tools_presliced(self):
        tools_all = [
            {"name": "read", "calls": 4, "errors": 0, "error_pct": 0.0, "paired": 4},
            {"name": "glob", "calls": 3, "errors": 3, "error_pct": 100.0, "paired": 3},
            {"name": "bash", "calls": 2, "errors": 0, "error_pct": 0.0, "paired": 2},
        ]
        rep = {
            "tools": tools_all[:1],
            "tools_all": tools_all,
            "ptc": {"calls": 0, "roots": 0, "tools": []},
        }
        body = render._tools(rep, top=1)
        self.assertIn("**工具暴露面：3 个**", body)
        self.assertIn("`read`、`glob`、`bash`", body)
        self.assertNotIn("单一工具预设", body)
        self.assertIn("共 3 个工具，仅显示前 1 个工具", body)
        # Table rows sliced to top=1: only read row appears in table
        table_lines = [line for line in body.splitlines() if line.startswith("| ")]
        self.assertEqual(len(table_lines), 3)  # header + separator + 1 row

    def test_attempt_errors_and_error_clusters_slice_and_show_more(self):
        rep = {
            "retries": [],
            "attempt_errors": [
                {"line": i, "kind": "stream", "message": "err-%d" % i}
                for i in range(1, 5)
            ],
            "error_clusters": [
                {"count": 5 - i, "error": "cluster-%d" % i}
                for i in range(1, 5)
            ],
        }
        retries_body = render._retries(rep, top=2)
        self.assertIn("err-1", retries_body)
        self.assertIn("err-2", retries_body)
        self.assertNotIn("err-4", retries_body)
        self.assertIn("共 4 条，仅显示前 2 条", retries_body)

        clusters_body = render._clusters(rep, top=2)
        self.assertIn("cluster-1", clusters_body)
        self.assertIn("cluster-2", clusters_body)
        self.assertNotIn("cluster-4", clusters_body)
        self.assertIn("共 4 条，仅显示前 2 条", clusters_body)


class TestD15UsersNoticeCount(unittest.TestCase):
    """D-15 (CORE-09): §13 _users() displays notice_messages cleanly and compatibly."""

    def test_users_displays_mutually_exclusive_notice_messages(self):
        rep = {
            "users": [
                {"line": 1, "turn": 1, "kind": "user", "chars": 5, "text": "hello"},
                {"line": 2, "turn": 1, "kind": "attachment", "chars": 10, "text": "<path>a.png"},
                {"line": 3, "turn": 1, "kind": "notice", "chars": 8, "text": "notice 1"},
            ],
            "counts": {
                "user_messages": 1,
                "injected_messages": 0,
                "agent_messages": 0,
                "attachment_messages": 1,
                "notice_messages": 1,
            },
        }
        body = render._users(rep, top=12)
        self.assertIn("真实用户输入 1 条；系统注入 0 条、代理消息 0 条、附件 1 条、通知 1 条已单独归类", body)

    def test_users_defaults_notice_messages_to_zero_when_absent(self):
        rep = {
            "users": [{"line": 1, "turn": 1, "kind": "user", "chars": 5, "text": "hello"}],
            "counts": {
                "user_messages": 1,
                "injected_messages": 0,
                "agent_messages": 0,
                "attachment_messages": 0,
            },
        }
        body = render._users(rep, top=12)
        self.assertIn("通知 0 条已单独归类", body)


class TestD21WindowsAdsPolicy(unittest.TestCase):
    """D-21 (SEC-08): cli.py blocks Windows NTFS ADS paths for input, --out, and --config."""

    @unittest.skipUnless(os.name == "nt", "Windows NTFS ADS only applies on Windows")
    def test_input_ads_path_blocked_even_with_allow_outside(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "sample.jsonl"
            _write_session_log(base, session_id="ADS_TEST")
            ads_input = str(base) + ":hidden"
            rc, _out, err = _run_main([ads_input, "--allow-outside-session-roots"])
            self.assertEqual(rc, 2)
            self.assertIn("[PATH_POLICY]", err)
            self.assertIn("ADS", err)

    @unittest.skipUnless(os.name == "nt", "Windows NTFS ADS only applies on Windows")
    def test_extended_prefix_ads_path_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "sample.jsonl"
            _write_session_log(base, session_id="ADS_EXT")
            ext_ads = "\\\\?\\" + str(base.resolve()) + ":stream"
            rc, _out, err = _run_main([ext_ads, "--allow-outside-session-roots"])
            self.assertEqual(rc, 2)
            self.assertIn("[PATH_POLICY]", err)

    @unittest.skipUnless(os.name == "nt", "Windows NTFS ADS only applies on Windows")
    def test_out_and_config_ads_paths_blocked(self):
        sample = ROOT / "skills" / "dsh-agent-behavior-analyst" / "examples" / "sample_session.v4.jsonl"
        with tempfile.TemporaryDirectory() as tmp:
            out_base = Path(tmp) / "report.md"
            out_base.write_text("base", encoding="utf-8")
            ads_out = str(out_base) + ":evil"
            rc_out, _o1, err_out = _run_main([str(sample), "--out", ads_out])
            self.assertEqual(rc_out, 2)
            self.assertIn("[PATH_POLICY]", err_out)

            cfg_base = Path(tmp) / "cfg.json"
            cfg_base.write_text("{}", encoding="utf-8")
            ads_cfg = str(cfg_base) + ":evil"
            rc_cfg, _o2, err_cfg = _run_main([str(sample), "--config", ads_cfg])
            self.assertEqual(rc_cfg, 2)
            self.assertIn("[PATH_POLICY]", err_cfg)


class TestD20BidiAndZeroWidthFiltering(unittest.TestCase):
    """D-20 (SEC-07): _markdown_text() strips BiDi override/isolate and zero-width characters."""

    BIDI_AND_ZW_CHARS = (
        "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",  # BiDi embeddings/overrides
        "\u2066", "\u2067", "\u2068", "\u2069",            # BiDi isolates
        "\u200e", "\u200f", "\u061c",                      # LRM, RLM, ALM
        "\u200b", "\u200c", "\u200d", "\ufeff", "\u2060",  # Zero-width & BOM/WJ
    )

    def test_markdown_text_strips_all_bidi_and_zero_width_chars(self):
        payload = "safe_" + "".join(self.BIDI_AND_ZW_CHARS) + "text"
        cleaned = render._markdown_text(payload)
        self.assertEqual(cleaned, "safe_text")
        for ch in self.BIDI_AND_ZW_CHARS:
            self.assertNotIn(ch, cleaned)

    def test_markdown_text_blocks_zero_width_split_markdown_link(self):
        # Zero-width char between ] and ( must not bypass Markdown link escaping.
        cleaned = render._markdown_text("[click]\u200b(https://evil.example)")
        self.assertNotIn("\u200b", cleaned)
        self.assertEqual(cleaned, "[click]&#40;https://evil.example)")

    def test_render_markdown_removes_trojan_source_across_report_fields(self):
        trojan = "ok\u202e\u2066evil\u2069\u200b\ufeff\u061c"
        rep = {
            "format": "dsh-v4",
            "session": {"id": trojan, "created_at": 1796484000000},
            "model": {"name": trojan, "context_window": 128000},
            "counts": {
                "events": 2, "tool_calls": 1, "tool_errors": 0, "error_pct": 0.0,
                "turns": 1, "steps": 1, "llm_calls": 1, "result_bytes_p95": 10,
                "user_messages": 1, "injected_messages": 0, "agent_messages": 0,
                "attachment_messages": 0, "notice_messages": 0, "waiting_gaps": 0,
            },
            "ptc": {"calls": 0, "roots": 0, "tools": []},
            "tools": [{"name": trojan, "calls": 1, "errors": 0, "error_pct": 0.0, "paired": 1}],
            "tools_all": [{"name": trojan, "calls": 1, "errors": 0, "error_pct": 0.0, "paired": 1}],
            "loops": [], "usage": {}, "turns": [], "turn_reasons": {trojan: 1},
            "compactions": [], "approvals": [], "retries": [], "jobs": [],
            "subagents": [], "delegation": {"link_note": trojan}, "delegation_calls": [],
            "users": [{"line": 1, "turn": 1, "kind": "user", "chars": len(trojan), "text": trojan}],
            "constraints": [{"line": 1, "source": "user", "text": trojan}],
            "serial": {
                "longest_readonly_window": {}, "readonly_windows": 0,
                "one_call_steps": 0, "serial_runs": 0, "examples": [],
            },
            "error_clusters": [], "signals": [], "event_types": [],
            "adequacy": {"verdict": "sufficient", "reasons": []}, "integrity": {},
        }
        evaluation = {
            "findings": [{
                "id": "R1", "severity": "high", "dimension": "d1",
                "title": trojan, "detail": trojan,
                "root_cause": {"text": trojan, "confidence": "E1", "hypothesis": False},
                "impact": trojan,
                "evidence": [{"anchor": "L1", "quote": trojan}],
                "patch": {"kind": "prompt", "text": trojan},
                "verify": trojan,
            }],
            "skipped": [],
            "summary": {"evaluated": 1, "passed": 0},
        }
        meta = {"path": trojan, "bytes": 10, "syntax": "jsonl", "decoder": "utf-8", "top": 12}
        md = render.render_markdown(rep, evaluation, meta, no_timestamp=True)
        for ch in self.BIDI_AND_ZW_CHARS:
            self.assertNotIn(ch, md)
        self.assertIn("okevil", md)


class TestD22ScanDefaultRedactionAndConfigAds(unittest.TestCase):
    """D-22 (SEC-11): cli.scan() masks credentials by default and cli.load_config() rejects ADS."""

    SK_SECRET = "sk-proj-TestSecretKey1234567890abcdef"
    AKIA_SECRET = "AKIAIOSFODNN7EXAMPLE"
    JWT_SECRET = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )

    def _assert_no_secrets(self, payload):
        dumped = json.dumps(payload, ensure_ascii=False, default=str)
        self.assertNotIn(self.SK_SECRET, dumped)
        self.assertNotIn(self.AKIA_SECRET, dumped)
        self.assertNotIn(self.JWT_SECRET, dumped)

    def test_scan_default_redacts_dsh_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "dsh_secret.jsonl"
            events = [
                {"type": "session", "version": 4, "id": "sess-sec", "createdAt": 1796484000000},
                {"type": "turn/start", "seq": 1, "time": 1796484001000, "data": {"turn": 1}},
                {
                    "type": "user/message",
                    "seq": 2,
                    "time": 1796484001100,
                    "data": {
                        "role": "user",
                        "content": f"use {self.SK_SECRET} and {self.AKIA_SECRET} and {self.JWT_SECRET}",
                    },
                },
                {
                    "type": "tool/call",
                    "seq": 3,
                    "time": 1796484001200,
                    "data": {
                        "callId": "c1",
                        "name": "bash",
                        "arguments": json.dumps({"cmd": f"curl -H 'Authorization: Bearer {self.JWT_SECRET}'"}),
                    },
                },
                {
                    "type": "tool/result",
                    "seq": 4,
                    "time": 1796484001300,
                    "data": {
                        "message": {
                            "toolCallId": "c1",
                            "isError": True,
                            "content": f"failed with {self.SK_SECRET} and {self.AKIA_SECRET}",
                        }
                    },
                },
                {"type": "turn/end", "seq": 5, "time": 1796484002000, "data": {"turn": 1, "reason": {"type": "completed"}}},
            ]
            log.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
            report, evaluation, meta = cli.scan(str(log))
            self._assert_no_secrets((report, evaluation, meta))

    def test_scan_default_redacts_generic_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "generic_secret.jsonl"
            records = [
                {"role": "user", "content": f"key={self.SK_SECRET} aws={self.AKIA_SECRET}"},
                {
                    "tool": "http_get",
                    "args": {"token": self.JWT_SECRET, "key": self.SK_SECRET},
                    "error": f"unauthorized: {self.AKIA_SECRET} / {self.JWT_SECRET}",
                },
            ]
            log.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
            report, evaluation, meta = cli.scan(str(log))
            self.assertEqual(report["format"], "generic")
            self._assert_no_secrets((report, evaluation, meta))

    def test_scan_default_redacts_plain_text_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "plain_secret.log"
            log.write_text(
                f"ERROR auth failed key={self.SK_SECRET}\n"
                f"WARN aws={self.AKIA_SECRET}\n"
                f"ERROR jwt={self.JWT_SECRET}\n",
                encoding="utf-8",
            )
            report, evaluation, meta = cli.scan(str(log))
            self.assertEqual(report["format"], "generic")
            self._assert_no_secrets((report, evaluation, meta))

    @unittest.skipUnless(os.name == "nt", "Windows NTFS ADS only applies on Windows")
    def test_load_config_rejects_windows_ads_path_directly(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "cfg.json"
            cfg.write_text("{}", encoding="utf-8")
            ads_cfg = str(cfg) + ":evil"
            with self.assertRaises(cli.ReaderError) as ctx:
                cli.load_config(ads_cfg)
            self.assertIn("ADS", str(ctx.exception))


class TestD27ListDeterministicSortAndFormula(unittest.TestCase):
    """D-27 (CORE-13): --list deterministic tie-break sort and formula matches max(20, min(calls, 200))."""

    def test_list_sessions_tie_break_stable_across_mtime_flip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a_log = root / "alpha.jsonl"
            b_log = root / "beta.jsonl"
            _write_session_log(a_log, session_id="sess-a")
            _write_session_log(b_log, session_id="sess-b")

            # First: beta newer than alpha
            os.utime(a_log, (1_700_000_000, 1_700_000_000))
            os.utime(b_log, (1_700_000_100, 1_700_000_100))
            out1 = cli.list_sessions(str(root))

            # Flip mtime: alpha newer than beta
            os.utime(a_log, (1_700_000_200, 1_700_000_200))
            os.utime(b_log, (1_700_000_050, 1_700_000_050))
            out2 = cli.list_sessions(str(root))

            self.assertLess(out1.index("alpha.jsonl"), out1.index("beta.jsonl"))
            self.assertLess(out2.index("alpha.jsonl"), out2.index("beta.jsonl"))

    def test_list_sessions_same_name_tie_breaks_by_path_and_formula_matches_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            d1 = root / "dir_a" / "session-same1234567890_first"
            d2 = root / "dir_b" / "session-same1234567890_second"
            f1 = d1 / "session.v4.jsonl"
            f2 = d2 / "session.v4.jsonl"
            _write_session_log(f1, session_id="sess-1-short")
            _write_session_log(f2, session_id="sess-2-much-longer-session-id-for-size-diff")
            # Make f2 newer so collect_files returns [f2, f1]
            os.utime(f1, (1_700_000_000, 1_700_000_000))
            os.utime(f2, (1_700_000_100, 1_700_000_100))

            captured_rows = []
            orig_table = cli.table

            def spy_table(headers, rows, aligns=None):
                captured_rows.append(rows)
                return orig_table(headers, rows, aligns)

            with mock.patch.object(cli, "table", side_effect=spy_table):
                out = cli.list_sessions(str(root))

            # Both have display name "session-same1234", same score 0.0; dir_a (smaller file) must come first.
            self.assertEqual(len(captured_rows[0]), 2)
            self.assertEqual(captured_rows[0][0][1], cli.human_bytes(f1.stat().st_size))
            self.assertEqual(captured_rows[0][1][1], cli.human_bytes(f2.stat().st_size))
            self.assertIn("max(20, min(调用数, 200))", out)
            self.assertNotIn("max(20, 调用数)", out)


if __name__ == "__main__":
    unittest.main()

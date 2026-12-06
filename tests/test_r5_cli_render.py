"""Regression tests for R5 (CLI path policy & Markdown render escaping)."""

import io
import json
import os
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


if __name__ == "__main__":
    unittest.main()

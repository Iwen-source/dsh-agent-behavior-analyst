"""v0.5.9 hardening tests: no pyc pollution & report version fingerprint."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.join(REPO_ROOT, "skills", "dsh-agent-behavior-analyst", "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from scanlib import __version__, cli, render  # noqa: E402
from scanlib.model import KEEP_TEXT_CHARS  # noqa: E402


class TestV059Hardening(unittest.TestCase):
    def test_scanner_does_not_write_pycache_in_temp_copy(self):
        """在临时副本目录不带 -B 跑 --version 与一次真实扫描，断言无 __pycache__ 且文件数不变。"""
        with tempfile.TemporaryDirectory() as tmp:
            scripts_copy = os.path.join(tmp, "scripts")
            shutil.copytree(
                SCRIPTS_DIR,
                scripts_copy,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
            )

            def _walk_files(root):
                all_files = []
                pycache_dirs = []
                for base, dirs, files in os.walk(root):
                    if "__pycache__" in dirs:
                        pycache_dirs.append(os.path.join(base, "__pycache__"))
                    for fn in files:
                        all_files.append(os.path.join(base, fn))
                return all_files, pycache_dirs

            before_files, before_pyc = _walk_files(scripts_copy)
            self.assertEqual(before_pyc, [])

            log_path = os.path.join(tmp, "sample.jsonl")
            events = [
                {"type": "session", "version": 4, "id": "sess-pyc-check", "createdAt": 1796484000000},
                {"type": "turn/start", "seq": 1, "time": 1796484001000, "data": {"turn": 1}},
                {"type": "user/message", "seq": 2, "time": 1796484001100, "data": {"role": "user", "content": "hi"}},
                {"type": "turn/end", "seq": 3, "time": 1796484002000, "data": {"turn": 1, "reason": {"type": "completed"}}},
            ]
            with open(log_path, "w", encoding="utf-8") as handle:
                for ev in events:
                    handle.write(json.dumps(ev) + "\n")

            out_md = os.path.join(tmp, "report.md")
            entry = os.path.join(scripts_copy, "dsh_log_scan.py")

            env = os.environ.copy()
            env.pop("PYTHONDONTWRITEBYTECODE", None)

            r_ver = subprocess.run(
                [sys.executable, entry, "--version"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                check=False,
            )
            self.assertEqual(r_ver.returncode, 0, r_ver.stderr)

            r_scan = subprocess.run(
                [sys.executable, entry, log_path, "--out", out_md],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                check=False,
            )
            self.assertEqual(r_scan.returncode, 0, r_scan.stderr)

            after_files, after_pyc = _walk_files(scripts_copy)
            self.assertEqual(after_pyc, [], f"unexpected __pycache__ created: {after_pyc}")
            self.assertEqual(len(after_files), len(before_files), "script directory file count changed")

    def test_report_header_contains_version_fingerprint(self):
        """报告首屏必须包含扫描器版本、生成时间、输入会话文件名、KEEP_TEXT_CHARS=6000。"""
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "fingerprint-demo.jsonl")
            events = [
                {"type": "session", "version": 4, "id": "sess-fp", "createdAt": 1796484000000},
                {"type": "turn/start", "seq": 1, "time": 1796484001000, "data": {"turn": 1}},
                {"type": "user/message", "seq": 2, "time": 1796484001100, "data": {"role": "user", "content": "check"}},
                {"type": "turn/end", "seq": 3, "time": 1796484002000, "data": {"turn": 1, "reason": {"type": "completed"}}},
            ]
            with open(log_path, "w", encoding="utf-8") as handle:
                for ev in events:
                    handle.write(json.dumps(ev) + "\n")

            report, evaluation, meta = cli.scan(log_path)
            md = render.render_markdown(report, evaluation, meta)
            first_screen = "\n".join(md.splitlines()[:25])

            self.assertIn(__version__, first_screen)
            self.assertIn("扫描器版本", first_screen)
            self.assertIn("fingerprint-demo.jsonl", first_screen)
            self.assertIn(f"KEEP_TEXT_CHARS={KEEP_TEXT_CHARS}", first_screen)


if __name__ == "__main__":
    unittest.main()

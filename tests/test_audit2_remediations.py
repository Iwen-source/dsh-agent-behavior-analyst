"""Regression tests for the 2026-12-27 audit round 2 (H-01, M-01..M-03, L-01..L-04).

All secrets below are fake fixtures. Each test was written against the
pre-fix behaviour first and failed there (see audit report section 5).
"""

import io
import json
import os
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL_DIR = ROOT / "skills" / "dsh-agent-behavior-analyst"
SCRIPTS_DIR = SKILL_DIR / "scripts"
SAMPLE = SKILL_DIR / "examples" / "sample_session.v4.jsonl"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import scanlib  # noqa: E402
from scanlib import cli, redact  # noqa: E402


def _run_main(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main([str(a) for a in argv])
    return code, out.getvalue(), err.getvalue()


class TestH01OutMustNotOverwriteInputs(unittest.TestCase):
    """H-01: --out pointing at the source log / config must be refused."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.src = self.dir / "s.jsonl"
        self.src.write_bytes(SAMPLE.read_bytes())
        self.original = self.src.read_bytes()

    def tearDown(self):
        self._tmp.cleanup()

    def test_out_equals_source_refused_and_source_intact(self):
        code, _out, err = _run_main([self.src, "--out", self.src])
        self.assertEqual(code, 2)
        self.assertIn("OUTPUT", err)
        self.assertEqual(self.src.read_bytes(), self.original)

    def test_out_symlink_to_source_refused(self):
        link = self.dir / "link.md"
        try:
            link.symlink_to(self.src)
        except OSError:
            self.skipTest("symlinks unavailable")
        code, _out, _err = _run_main([self.src, "--out", link])
        self.assertEqual(code, 2)
        self.assertEqual(self.src.read_bytes(), self.original)

    def test_out_hardlink_to_source_refused(self):
        hard = self.dir / "hard.md"
        try:
            os.link(self.src, hard)
        except OSError:
            self.skipTest("hardlinks unavailable")
        code, _out, _err = _run_main([self.src, "--out", hard])
        self.assertEqual(code, 2)
        self.assertEqual(self.src.read_bytes(), self.original)

    def test_out_relative_spelling_of_source_refused(self):
        cwd = os.getcwd()
        os.chdir(self.dir)
        try:
            code, _out, _err = _run_main(["s.jsonl", "--out", "./sub/../s.jsonl"])
        finally:
            os.chdir(cwd)
        self.assertEqual(code, 2)
        self.assertEqual(self.src.read_bytes(), self.original)

    def test_out_equals_config_refused_and_config_intact(self):
        cfg = self.dir / "c.json"
        cfg.write_text('{"top": 5}', encoding="utf-8")
        code, _out, _err = _run_main([self.src, "--config", cfg, "--out", cfg])
        self.assertEqual(code, 2)
        self.assertEqual(cfg.read_text(encoding="utf-8"), '{"top": 5}')

    def test_out_equals_dir_resolved_session_refused(self):
        code, _out, _err = _run_main([self.dir, "--out", self.src])
        self.assertEqual(code, 2)
        self.assertEqual(self.src.read_bytes(), self.original)

    def test_list_out_equals_listed_file_refused(self):
        code, _out, _err = _run_main(
            [self.dir, "--list", "--allow-outside-session-roots", "--out", self.src])
        self.assertEqual(code, 2)
        self.assertEqual(self.src.read_bytes(), self.original)

    def test_out_to_different_file_still_works(self):
        dest = self.dir / "report.md"
        code, _out, _err = _run_main([self.src, "--out", dest])
        self.assertEqual(code, 0)
        self.assertIn("Agent", dest.read_text(encoding="utf-8"))
        self.assertEqual(self.src.read_bytes(), self.original)


class TestM01CredentialShapes(unittest.TestCase):
    """M-01: sshpass/mysql -p, English 'password is', short credential values."""

    def test_leak_shapes_redacted(self):
        cases = [
            ("sshpass -p FakePass123 ssh user@host", "FakePass123"),
            ("sshpass -p'FakePass123' ssh user@host", "FakePass123"),
            ('sshpass -p "FakePass123" ssh user@host', "FakePass123"),
            ("mysql -u root -pFakePass123 db", "FakePass123"),
            ("mariadb -pFakePass123 db", "FakePass123"),
            ("mysqldump -uroot -pFakePass123 db", "FakePass123"),
            ("password is hunter2fake", "hunter2fake"),
            ("passwd was hunter2fake", "hunter2fake"),
            ("otp: 1234", "1234"),
            ("pin=9876", "9876"),
            ("user_pin=9876", "9876"),
            ("token: abc", "abc"),
            ("x-api-key: abc12", "abc12"),
            ("Bearer abc.def.ghi", "abc.def.ghi"),
            ("tool --password abc", "abc"),
            ("密码是 ab12", "ab12"),
        ]
        for sample, sentinel in cases:
            with self.subTest(sample=sample):
                out = redact.redact_str(sample)
                self.assertNotIn(sentinel, out, f"leaked: {out!r}")
                self.assertIn("[REDACTED]", out)

    def test_false_positive_guards(self):
        preserved = [
            "mysql -u root -p mydb",          # interactive prompt, next word is db
            "mysql -P 3306 -h dbhost",        # capital -P is the port
            "password is required",
            "password is incorrect",
            "spin: 1234",
            "shipping: 1234",
            "prompt_tokens: 12345",
            "token_count: 42",
            "Bearer token",
            "password: null",
            "token: string;",
        ]
        for sample in preserved:
            with self.subTest(sample=sample):
                self.assertEqual(redact.redact_str(sample), sample)

    def test_pin_dict_key_redacted_but_spin_key_kept(self):
        self.assertEqual(redact.redact({"pin": "9876"})["pin"], "[REDACTED]")
        self.assertEqual(redact.redact({"user_pin": "9876"})["user_pin"], "[REDACTED]")
        self.assertEqual(redact.redact({"spin": "fast"})["spin"], "fast")


class TestM02PathMasking(unittest.TestCase):
    """M-02: --redact-paths must fully mask space paths; UNC user masked by default."""

    def test_posix_space_paths_fully_masked(self):
        cases = [
            ("/home/alice/my project/secret file.txt", "<path>"),
            ("open /home/alice/my project/secret file.txt now", "open <path> now"),
            ("/home/alice/my project/notes", "<path>"),
            ("/data/my project/secret file.txt", "<path>"),
            ("see /usr/bin and /etc/hosts are dirs", "see <path> and <path> are dirs"),
            ("read /etc/hosts file today", "read <path> file today"),
        ]
        for sample, expected in cases:
            with self.subTest(sample=sample):
                self.assertEqual(cli.mask_paths(redact.redact_str(sample)), expected)

    def test_mask_paths_prose_guards(self):
        self.assertEqual(cli.mask_paths("/plan do the thing"), "/plan do the thing")
        self.assertEqual(
            cli.mask_paths("/app/main.py:42: SyntaxError: bad token"),
            "<path>:42: SyntaxError: bad token",
        )

    def test_unc_username_masked_by_default(self):
        out = redact.redact_str(r"\\server\share\alice\secret.txt")
        self.assertNotIn("alice", out)
        self.assertIn("[USER]", out)


class TestM03VersionBumped(unittest.TestCase):
    """M-03: fixes after v0.5.13 must ship under a newer version everywhere."""

    def test_version_newer_than_0513_and_changelog_top_matches(self):
        version = tuple(int(p) for p in scanlib.__version__.split("."))
        self.assertGreater(version, (0, 5, 13))
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        top = re.search(r"(?m)^##\s+v?(\d+\.\d+\.\d+)", changelog)
        self.assertIsNotNone(top)
        self.assertEqual(top.group(1), scanlib.__version__)


class TestL01ReadmeCounts(unittest.TestCase):
    """L-01: README test counts must match the real suite."""

    def test_readme_counts_match_discover(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        badge = re.search(r"Tests-(\d+)%20Cases", readme)
        line = re.search(r"(\d+) 个测试模块共 (\d+) 条", readme)
        self.assertIsNotNone(badge)
        self.assertIsNotNone(line)
        suite = unittest.TestLoader().discover(str(ROOT / "tests"))
        self.assertEqual(int(badge.group(1)), suite.countTestCases())
        self.assertEqual(int(line.group(2)), suite.countTestCases())
        self.assertEqual(int(line.group(1)), len(list((ROOT / "tests").glob("test_*.py"))))


class TestL02FlagConflicts(unittest.TestCase):
    """L-02: conflicting mode flags must error instead of being silently dropped."""

    def test_check_plus_list_rejected(self):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                cli.main([str(SAMPLE), "--check", "--list",
                          "--allow-outside-session-roots"])
        self.assertEqual(ctx.exception.code, 2)

    def test_check_plus_link_rejected(self):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                cli.main([str(SAMPLE), "--check", "--link-subagents"])
        self.assertEqual(ctx.exception.code, 2)

    def test_list_plus_link_rejected(self):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                cli.main([str(SAMPLE), "--list", "--link-subagents",
                          "--allow-outside-session-roots"])
        self.assertEqual(ctx.exception.code, 2)


class TestL03ActionsNode24(unittest.TestCase):
    """L-03: CI actions must target Node 24 (checkout >= v5, setup-python >= v6)."""

    def test_action_majors(self):
        workflow = (ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
        for action, minimum in (("actions/checkout", 5), ("actions/setup-python", 6)):
            pins = re.findall(re.escape(action) + r"@[0-9a-f]{40} # v(\d+)\.", workflow)
            self.assertTrue(pins, f"{action} not SHA-pinned with version comment")
            for major in pins:
                self.assertGreaterEqual(int(major), minimum)


class TestL04ThresholdSemantics(unittest.TestCase):
    """L-04: inverted high/medium pairs and absurd magnitudes must be rejected."""

    def _load(self, cfg):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".json", delete=False, encoding="utf-8") as handle:
            json.dump(cfg, handle)
            path = handle.name
        try:
            return cli.load_config(path)
        finally:
            os.unlink(path)

    def test_inverted_error_rate_pair_rejected(self):
        with self.assertRaises(cli.ScanError):
            self._load({"thresholds": {"error_rate_high": 0.01,
                                       "error_rate_medium": 0.9}})

    def test_medium_above_default_high_rejected(self):
        with self.assertRaises(cli.ScanError):
            self._load({"thresholds": {"context_pct_medium": 0.95}})

    def test_absurd_top_rejected_in_config_and_cli(self):
        with self.assertRaises(cli.ScanError):
            self._load({"top": 999999999999})
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                cli.main([str(SAMPLE), "--top", "999999999999"])
        self.assertEqual(ctx.exception.code, 2)

    def test_absurd_int_threshold_rejected(self):
        with self.assertRaises(cli.ScanError):
            self._load({"thresholds": {"loop_hard": 999999999999999999999}})

    def test_sane_values_still_accepted(self):
        loaded = self._load({"top": 50, "thresholds": {
            "error_rate_high": 0.2, "error_rate_medium": 0.1, "loop_hard": 5}})
        self.assertEqual(loaded["top"], 50)


if __name__ == "__main__":
    unittest.main()

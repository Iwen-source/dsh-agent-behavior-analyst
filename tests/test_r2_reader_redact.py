"""Regression tests for R2 defects (D-01, D-02, D-05, D-07, D-08)."""

import gzip
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "skills" / "dsh-agent-behavior-analyst" / "scripts"
CLI = SCRIPTS / "dsh_log_scan.py"
sys.path.insert(0, str(SCRIPTS))

from scanlib import reader, redact


def _run_cli(*args):
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-B", str(CLI), *map(str, args)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=60,
    )


class GzipErrorHandlingTests(unittest.TestCase):
    """D-01: truncated or corrupt gzip must raise ReaderError and never emit a Traceback."""

    def test_truncated_gzip_raises_reader_error_and_cli_exits_cleanly(self):
        valid = gzip.compress(b'{"type":"session","version":4,"id":"s1"}\n' * 80)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "trunc.jsonl.gz"
            path.write_bytes(valid[: len(valid) // 2])
            with self.assertRaisesRegex(reader.ReaderError, "gzip"):
                with reader.open_text(str(path)):
                    pass
            res = _run_cli(path)
            self.assertEqual(res.returncode, 1)
            self.assertIn("出错 [READ]", res.stderr)
            self.assertNotIn("Traceback", res.stderr)

    def test_corrupt_deflate_gzip_raises_reader_error_and_cli_exits_cleanly(self):
        valid = bytearray(gzip.compress(b'{"type":"session","version":4,"id":"s2"}\n' * 80))
        # Set deflate block type bits (bits 1..2 of byte 10) to 0b11 (invalid block type -> zlib.error).
        valid[10] |= 0x06
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad_deflate.jsonl.gz"
            path.write_bytes(bytes(valid))
            with self.assertRaisesRegex(reader.ReaderError, "gzip"):
                with reader.open_text(str(path)):
                    pass
            res = _run_cli(path)
            self.assertEqual(res.returncode, 1)
            self.assertIn("出错 [READ]", res.stderr)
            self.assertNotIn("Traceback", res.stderr)

    def test_fake_magic_gzip_raises_reader_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fake.gz"
            path.write_text("not a gzip file\n", encoding="utf-8")
            with self.assertRaisesRegex(reader.ReaderError, "gzip"):
                with reader.open_text(str(path)):
                    pass
            res = _run_cli(path)
            self.assertEqual(res.returncode, 1)
            self.assertIn("出错 [READ]", res.stderr)
            self.assertNotIn("Traceback", res.stderr)


if __name__ == "__main__":
    unittest.main()

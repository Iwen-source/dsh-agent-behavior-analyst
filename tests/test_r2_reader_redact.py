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
from unittest.mock import patch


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


class ZstdErrorHandlingTests(unittest.TestCase):
    """D-02: truncated/corrupt zstd must fail with a clear corrupt error, not 0-byte success or missing-pkg."""

    @classmethod
    def setUpClass(cls):
        try:
            import zstandard as zstd
        except ImportError:
            raise unittest.SkipTest("zstandard not installed")
        cls.zstd = zstd

    def test_truncated_single_frame_zstd_raises_corrupt_error(self):
        cctx = self.zstd.ZstdCompressor()
        # Use non-trivial payload so compressed stream is large enough to truncate mid-frame.
        payload = "".join(f'{{"type":"text","seq":{i},"data":{{"text":"payload-{i:06d}-{os.urandom(8).hex()}"}}}}\n' for i in range(60)).encode("utf-8")
        comp = cctx.compress(payload)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "trunc_half.zst"
            path.write_bytes(comp[: len(comp) // 2])
            with self.assertRaises(reader.ReaderError) as ctx:
                with reader.open_text(str(path)):
                    pass
            msg = str(ctx.exception)
            self.assertIn("损坏或截断", msg)
            self.assertNotIn("pip install zstandard", msg)
            res = _run_cli(path, "--format", "json")
            self.assertEqual(res.returncode, 1)
            self.assertIn("出错 [READ]", res.stderr)
            self.assertNotIn("pip install zstandard", res.stderr)

    def test_truncated_second_frame_multiframe_zstd_raises_corrupt_error(self):
        cctx = self.zstd.ZstdCompressor()
        frame1 = cctx.compress(b'{"type":"session","version":4,"id":"mf"}\n')
        payload2 = "".join(f'{{"seq":{i},"val":"{os.urandom(8).hex()}"}}\n' for i in range(40)).encode("utf-8")
        frame2 = cctx.compress(payload2)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "trunc_frame2.zst"
            path.write_bytes(frame1 + frame2[: len(frame2) // 2])
            with self.assertRaisesRegex(reader.ReaderError, "损坏或截断"):
                with reader.open_text(str(path)):
                    pass

    def test_trailing_partial_header_after_valid_frame_raises_corrupt_error(self):
        cctx = self.zstd.ZstdCompressor()
        frame1 = cctx.compress(b'{"type":"session","version":4,"id":"mf"}\n')
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "trailing.zst"
            path.write_bytes(frame1 + b"\x28\xb5")
            with self.assertRaisesRegex(reader.ReaderError, "损坏或截断"):
                with reader.open_text(str(path)):
                    pass

    def test_corrupt_payload_zstd_does_not_misreport_missing_package(self):
        cctx = self.zstd.ZstdCompressor(write_checksum=True)
        payload = (b'{"type":"text","data":{"text":"' + b"A" * 120 + b'"}}\n') * 40
        comp = bytearray(cctx.compress(payload))
        # Flip bytes inside the frame body to trigger ZstdError.
        for idx in range(len(comp) // 3, len(comp) // 3 + 16):
            comp[idx] ^= 0xFF
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "corrupt_payload.zst"
            path.write_bytes(bytes(comp))
            with self.assertRaises(reader.ReaderError) as ctx:
                with reader.open_text(str(path)):
                    pass
            msg = str(ctx.exception)
            self.assertIn("损坏或截断", msg)
            self.assertNotIn("pip install zstandard", msg)
            res = _run_cli(path)
            self.assertEqual(res.returncode, 1)
            self.assertIn("出错 [READ]", res.stderr)
            self.assertNotIn("pip install zstandard", res.stderr)

    def test_valid_empty_and_multiframe_zstd_still_succeed(self):
        cctx = self.zstd.ZstdCompressor()
        with tempfile.TemporaryDirectory() as tmp:
            empty_path = Path(tmp) / "empty.zst"
            empty_path.write_bytes(cctx.compress(b""))
            with reader.open_text(str(empty_path)) as (fh, meta):
                self.assertEqual(fh.read(), "")
                self.assertEqual(meta["mode"], "zstd")

            multi_path = Path(tmp) / "multi.zst"
            f1 = cctx.compress(b'{"type":"session","id":"1"}\n')
            f2 = cctx.compress(b'{"type":"turn/start","seq":1}\n')
            multi_path.write_bytes(f1 + f2)
            with reader.open_text(str(multi_path)) as (fh, meta):
                self.assertEqual(fh.read(), '{"type":"session","id":"1"}\n{"type":"turn/start","seq":1}\n')

    def test_missing_zstandard_still_guides_installation(self):
        cctx = self.zstd.ZstdCompressor()
        raw = cctx.compress(b'{"type":"session"}\n')
        with patch.dict(sys.modules, {"zstandard": None}):
            with self.assertRaisesRegex(reader.ReaderError, "pip install zstandard"):
                reader.decompress_zstd(raw)


if __name__ == "__main__":
    unittest.main()

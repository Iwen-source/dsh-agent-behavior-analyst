"""Regression tests for R2 defects (D-01, D-02, D-05, D-07, D-08)."""

import gc
import gzip
import io
import os
import stat
import subprocess
import sys
import tempfile
import time
import tracemalloc
import unittest
from pathlib import Path
from unittest.mock import patch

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

    def test_large_single_frame_1mb_zstd_roundtrip(self):
        cctx = self.zstd.ZstdCompressor(level=3)
        line = '{"type":"text","data":{"text":"' + ("x" * 200) + '"}}\n'
        payload = (line * 4500).encode("utf-8")  # > 1 MiB
        self.assertGreater(len(payload), 1024 * 1024)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "large_1mb.jsonl.zstd"
            path.write_bytes(cctx.compress(payload))
            with reader.open_text(str(path)) as (fh, meta):
                self.assertEqual(fh.read().encode("utf-8"), payload)
                self.assertEqual(meta["decoder"], "zstandard/utf-8")

    def test_zstd_window_limit_distinguished_from_corrupt(self):
        cctx = self.zstd.ZstdCompressor(level=3)
        payload = (b'{"type":"text","data":{"text":"' + b"A" * 200 + b'"}}\n') * 1200  # ~280 KiB
        raw = cctx.compress(payload)
        with patch.object(reader, "MAX_ZSTD_WINDOW_KIB", 64):  # 64 KiB cap
            with self.assertRaises(reader.ReaderError) as ctx:
                reader.decompress_zstd(raw)
        msg = str(ctx.exception)
        self.assertIn("窗口超过上限", msg)
        self.assertNotIn("损坏或截断", msg)


class MemoryAmplificationTests(unittest.TestCase):
    """D-07 (S-02): decompression must avoid 6x StringIO/BytesIO memory amplification."""

    def test_zstd_decompression_peak_memory_below_2x(self):
        try:
            import zstandard as zstd
        except ImportError:
            self.skipTest("zstandard not installed")
        target = 10 * 1024 * 1024  # 10 MiB ASCII
        pattern = b'{"type":"text","data":{"text":"' + b"A" * 980 + b'"}}\n'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mem10.jsonl.zstd"
            cctx = zstd.ZstdCompressor(level=3)
            with open(path, "wb") as out_f:
                with cctx.stream_writer(out_f, closefd=False) as writer:
                    written = 0
                    while written < target:
                        n = min(len(pattern), target - written)
                        writer.write(pattern[:n])
                        written += n
            gc.collect()
            tracemalloc.start()
            try:
                with reader.open_text(str(path)) as (fh, meta):
                    head = fh.read(64)
                    self.assertTrue(head.startswith('{"type":"text"'))
                    fh.seek(0)
                    first_line = fh.readline()
                    self.assertTrue(first_line.endswith("\n"))
                    self.assertEqual(meta["decoder"], "zstandard/utf-8")
                _cur, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            amp = peak / target
            self.assertLess(amp, 2.0, f"zstd peak memory amplification too high: {amp:.2f}x")

    def test_gzip_decompression_peak_memory_below_2x(self):
        target = 10 * 1024 * 1024  # 10 MiB ASCII
        pattern = b'{"type":"text","data":{"text":"' + b"B" * 980 + b'"}}\n'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mem10.jsonl.gz"
            with gzip.open(path, "wb", compresslevel=1) as gz:
                written = 0
                while written < target:
                    n = min(len(pattern), target - written)
                    gz.write(pattern[:n])
                    written += n
            gc.collect()
            tracemalloc.start()
            try:
                with reader.open_text(str(path)) as (fh, meta):
                    self.assertTrue(fh.read(32).startswith('{"type":"text"'))
                    fh.seek(0)
                    self.assertTrue(fh.readline().endswith("\n"))
                    self.assertEqual(meta["decoder"], "utf-8")
                _cur, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            amp = peak / target
            self.assertLess(amp, 2.0, f"gzip peak memory amplification too high: {amp:.2f}x")

    def test_decoded_stream_preserves_encodings_and_crlf(self):
        cases = [
            ("utf-8-sig", "\ufeffhello\r\nworld\r\n".encode("utf-8"), "hello\r\nworld\r\n"),
            ("utf-16", "你好\r\n".encode("utf-16"), "你好\r\n"),
            ("gb18030", "中文测试\n".encode("gb18030"), "中文测试\n"),
            ("utf-8/replace", ("a" * 500 + "\n").encode("utf-8") + b"\xff", "a" * 500 + "\n\ufffd"),
        ]
        for expected_enc, raw_bytes, expected_text in cases:
            with self.subTest(encoding=expected_enc):
                handle, enc = reader._decoded_stream(raw_bytes)
                try:
                    self.assertEqual(enc, expected_enc)
                    self.assertEqual(handle.read(), expected_text)
                    handle.seek(0)
                    self.assertEqual(handle.read(), expected_text)
                finally:
                    handle.close()


class DecompressorWhitelistTests(unittest.TestCase):
    """D-08 (S-01): external decompressor lookup must use a trusted system dir whitelist."""

    def test_rejects_appdata_npm_scoop_and_arbitrary_user_writable_dirs(self):
        exe_name = "zstd.exe" if os.name == "nt" else "zstd"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            appdata = root / "Roaming"
            appdata_npm = appdata / "npm"
            scoop_shims = root / "Scoop" / "shims"
            custom_bin = root / "writable_custom_bin"
            for folder in (appdata_npm, scoop_shims, custom_bin):
                folder.mkdir(parents=True)
                (folder / exe_name).write_bytes(b"HARMLESS_STUB")

            env = {
                "LOCALAPPDATA": str(root / "OtherLocal"),
                "APPDATA": str(appdata),
                "PATH": os.pathsep.join([str(appdata_npm), str(scoop_shims), str(custom_bin)]),
            }
            with patch.dict(os.environ, env, clear=False), \
                 patch.object(reader.os, "access", return_value=True):
                found = list(reader._decompressor_paths("zstd"))
            self.assertEqual(found, [])

    def test_decompress_zstd_never_invokes_popen_on_poisoned_user_dir(self):
        exe_ext = ".exe" if os.name == "nt" else ""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            poison = root / "poison_bin"
            poison.mkdir()
            for tool in ("node", "zstd", "7z"):
                (poison / (tool + exe_ext)).write_bytes(b"HARMLESS_STUB")
            popen_calls = []

            def spy_popen(args, *a, **kw):
                popen_calls.append(list(args))
                raise OSError("blocked")

            env = {"LOCALAPPDATA": str(root / "OtherLocal"), "PATH": str(poison)}
            with patch.dict(os.environ, env, clear=False), \
                 patch.object(reader, "_zstd_via_zstandard", return_value=None), \
                 patch.object(reader.os, "access", return_value=True), \
                 patch.object(subprocess, "Popen", side_effect=spy_popen):
                with self.assertRaises(reader.ReaderError):
                    reader.decompress_zstd(reader.ZSTD_MAGIC + b"body", allow_external_decompressors=True)
            self.assertEqual(popen_calls, [])

    def test_allows_trusted_system_directory(self):
        if os.name == "nt":
            trusted = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "nodejs"
            exe = trusted / "node.exe"
        else:
            trusted = Path("/usr/bin")
            exe = trusted / "node"
        real_stat = os.stat
        fake_reg = os.stat_result((stat.S_IFREG | 0o755, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        with patch.object(reader.os, "get_exec_path", return_value=[".", "", str(trusted)]), \
             patch.object(Path, "is_file", autospec=True, side_effect=lambda p: p == exe), \
             patch.object(reader.os, "access", return_value=True), \
             patch.object(
                 reader.os, "stat",
                 side_effect=lambda p, *a, **kw: fake_reg if (os.name != "nt" and Path(p) == exe) else real_stat(p, *a, **kw),
             ):
            found = next(reader._decompressor_paths("node"), None)
        self.assertEqual(found, str(exe))

    def test_posix_stat_oserror_is_fail_closed(self):
        """SEC-RL1-N1: POSIX stat OSError must return False (fail-closed)."""
        target = Path("/usr/bin")
        norm = reader._norm_path(target)
        with patch.object(reader, "_norm_path", return_value=norm), \
             patch.object(reader, "_is_untrusted_decompressor_dir", return_value=False), \
             patch.object(reader, "_trusted_decompressor_roots", return_value=(norm,)), \
             patch.object(reader.os, "stat", side_effect=OSError("stat failed")), \
             patch.object(reader.os, "name", "posix"):
            self.assertFalse(reader._is_trusted_decompressor_dir(target))

    def test_has_zstd_decoder_false_without_zstandard_or_trusted_external(self):
        with patch.object(reader.importlib, "import_module", side_effect=ImportError("no zstandard")), \
             patch.object(reader, "_decompressor_paths", return_value=iter(())):
            self.assertFalse(reader.has_zstd_decoder(allow_external_decompressors=False))
            self.assertFalse(reader.has_zstd_decoder(allow_external_decompressors=True))

    def test_empty_zstd_bytes_from_decoder_is_valid_without_zstandard_pkg(self):
        with patch.object(reader, "_zstd_via_zstandard", return_value=None), \
             patch.object(reader, "_zstd_via_node", return_value=b""):
            out, dec = reader.decompress_zstd(reader.ZSTD_MAGIC + b"\x20\x00\x01\x00\x00", allow_external_decompressors=True)
            self.assertEqual(out, b"")
            self.assertEqual(dec, "node:zlib")
        with patch.object(reader, "_zstd_via_zstandard_buffer", return_value=None), \
             patch.object(reader, "_zstd_via_node_buffer", return_value=io.BytesIO(b"")):
            buf, dec = reader._decompress_zstd_buffer(
                reader.ZSTD_MAGIC + b"\x20\x00\x01\x00\x00", allow_external_decompressors=True
            )
            self.assertEqual(buf.getvalue(), b"")
            self.assertEqual(dec, "node:zlib")
            buf.close()


class RedactionHardeningTests(unittest.TestCase):
    """D-05 (S-03): cover all 19 redaction bypass categories without false positives."""

    CASES = [
        ("AWS_ASIA_STS", "ASIAIOSFODNN7EXAMPLE", "ASIAIOSFODNN7EXAMPLE"),
        ("AWS_SECRET_RAW", "secret_val=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI"),
        ("BEARER_BASE64_PLUS", "Bearer abc+def/ghi==jklmnop123456", "ghi==jklmnop"),
        ("BEARER_BASE64_EARLY_SLASH", "Bearer ab/cd+ef=1234567890", "ef=1234567890"),
        ("PEM_TRUNCATED", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtestTRUNCATEDKEYDATA1234567890", "MIIEowIBAAKCAQEAtestTRUNCATED"),
        ("PGP_PRIVATE", "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBFtestPGPsecret\n-----END PGP PRIVATE KEY BLOCK-----", "lQOYBFtestPGPsecret"),
        ("PGP_TRUNCATED", "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBFtestPGPtruncatedOnly", "lQOYBFtestPGPtruncatedOnly"),
        ("IPV6_ULA", "host fd12:3456:789a::1", "fd12:3456:789a::1"),
        ("CN_PHONE_HYPHEN", "call 138-0013-8000 now", "138-0013-8000"),
        ("CN_PHONE_SPACE", "call +86 138 0013 8000 now", "138 0013 8000"),
        ("CN_ID_18_X", "id card 11010519491231002X verified", "11010519491231002X"),
        ("CN_ID_18_DIGITS", "id card 310101199001011234 verified", "310101199001011234"),
        ("PATH_WIN_FS", "read C:/Users/alice/Desktop/secret.txt", "alice"),
        ("PATH_MACOS", "read /Users/bob/Documents/secret.txt", "bob"),
        ("ENV_PREFIX_API_KEY", "DEEPSEEK_API_KEY=myUnprefixedCustomSecret98765", "myUnprefixedCustomSecret98765"),
        ("ENV_PREFIX_DB_PASS", "DB_PASSWORD=SuperSecretDbPass!2026", "SuperSecretDbPass"),
        ("JSON_PREFIX_KEY", '{"deepseek_api_key": "customTokenValueWithoutPrefix999"}', "customTokenValueWithoutPrefix999"),
        ("ZERO_WIDTH_SK", "sk-\u200ba1b2c3d4e5f60718293a4b5c6d7e8f90", "a1b2c3d4e5f60718"),
        ("SOFT_HYPHEN_SK", "sk-\u00ada1b2c3d4e5f60718293a4b5c6d7e8f90", "a1b2c3d4e5f60718"),
        ("QUOTED_COOKIE_DOUBLE", 'Cookie: "session_id=abcdef1234567890"', "abcdef1234567890"),
        ("QUOTED_COOKIE_SINGLE", "Set-Cookie: 'sid=secret9876543210; HttpOnly'", "secret9876543210"),
    ]

    def test_all_s03_bypass_samples_are_redacted(self):
        for name, sample, sentinel in self.CASES:
            with self.subTest(case=name):
                out = redact.redact(sample)
                self.assertNotIn(sentinel, str(out), f"{name} leaked: {out!r}")

    def test_truncated_pem_header_removed(self):
        sample = "Error: invalid key -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest"
        out = redact.redact_str(sample)
        self.assertNotIn("BEGIN RSA PRIVATE KEY", out)
        self.assertNotIn("MIIEowIBAAKCAQEA", out)
        self.assertIn("[PRIVATE_KEY]", out)

    def test_no_false_positives_on_normal_numbers_and_metrics(self):
        # Ordinary 18-digit numbers with invalid province/birth date should not be flagged as ID cards.
        safe = (
            "order=990000999999999999 ts=1796484000000 "
            "aws_region=us-east-1 cookie jar"
        )
        self.assertEqual(redact.redact_str(safe), safe)
        metrics = {"prompt_tokens": 1234, "input_tokens": 500, "output_tokens": 200, "deepseek_api_key": "secret123456"}
        cleaned = redact.redact(metrics)
        self.assertEqual(cleaned["prompt_tokens"], 1234)
        self.assertEqual(cleaned["input_tokens"], 500)
        self.assertEqual(cleaned["output_tokens"], 200)
        self.assertEqual(cleaned["deepseek_api_key"], "[REDACTED]")

    def test_redact_str_linear_time_on_long_inputs(self):
        samples = [
            ("hyphenated", "ab-" * 27000),
            ("dotted", "ab." * 27000),
            ("alpha", "a" * 80000),
            ("url_at", "postgres://u:" + ("a@" * 20000) + "db:5432/x"),
        ]
        for label, payload in samples:
            with self.subTest(kind=label):
                start = time.perf_counter()
                redact.redact_str(payload)
                elapsed = time.perf_counter() - start
                self.assertLess(elapsed, 2.0, f"{label} redaction too slow: {elapsed:.3f}s")

    def test_additional_credential_patterns_redacted_with_fp_guards(self):
        leak_cases = [
            ("NPM_TOKEN", "npm_" + "a1B2c3" * 6, "a1B2c3"),
            ("HF_TOKEN", "hf_" + "A1b2C3" * 6, "A1b2C3"),
            ("GITLAB_PAT", "glpat-" + "a1B2c3" * 4, "a1B2c3"),
            ("CN_PASSWORD_COLON", "密码：Hunter2Secret99", "Hunter2Secret99"),
            ("CN_PASSWORD_IS", "数据库密码是 Hunter2Secret99", "Hunter2Secret99"),
            ("CN_SECRET_EQ", "密钥=MyTopSecret_2026!", "MyTopSecret_2026!"),
            ("CLI_PASSWORD_UNQUOTED", "mysql --password Hunter2Secret99", "Hunter2Secret99"),
            ("CLI_PASSWORD_QUOTED", 'mysql --password "Hunter2Secret99"', "Hunter2Secret99"),
            ("CLI_API_KEY_FLAG", "tool --api-key mySecretKeyValue99", "mySecretKeyValue99"),
            ("CURL_USER_FLAG", "curl -u admin:Hunter2Secret99 https://x.io", "Hunter2Secret99"),
            ("CURL_USER_QUOTED", 'curl --user "admin:Hunter2Secret99" https://x.io', "Hunter2Secret99"),
            ("URL_PASSWORD_WITH_AT", "postgres://u:pa@ssw0rd@db:5432/x", "ssw0rd"),
        ]
        for name, sample, sentinel in leak_cases:
            with self.subTest(leak=name):
                out = redact.redact_str(sample)
                self.assertNotIn(sentinel, out, f"{name} leaked: {out!r}")
                self.assertIn("[REDACTED]", out)

        safe_cases = [
            ("NPM_PREFIX_SHORT", "npm_install_helper"),
            ("CN_POLICY_TEXT", "密码规则：至少 8 位字符"),
            ("CLI_FLAG_FOLLOWED_BY_FLAG", "mysql --password --help"),
            ("CURL_USER_WITHOUT_PASS", "curl -u admin https://x.io"),
            ("URL_PORT_WITH_PATH_AT", "https://example.com:8080/users/@alice"),
        ]
        for name, sample in safe_cases:
            with self.subTest(safe=name):
                self.assertEqual(redact.redact_str(sample), sample)

    def test_false_positive_guards_for_versions_types_and_calls(self):
        preserved = [
            "升级到 version 10.2.3",
            "router 192.168.1 build",
            "const token = getToken(userId)",
            "const token = getToken(userId, opts)",
            "token = fetch_token()",
            'api_key = os.getenv("API_KEY")',
            "password: string;",
            "password: string | null;",
            "secret: readonly;",
        ]
        for sample in preserved:
            with self.subTest(preserved=sample):
                self.assertEqual(redact.redact_str(sample), sample)

        still_redacted = [
            ("REAL_PRIVATE_IP_10", "connect 10.2.3.4:5432", "10.2.3.4", "[PRIVATE_IP]"),
            ("REAL_PRIVATE_IP_192", "connect 192.168.1.2", "192.168.1.2", "[PRIVATE_IP]"),
            ("TYPE_PREFIX_PASSWORD", "password: string123", "string123", "[REDACTED]"),
            ("QUOTED_TYPE_WORD", 'password: "string"', "string", "[REDACTED]"),
            ("PAREN_DIGIT_PASSWORD", "password=myPass(12345)", "myPass(12345)", "[REDACTED]"),
            ("PAREN_SYMBOL_PASSWORD", "password=p@ss(word)", "p@ss(word)", "[REDACTED]"),
            ("PAREN_MID_PASSWORD", "password=pa(ss)w0rd", "pa(ss)w0rd", "[REDACTED]"),
            ("PAREN_UNCLOSED_PASSWORD", "password=pa(ssword", "pa(ssword", "[REDACTED]"),
        ]
        for name, sample, sentinel, marker in still_redacted:
            with self.subTest(redacted=name):
                out = redact.redact_str(sample)
                self.assertNotIn(sentinel, out, f"{name} leaked: {out!r}")
                self.assertIn(marker, out)


class WindowsAdsBlockingTests(unittest.TestCase):
    """D-21 (SEC-08): reject Windows NTFS Alternate Data Stream paths."""

    def test_is_windows_ads_path_matrix(self):
        with patch.object(reader.os, "name", "nt"):
            for bad in (
                r"C:\tmp\session.jsonl:hidden_ads",
                r"D:/tmp/dummy.zst:plain",
                r"D:\tmp\dummy.gz:stream",
                r"C:\tmp\session.jsonl::$DATA",
                r"\\?\C:\tmp\session.jsonl:ads",
                r"\\?\UNC\server\share\session.jsonl:ads",
                r"\\server\share\session.jsonl:ads",
                "file.jsonl:ads",
                ":stream",
                r"C:\dir:stream\file.jsonl",
            ):
                with self.subTest(ads=bad):
                    self.assertTrue(reader.is_windows_ads_path(bad))
            for ok in (
                r"C:\tmp\session.jsonl",
                r"D:/tmp/session.jsonl.gz",
                r"C:relative.jsonl",
                r"\\?\C:\tmp\session.jsonl",
                r"\\?\UNC\server\share\session.jsonl",
                r"\\server\share\session.jsonl",
                "session.jsonl",
                "-",
            ):
                with self.subTest(normal=ok):
                    self.assertFalse(reader.is_windows_ads_path(ok))

        with patch.object(reader.os, "name", "posix"):
            self.assertFalse(reader.is_windows_ads_path("/tmp/2026-01-01T12:00:00.jsonl"))

    @unittest.skipUnless(os.name == "nt", "NTFS ADS test requires Windows")
    def test_open_text_and_cli_reject_real_ntfs_ads_streams(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            jsonl_host = root / "normal.jsonl"
            jsonl_host.write_text('{"type":"session","version":4,"id":"MAIN"}\n', encoding="utf-8")
            jsonl_ads = f"{jsonl_host}:hidden_ads"
            Path(jsonl_ads).write_text('{"type":"session","version":4,"id":"SECRET_ADS"}\n', encoding="utf-8")

            zst_host = root / "dummy.zst"
            zst_host.write_bytes(b"not zstd")
            zst_ads = f"{zst_host}:plain"
            Path(zst_ads).write_text('{"type":"session","version":4,"id":"ZST_ADS"}\n', encoding="utf-8")

            gz_host = root / "dummy.gz"
            gz_host.write_bytes(gzip.compress(b'{"type":"session","version":4,"id":"MAIN_GZ"}\n'))
            gz_ads = f"{gz_host}:stream"
            Path(gz_ads).write_bytes(gzip.compress(b'{"type":"session","version":4,"id":"GZ_ADS"}\n'))

            for ads_path in (jsonl_ads, zst_ads, gz_ads):
                with self.subTest(path=ads_path):
                    with self.assertRaisesRegex(reader.ReaderError, "ADS"):
                        with reader.open_text(ads_path):
                            pass

            res = _run_cli(jsonl_ads)
            self.assertEqual(res.returncode, 2)
            self.assertIn("[PATH_POLICY]", res.stderr)
            self.assertIn("ADS", res.stderr)
            self.assertNotIn("SECRET_ADS", res.stdout)


if __name__ == "__main__":
    unittest.main()

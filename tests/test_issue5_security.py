import contextlib
import gzip
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1]
        / "skills" / "dsh-agent-behavior-analyst" / "scripts"),
)

from scanlib import cli, reader, redact, render


class DecompressionLimitTests(unittest.TestCase):
    def test_limited_stream_bounds_read_all_and_rejects_oversized_chunks(self):
        requested = []

        class Source(io.BytesIO):
            def read(self, size=-1):
                requested.append(size)
                return super().read(size)

        stream = reader._LimitedStream(Source(b"12345678"), 8, output=True)
        self.assertEqual(stream.read(-1), b"12345678")
        self.assertEqual(requested, [9])

        requested.clear()
        stream = reader._LimitedStream(Source(b"123456789"), 8, output=True)
        with self.assertRaisesRegex(reader.ReaderError, "解压后超过"):
            stream.read(None)
        self.assertEqual(requested, [9])

        class Oversized:
            def read(self, size=-1):
                return b"x" * (size + 1)

        with self.assertRaisesRegex(reader.ReaderError, "超过请求大小"):
            reader._LimitedStream(Oversized(), 8, output=True).read(4)

    def test_gzip_below_equal_above_and_bomb(self):
        limit = 1024
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "session.jsonl.gz"
            for size in (limit - 1, limit):
                with self.subTest(size=size):
                    path.write_bytes(gzip.compress(b"x" * size))
                    with patch.object(reader, "MAX_INFLATE_BYTES", limit):
                        with reader.open_text(str(path)) as (handle, _meta):
                            self.assertEqual(handle.read(), "x" * size)
            with patch.object(reader, "MAX_INFLATE_BYTES", limit):
                path.write_bytes(gzip.compress(b"x" * (limit + 1)))
                with self.assertRaisesRegex(reader.ReaderError, "解压后超过"):
                    with reader.open_text(str(path)):
                        self.fail("over-limit gzip output was exposed")
                bomb = gzip.compress(b"\0" * (512 * 1024))
                self.assertLess(len(bomb), 4096)
                path.write_bytes(bomb)
                with self.assertRaisesRegex(reader.ReaderError, "解压后超过"):
                    with reader.open_text(str(path)):
                        self.fail("gzip bomb output was exposed")

    def test_native_zstd_boundaries_and_decoder_limits(self):
        for size in (7, 8, 9):
            with self.subTest(size=size):
                seen = {}

                class FrameCheck:
                    eof = False
                    unused_data = b""

                    def decompress(self, chunk):
                        self.eof = True
                        return b""

                class Decoder:
                    def decompressobj(self, **kwargs):
                        seen["write_size"] = kwargs.get("write_size")
                        return FrameCheck()

                    def stream_reader(self, source, **kwargs):
                        seen["read_size"] = kwargs.get("read_size")
                        return contextlib.nullcontext(io.BytesIO(b"x" * size))

                def make_decoder(**kwargs):
                    seen["max_window_size"] = kwargs.get("max_window_size")
                    return Decoder()

                fake = SimpleNamespace(ZstdDecompressor=make_decoder, ZstdError=ValueError)
                with patch.dict(sys.modules, {"zstandard": fake}), \
                        patch.object(reader, "MAX_INFLATE_BYTES", 8):
                    if size > 8:
                        with self.assertRaisesRegex(reader.ReaderError, "解压后超过"):
                            reader._zstd_via_zstandard_buffer(reader.ZSTD_MAGIC)
                    else:
                        buf = reader._zstd_via_zstandard_buffer(reader.ZSTD_MAGIC)
                        try:
                            self.assertEqual(buf.getvalue(), b"x" * size)
                        finally:
                            buf.close()
                self.assertEqual(seen["max_window_size"], reader.MAX_ZSTD_WINDOW_KIB * 1024)
                self.assertEqual(seen["read_size"], reader.READ_CHUNK_BYTES)
                if size <= 8:
                    self.assertEqual(seen["write_size"], reader.READ_CHUNK_BYTES)

    def test_external_stdout_below_equal_above_and_bomb(self):
        for size in (7, 8, 9):
            with self.subTest(size=size), patch.object(reader, "MAX_INFLATE_BYTES", 8):
                command = [
                    sys.executable,
                    "-c",
                    "import sys; sys.stdout.buffer.write(b'x' * %d)" % size,
                ]
                if size > 8:
                    with self.assertRaisesRegex(reader.ReaderError, "解压后超过"):
                        reader._run_decompressor_buffer(command, b"input")
                else:
                    buf = reader._run_decompressor_buffer(command, b"input")
                    try:
                        self.assertEqual(buf.getvalue(), b"x" * size)
                    finally:
                        buf.close()
        with patch.object(reader, "MAX_INFLATE_BYTES", 1024):
            command = [
                sys.executable,
                "-c",
                "import sys; sys.stdout.buffer.write(b'\\0' * 1048576)",
            ]
            with self.assertRaisesRegex(reader.ReaderError, "解压后超过"):
                reader._run_decompressor_buffer(command, b"small compressed input")

    def test_node_zstd_cli_and_7z_dispatch_use_buffered_bounded_path(self):
        raw = reader.ZSTD_MAGIC + b"fixture"
        expected = io.BytesIO(b"ok")
        with patch.object(reader, "_decompressor_paths", return_value=iter(["/usr/bin/node"])), \
                patch.object(reader, "_run_decompressor_buffer", return_value=expected) as run:
            self.assertIs(reader._zstd_via_node_buffer(raw), expected)
            self.assertEqual(run.call_args.args[0][:2], ["/usr/bin/node", "-e"])
            self.assertEqual(run.call_args.args[1], raw)
            self.assertIn("chunkSize: 65536", run.call_args.args[0][2])
        expected.close()

        def paths(name):
            return iter(["/usr/bin/zstd"]) if name == "zstd" else iter(())

        expected = io.BytesIO(b"cli")
        with patch.object(reader, "_decompressor_paths", side_effect=paths), \
                patch.object(reader, "_run_decompressor_buffer", return_value=expected) as run:
            self.assertIs(reader._zstd_via_cli_buffer(raw), expected)
            self.assertEqual(run.call_args.args, (["/usr/bin/zstd", "-d", "-c", "--memory=64MB"], raw))
        expected.close()

        def seven_paths(name):
            return iter(["/usr/bin/7z"]) if name == "7z" else iter(())

        seen = {}

        def run_seven(args):
            seen["args"] = args
            seen["exists_during_run"] = Path(args[-1]).exists()
            seen["payload"] = Path(args[-1]).read_bytes()
            return io.BytesIO(b"seven")

        with patch.object(reader, "_decompressor_paths", side_effect=seven_paths), \
                patch.object(reader, "_run_decompressor_buffer", side_effect=run_seven):
            buf = reader._zstd_via_cli_buffer(raw)
            try:
                self.assertEqual(buf.getvalue(), b"seven")
            finally:
                buf.close()
        self.assertEqual(seen["args"][:3], ["/usr/bin/7z", "e", "-so"])
        self.assertTrue(seen["exists_during_run"])
        self.assertEqual(seen["payload"], raw)
        self.assertFalse(Path(seen["args"][-1]).exists())

    def test_external_zstd_buffer_is_not_copied(self):
        expected = io.BytesIO(b"decoded")
        with patch.object(reader, "_zstd_via_zstandard_buffer", return_value=None), \
                patch.object(reader, "_zstd_via_node_buffer", return_value=expected):
            buf, decoder = reader._decompress_zstd_buffer(
                reader.ZSTD_MAGIC, allow_external_decompressors=True)
        self.assertIs(buf, expected)
        self.assertEqual(decoder, "node:zlib")
        buf.close()


class CredentialRedactionTests(unittest.TestCase):
    SENTINEL = "SENTINEL123456"

    def test_expanded_sensitive_field_names(self):
        fields = [
            "secretKey", "privateKey", "private_key", "credential", "credentials",
            "clientCredential", "sessionCookie", "cookie", "setCookie",
            "authorizationHeader", "authHeader", "pwd", "passphrase",
            "encryptionKey", "signingKey", "accessKey", "access_key_id",
            "secretAccessKey", "aws_secret_access_key", "bearerToken", "idToken",
            "sessionToken", "csrfToken", "otp", "verificationCode", "myApiKey",
            "openaiApiKey", "myToken", "userPassword", "apiToken", "tokenValue",
            "passwordHash", "cookieValue",
        ]
        cleaned = redact.redact({field: self.SENTINEL for field in fields})
        for field in fields:
            with self.subTest(field=field):
                self.assertEqual(cleaned[field], "[REDACTED]")

    def test_normal_metric_and_policy_fields_are_preserved(self):
        fields = [
            "prompt_tokens", "input_tokens", "output_tokens", "token_count",
            "password_policy", "secretary", "authorizations", "cookie_jar",
        ]
        cleaned = redact.redact({field: 123456 for field in fields})
        self.assertEqual(cleaned, {field: 123456 for field in fields})
        safe = "token_count=123456 password_policy=minimum12chars cookie jar is visible"
        self.assertEqual(redact.redact_str(safe), safe)

    def test_expanded_text_forms(self):
        samples = [
            "private_key=%s" % self.SENTINEL,
            "credential=%s" % self.SENTINEL,
            "sessionCookie=%s" % self.SENTINEL,
            "authorizationHeader=%s" % self.SENTINEL,
            "pwd=%s" % self.SENTINEL,
            'passphrase="correct horse battery staple"',
            "accessKey=%s" % self.SENTINEL,
            "secretAccessKey=%s" % self.SENTINEL,
            "signingKey=%s" % self.SENTINEL,
            "sessionToken=%s" % self.SENTINEL,
            'Authorization: Digest username="alice", response="abcdef1234567890"',
            "https://user:%s@example.com/path" % self.SENTINEL,
            "postgres://user:%s@host/db" % self.SENTINEL,
        ]
        for sample in samples:
            with self.subTest(sample=sample):
                cleaned = redact.redact_str(sample)
                self.assertNotIn(self.SENTINEL, cleaned)
                self.assertNotIn("correct horse", cleaned)
                self.assertNotIn("abcdef1234567890", cleaned)
                self.assertIn("[REDACTED]", cleaned)

    def test_expanded_credentials_absent_from_markdown_and_json(self):
        secret_text = " ".join([
            "privateKey=%s" % self.SENTINEL,
            "clientCredential=%s" % self.SENTINEL,
            "sessionCookie=%s" % self.SENTINEL,
            "signingKey=%s" % self.SENTINEL,
            "https://user:%s@example.com/path" % self.SENTINEL,
            "token_count=123456",
        ])
        payload = "\n".join([
            json.dumps({"type": "session", "seq": 1, "time": 1000,
                        "data": {"version": 4, "id": "s-issue5", "cwd": "/tmp/x"}}),
            json.dumps({"type": "user/message", "seq": 2, "time": 1001,
                        "data": {"content": [{"type": "text", "text": secret_text}]}}),
            json.dumps({"type": "tool/call", "seq": 3, "time": 1002,
                        "data": {"callId": "c1", "name": "bash",
                                 "arguments": {"privateKey": self.SENTINEL,
                                               "sessionToken": self.SENTINEL,
                                               "token_count": 123456}}}),
            json.dumps({"type": "tool/result", "seq": 4, "time": 1003,
                        "data": {"message": {"toolCallId": "c1", "isError": True,
                                             "content": "failed " + secret_text}}}),
        ])
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "session.v4.jsonl"
            log.write_text(payload + "\n", encoding="utf-8")
            report, evaluation, meta = cli.scan(str(log), mask_credentials=True)
            report, evaluation, meta = redact.redact((report, evaluation, meta))
            outputs = {
                "markdown": render.render_markdown(
                    report, evaluation, meta, no_timestamp=True),
                "json": render.render_json(report, evaluation, meta),
            }
        for label, output in outputs.items():
            with self.subTest(format=label):
                self.assertNotIn(self.SENTINEL, output)
                self.assertIn("[REDACTED]", output)


class DiagnosticPathRedactionTests(unittest.TestCase):
    def test_exact_paths_with_spaces_and_arbitrary_roots(self):
        paths = [
            "/private root/alice/session file.jsonl",
            "/private root/alice/report file.md",
            "/private root/alice/config file.json",
        ]
        text = "failed %s -> %s using %s" % tuple(paths)
        cleaned = cli._redact_diagnostic_paths(text, paths, redact_paths=True)
        for path in paths:
            self.assertNotIn(path, cleaned)
            self.assertNotIn("alice", cleaned)
        self.assertEqual(cleaned.count("<path>"), 3)
        self.assertEqual(
            cli._redact_diagnostic_paths(text, paths, redact_paths=False), text)

        windows_path = (
            r"C:\Users\alice\AppData\Local\Temp\private root\session file.jsonl")
        cleaned = cli._redact_diagnostic_paths(
            "blocked %s end" % windows_path, [windows_path], redact_paths=True)
        self.assertEqual(cleaned, "blocked <path> end")

    def test_policy_and_exception_stderr_follow_redact_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "private root"
            root.mkdir()
            source = root / "session file.jsonl"
            source.write_text('{"role":"user","content":"hi"}\n', encoding="utf-8")
            out = root / "report file.md"
            config = root / "config file.json"
            config.write_text("{}", encoding="utf-8")
            paths = [str(source), str(out), str(config)]
            message = "blocked %s %s %s\n" % tuple(paths)

            for redact_paths in (True, False):
                with self.subTest(kind="policy", redact_paths=redact_paths):
                    stderr = io.StringIO()
                    argv = [str(source), "--out", str(out), "--config", str(config)]
                    if redact_paths:
                        argv.append("--redact-paths")
                    with patch.object(cli, "_check_path_policy", return_value=(2, message)), \
                            contextlib.redirect_stderr(stderr):
                        self.assertEqual(cli.main(argv), 2)
                    for path in paths:
                        if redact_paths:
                            self.assertNotIn(path, stderr.getvalue())
                            self.assertNotIn(Path(path).name, stderr.getvalue())
                            self.assertNotIn("private root", stderr.getvalue())
                        else:
                            # Credential/user redaction still applies when path
                            # redaction is off; on Windows it rewrites the
                            # C:\Users\<name> segment to C:\Users\[USER].
                            self.assertIn(redact.redact_str(path), stderr.getvalue())

                with self.subTest(kind="exception", redact_paths=redact_paths):
                    stderr = io.StringIO()
                    argv = [str(source), "--out", str(out), "--config", str(config)]
                    if redact_paths:
                        argv.append("--redact-paths")
                    error = cli.ScanError(
                        "failed %s %s %s" % tuple(paths), code="TEST")
                    with patch.object(cli, "_check_path_policy", return_value=(None, "")), \
                            patch.object(cli, "scan", side_effect=error), \
                            contextlib.redirect_stderr(stderr):
                        self.assertEqual(cli.main(argv), 1)
                    for path in paths:
                        if redact_paths:
                            self.assertNotIn(path, stderr.getvalue())
                            self.assertNotIn(Path(path).name, stderr.getvalue())
                            self.assertNotIn("private root", stderr.getvalue())
                        else:
                            # Credential/user redaction still applies when path
                            # redaction is off; on Windows it rewrites the
                            # C:\Users\<name> segment to C:\Users\[USER].
                            self.assertIn(redact.redact_str(path), stderr.getvalue())


if __name__ == "__main__":
    unittest.main()

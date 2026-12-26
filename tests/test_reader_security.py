import gzip
import io
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack, nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills" / "dsh-agent-behavior-analyst" / "scripts"))

from scanlib import reader


class ReaderLimitTests(unittest.TestCase):
    def test_stdin_requests_a_bounded_read(self):
        class BoundedTestStream(io.BytesIO):
            def read(self, size=-1):
                if not 0 < size <= 9:
                    raise AssertionError("stdin read exceeded the test byte budget")
                return super().read(size)

        stdin = io.TextIOWrapper(BoundedTestStream(b"ordinary"), encoding="utf-8")
        with stdin, patch.object(reader, "MAX_INFLATE_BYTES", 8), patch.object(sys, "stdin", stdin):
            with reader.open_text("-") as (handle, meta):
                self.assertEqual(handle.read(), "ordinary")
                self.assertEqual(meta["decoder"], "utf-8")

    def test_text_stdin_uses_the_encoded_byte_budget(self):
        with patch.object(reader, "MAX_INFLATE_BYTES", 5), patch.object(sys, "stdin", io.StringIO("中文")):
            with self.assertRaisesRegex(reader.ReaderError, "输入超过"):
                with reader.open_text("-"):
                    self.fail("oversize stdin was exposed")

    def test_plain_file_checks_size_before_opening_text_stream(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "sample.jsonl"
            path.write_bytes(b"ordinary")
            with patch.object(reader, "MAX_INFLATE_BYTES", 7):
                with self.assertRaisesRegex(reader.ReaderError, "输入超过"):
                    with reader.open_text(str(path)):
                        self.fail("over-limit file reached the text parser")

    def test_zstd_file_checks_input_before_calling_decoder(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "a.jsonl"
            path.write_bytes(reader.ZSTD_MAGIC + b"fixture")
            with patch.object(reader, "MAX_INFLATE_BYTES", 16), patch.object(reader, "decompress_zstd") as decode:
                with self.assertRaisesRegex(reader.ReaderError, "输入超过"):
                    with reader.open_text(str(path)):
                        self.fail("over-limit input reached the decoder")
                decode.assert_not_called()

    def test_gzip_checks_the_compressed_input_budget(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "a.jsonl.gz"
            path.write_bytes(gzip.compress(b"hi\n"))
            with patch.object(reader, "MAX_INFLATE_BYTES", 12):
                with self.assertRaisesRegex(reader.ReaderError, "输入超过"):
                    with reader.open_text(str(path)):
                        self.fail("over-limit gzip input was exposed")

    def test_native_zstd_output_limit_stops_fallback(self):
        decoder = Mock()
        decoder.stream_reader.return_value = nullcontext(io.BytesIO(b"normal log"))
        zstd = SimpleNamespace(ZstdDecompressor=lambda **_kwargs: decoder, ZstdError=ValueError)
        with ExitStack() as patches:
            patches.enter_context(patch.dict(sys.modules, {"zstandard": zstd}))
            patches.enter_context(patch.object(reader, "MAX_INFLATE_BYTES", 8))
            external = patches.enter_context(patch.object(reader, "_zstd_via_node"))
            with self.assertRaisesRegex(reader.ReaderError, "解压后超过"):
                reader.decompress_zstd(reader.ZSTD_MAGIC)
            decoder.decompress.assert_not_called()
            external.assert_not_called()

    def test_external_decoder_receives_input_and_returns_stdout(self):
        command = [sys.executable, "-c", "import sys; sys.stderr.write('note'); "
                   "sys.stdout.buffer.write(sys.stdin.buffer.read().upper())"]
        self.assertEqual(reader._run_decompressor(command, b"ordinary"), b"ORDINARY")

    def test_external_decoder_checks_output_budget(self):
        command = [sys.executable, "-c", "print('ordinary')"]
        with patch.object(reader, "MAX_INFLATE_BYTES", 8):
            with self.assertRaisesRegex(reader.ReaderError, "解压后超过"):
                reader._run_decompressor(command)

    def test_external_decoder_is_reaped_after_timeout(self):
        command = [sys.executable, "-c", "import time; time.sleep(5)"]
        children = []
        popen = subprocess.Popen

        def launch(*args, **kwargs):
            child = popen(*args, **kwargs)
            children.append(child)
            return child

        with patch.object(reader, "DECOMPRESS_TIMEOUT_SECONDS", 0.1), patch.object(subprocess, "Popen", launch):
            with self.assertRaisesRegex(reader.ReaderError, "读取或解压超时"):
                reader._run_decompressor(command)
        self.assertEqual(len(children), 1)
        self.assertIsNotNone(children[0].poll())


class DecompressorLookupTests(unittest.TestCase):
    @staticmethod
    def _trusted_system_dir() -> Path:
        if os.name == "nt":
            return Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "TrustedDecompressorTest"
        return Path("/usr/bin")

    def test_searches_only_absolute_path_entries_outside_working_directory(self):
        cwd = Path.cwd()
        trusted = self._trusted_system_dir()
        cwd_alias = cwd / ".." / cwd.name
        executable = trusted / ("node.exe" if os.name == "nt" else "node")
        entries = ["", ".", "relative-tools", str(cwd_alias), str(trusted)]

        with ExitStack() as patches:
            patches.enter_context(patch.object(reader.os, "get_exec_path", return_value=entries))
            is_file = patches.enter_context(patch.object(Path, "is_file", autospec=True, return_value=True))
            access = patches.enter_context(patch.object(reader.os, "access", return_value=True))
            if os.name != "nt":
                real_stat = os.stat
                fake_reg = os.stat_result((stat.S_IFREG | 0o755, 0, 0, 1, 0, 0, 0, 0, 0, 0))
                patches.enter_context(patch.object(
                    reader.os, "stat",
                    side_effect=lambda p, *a, **kw: fake_reg if Path(p) == executable else real_stat(p, *a, **kw),
                ))
            self.assertEqual(next(reader._decompressor_paths("node"), None), str(executable))

        is_file.assert_called_once_with(executable)
        access.assert_called_once_with(executable, os.X_OK)

    def test_skips_a_file_without_execute_permission(self):
        trusted = self._trusted_system_dir()
        with ExitStack() as patches:
            patches.enter_context(patch.object(reader.os, "get_exec_path", return_value=[str(trusted)]))
            patches.enter_context(patch.object(Path, "is_file", return_value=True))
            patches.enter_context(patch.object(reader.os, "access", return_value=False))
            self.assertIsNone(next(reader._decompressor_paths("zstd"), None))

    def test_zstd_default_blocks_external_decompressors_and_guides_install(self):
        with ExitStack() as patches:
            patches.enter_context(patch.object(reader, "_zstd_via_zstandard", return_value=None))
            via_node = patches.enter_context(patch.object(reader, "_zstd_via_node", return_value=b"ok"))
            via_cli = patches.enter_context(patch.object(reader, "_zstd_via_cli", return_value=b"ok"))
            with self.assertRaisesRegex(reader.ReaderError, "pip install zstandard"):
                reader.decompress_zstd(reader.ZSTD_MAGIC + b"body")
            via_node.assert_not_called()
            via_cli.assert_not_called()

    def test_zstd_allows_external_decompressors_when_opted_in(self):
        with ExitStack() as patches:
            patches.enter_context(patch.object(reader, "_zstd_via_zstandard", return_value=None))
            via_node = patches.enter_context(patch.object(reader, "_zstd_via_node", return_value=b"decoded"))
            data, name = reader.decompress_zstd(
                reader.ZSTD_MAGIC + b"body", allow_external_decompressors=True)
            self.assertEqual(data, b"decoded")
            self.assertEqual(name, "node:zlib")
            via_node.assert_called_once()

    def test_skips_user_writable_decompressor_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            local_app = root / "LocalAppData"
            local_bin = local_app / "Programs" / "node"
            appdata = root / "RoamingAppData"
            appdata_py = appdata / "Python" / "Python311" / "Scripts"
            appdata_npm = appdata / "npm"
            scoop_shims = root / "Scoop" / "shims"
            venv_dir = root / "myvenv"
            venv_scripts = venv_dir / "Scripts"
            user_base = root / "pip_user"
            user_bin = user_base / "bin"
            temp_tools = root / "SystemTools"
            untrusted_dirs = (
                local_bin, appdata_py, appdata_npm, scoop_shims,
                venv_scripts, user_bin, temp_tools,
            )
            for folder in untrusted_dirs:
                folder.mkdir(parents=True)
            (venv_dir / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
            exe_name = "node.exe" if os.name == "nt" else "node"
            for folder in untrusted_dirs:
                (folder / exe_name).write_bytes(b"stub")

            env = {
                "LOCALAPPDATA": str(local_app),
                "APPDATA": str(appdata),
                "VIRTUAL_ENV": str(venv_dir),
            }
            entries = [str(folder) for folder in untrusted_dirs]
            with ExitStack() as patches:
                patches.enter_context(patch.dict(os.environ, env, clear=False))
                patches.enter_context(patch("site.getuserbase", return_value=str(user_base)))
                patches.enter_context(patch.object(reader.os, "get_exec_path", return_value=entries))
                patches.enter_context(patch.object(reader.os, "access", return_value=True))
                self.assertIsNone(next(reader._decompressor_paths("node"), None))

            trusted = self._trusted_system_dir()
            trusted_exe = trusted / exe_name
            with ExitStack() as patches:
                patches.enter_context(patch.dict(os.environ, env, clear=False))
                patches.enter_context(patch("site.getuserbase", return_value=str(user_base)))
                patches.enter_context(patch.object(reader.os, "get_exec_path", return_value=entries + [str(trusted)]))
                patches.enter_context(patch.object(Path, "is_file", autospec=True, side_effect=lambda p: p == trusted_exe))
                patches.enter_context(patch.object(reader.os, "access", return_value=True))
                if os.name != "nt":
                    real_stat = os.stat
                    fake_reg = os.stat_result((stat.S_IFREG | 0o755, 0, 0, 1, 0, 0, 0, 0, 0, 0))
                    patches.enter_context(patch.object(
                        reader.os, "stat",
                        side_effect=lambda p, *a, **kw: fake_reg if Path(p) == trusted_exe else real_stat(p, *a, **kw),
                    ))
                found = next(reader._decompressor_paths("node"), None)
            self.assertEqual(found, str(trusted_exe))

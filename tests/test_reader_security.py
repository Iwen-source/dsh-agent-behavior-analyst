import os
import sys
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills" / "dsh-agent-behavior-analyst" / "scripts"))

from scanlib import reader


class DecompressorLookupTests(unittest.TestCase):
    def test_searches_only_absolute_path_entries_outside_working_directory(self):
        cwd = Path.cwd()
        trusted = cwd.parent / "trusted-decompressor-test-path"
        cwd_alias = cwd / ".." / cwd.name
        executable = trusted / ("node.exe" if os.name == "nt" else "node")
        entries = ["", ".", "relative-tools", str(cwd_alias), str(trusted)]

        with ExitStack() as patches:
            patches.enter_context(patch.object(reader.os, "get_exec_path", return_value=entries))
            is_file = patches.enter_context(patch.object(Path, "is_file", autospec=True, return_value=True))
            access = patches.enter_context(patch.object(reader.os, "access", return_value=True))
            self.assertEqual(next(reader._decompressor_paths("node"), None), str(executable))

        is_file.assert_called_once_with(executable)
        access.assert_called_once_with(executable, os.X_OK)

    def test_skips_a_file_without_execute_permission(self):
        trusted = Path.cwd().parent / "trusted-decompressor-test-path"
        with ExitStack() as patches:
            patches.enter_context(patch.object(reader.os, "get_exec_path", return_value=[str(trusted)]))
            patches.enter_context(patch.object(Path, "is_file", return_value=True))
            patches.enter_context(patch.object(reader.os, "access", return_value=False))
            self.assertIsNone(next(reader._decompressor_paths("zstd"), None))

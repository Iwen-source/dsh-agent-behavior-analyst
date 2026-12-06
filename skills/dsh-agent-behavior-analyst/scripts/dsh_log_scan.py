#!/usr/bin/env python3
"""dsh-log-scan - analyse AI agent session logs.

This file is a thin entry point kept for muscle memory and for callers that
point at ``scripts/dsh_log_scan.py`` directly.  All logic lives in
``scanlib/`` next to it.

    python -B skills/dsh-agent-behavior-analyst/scripts/dsh_log_scan.py session.v4.jsonl.zstd --out report.md
    python -B skills/dsh-agent-behavior-analyst/scripts/dsh_log_scan.py "D:\\DeepSeek Harness\\.dsh\\sessions" --list
    python -B -m scanlib session.jsonl            # same thing from scripts/
"""

import sys
from pathlib import Path

# 关键顺序：这一行必须在 `from scanlib...` 之前执行，否则安装目录会被写入 __pycache__。
sys.dont_write_bytecode = True

MIN_PYTHON = (3, 9)


def check_python_version(version_info=None):
    """Verify interpreter satisfies requires-python >=3.9 before importing scanlib."""
    info = sys.version_info if version_info is None else version_info
    if tuple(info[:2]) < MIN_PYTHON:
        if hasattr(sys.stderr, "reconfigure"):
            try:
                sys.stderr.reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass
        found = ".".join(str(part) for part in info[:3])
        sys.stderr.write(
            "[ENV] 依赖不满足：dsh-log-scan 需要 Python >= %d.%d（requires-python >=3.9），"
            "当前解释器为 Python %s。请安装或切换到 Python 3.9+ 后重试。\n"
            % (MIN_PYTHON[0], MIN_PYTHON[1], found)
        )
        return False
    return True


def main(argv=None):
    if not check_python_version():
        return 2
    here = Path(__file__).resolve().parent
    if str(here) not in sys.path:
        sys.path.insert(0, str(here))
    from scanlib.cli import main as cli_main

    return cli_main(argv)


if __name__ == "__main__":
    raise SystemExit(main())

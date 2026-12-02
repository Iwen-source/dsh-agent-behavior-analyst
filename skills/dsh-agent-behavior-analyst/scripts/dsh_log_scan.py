#!/usr/bin/env python3
"""dsh-log-scan - analyse AI agent session logs.

This file is a thin entry point kept for muscle memory and for callers that
point at ``scripts/dsh_log_scan.py`` directly.  All logic lives in
``scanlib/`` next to it.

    python scripts/dsh_log_scan.py session.v4.jsonl.zstd --out report.md
    python scripts/dsh_log_scan.py "D:\\DeepSeek Harness\\.dsh\\sessions" --list
    python -m scanlib session.jsonl            # same thing from scripts/
"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from scanlib.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())

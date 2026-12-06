import sys

sys.dont_write_bytecode = True

MIN_PYTHON = (3, 9)

if tuple(sys.version_info[:2]) < MIN_PYTHON:
    if hasattr(sys.stderr, "reconfigure"):
        try:
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
            pass
    found = ".".join(str(part) for part in sys.version_info[:3])
    sys.stderr.write(
        "[ENV] 依赖不满足：dsh-log-scan 需要 Python >= %d.%d（requires-python >=3.9），"
        "当前解释器为 Python %s。请安装或切换到 Python 3.9+ 后重试。\n"
        % (MIN_PYTHON[0], MIN_PYTHON[1], found)
    )
    raise SystemExit(2)

from .cli import main  # noqa: E402

raise SystemExit(main())

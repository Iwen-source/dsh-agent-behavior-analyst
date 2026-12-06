"""DSH agent behaviour analyst — log scanning library.

Modules:
    reader   input decoding (encoding detection, multi-frame zstd, gzip, stdin)
    model    event normalisation and shared helpers
    dsh      DeepSeek Harness v4 session analysis
    generic  fallback analysis for other frameworks / plain transcripts
    rules    rule engine turning statistics into anchored findings
    render   markdown / json / list rendering
    cli      command line entry point
"""

import sys

# 在任何子模块导入之前关闭字节码写入，防止 editable 安装或 `python -m scanlib`
# （未传 -B 时）向源码/安装目录写入子模块 .pyc。
# 边界说明：CPython 在执行顶层包 __init__.py 字节码之前会为 __init__.py 自身落盘 1 个 .pyc，
# 无法在模块内拦截；所有子模块（cli/dsh/render/reader/rules/...）的 .pyc 将保持为 0。
sys.dont_write_bytecode = True

__version__ = "0.5.12"
__all__ = ["__version__"]

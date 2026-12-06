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

__version__ = "0.5.11"
__all__ = ["__version__"]

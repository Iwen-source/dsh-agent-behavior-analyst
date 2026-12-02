"""Secret redaction for report output."""

import re

REDACTIONS = [
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{12,}"), "sk-[REDACTED]"),
    # JWT：header.payload 就足以还原身份，签名可以缺失或很短
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}(?:\.[A-Za-z0-9_\-]*)?"), "[JWT]"),
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._\-]{12,}"), r"\1 [REDACTED]"),
    (re.compile(r"(?i)\b(api[_-]?key|token|secret|password|passwd|authorization)\b\s*[:=]\s*"
                r"[\"']?[^\s\"',;]{6,}"), r"\1=[REDACTED]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[AWS_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[GITHUB_TOKEN]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"), "[SLACK_TOKEN]"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b"), "[GOOGLE_KEY]"),
    (re.compile(r"https://(?:hooks\.slack\.com|outlook\.office\.com|(?:discord|discordapp)\.com)"
                r"/\S+"), "[WEBHOOK]"),
    (re.compile(r"https://\S+/(?:webhook|hooks?)/\S+"), "[WEBHOOK]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
     "[PRIVATE_KEY]"),
    (re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]{2,}\b"), "[EMAIL]"),
    (re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"), "[PHONE]"),
    (re.compile(r"\b(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}(?:\.\d{1,3})?\b"),
     "[PRIVATE_IP]"),
    (re.compile(r"([A-Za-z]:\\Users\\)([^\\\s\"';,|]+)"), r"\1[USER]"),
    (re.compile(r"(/home/)([^/\s\"';,|]+)"), r"\1[USER]"),
]


def redact_str(value: str) -> str:
    text = value
    for pattern, repl in REDACTIONS:
        text = pattern.sub(repl, text)
    return text


def redact(value):
    if isinstance(value, str):
        return redact_str(value)
    if isinstance(value, list):
        return [redact(v) for v in value]
    if isinstance(value, tuple):
        return tuple(redact(v) for v in value)
    if isinstance(value, dict):
        return {k: redact(v) for k, v in value.items()}
    return value


def clip(text, limit: int = 200) -> str:
    if text is None:
        return ""
    s = str(text).replace("\r", "").strip()
    s = " ".join(s.split())
    return s if len(s) <= limit else s[:limit] + "…"

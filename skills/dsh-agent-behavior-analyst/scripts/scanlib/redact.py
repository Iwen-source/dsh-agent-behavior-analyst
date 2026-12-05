"""Secret redaction for report output."""

import json
import re

_CREDENTIAL_NAME = (
    r"api[_-]?key|(?:(?:access|refresh|auth)[_-]?)?token|"
    r"(?:client[_-]?)?secret|password|passwd|authorization"
)
_CREDENTIAL_KEY = re.compile(_CREDENTIAL_NAME, re.IGNORECASE)
_QUOTED_CREDENTIAL = re.compile(
    rf"""(?P<field>(?P<key_quote>["'])(?:{_CREDENTIAL_NAME})(?P=key_quote)\s*:\s*)"""
    r"""(?P<quote>["'])(?:\\[\s\S]|(?!(?P=quote))[^\\])*(?:(?P=quote)|\\?\Z)""",
    re.IGNORECASE,
)
_REDACTED = "[REDACTED]"

CREDENTIAL_REDACTIONS = [
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{12,}"), "sk-[REDACTED]"),
    (re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9_\-]{12,}"), "[REDACTED]"),
    # JWT：header.payload 就足以还原身份，签名可以缺失或很短
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}(?:\.[A-Za-z0-9_\-]*)?"), "[JWT]"),
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._\-]{12,}"), r"\1 [REDACTED]"),
    (re.compile(r"(?i)(\b(?:set-)?cookie\s*:\s*)[^\r\n\"']{6,}"), r"\1[REDACTED]"),
    (re.compile(rf"(?i)(\b(?:{_CREDENTIAL_NAME})\b\s*[:=]\s*)"
                r"""(?:(?:Bearer|Basic)\s+[^\s"',;]+|["']?[^\s"',;]{6,})"""),
     r"\1[REDACTED]"),
    (re.compile(r"(?i)(\baws[a-z0-9_-]*[\"']?\s*[:=]\s*[\"']?)[A-Za-z0-9/+=]{32,64}(?=[\"' \t\r\n,;|&)}\]]|$)"),
     r"\1[REDACTED]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[AWS_KEY]"),
    (re.compile(r"\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_-]{20,}(?:\.[A-Za-z0-9_-]+)*"),
     "[GITHUB_TOKEN]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"), "[SLACK_TOKEN]"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b"), "[GOOGLE_KEY]"),
    (re.compile(r"https://(?:hooks\.slack\.com|outlook\.office\.com|(?:discord|discordapp)\.com)"
                r"/\S+"), "[WEBHOOK]"),
    (re.compile(r"https://\S+/(?:webhook|hooks?)/\S+"), "[WEBHOOK]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
     "[PRIVATE_KEY]"),
]
PERSONAL_REDACTIONS = [
    (re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]{2,}\b"), "[EMAIL]"),
    (re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"), "[PHONE]"),
    (re.compile(r"\b(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}(?:\.\d{1,3})?\b"),
     "[PRIVATE_IP]"),
    (re.compile(r"([A-Za-z]:\\Users\\)([^\\\s\"';,|]+)"), r"\1[USER]"),
    (re.compile(r"(/home/)([^/\s\"';,|]+)"), r"\1[USER]"),
]


def _substitute(text, patterns):
    for pattern, replacement in patterns:
        text = pattern.sub(replacement, text)
    return text


def redact_credentials(text: str) -> str:
    text = _QUOTED_CREDENTIAL.sub(
        r"\g<field>\g<quote>[REDACTED]\g<quote>", text
    )
    return _substitute(text, CREDENTIAL_REDACTIONS)


def redact_str(value: str) -> str:
    return _substitute(redact_credentials(value), PERSONAL_REDACTIONS)


def redact(value, *, clean_text=redact_str):
    if isinstance(value, str):
        if value.lstrip().startswith(("{", "[")):
            try:
                parsed = json.loads(value)
            except (ValueError, RecursionError):
                pass
            else:
                cleaned = redact(parsed, clean_text=clean_text)
                if cleaned != parsed:
                    return json.dumps(cleaned, ensure_ascii=False)
        return clean_text(value)
    if isinstance(value, list):
        return [redact(item, clean_text=clean_text) for item in value]
    if isinstance(value, tuple):
        return tuple(redact(item, clean_text=clean_text) for item in value)
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            output_key = clean_text(key) if isinstance(key, str) else key
            if isinstance(key, str) and _CREDENTIAL_KEY.fullmatch(key) and item is not None:
                cleaned[output_key] = _REDACTED
            else:
                cleaned[output_key] = redact(item, clean_text=clean_text)
        return cleaned
    return value


def clip(text, limit: int = 200) -> str:
    if text is None:
        return ""
    s = str(text).replace("\r", "").strip()
    s = " ".join(s.split())
    return s if len(s) <= limit else s[:limit] + "…"

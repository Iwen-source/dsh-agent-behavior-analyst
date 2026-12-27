"""Secret redaction for report output."""

from __future__ import annotations

import json
import re
from typing import Any, Callable

_CREDENTIAL_CORE = (
    r"api[_-]?key|"
    r"(?:(?:access|refresh|auth|bearer|id|session|csrf|xsrf)[_-]?)?token|"
    r"(?:client[_-]?)?secret(?:[_-]?(?:access[_-]?key|key|val|value))?|"
    r"password|passwd|pwd|passphrase|"
    r"authorization(?:[_-]?header)?|auth[_-]?header|"
    r"(?:client[_-]?)?credentials?|"
    r"(?:session|set)?[_-]?cookie|"
    r"private[_-]?key|"
    r"(?:encryption|signing|access)[_-]?key(?:[_-]?id)?|"
    r"verification[_-]?code|otp|"
    # ``pin`` only as a standalone / separated component, so ``spin`` and
    # ``shipping`` are not treated as credentials while ``pin``/``user_pin`` are.
    r"(?:(?<![A-Za-z0-9_-])|[_-])pin"
)
# Allow snake_case, kebab-case and camelCase prefixes (``deepseek_api_key``,
# ``openaiApiKey``, ``clientCredential``) while still requiring the sensitive
# core to end the field name, apart from a small set of value-like suffixes.
# That keeps metrics such as ``prompt_tokens`` and ``token_count`` intact.
_CREDENTIAL_NAME = (
    rf"[A-Za-z0-9_-]*?(?:{_CREDENTIAL_CORE})"
    r"(?:[_-]?(?:value|val|hash|header))?"
)
_CREDENTIAL_KEY = re.compile(_CREDENTIAL_NAME, re.IGNORECASE)
_QUOTED_CREDENTIAL = re.compile(
    rf"""(?P<field>(?P<key_quote>["'])(?:{_CREDENTIAL_NAME})(?P=key_quote)\s*:\s*)"""
    r"""(?P<quote>["'])(?:\\[\s\S]|(?!(?P=quote))[^\\])*(?:(?P=quote)|\\?\Z)""",
    re.IGNORECASE,
)
_ZERO_WIDTH_ADJACENT_ASCII = re.compile(
    r"(?<=[A-Za-z0-9_\-./+=:])[\u00ad\u200b-\u200d\u2060\ufeff]+|"
    r"[\u00ad\u200b-\u200d\u2060\ufeff]+(?=[A-Za-z0-9_\-./+=:])"
)
_REDACTED = "[REDACTED]"
_UNQUOTED_TYPE_KEYWORD = (
    r"(?:string|number|boolean|object|symbol|bigint|undefined|unknown|"
    r"nullable|optional|required|readonly|null|true|false|none|nil)(?:\[\])?"
    r"(?=[\s,;|)&}?>]|$)"
)
_UNQUOTED_FUNC_CALL = (
    r"[A-Za-z_$][A-Za-z0-9_.$]*\("
    r"(?:(?:[A-Za-z_$][A-Za-z0-9_.$]*)?\)(?=[\s,.;)}\]]|$)"
    r"|[A-Za-z_$][A-Za-z0-9_.$]*(?=,)"
    r"""|(?=["']))"""
)

CREDENTIAL_REDACTIONS = [
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{12,}"), "sk-[REDACTED]"),
    (re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9_\-]{12,}"), "[REDACTED]"),
    # JWT：header.payload 就足以还原身份，签名可以缺失或很短
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}(?:\.[A-Za-z0-9_\-]*)?"), "[JWT]"),
    # Short bearer values too, but require a digit/punctuation so the prose
    # phrase "Bearer token" survives while "Bearer abc.def.ghi" is masked.
    (re.compile(r"(?i)\b(bearer)\s+(?=[A-Za-z0-9._\-+/=]*[0-9._\-+/=])"
                r"[A-Za-z0-9._\-+/=]{3,}"), r"\1 [REDACTED]"),
    (re.compile(r'(?i)(\b(?:set-)?cookie\s*:\s*)"[^"\r\n]{6,}"'), r'\1"[REDACTED]"'),
    (re.compile(r"(?i)(\b(?:set-)?cookie\s*:\s*)'[^'\r\n]{6,}'"), r"\1'[REDACTED]'"),
    (re.compile(r"(?i)(\b(?:set-)?cookie\s*:\s*)[^\r\n\"']{6,}"), r"\1[REDACTED]"),
    # URL userinfo passwords (``scheme://user:pass@host``); keep scheme/user/host.
    # Exclude `?` and `#` so ports followed by query/fragment emails are not misread as userinfo.
    (re.compile(r'(?i)(\b[A-Za-z][A-Za-z0-9+.-]{0,30}://[^\s/@:"\'?#]+:)[^\s/\"\'?#]+(@)'),
     r"\1[REDACTED]\2"),
    # HTTP Digest carries the credential in the response parameter.
    (re.compile(r'(?i)(\bauthorization\s*:\s*Digest\b[^\r\n]*?\bresponse\s*=\s*)'
                r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;]+)"""),
     r"\1[REDACTED]"),
    (re.compile(
        rf"(?i)((?<![A-Za-z0-9_-])(?:{_CREDENTIAL_NAME})\b\s*[:=]\s*)"
        r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|(?:Bearer|Basic)\s+[^\s"',;&]+|"""
        rf"""(?!{_UNQUOTED_TYPE_KEYWORD}|{_UNQUOTED_FUNC_CALL})"""
        # An explicit credential name makes even a short value (otp/pin/short
        # token) a secret; placeholder values being masked too is acceptable.
        r"""[^\s"',;&]+)"""
    ),
     r"\1[REDACTED]"),
    (re.compile(r"(?i)(\baws[a-z0-9_-]*[\"']?\s*[:=]\s*[\"']?)[A-Za-z0-9/+=]{32,64}(?=[\"' \t\r\n,;|&)}\]]|$)"),
     r"\1[REDACTED]"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[AWS_KEY]"),
    (re.compile(r"\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_-]{20,}(?:\.[A-Za-z0-9_-]+)*"),
     "[GITHUB_TOKEN]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"), "[SLACK_TOKEN]"),
    (re.compile(r"\bxapp-\d-[A-Za-z0-9\-]{10,}\b"), "[SLACK_TOKEN]"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b"), "[GOOGLE_KEY]"),
    (re.compile(r"\b(?:npm_|hf_)[A-Za-z0-9]{30,}\b|\bglpat-[A-Za-z0-9_\-]{20,}"), "[REDACTED]"),
    (re.compile(r"\bpypi-AgEI[A-Za-z0-9_\-]{20,}"), "[REDACTED]"),
    (re.compile(r"\bSG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}"), "[REDACTED]"),
    (re.compile(r"""((?:密码|口令|密钥)\s*(?:是|为|[:：=])\s*["'`“「『《]?)[A-Za-z0-9!@#$%^&*._\-+/=~?:]+"""),
     r"\1[REDACTED]"),
    # English counterpart of 密码是…; prose predicates stay readable.
    (re.compile(
        r"""(?i)(\b(?:password|passwd|passphrase|pwd)\s+(?:is|was)\s*[:=]?\s*["'`]?)"""
        r"""(?!(?:required|incorrect|invalid|empty|missing|wrong|expired|"""
        r"""optional|changed|reset|unknown|none|null|true|false)\b)"""
        r"""[^\s"',;&]+"""
    ), r"\1[REDACTED]"),
    (re.compile(
        r"""(?i)(--(?:password|passwd|token|secret|api-key)(?:[ \t]+|=))"""
        r"""(?:"(?:\\.|[^"\\])+"|'(?:\\.|[^'\\])+'|(?!-)[^\s"']+)"""
    ), r"\1[REDACTED]"),
    # sshpass -p <password> / -p<password> (quoted or bare). Other sshpass
    # modes (-e/-f/-d) carry no inline password and are left alone.
    (re.compile(
        r"""(?i)(\bsshpass[ \t]+(?:-v[ \t]+|-[fdP][ \t]+\S+[ \t]+)*-p[ \t]*)"""
        r"""(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s;|&]+)"""
    ), r"\1[REDACTED]"),
    # mysql/mariadb attached -p<password>. ``-p`` followed by a space is the
    # interactive prompt (the next word is usually the database), and ``-P``
    # is the port, so neither is touched.
    (re.compile(
        r"""(\b(?:mysql|mariadb)(?:dump|-dump)?\b[^\r\n;|&]*?[ \t]-p)"""
        r"""(?=[^\s;|&])[^\s;|&]+"""
    ), r"\1[REDACTED]"),
    # CLI basic-auth flags (curl/http clients): -u user:pass, --user user:pass, --user=user:pass, -uuser:pass
    (re.compile(
        r"""((?:^|[\s;|&(])(?:-u[ \t]+|--user(?:[ \t]+|=))["']?[^\s:"'`;|&]+:)[^\s"'`;|&]+"""
    ), r"\1[REDACTED]"),
    (re.compile(
        r"""((?:^|[\s;|&(])-u(?!rl\b|ser\b|sage\b)["']?[A-Za-z0-9._-]+:)[^\s"'`;|&]+"""
    ), r"\1[REDACTED]"),
]
_HTTPS_URL_RE = re.compile(r"""https://[^\s"'<>`]+""")
_WEBHOOK_HOST_RE = re.compile(
    r"^https://(?:hooks\.slack\.com|outlook\.office\.com|(?:discord|discordapp)\.com)/",
    re.IGNORECASE,
)
_WEBHOOK_PATH_RE = re.compile(r"/(?:webhook|hooks?)/", re.IGNORECASE)
_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")


def _redact_webhook_urls(text: str) -> str:
    """Single-pass linear-time redaction for known webhook hosts and /webhook|/hook(s)/ paths."""
    return _HTTPS_URL_RE.sub(
        lambda m: "[WEBHOOK]"
        if (_WEBHOOK_HOST_RE.match(m.group(0)) or _WEBHOOK_PATH_RE.search(m.group(0)))
        else m.group(0),
        text,
    )


def _redact_pem_blocks(text: str) -> str:
    """Single-pass linear-time redaction for complete and truncated PEM/PGP private key blocks."""
    if "PRIVATE KEY" not in text:
        return text
    out: list[str] = []
    pos = 0
    for match in _PEM_BEGIN_RE.finditer(text):
        if match.start() < pos:
            continue
        out.append(text[pos:match.start()])
        out.append("[PRIVATE_KEY]")
        end = _PEM_END_RE.search(text, match.end())
        if end is None:
            return "".join(out)
        pos = end.end()
    if pos == 0:
        return text
    out.append(text[pos:])
    return "".join(out)


PERSONAL_REDACTIONS = [
    (re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+\.[\w.-]{2,}\b"), "[EMAIL]"),
    # 18 位中国身份证号（先于手机号执行，带行政区划与出生年月日边界，避免误杀普通 18 位数字）
    (re.compile(
        r"(?<![A-Za-z0-9])"
        r"(?:1[1-5]|2[1-3]|3[1-7]|4[1-6]|5[0-4]|6[1-5]|71|8[1-3])\d{4}"
        r"(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]"
        r"(?![A-Za-z0-9])"
    ), "[ID_CARD]"),
    (re.compile(r"(?<!\d)(?:\+?86[\s\-]?)?1[3-9]\d(?:[\s\-]?\d{4}){2}(?!\d)"), "[PHONE]"),
    (re.compile(
        r"(?<!\d\.)\b(?:10(?:\.\d{1,3}){3}|"
        r"(?:192\.168|172\.(?:1[6-9]|2\d|3[01]))(?:\.\d{1,3}){2})\b(?!\.\d)"
    ), "[PRIVATE_IP]"),
    (re.compile(r"(?i)(?<![0-9a-f:])f[cd][0-9a-f]{2}:[0-9a-f:]{2,35}(?![0-9a-f:])"),
     "[PRIVATE_IP]"),
    (re.compile(r"([A-Za-z]:[\\/]Users[\\/])(?:[^\s\\/\"';,|:\r\n]+(?: [^\s\\/\"';,|:\r\n]+){0,2}(?=[\\/])|[^\\/\s\"';,|]+)"),
     r"\1[USER]"),
    (re.compile(r"(/(?:home|Users)/)(?:[^\s/\"';,|:\r\n]+(?: [^\s/\"';,|:\r\n]+){0,2}(?=/)|[^/\s\"';,|]+)"),
     r"\1[USER]"),
    # UNC \\server\share\<user>\... : the component under the share is the
    # account/home folder in the common layout; mask it like /home/<user>.
    (re.compile(r"(\\\\[^\s\\/\"';,|]+\\[^\s\\/\"';,|]+\\)[^\s\\/\"';,|]+(?=\\)"),
     r"\1[USER]"),
]


def _substitute(text: str, patterns: list[tuple[re.Pattern[str], str]]) -> str:
    for pattern, replacement in patterns:
        text = pattern.sub(replacement, text)
    return text


def redact_credentials(text: str) -> str:
    text = _ZERO_WIDTH_ADJACENT_ASCII.sub("", text)
    text = _redact_pem_blocks(text)
    text = _QUOTED_CREDENTIAL.sub(
        r"\g<field>\g<quote>[REDACTED]\g<quote>", text
    )
    text = _substitute(text, CREDENTIAL_REDACTIONS)
    return _redact_webhook_urls(text)


def redact_str(value: str) -> str:
    return _substitute(redact_credentials(value), PERSONAL_REDACTIONS)


def redact(value: Any, *, clean_text: Callable[[str], str] = redact_str) -> Any:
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


def clip(text: Any, limit: int = 200) -> str:
    if text is None:
        return ""
    s = str(text).replace("\r", "").strip()
    s = " ".join(s.split())
    return s if len(s) <= limit else s[:limit] + "…"

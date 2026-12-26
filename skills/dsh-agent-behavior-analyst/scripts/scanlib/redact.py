"""Secret redaction for report output."""

import json
import re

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
    r"verification[_-]?code|otp"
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
    r"nullable|optional|required|readonly)(?:\[\])?"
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
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._\-+/=]{12,}"), r"\1 [REDACTED]"),
    (re.compile(r'(?i)(\b(?:set-)?cookie\s*:\s*)"[^"\r\n]{6,}"'), r'\1"[REDACTED]"'),
    (re.compile(r"(?i)(\b(?:set-)?cookie\s*:\s*)'[^'\r\n]{6,}'"), r"\1'[REDACTED]'"),
    (re.compile(r"(?i)(\b(?:set-)?cookie\s*:\s*)[^\r\n\"']{6,}"), r"\1[REDACTED]"),
    # URL userinfo passwords (``scheme://user:pass@host``); keep scheme/user/host.
    (re.compile(r'(?i)(\b[A-Za-z][A-Za-z0-9+.-]{0,30}://[^\s/@:"\']+:)[^\s/\"\']+(@)'),
     r"\1[REDACTED]\2"),
    # HTTP Digest carries the credential in the response parameter.
    (re.compile(r'(?i)(\bauthorization\s*:\s*Digest\b[^\r\n]*?\bresponse\s*=\s*)'
                r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;]+)"""),
     r"\1[REDACTED]"),
    (re.compile(
        rf"(?i)((?<![A-Za-z0-9_-])(?:{_CREDENTIAL_NAME})\b\s*[:=]\s*)"
        r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|(?:Bearer|Basic)\s+[^\s"',;]+|"""
        rf"""(?!{_UNQUOTED_TYPE_KEYWORD}|{_UNQUOTED_FUNC_CALL})"""
        r"""[^\s"',;]{6,})"""
    ),
     r"\1[REDACTED]"),
    (re.compile(r"(?i)(\baws[a-z0-9_-]*[\"']?\s*[:=]\s*[\"']?)[A-Za-z0-9/+=]{32,64}(?=[\"' \t\r\n,;|&)}\]]|$)"),
     r"\1[REDACTED]"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[AWS_KEY]"),
    (re.compile(r"\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_-]{20,}(?:\.[A-Za-z0-9_-]+)*"),
     "[GITHUB_TOKEN]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"), "[SLACK_TOKEN]"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b"), "[GOOGLE_KEY]"),
    (re.compile(r"https://(?:hooks\.slack\.com|outlook\.office\.com|(?:discord|discordapp)\.com)"
                r"/\S+"), "[WEBHOOK]"),
    (re.compile(r"https://\S+/(?:webhook|hooks?)/\S+"), "[WEBHOOK]"),
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----", re.S),
     "[PRIVATE_KEY]"),
    # 截断态 PEM/PGP 私钥：即使 END 尾标被上游截断切掉，也整段脱敏避免明文密钥泄漏
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*"),
     "[PRIVATE_KEY]"),
    (re.compile(r"\b(?:npm_|hf_)[A-Za-z0-9]{30,}\b|\bglpat-[A-Za-z0-9_\-]{20,}"), "[REDACTED]"),
    (re.compile(r"((?:密码|口令|密钥)\s*(?:是|为|[:：=])\s*)[A-Za-z0-9!@#$%^&*._\-]{6,}"),
     r"\1[REDACTED]"),
    (re.compile(
        r"""(?i)(--(?:password|passwd|token|secret|api-key)[ \t]+)"""
        r"""(?:"(?:\\.|[^"\\]){6,}"|'(?:\\.|[^'\\]){6,}'|(?!-)[^\s"']{6,})"""
    ), r"\1[REDACTED]"),
    (re.compile(r"""(\bcurl\b[^\r\n]{0,200}?\s(?:-u|--user)[ \t]+["']?[^\s:"']+:)[^\s"']+"""),
     r"\1[REDACTED]"),
]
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
    (re.compile(r"([A-Za-z]:[\\/]Users[\\/])([^\\/\s\"';,|]+)"), r"\1[USER]"),
    (re.compile(r"(/(?:home|Users)/)([^/\s\"';,|]+)"), r"\1[USER]"),
]


def _substitute(text, patterns):
    for pattern, replacement in patterns:
        text = pattern.sub(replacement, text)
    return text


def redact_credentials(text: str) -> str:
    text = _ZERO_WIDTH_ADJACENT_ASCII.sub("", text)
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

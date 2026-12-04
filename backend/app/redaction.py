"""Redaction runs BEFORE anything durable (file, DB, log, checkpoint, model input)."""
import re

REDACTION_VERSION = "1"
MASK = "[REDACTED]"

_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b"),  # JWT
    re.compile(r"(?i)\b(authorization|proxy-authorization)\s*:\s*[^\r\n]+"),
    re.compile(r"(?i)\b(set-)?cookie\s*:\s*[^\r\n]+"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),  # AWS access key id
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),  # GitHub tokens
    re.compile(r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|token|access[_-]?key)\b(\"?\s*[:=]\s*\"?)[^\s\"&,;]+"),
]


class RedactionError(Exception):
    pass


def redact(text: str, known_secrets: list[str] | None = None) -> str:
    """Known secrets (identity passwords, callback tokens) are removed by exact match first."""
    try:
        for s in sorted(known_secrets or [], key=len, reverse=True):
            if len(s) >= 4:
                text = text.replace(s, MASK)
        for p in _PATTERNS:
            if p.groups >= 2:
                text = p.sub(lambda m: f"{m.group(1)}{m.group(2)}{MASK}", text)
            else:
                text = p.sub(MASK, text)
        return text
    except Exception as e:  # noqa: BLE001
        raise RedactionError(type(e).__name__) from None

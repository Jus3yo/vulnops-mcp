"""Removes secrets from anything that is logged, audited or shown to the model.

Two layers: values under a sensitive key name are replaced whole, and every other string
is searched for things that look like credentials. Labels are kept (``sig=[REDACTED]``)
so a redacted message still says what was there.
"""

import re
from typing import Any

REDACTED = "[REDACTED]"

SENSITIVE_KEY_PARTS = (
    "token",
    "secret",
    "password",
    "passwd",
    "pwd",
    "apikey",
    "api_key",
    "accesskey",
    "access_key",
    "accountkey",
    "account_key",
    "privatekey",
    "private_key",
    "connectionstring",
    "connection_string",
    "authorization",
    "credential",
    "cookie",
)

_LABELS = (
    r"client[_-]?secret|secret[_-]?key|access[_-]?key|account[_-]?key|private[_-]?key"
    r"|shared[_-]?access[_-]?key|shared[_-]?access[_-]?signature|api[_-]?keys?"
    r"|(?:access|refresh|id|confirm|sas|auth)[_-]?token|password|passwd|pwd"
)

# (pattern, replacement), applied in order.
_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)",
            re.DOTALL,
        ),
        REDACTED,
    ),
    (re.compile(r"eyJ[\w-]+(?:\.[\w-]*)+"), REDACTED),  # JWT (signed or encrypted)
    (re.compile(r"\bBearer\s+\S+", re.IGNORECASE), REDACTED),
    (re.compile(r"\bBasic\s+[A-Za-z0-9+/]{16,}={0,2}", re.IGNORECASE), REDACTED),
    # Entra ID client secret: 3 characters, a digit, "Q~", then 31-34 characters.
    (re.compile(r"[\w~.-]{3}\dQ~[\w~.-]{31,34}"), REDACTED),
    # SAS signature, and the "s=" signature on Azure async-operation URLs.
    (re.compile(r"(?<![A-Za-z0-9_])(sig|signature)=[^&\s\"']+", re.IGNORECASE), rf"\1={REDACTED}"),
    (re.compile(r"([?&]s)=[^&\s\"']+"), rf"\1={REDACTED}"),
    (re.compile(r"(://[^/\s:@]+):[^/\s@]+@"), rf"\1:{REDACTED}@"),  # user:password@host
    # name=value, name: value, "name": "value"
    (
        re.compile(
            rf"({_LABELS})([\"']?\s*[:=]{{1,2}}\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&}}\"']+)",
            re.IGNORECASE,
        ),
        rf"\1\2{REDACTED}",
    ),
]

# Tenable access and secret keys are 64 hex characters, exactly like a SHA-256 file hash.
# Part of a longer name ("rg-<hash>", "<hash>@example.com") is not a key.
_HEX64 = re.compile(r"(?<![\w-])[0-9a-fA-F]{64}(?![\w@-])")
_HASH_CONTEXT = re.compile(r"sha-?256", re.IGNORECASE)


def redact_text(text: str) -> str:
    """Replace anything in ``text`` that looks like a credential."""
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    if not _HASH_CONTEXT.search(text):  # keep file hashes in hunting queries
        text = _HEX64.sub(REDACTED, text)
    return text


def _is_sensitive_key(key: Any) -> bool:
    name = str(key).lower().replace("-", "_")
    return any(part in name for part in SENSITIVE_KEY_PARTS)


def redact(value: Any) -> Any:
    """Recursively redact secrets by key name and by value pattern."""
    if isinstance(value, dict):
        return {k: REDACTED if _is_sensitive_key(k) else redact(v) for k, v in value.items()}
    if isinstance(value, list | tuple | set | frozenset):
        return [redact(v) for v in value]
    if value is None or isinstance(value, bool | int | float):
        return value
    # Anything else would be written as str(value), so redact that text.
    return redact_text(str(value))

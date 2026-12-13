"""Secret redaction for log messages and metadata."""

from __future__ import annotations

import re
from typing import Any

# Patterns cover tokens commonly seen in app/auth/nginx/journal lines.
# Order matters: Authorization/Bearer before generic key=value redaction.
_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"(?i)(authorization\s*:\s*)(basic|bearer)\s+(\S+)"
        ),
        r"\1\2 [REDACTED]",
    ),
    (
        re.compile(r"(?i)\b(bearer)\s+(\S+)"),
        r"\1 [REDACTED]",
    ),
    (
        re.compile(
            r"(?i)\b(api[_-]?key|token|secret|password|passwd|"
            r"cloudflare[_-]?api[_-]?token|smtp[_-]?password)\b"
            r"(\s*[=:]\s*)([^\s,;\"']+)"
        ),
        r"\1\2[REDACTED]",
    ),
    (
        re.compile(
            r"(?i)\b([a-z0-9_-]*(?:token|secret|password|api[_-]?key)[a-z0-9_-]*)"
            r"=([^\s&]+)"
        ),
        r"\1=[REDACTED]",
    ),
    (
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"
        ),
        "[REDACTED PRIVATE KEY]",
    ),
)

_SENSITIVE_META_KEYS = {
    "password",
    "token",
    "secret",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "private_key",
    "smtp_password",
    "cloudflare_api_token",
}


def redact_text(text: str, *, enabled: bool = True) -> str:
    if not enabled or not text:
        return text
    result = text
    for pattern, replacement in _REDACTION_PATTERNS:
        if replacement is None:
            continue
        result = pattern.sub(replacement, result)
    return result


def redact_metadata(meta: Any, *, enabled: bool = True) -> Any:
    if not enabled:
        return meta
    if isinstance(meta, dict):
        cleaned: dict[str, Any] = {}
        for key, value in meta.items():
            if str(key).lower() in _SENSITIVE_META_KEYS:
                cleaned[key] = "[REDACTED]"
            else:
                cleaned[key] = redact_metadata(value, enabled=enabled)
        return cleaned
    if isinstance(meta, list):
        return [redact_metadata(item, enabled=enabled) for item in meta]
    if isinstance(meta, str):
        return redact_text(meta, enabled=enabled)
    return meta

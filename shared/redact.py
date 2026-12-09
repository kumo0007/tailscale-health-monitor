"""Redact secrets from mappings and log text."""

from __future__ import annotations

import re
from typing import Any, Mapping

REDACTED = "***REDACTED***"

SECRET_FIELD_NAMES = frozenset(
    {
        "device_token",
        "auth_token",
        "token",
        "password",
        "authorization",
        "health_token",
        "tls_key",
        "private_key",
    }
)

_BEARER_RE = re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)(\S+)")
_HEADER_AUTH_RE = re.compile(r"(?i)(authorization\s*[:=]\s*)(\S+)")
_JSON_SECRET_RE = re.compile(
    r'(?i)("(?:device_token|auth_token|token|password|health_token)"\s*:\s*")([^"]*)(")'
)

__all__ = ["REDACTED", "SECRET_FIELD_NAMES", "redact_mapping", "redact_text"]


def redact_mapping(data: Mapping[str, Any] | dict[str, Any]) -> dict[str, Any]:
    """Return a deep-copied dict with secret fields replaced."""
    return _redact_value(data)  # type: ignore[return-value]


def redact_text(text: str, *, extra_secrets: list[str] | None = None) -> str:
    """Remove bearer tokens and known secret JSON fields from free-form text."""
    if not text:
        return text
    out = _BEARER_RE.sub(r"\1" + REDACTED, text)
    out = _HEADER_AUTH_RE.sub(r"\1" + REDACTED, out)
    out = _JSON_SECRET_RE.sub(r"\1" + REDACTED + r"\3", out)
    for secret in extra_secrets or []:
        if secret and len(secret) >= 8 and secret in out:
            out = out.replace(secret, REDACTED)
    return out


def _redact_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for key, item in value.items():
            if str(key).lower() in SECRET_FIELD_NAMES:
                result[str(key)] = REDACTED
            else:
                result[str(key)] = _redact_value(item)
        return result
    if isinstance(value, list):
        return [_redact_value(item) for item in value]
    return value

"""Console/logging helpers that never print device tokens."""

from __future__ import annotations

import re
from typing import Iterable


_BEARER_RE = re.compile(r"(?i)(bearer\s+)(\S+)")
_TOKEN_JSON_RE = re.compile(
    r'(?i)("(?:device_token|token|authorization)"\s*:\s*")([^"]*)(")'
)


def scrub_secrets(text: str, extra_secrets: Iterable[str] | None = None) -> str:
    """Redact bearer tokens and known secret fields; optionally scrub exact secrets."""
    out = _BEARER_RE.sub(r"\1[REDACTED]", text)
    out = _TOKEN_JSON_RE.sub(r"\1[REDACTED]\3", out)
    if extra_secrets:
        for secret in extra_secrets:
            if secret and len(secret) >= 8:
                out = out.replace(secret, "[REDACTED]")
    return out


def safe_print(message: str, *, secrets: Iterable[str] | None = None) -> None:
    print(scrub_secrets(message, secrets), flush=True)

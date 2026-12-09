"""Controlled one-time display of provisioning secrets (stdout only)."""

from __future__ import annotations

import sys
from typing import TextIO

from shared.redact import redact_text


def diag(message: str, *, stream: TextIO | None = None, secrets: list[str] | None = None) -> None:
    """Routine diagnostics on stderr — tokens redacted."""
    out = stream or sys.stderr
    out.write(redact_text(message, extra_secrets=secrets) + "\n")
    out.flush()


def print_secrets_once(
    *,
    device_id: str,
    device_token: str,
    stream: TextIO | None = None,
) -> None:
    """Show plaintext token exactly once to the operator on stdout.

    The operator must securely transfer the token to the intended client.
    Do not copy this block into logs or audit systems.
    """
    out = stream or sys.stdout
    out.write(
        "\n"
        "=== THM device credentials (show once — do not log) ===\n"
        f"device_id:    {device_id}\n"
        f"device_token: {device_token}\n"
        "=======================================================\n"
        "Transfer the token to the client out-of-band over a secure channel.\n"
        "The server registry stores only an Argon2id hash — not this token.\n"
        "If this display is lost, revoke the device and provision a new one.\n"
        "\n"
    )
    out.flush()

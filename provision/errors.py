"""Provisioning errors that must never embed plaintext tokens."""

from __future__ import annotations


class ProvisionError(RuntimeError):
    """Operator-facing provisioning failure (token-free message)."""

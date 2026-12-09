"""Constant-time string compares that never raise on length mismatch."""

from __future__ import annotations

import hmac


def constant_time_str_eq(provided: str | None, expected: str) -> bool:
    """Return True iff both are str and equal; never raises on length mismatch.

    For unequal lengths, performs a dummy compare_digest on ``expected`` so the
    failure path still exercises HMAC compare work, then returns False.
    """
    if not isinstance(expected, str) or not expected:
        return False
    if not isinstance(provided, str):
        hmac.compare_digest(expected.encode("utf-8"), expected.encode("utf-8"))
        return False
    if len(provided) != len(expected):
        hmac.compare_digest(expected.encode("utf-8"), expected.encode("utf-8"))
        return False
    return hmac.compare_digest(provided, expected)

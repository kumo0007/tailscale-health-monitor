"""Device token minting and Argon2id hash verification (no plaintext server store)."""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from shared.constants import (
    ARGON2_MEMORY_COST_KIB,
    ARGON2_PARALLELISM,
    ARGON2_TIME_COST,
    DEVICE_ID_HEX_LEN,
    DEVICE_TOKEN_MAX_LEN,
    DEVICE_TOKEN_MIN_LEN,
)

__all__ = [
    "DeviceSecrets",
    "hash_device_token",
    "mint_device_secrets",
    "token_shape_ok",
    "verify_device_token",
]


@dataclass(frozen=True)
class DeviceSecrets:
    """Fresh pairing material. Callers must not persist the token on the server."""

    device_id: str
    device_token: str


def default_password_hasher() -> PasswordHasher:
    return PasswordHasher(
        time_cost=ARGON2_TIME_COST,
        memory_cost=ARGON2_MEMORY_COST_KIB,
        parallelism=ARGON2_PARALLELISM,
        hash_len=32,
        salt_len=16,
    )


def mint_device_secrets() -> DeviceSecrets:
    """Generate high-entropy device_id + device_token (operator/client use only)."""
    return DeviceSecrets(
        device_id=secrets.token_hex(DEVICE_ID_HEX_LEN // 2),
        device_token=secrets.token_urlsafe(32),
    )


def token_shape_ok(device_id: str, device_token: str) -> bool:
    """Cheap pre-Argon2 gate: reject obviously malformed credentials."""
    if not isinstance(device_id, str) or not isinstance(device_token, str):
        return False
    if len(device_id) != DEVICE_ID_HEX_LEN:
        return False
    try:
        int(device_id, 16)
    except ValueError:
        return False
    if not (DEVICE_TOKEN_MIN_LEN <= len(device_token) <= DEVICE_TOKEN_MAX_LEN):
        return False
    if "\x00" in device_token or any(ch.isspace() for ch in device_token):
        return False
    return True


def hash_device_token(device_token: str, *, hasher: PasswordHasher | None = None) -> str:
    """Return an Argon2id encoded hash for server-side storage."""
    if not isinstance(device_token, str) or not (
        DEVICE_TOKEN_MIN_LEN <= len(device_token) <= DEVICE_TOKEN_MAX_LEN
    ):
        raise ValueError("device_token has invalid length for hashing")
    ph = hasher or default_password_hasher()
    return ph.hash(device_token)


def verify_device_token(
    token_hash: str,
    device_token: str,
    *,
    hasher: PasswordHasher | None = None,
) -> bool:
    """Constant-time Argon2id verify. Returns False on mismatch or invalid hash."""
    if not token_hash or not isinstance(device_token, str):
        return False
    if not (DEVICE_TOKEN_MIN_LEN <= len(device_token) <= DEVICE_TOKEN_MAX_LEN):
        return False
    ph = hasher or default_password_hasher()
    try:
        return bool(ph.verify(token_hash, device_token))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False
    except Exception:  # noqa: BLE001 — never raise from verify into HTTP path
        return False

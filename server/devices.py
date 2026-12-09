"""Device allowlist with Argon2id hashes only (never plaintext tokens)."""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from argon2 import PasswordHasher

from shared.auth_crypto import default_password_hasher, hash_device_token, verify_device_token


@dataclass(frozen=True)
class DeviceRecord:
    device_id: str
    token_hash: str
    status: str  # active | revoked


class DeviceRegistry:
    """Verify device tokens.

    Timing note
    -----------
    Unknown and revoked devices still consume one Argon2id verification against a
    single process-local dummy hash (same production parameters). This reduces
    easy online timing distinction versus a wrong-token path.

    Residual limitation: Argon2id is variable-cost; a sophisticated local attacker
    may still observe differences. HTTP responses do not disclose device status.
    """

    def __init__(
        self,
        devices: list[DeviceRecord],
        *,
        hasher: PasswordHasher | None = None,
        dummy_token_hash: str | None = None,
    ) -> None:
        self._by_id = {d.device_id: d for d in devices}
        self._hasher = hasher or default_password_hasher()
        self._dummy_hash = dummy_token_hash or hash_device_token(
            secrets.token_urlsafe(32), hasher=self._hasher
        )

    @classmethod
    def load(cls, path: Path, *, hasher: PasswordHasher | None = None) -> "DeviceRegistry":
        if not path.is_file():
            return cls([], hasher=hasher)
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls.from_mapping(data, hasher=hasher)

    @classmethod
    def from_mapping(
        cls, data: Any, *, hasher: PasswordHasher | None = None
    ) -> "DeviceRegistry":
        items = data.get("devices") if isinstance(data, dict) else data
        records: list[DeviceRecord] = []
        if not isinstance(items, list):
            raise ValueError("devices file must contain a devices array")
        for item in items:
            if not isinstance(item, dict):
                continue
            if item.get("device_token"):
                raise ValueError("devices file must not contain plaintext device tokens")
            raw_token = item.get("token")
            if isinstance(raw_token, str) and raw_token and not raw_token.startswith(
                "$argon2"
            ):
                raise ValueError("devices file must not contain plaintext device tokens")
            device_id = str(item.get("device_id") or "").strip()
            token_hash = str(item.get("token_hash") or "").strip()
            status = str(item.get("status") or "active").strip().lower()
            if not device_id or not token_hash:
                continue
            if not token_hash.startswith("$argon2"):
                raise ValueError("token_hash must be an Argon2 encoded hash")
            if status not in {"active", "revoked"}:
                status = "revoked"
            records.append(
                DeviceRecord(device_id=device_id, token_hash=token_hash, status=status)
            )
        return cls(records, hasher=hasher)

    def get(self, device_id: str) -> DeviceRecord | None:
        return self._by_id.get(device_id)

    def verify(self, device_id: str, device_token: str) -> str:
        """Return 'ok', 'unknown', 'revoked', or 'bad_token'."""
        rec = self.get(device_id)
        if rec is None:
            verify_device_token(self._dummy_hash, device_token, hasher=self._hasher)
            return "unknown"
        if rec.status != "active":
            verify_device_token(self._dummy_hash, device_token, hasher=self._hasher)
            return "revoked"
        if verify_device_token(rec.token_hash, device_token, hasher=self._hasher):
            return "ok"
        return "bad_token"

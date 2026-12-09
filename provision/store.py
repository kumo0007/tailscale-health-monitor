"""Atomic devices.json updates (Argon2id hashes only; ACL fail-closed)."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from argon2 import PasswordHasher

from provision.errors import ProvisionError
from server.devices import DeviceRecord, DeviceRegistry
from server.file_acl import AclHardeningError, harden_audit_path
from shared.auth_crypto import (
    DeviceSecrets,
    default_password_hasher,
    hash_device_token,
    mint_device_secrets,
    token_shape_ok,
)

HardenFn = Callable[..., None]


@dataclass(frozen=True)
class ProvisionedDevice:
    """In-memory result. Callers must not write device_token to the server registry."""

    device_id: str
    device_token: str
    token_hash: str
    status: str
    devices_file: Path


def normalize_device_id(device_id: str) -> str:
    """Canonical form: trimmed lowercase hex. Raises ProvisionError if invalid."""
    value = (device_id or "").strip().lower()
    if len(value) != 32:
        raise ProvisionError("device_id must be 32 hex characters")
    try:
        int(value, 16)
    except ValueError as exc:
        raise ProvisionError("device_id must be hexadecimal") from exc
    return value


def ensure_hardened_directory(path: Path, *, harden: HardenFn) -> None:
    """Create directory if needed and apply directory ACL semantics (fail closed)."""
    path.mkdir(parents=True, exist_ok=True)
    try:
        harden(path, is_dir=True)
    except AclHardeningError as exc:
        raise ProvisionError(
            f"ACL hardening failed for directory {path}: {exc}"
        ) from exc


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=".devices-", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    _atomic_write_bytes(path, text.encode("utf-8"))


def _atomic_restore(
    path: Path,
    previous: bytes | None,
    *,
    harden: HardenFn,
) -> None:
    """Restore prior registry content using temp + harden + os.replace (not write_bytes)."""
    if previous is None:
        path.unlink(missing_ok=True)
        return

    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=".devices-rollback-", suffix=".tmp"
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(previous)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            harden(tmp_path, is_dir=False)
        except AclHardeningError as exc:
            raise ProvisionError(
                f"ACL hardening failed while preparing registry rollback: {exc}"
            ) from exc
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
    try:
        harden(path, is_dir=False)
    except AclHardeningError as exc:
        raise ProvisionError(
            f"ACL hardening failed after registry rollback replace: {exc}"
        ) from exc


def _harden_or_rollback(
    path: Path,
    *,
    previous: bytes | None,
    harden: HardenFn,
) -> None:
    try:
        harden(path, is_dir=False)
    except AclHardeningError as exc:
        try:
            _atomic_restore(path, previous, harden=harden)
        except ProvisionError as restore_exc:
            raise ProvisionError(
                f"ACL hardening failed for devices registry and rollback also failed: "
                f"{exc}; rollback: {restore_exc}"
            ) from restore_exc
        raise ProvisionError(
            f"ACL hardening failed for devices registry; changes rolled back: {exc}"
        ) from exc


def _load_raw_devices(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ProvisionError(f"devices file is not valid JSON: {path}") from exc
    DeviceRegistry.from_mapping(data)
    items = data.get("devices") if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise ProvisionError("devices file must contain a devices array")
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        device_id = normalize_device_id(str(item["device_id"]))
        if device_id in seen:
            raise ProvisionError(f"devices file contains duplicate device_id: {device_id}")
        seen.add(device_id)
        out.append(
            {
                "device_id": device_id,
                "token_hash": str(item["token_hash"]).strip(),
                "status": str(item.get("status") or "active").strip().lower(),
            }
        )
    return out


def provision_device(
    devices_file: Path,
    *,
    hasher: PasswordHasher | None = None,
    harden: HardenFn | None = None,
    secrets: DeviceSecrets | None = None,
) -> ProvisionedDevice:
    """Mint (or accept) secrets, hash with production Argon2id, append atomically."""
    ph = hasher or default_password_hasher()
    harden_fn = harden or harden_audit_path
    minted = secrets or mint_device_secrets()
    device_id = normalize_device_id(minted.device_id)
    if not token_shape_ok(device_id, minted.device_token):
        raise ProvisionError("generated device credentials failed shape validation")

    token_hash = hash_device_token(minted.device_token, hasher=ph)
    if not token_hash.startswith("$argon2id$"):
        raise ProvisionError("token hash must be Argon2id")
    if minted.device_token in token_hash:
        raise ProvisionError("refusing to store hash that embeds plaintext token")

    ensure_hardened_directory(devices_file.parent, harden=harden_fn)

    previous_bytes = devices_file.read_bytes() if devices_file.is_file() else None
    existing = _load_raw_devices(devices_file)
    if any(d["device_id"] == device_id for d in existing):
        raise ProvisionError(f"duplicate device_id rejected: {device_id}")

    record = {
        "device_id": device_id,
        "token_hash": token_hash,
        "status": "active",
    }
    blob_check = json.dumps({"devices": existing + [record]})
    if minted.device_token in blob_check:
        raise ProvisionError("internal error: plaintext token would be written to registry")

    _atomic_write_json(devices_file, {"devices": existing + [record]})
    _harden_or_rollback(devices_file, previous=previous_bytes, harden=harden_fn)

    registry = DeviceRegistry.load(devices_file, hasher=ph)
    loaded = registry.get(device_id)
    if loaded is None or loaded.status != "active":
        raise ProvisionError("device missing after write")
    if loaded.token_hash != token_hash:
        raise ProvisionError("token_hash mismatch after write")

    return ProvisionedDevice(
        device_id=device_id,
        device_token=minted.device_token,
        token_hash=token_hash,
        status="active",
        devices_file=devices_file,
    )


def revoke_device(
    devices_file: Path,
    device_id: str,
    *,
    harden: HardenFn | None = None,
) -> DeviceRecord:
    """Mark a device revoked. Keeps hash; never writes plaintext tokens."""
    harden_fn = harden or harden_audit_path
    device_id = normalize_device_id(device_id)

    if not devices_file.is_file():
        raise ProvisionError(f"devices file not found: {devices_file}")

    ensure_hardened_directory(devices_file.parent, harden=harden_fn)

    previous_bytes = devices_file.read_bytes()
    existing = _load_raw_devices(devices_file)
    found = False
    updated: list[dict[str, Any]] = []
    revoked: dict[str, Any] | None = None
    for item in existing:
        if item["device_id"] == device_id:
            found = True
            revoked = {
                "device_id": device_id,
                "token_hash": item["token_hash"],
                "status": "revoked",
            }
            updated.append(revoked)
        else:
            updated.append(item)
    if not found or revoked is None:
        raise ProvisionError(f"device_id not found: {device_id}")

    _atomic_write_json(devices_file, {"devices": updated})
    _harden_or_rollback(devices_file, previous=previous_bytes, harden=harden_fn)
    return DeviceRecord(
        device_id=revoked["device_id"],
        token_hash=revoked["token_hash"],
        status="revoked",
    )


def rollback_new_device(
    devices_file: Path,
    device_id: str,
    *,
    harden: HardenFn | None = None,
) -> None:
    """Compensate a failed create by revoking the new device (must not stay active)."""
    try:
        revoke_device(devices_file, device_id, harden=harden)
    except ProvisionError as exc:
        raise ProvisionError(
            f"compensating revoke failed after provisioning error; "
            f"device_id={normalize_device_id(device_id)} may still be active — "
            f"manual revoke required: {exc}"
        ) from exc

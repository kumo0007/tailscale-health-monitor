"""Allowlisted health-report JSON schema (reject unknown fields)."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any, Mapping
from uuid import UUID

from shared.constants import (
    MAX_DISKS,
    MAX_HOSTNAME_LEN,
    MAX_JSON_DEPTH,
    MAX_MOUNT_LEN,
    MAX_OS_FIELD_LEN,
    MAX_REPORT_BYTES,
    SCHEMA_VERSION,
)

__all__ = [
    "MAX_REPORT_BYTES",
    "SchemaError",
    "validate_report",
    "validate_report_bytes",
]

_UUID_V4_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)
_DEVICE_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_ISO_Z_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$"
)

_TOP_KEYS = frozenset(
    {
        "schema_version",
        "device_id",
        "report_id",
        "created_at",
        "hostname",
        "os",
        "uptime_seconds",
        "cpu",
        "memory",
        "disks",
    }
)
_OS_KEYS = frozenset({"name", "version", "build", "arch"})
_CPU_KEYS = frozenset({"percent"})
_MEMORY_KEYS = frozenset({"total_bytes", "used_bytes"})
_DISK_KEYS = frozenset({"mount", "total_bytes", "used_bytes"})


class SchemaError(ValueError):
    """Raised when a report fails allowlist or field validation."""


def validate_report_bytes(raw: bytes | bytearray) -> dict[str, Any]:
    """Reject oversized payloads before JSON parse; then validate object."""
    if len(raw) > MAX_REPORT_BYTES:
        raise SchemaError(f"report exceeds max size of {MAX_REPORT_BYTES} bytes")
    try:
        text = bytes(raw).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SchemaError("report must be UTF-8 JSON") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SchemaError(f"invalid JSON: {exc.msg}") from exc
    return validate_report(data)


def validate_report(data: Any) -> dict[str, Any]:
    """Validate a report mapping; return a shallow-normalized dict copy."""
    if not isinstance(data, dict):
        raise SchemaError("report must be a JSON object")
    _assert_depth(data, depth=1)
    _assert_exact_keys(data, _TOP_KEYS, path="")

    schema_version = data["schema_version"]
    if schema_version != SCHEMA_VERSION:
        raise SchemaError(f"schema_version must be {SCHEMA_VERSION}")

    device_id = data["device_id"]
    if not isinstance(device_id, str) or not _DEVICE_ID_RE.fullmatch(device_id):
        raise SchemaError("device_id must be 32 lowercase hex characters")

    report_id = data["report_id"]
    if not isinstance(report_id, str) or not _UUID_V4_RE.fullmatch(report_id):
        raise SchemaError("report_id must be a UUID v4 string")
    try:
        UUID(report_id, version=4)
    except ValueError as exc:
        raise SchemaError("report_id must be a UUID v4 string") from exc

    created_at = data["created_at"]
    if not isinstance(created_at, str) or not _ISO_Z_RE.fullmatch(created_at):
        raise SchemaError("created_at must be UTC ISO-8601 ending with Z")
    try:
        datetime.fromisoformat(created_at.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError as exc:
        raise SchemaError("created_at is not a valid timestamp") from exc

    hostname = data["hostname"]
    if not isinstance(hostname, str) or not (1 <= len(hostname) <= MAX_HOSTNAME_LEN):
        raise SchemaError(f"hostname must be 1..{MAX_HOSTNAME_LEN} characters")
    if "\x00" in hostname:
        raise SchemaError("hostname must not contain NUL")

    os_obj = data["os"]
    if not isinstance(os_obj, dict):
        raise SchemaError("os must be an object")
    _assert_exact_keys(os_obj, _OS_KEYS, path="os")
    for key in ("name", "version", "build", "arch"):
        _require_str(os_obj[key], f"os.{key}", max_len=MAX_OS_FIELD_LEN)

    uptime = data["uptime_seconds"]
    if not _is_non_neg_int(uptime):
        raise SchemaError("uptime_seconds must be a non-negative integer")

    cpu = data["cpu"]
    if not isinstance(cpu, dict):
        raise SchemaError("cpu must be an object")
    _assert_exact_keys(cpu, _CPU_KEYS, path="cpu")
    percent = cpu["percent"]
    if not isinstance(percent, (int, float)) or isinstance(percent, bool):
        raise SchemaError("cpu.percent must be a number")
    if percent < 0 or percent > 100:
        raise SchemaError("cpu.percent must be between 0 and 100")

    memory = data["memory"]
    if not isinstance(memory, dict):
        raise SchemaError("memory must be an object")
    _assert_exact_keys(memory, _MEMORY_KEYS, path="memory")
    total_b = memory["total_bytes"]
    used_b = memory["used_bytes"]
    if not _is_non_neg_int(total_b) or not _is_non_neg_int(used_b):
        raise SchemaError("memory byte fields must be non-negative integers")
    if used_b > total_b:
        raise SchemaError("memory.used_bytes cannot exceed memory.total_bytes")

    disks = data["disks"]
    if not isinstance(disks, list):
        raise SchemaError("disks must be an array")
    if len(disks) > MAX_DISKS:
        raise SchemaError(f"disks cannot contain more than {MAX_DISKS} entries")
    normalized_disks: list[dict[str, Any]] = []
    for idx, disk in enumerate(disks):
        path = f"disks[{idx}]"
        if not isinstance(disk, dict):
            raise SchemaError(f"{path} must be an object")
        _assert_exact_keys(disk, _DISK_KEYS, path=path)
        mount = disk["mount"]
        if not isinstance(mount, str) or not (1 <= len(mount) <= MAX_MOUNT_LEN):
            raise SchemaError(f"{path}.mount must be 1..{MAX_MOUNT_LEN} characters")
        if "\x00" in mount:
            raise SchemaError(f"{path}.mount must not contain NUL")
        d_total = disk["total_bytes"]
        d_used = disk["used_bytes"]
        if not _is_non_neg_int(d_total) or not _is_non_neg_int(d_used):
            raise SchemaError(f"{path} byte fields must be non-negative integers")
        if d_used > d_total:
            raise SchemaError(f"{path}.used_bytes cannot exceed total_bytes")
        normalized_disks.append(
            {"mount": mount, "total_bytes": int(d_total), "used_bytes": int(d_used)}
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "device_id": device_id,
        "report_id": report_id.lower(),
        "created_at": created_at,
        "hostname": hostname,
        "os": {k: str(os_obj[k]) for k in ("name", "version", "build", "arch")},
        "uptime_seconds": int(uptime),
        "cpu": {"percent": float(percent)},
        "memory": {"total_bytes": int(total_b), "used_bytes": int(used_b)},
        "disks": normalized_disks,
    }


def _assert_exact_keys(obj: Mapping[str, Any], allowed: frozenset[str], *, path: str) -> None:
    keys = set(obj.keys())
    unknown = keys - allowed
    if unknown:
        label = path or "report"
        raise SchemaError(f"unrecognized field(s) in {label}: {sorted(unknown)}")
    missing = allowed - keys
    if missing:
        label = path or "report"
        raise SchemaError(f"missing field(s) in {label}: {sorted(missing)}")


def _assert_depth(value: Any, *, depth: int) -> None:
    """Limit nesting of objects/arrays only (leaf scalars do not consume depth)."""
    if isinstance(value, dict):
        if depth > MAX_JSON_DEPTH:
            raise SchemaError(f"JSON depth exceeds maximum of {MAX_JSON_DEPTH}")
        for child in value.values():
            _assert_depth(child, depth=depth + 1)
    elif isinstance(value, list):
        if depth > MAX_JSON_DEPTH:
            raise SchemaError(f"JSON depth exceeds maximum of {MAX_JSON_DEPTH}")
        for child in value:
            _assert_depth(child, depth=depth + 1)


def _require_str(value: Any, path: str, *, max_len: int) -> None:
    if not isinstance(value, str) or not (1 <= len(value) <= max_len):
        raise SchemaError(f"{path} must be a string of length 1..{max_len}")
    if "\x00" in value:
        raise SchemaError(f"{path} must not contain NUL")


def _is_non_neg_int(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, int):
        return False
    return value >= 0

"""Build and validate schema-exact health reports."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Mapping

from agent.metrics import assert_no_forbidden_fields, collect_metrics
from shared.constants import MAX_REPORT_BYTES, SCHEMA_VERSION
from shared.schema import SchemaError, validate_report, validate_report_bytes


class ReportBuildError(ValueError):
    """Report could not be built within schema / size limits."""


def utc_now_z() -> str:
    # Second precision matches server ISO_Z regex (fractional optional).
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_report_id() -> str:
    return str(uuid.uuid4())


def build_report(
    *,
    device_id: str,
    metrics: Mapping[str, Any] | None = None,
    report_id: str | None = None,
    created_at: str | None = None,
) -> dict[str, Any]:
    """Assemble a v1 report object and validate against the shared schema."""
    collected = dict(metrics) if metrics is not None else collect_metrics()
    assert_no_forbidden_fields(collected)
    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "device_id": device_id,
        "report_id": report_id or new_report_id(),
        "created_at": created_at or utc_now_z(),
        "hostname": collected["hostname"],
        "os": collected["os"],
        "uptime_seconds": collected["uptime_seconds"],
        "cpu": collected["cpu"],
        "memory": collected["memory"],
        "disks": collected["disks"],
    }
    try:
        return validate_report(report)
    except SchemaError as exc:
        raise ReportBuildError(str(exc)) from exc


def encode_report(report: Mapping[str, Any]) -> bytes:
    """Serialize to UTF-8 JSON; enforce 16 KiB before send."""
    raw = json.dumps(report, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(raw) > MAX_REPORT_BYTES:
        raise ReportBuildError(
            f"report exceeds max size of {MAX_REPORT_BYTES} bytes ({len(raw)} bytes)"
        )
    try:
        validate_report_bytes(raw)
    except SchemaError as exc:
        raise ReportBuildError(str(exc)) from exc
    return raw

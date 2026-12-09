from __future__ import annotations

import json
from copy import deepcopy
from uuid import uuid4

import pytest

from shared.schema import MAX_REPORT_BYTES, SchemaError, validate_report, validate_report_bytes


def _valid_report(**overrides):
    report = {
        "schema_version": 1,
        "device_id": "a" * 32,
        "report_id": str(uuid4()),
        "created_at": "2026-11-26T05:30:00.000Z",
        "hostname": "CLIENT-PC",
        "os": {
            "name": "Windows",
            "version": "10.0.22631",
            "build": "22631",
            "arch": "AMD64",
        },
        "uptime_seconds": 123,
        "cpu": {"percent": 12.5},
        "memory": {"total_bytes": 1000, "used_bytes": 400},
        "disks": [{"mount": "C:\\", "total_bytes": 1000, "used_bytes": 500}],
    }
    report.update(overrides)
    return report


def test_valid_report_passes() -> None:
    out = validate_report(_valid_report())
    assert out["schema_version"] == 1
    assert out["memory"]["used_bytes"] == 400
    assert len(out["disks"]) == 1


def test_rejects_unknown_top_level_field() -> None:
    bad = _valid_report(processes=[{"pid": 1}])
    with pytest.raises(SchemaError, match="unrecognized"):
        validate_report(bad)


def test_rejects_unknown_nested_field() -> None:
    bad = _valid_report()
    bad["cpu"]["cores"] = 8
    with pytest.raises(SchemaError, match="unrecognized"):
        validate_report(bad)


def test_rejects_oversized_bytes() -> None:
    payload = json.dumps(_valid_report()).encode("utf-8") + b"x" * (MAX_REPORT_BYTES + 1)
    with pytest.raises(SchemaError, match="max size"):
        validate_report_bytes(payload)


def test_validate_report_bytes_roundtrip() -> None:
    raw = json.dumps(_valid_report()).encode("utf-8")
    assert validate_report_bytes(raw)["hostname"] == "CLIENT-PC"


def test_rejects_used_gt_total_memory() -> None:
    bad = _valid_report(memory={"total_bytes": 10, "used_bytes": 11})
    with pytest.raises(SchemaError, match="memory.used_bytes"):
        validate_report(bad)


def test_rejects_non_uuid4_report_id() -> None:
    bad = _valid_report(report_id="00000000-0000-0000-0000-000000000000")
    with pytest.raises(SchemaError, match="UUID v4"):
        validate_report(bad)


def test_rejects_missing_field() -> None:
    bad = deepcopy(_valid_report())
    del bad["hostname"]
    with pytest.raises(SchemaError, match="missing"):
        validate_report(bad)


def test_rejects_too_many_disks() -> None:
    disks = [{"mount": f"D{i}:\\", "total_bytes": 1, "used_bytes": 0} for i in range(17)]
    with pytest.raises(SchemaError, match="disks"):
        validate_report(_valid_report(disks=disks))

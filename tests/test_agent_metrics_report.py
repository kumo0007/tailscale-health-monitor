"""Metric allowlist, schema compatibility, payload size."""

from __future__ import annotations

import json

import pytest

from agent import report as report_mod
from agent.metrics import (
    METRIC_ALLOWLIST,
    METRIC_EXCLUSIONS,
    MetricsError,
    assert_no_forbidden_fields,
    collect_metrics,
)
from agent.report import ReportBuildError, build_report, encode_report
from shared.constants import MAX_REPORT_BYTES, SCHEMA_VERSION
from shared.schema import validate_report, validate_report_bytes


def _sample_metrics(**overrides):
    base = {
        "hostname": "CLIENT-PC",
        "os": {
            "name": "Windows",
            "version": "10.0.22631",
            "build": "22631",
            "arch": "AMD64",
        },
        "uptime_seconds": 42,
        "cpu": {"percent": 3.5},
        "memory": {"total_bytes": 8_000_000_000, "used_bytes": 2_000_000_000},
        "disks": [{"mount": "C:\\", "total_bytes": 500_000_000_000, "used_bytes": 100_000_000_000}],
    }
    base.update(overrides)
    return base


def test_collect_metrics_allowlist_only() -> None:
    metrics = collect_metrics(
        cpu_sampler=lambda: 1.0,
        memory_sampler=lambda: (1000, 100),
        disk_sampler=lambda: [{"mount": "C:\\", "total_bytes": 1000, "used_bytes": 10}],
        uptime_sampler=lambda: 5,
        hostname_sampler=lambda: "HOST",
        os_sampler=lambda: {
            "name": "Windows",
            "version": "10",
            "build": "22631",
            "arch": "AMD64",
        },
    )
    assert set(metrics.keys()) == {
        "hostname",
        "os",
        "uptime_seconds",
        "cpu",
        "memory",
        "disks",
    }
    assert "processes" not in metrics
    assert_no_forbidden_fields(metrics)
    assert "cpu.percent" in METRIC_ALLOWLIST
    assert "processes" in METRIC_EXCLUSIONS


def test_forbidden_process_fields_rejected() -> None:
    bad = _sample_metrics()
    bad["processes"] = [{"pid": 1, "name": "evil"}]
    with pytest.raises(MetricsError, match="forbidden"):
        assert_no_forbidden_fields(bad)


def test_build_report_matches_shared_schema() -> None:
    report = build_report(device_id="a" * 32, metrics=_sample_metrics())
    assert report["schema_version"] == SCHEMA_VERSION
    validated = validate_report(report)
    assert validated["device_id"] == "a" * 32
    assert "processes" not in validated
    raw = encode_report(report)
    assert len(raw) <= MAX_REPORT_BYTES
    validate_report_bytes(raw)


def test_encode_report_enforces_16kib(monkeypatch: pytest.MonkeyPatch) -> None:
    report = build_report(device_id="a" * 32, metrics=_sample_metrics())
    ok = encode_report(report)
    assert len(ok) <= MAX_REPORT_BYTES

    real_dumps = report_mod.json.dumps

    def fat_dumps(*args, **kwargs):
        return real_dumps(*args, **kwargs) + ("y" * (MAX_REPORT_BYTES + 10))

    monkeypatch.setattr(report_mod.json, "dumps", fat_dumps)
    with pytest.raises(ReportBuildError, match="max size"):
        encode_report(report)


def test_report_rejects_extra_fields_via_schema() -> None:
    report = build_report(device_id="a" * 32, metrics=_sample_metrics())
    report["command"] = "whoami"
    with pytest.raises(Exception):
        validate_report(report)

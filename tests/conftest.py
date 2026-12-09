from __future__ import annotations

import json
from collections import namedtuple
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import pytest
from argon2 import PasswordHasher

from shared.auth_crypto import hash_device_token, mint_device_secrets
from server.audit import AuditLogger
from server.devices import DeviceRegistry
from server.rate_limit import RateLimitConfig, RateLimiter
from server.replay import ReplayLedger
from server.reports import ReportStore
from server.service import ReportService

FastHasher = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)


@pytest.fixture
def hasher() -> PasswordHasher:
    return FastHasher


@pytest.fixture
def device_secrets(hasher: PasswordHasher):
    secrets = mint_device_secrets()
    token_hash = hash_device_token(secrets.device_token, hasher=hasher)
    return secrets, token_hash


@pytest.fixture
def tmp_service(tmp_path: Path, hasher: PasswordHasher, device_secrets):
    secrets, token_hash = device_secrets
    devices_path = tmp_path / "devices.json"
    devices_path.write_text(
        json.dumps(
            {
                "devices": [
                    {
                        "device_id": secrets.device_id,
                        "token_hash": token_hash,
                        "status": "active",
                    },
                    {
                        "device_id": "b" * 32,
                        "token_hash": hash_device_token(
                            mint_device_secrets().device_token, hasher=hasher
                        ),
                        "status": "revoked",
                    },
                ]
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    store = ReportStore(tmp_path / "reports")
    replay = ReplayLedger(tmp_path / "replay.jsonl", retention_seconds=600)
    audit = AuditLogger(
        tmp_path / "audit.jsonl",
        retention_days=30,
        max_bytes=10_000,
        min_free_disk_bytes=1,  # allow by default in tests
    )
    audit.prepare()
    limiter = RateLimiter(
        RateLimitConfig(
            ip_per_minute=30,
            auth_fail_per_ip_per_5min=5,
            auth_fail_per_device_per_5min=3,
            max_concurrent_argon2=2,
        )
    )
    service = ReportService(
        devices=DeviceRegistry.load(devices_path, hasher=hasher),
        store=store,
        replay=replay,
        audit=audit,
        limiter=limiter,
        max_body_bytes=16 * 1024,
        timestamp_skew_seconds=120,
        device_report_min_interval_seconds=0,  # disable interval in most tests
        health_enabled=True,
        health_token="health-token-value-24chars-min",
    )
    return service, secrets


def make_report(device_id: str, overrides: dict | None = None) -> dict:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    report = {
        "schema_version": 1,
        "device_id": device_id,
        "report_id": str(uuid4()),
        "created_at": now,
        "hostname": "CLIENT-PC",
        "os": {
            "name": "Windows",
            "version": "10.0.22631",
            "build": "22631",
            "arch": "AMD64",
        },
        "uptime_seconds": 10,
        "cpu": {"percent": 1.5},
        "memory": {"total_bytes": 1000, "used_bytes": 100},
        "disks": [{"mount": "C:\\", "total_bytes": 1000, "used_bytes": 100}],
    }
    if overrides:
        report.update(overrides)
    return report


DiskUsage = namedtuple("DiskUsage", "total used free")

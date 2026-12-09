from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
import pytest

from tests.conftest import make_report


@pytest.mark.asyncio
async def test_valid_authenticated_report_accepted(tmp_service) -> None:
    service, secrets = tmp_service
    report = make_report(secrets.device_id)
    body = json.dumps(report).encode("utf-8")
    result = await service.handle_report(
        remote_ip="100.72.182.20",
        authorization=f"Bearer {secrets.device_token}",
        device_id_header=secrets.device_id,
        body=body,
    )
    assert result.status == 202
    assert result.body["ok"] is True
    stored = service.store.get(secrets.device_id)
    assert stored is not None
    assert stored["report_id"] == report["report_id"]


@pytest.mark.asyncio
async def test_unknown_device_rejected(tmp_service) -> None:
    service, secrets = tmp_service
    unknown = "c" * 32
    report = make_report(unknown)
    result = await service.handle_report(
        remote_ip="100.72.182.20",
        authorization=f"Bearer {secrets.device_token}",
        device_id_header=unknown,
        body=json.dumps(report).encode("utf-8"),
    )
    assert result.status == 401
    assert service.store.get(unknown) is None


@pytest.mark.asyncio
async def test_invalid_token_rejected(tmp_service) -> None:
    service, secrets = tmp_service
    report = make_report(secrets.device_id)
    bad = secrets.device_token[:-4] + "xxxx"
    result = await service.handle_report(
        remote_ip="100.72.182.20",
        authorization=f"Bearer {bad}",
        device_id_header=secrets.device_id,
        body=json.dumps(report).encode("utf-8"),
    )
    assert result.status == 401
    assert service.store.get(secrets.device_id) is None


@pytest.mark.asyncio
async def test_revoked_device_rejected(tmp_service) -> None:
    service, secrets = tmp_service
    revoked_id = "b" * 32
    report = make_report(revoked_id)
    result = await service.handle_report(
        remote_ip="100.72.182.20",
        authorization=f"Bearer {secrets.device_token}",
        device_id_header=revoked_id,
        body=json.dumps(report).encode("utf-8"),
    )
    assert result.status == 401
    assert service.store.get(revoked_id) is None


@pytest.mark.asyncio
async def test_oversized_rejected_before_argon2(tmp_service) -> None:
    service, secrets = tmp_service
    started = service.limiter.argon2_started
    body = b"x" * (service.max_body_bytes + 1)
    result = await service.handle_report(
        remote_ip="100.72.182.20",
        authorization=f"Bearer {secrets.device_token}",
        device_id_header=secrets.device_id,
        body=body,
        content_length=len(body),
    )
    assert result.status == 413
    assert service.limiter.argon2_started == started


@pytest.mark.asyncio
async def test_unknown_fields_rejected(tmp_service) -> None:
    service, secrets = tmp_service
    report = make_report(secrets.device_id, {"processes": [{"pid": 1}]})
    result = await service.handle_report(
        remote_ip="100.72.182.20",
        authorization=f"Bearer {secrets.device_token}",
        device_id_header=secrets.device_id,
        body=json.dumps(report).encode("utf-8"),
    )
    assert result.status == 400

    report2 = make_report(secrets.device_id)
    report2["cpu"]["cores"] = 8
    result2 = await service.handle_report(
        remote_ip="100.72.182.20",
        authorization=f"Bearer {secrets.device_token}",
        device_id_header=secrets.device_id,
        body=json.dumps(report2).encode("utf-8"),
    )
    assert result2.status == 400
    assert service.store.get(secrets.device_id) is None


@pytest.mark.asyncio
async def test_timestamp_skew_rejected(tmp_service) -> None:
    service, secrets = tmp_service
    stale = (datetime.now(timezone.utc) - timedelta(seconds=600)).strftime(
        "%Y-%m-%dT%H:%M:%S.%f"
    )[:-3] + "Z"
    report = make_report(secrets.device_id, {"created_at": stale})
    result = await service.handle_report(
        remote_ip="100.72.182.20",
        authorization=f"Bearer {secrets.device_token}",
        device_id_header=secrets.device_id,
        body=json.dumps(report).encode("utf-8"),
    )
    assert result.status == 400
    assert result.body["error"] == "timestamp_skew"


@pytest.mark.asyncio
async def test_duplicate_report_id_rejected(tmp_service) -> None:
    service, secrets = tmp_service
    report = make_report(secrets.device_id)
    body = json.dumps(report).encode("utf-8")
    first = await service.handle_report(
        remote_ip="100.72.182.20",
        authorization=f"Bearer {secrets.device_token}",
        device_id_header=secrets.device_id,
        body=body,
    )
    assert first.status == 202
    # Bypass min-interval by bumping created_at but keep same report_id
    report2 = dict(report)
    report2["created_at"] = (
        datetime.now(timezone.utc) + timedelta(seconds=1)
    ).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    report2["uptime_seconds"] = 99
    second = await service.handle_report(
        remote_ip="100.72.182.20",
        authorization=f"Bearer {secrets.device_token}",
        device_id_header=secrets.device_id,
        body=json.dumps(report2).encode("utf-8"),
    )
    assert second.status == 409
    assert service.store.get(secrets.device_id)["uptime_seconds"] == report["uptime_seconds"]


@pytest.mark.asyncio
async def test_replay_survives_restart(tmp_service) -> None:
    from server.replay import ReplayLedger

    service, secrets = tmp_service
    report = make_report(secrets.device_id)
    body = json.dumps(report).encode("utf-8")
    assert (
        await service.handle_report(
            remote_ip="100.72.182.20",
            authorization=f"Bearer {secrets.device_token}",
            device_id_header=secrets.device_id,
            body=body,
        )
    ).status == 202

    ledger2 = ReplayLedger(
        service.replay.path,
        retention_seconds=service.replay.retention_seconds,
        max_entries=service.replay.max_entries,
    )
    assert ledger2.seen(secrets.device_id, report["report_id"])


@pytest.mark.asyncio
async def test_latest_report_replaced_no_history(tmp_service) -> None:
    service, secrets = tmp_service
    r1 = make_report(secrets.device_id, {"uptime_seconds": 1})
    r2 = make_report(
        secrets.device_id,
        {
            "uptime_seconds": 2,
            "created_at": (
                datetime.now(timezone.utc) + timedelta(seconds=5)
            ).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]
            + "Z",
        },
    )
    for report in (r1, r2):
        result = await service.handle_report(
            remote_ip="100.72.182.20",
            authorization=f"Bearer {secrets.device_token}",
            device_id_header=secrets.device_id,
            body=json.dumps(report).encode("utf-8"),
        )
        assert result.status == 202
    files = list(service.store.store_dir.glob("*.json"))
    assert len(files) == 1
    assert service.store.get(secrets.device_id)["uptime_seconds"] == 2


@pytest.mark.asyncio
async def test_failed_request_leaves_latest_unchanged(tmp_service) -> None:
    service, secrets = tmp_service
    good = make_report(secrets.device_id, {"uptime_seconds": 7})
    assert (
        await service.handle_report(
            remote_ip="100.72.182.20",
            authorization=f"Bearer {secrets.device_token}",
            device_id_header=secrets.device_id,
            body=json.dumps(good).encode("utf-8"),
        )
    ).status == 202
    before = service.store.get(secrets.device_id)
    bad = make_report(secrets.device_id, {"processes": []})
    bad["created_at"] = (
        datetime.now(timezone.utc) + timedelta(seconds=10)
    ).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    assert (
        await service.handle_report(
            remote_ip="100.72.182.20",
            authorization=f"Bearer {secrets.device_token}",
            device_id_header=secrets.device_id,
            body=json.dumps(bad).encode("utf-8"),
        )
    ).status == 400
    assert service.store.get(secrets.device_id) == before


def test_atomic_storage_replace(tmp_path: Path) -> None:
    from server.reports import ReportStore

    store = ReportStore(tmp_path / "reports")
    store.put_latest("a" * 32, {"schema_version": 1, "n": 1})
    store.put_latest("a" * 32, {"schema_version": 1, "n": 2})
    assert store.get("a" * 32)["n"] == 2
    assert not list(store.store_dir.glob("*.tmp"))

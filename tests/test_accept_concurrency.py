"""Process-local acceptance serialization for duplicate report_id races."""

from __future__ import annotations

import asyncio
import json

import pytest

from tests.conftest import make_report


@pytest.mark.asyncio
async def test_concurrent_same_report_id_only_one_accepted(tmp_service) -> None:
    service, secrets = tmp_service
    # Avoid Argon2 capacity 429 while testing accept-lock serialization.
    service.limiter.config.max_concurrent_argon2 = 8
    service.limiter._gate = None
    report = make_report(secrets.device_id)
    body = json.dumps(report).encode("utf-8")

    async def submit() -> int:
        result = await service.handle_report(
            remote_ip="100.72.182.20",
            authorization=f"Bearer {secrets.device_token}",
            device_id_header=secrets.device_id,
            body=body,
        )
        return result.status

    statuses = await asyncio.gather(submit(), submit(), submit())
    assert 429 not in statuses
    assert statuses.count(202) == 1
    assert statuses.count(409) == 2
    text = service.audit.path.read_text(encoding="utf-8")
    assert text.count('"event":"report_accepted"') == 1
    assert text.count('"event":"report_accept_intent"') == 1
    assert service.store.get(secrets.device_id)["report_id"] == report["report_id"]


@pytest.mark.asyncio
async def test_sequential_duplicate_still_409(tmp_service) -> None:
    service, secrets = tmp_service
    report = make_report(secrets.device_id)
    body = json.dumps(report).encode("utf-8")
    first = await service.handle_report(
        remote_ip="100.72.182.20",
        authorization=f"Bearer {secrets.device_token}",
        device_id_header=secrets.device_id,
        body=body,
    )
    second = await service.handle_report(
        remote_ip="100.72.182.20",
        authorization=f"Bearer {secrets.device_token}",
        device_id_header=secrets.device_id,
        body=body,
    )
    assert first.status == 202
    assert second.status == 409


@pytest.mark.asyncio
async def test_put_failure_after_intent_no_replay_no_202(tmp_service) -> None:
    service, secrets = tmp_service

    def boom_put(device_id: str, report: dict) -> None:
        raise OSError("disk write failed")

    service.store.put_latest = boom_put  # type: ignore[method-assign]
    report = make_report(secrets.device_id)
    result = await service.handle_report(
        remote_ip="100.72.182.20",
        authorization=f"Bearer {secrets.device_token}",
        device_id_header=secrets.device_id,
        body=json.dumps(report).encode("utf-8"),
    )
    assert result.status == 503
    assert not service.replay.seen(secrets.device_id, report["report_id"])
    text = service.audit.path.read_text(encoding="utf-8")
    assert "report_accept_intent" in text
    assert "report_accepted" not in text
    assert "report_accept_failed" in text

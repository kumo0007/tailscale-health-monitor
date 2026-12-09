"""Runtime fail-closed behavior when audit storage is not ready."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from aiohttp import web

from server import app as app_mod
from server.app import create_app
from server.audit import AuditLogger
from tests.conftest import DiskUsage, make_report


def _noop_harden(target: Path, *, is_dir: bool = False) -> None:
    return None


@pytest.mark.asyncio
async def test_health_and_report_503_when_audit_not_ready(tmp_service) -> None:
    service, secrets = tmp_service
    with service.audit._lock:
        service.audit._invalidate("test invalidate")
    assert service.audit.ready is False

    health = await service.handle_health(
        health_header=service.health_token, remote_ip="100.120.247.42"
    )
    assert health.status == 503
    assert health.body == {"ok": False, "error": "unavailable"}
    body_text = json.dumps(health.body).lower()
    assert "acl" not in body_text
    assert str(service.audit.path).lower() not in body_text

    report = make_report(secrets.device_id)
    result = await service.handle_report(
        remote_ip="100.72.182.20",
        authorization=f"Bearer {secrets.device_token}",
        device_id_header=secrets.device_id,
        body=json.dumps(report).encode("utf-8"),
    )
    assert result.status == 503
    assert result.body == {"ok": False, "error": "unavailable"}
    assert service.store.get(secrets.device_id) is None
    assert not service.replay.seen(secrets.device_id, report["report_id"])


@pytest.mark.asyncio
async def test_app_entrypoints_503_when_not_ready(tmp_service) -> None:
    service, _secrets = tmp_service
    with service.audit._lock:
        service.audit._invalidate("edge gate")
    create_app(service)

    class _Body:
        async def read(self, _n: int) -> bytes:
            return b"{}"

    req = MagicMock(spec=web.Request)
    req.app = {"thm_service": service}
    req.headers = {}
    req.content_length = 2
    req.content = _Body()
    req.transport = None
    req.remote = "100.120.247.42"

    health_resp = await app_mod.handle_health(req)
    assert health_resp.status == 503

    report_resp = await app_mod.handle_reports(req)
    assert report_resp.status == 503


@pytest.mark.asyncio
async def test_accept_order_intent_store_replay_final_audit(tmp_service) -> None:
    service, secrets = tmp_service
    order: list[str] = []
    original_log = service.audit.log
    original_put = service.store.put_latest
    original_record = service.replay.record

    def tracking_log(event: str, **kwargs):  # noqa: ANN003
        order.append(f"audit:{event}")
        return original_log(event, **kwargs)

    def tracking_put(device_id: str, report: dict) -> None:
        order.append("put")
        original_put(device_id, report)

    def tracking_record(device_id: str, report_id: str, *, now: float | None = None) -> None:
        order.append("record")
        original_record(device_id, report_id, now=now)

    service.audit.log = tracking_log  # type: ignore[method-assign]
    service.store.put_latest = tracking_put  # type: ignore[method-assign]
    service.replay.record = tracking_record  # type: ignore[method-assign]

    report = make_report(secrets.device_id)
    ok = await service.handle_report(
        remote_ip="100.72.182.20",
        authorization=f"Bearer {secrets.device_token}",
        device_id_header=secrets.device_id,
        body=json.dumps(report).encode("utf-8"),
    )
    assert ok.status == 202
    assert order.index("audit:report_accept_intent") < order.index("put")
    assert order.index("put") < order.index("record")
    assert order.index("record") < order.index("audit:report_accepted")


@pytest.mark.asyncio
async def test_failed_intent_audit_does_not_mutate(tmp_service) -> None:
    service, secrets = tmp_service
    original_log = service.audit.log
    puts = {"n": 0}

    def flaky_log(event: str, **kwargs):  # noqa: ANN003
        if event == "report_accept_intent":
            with service.audit._lock:
                service.audit._invalidate("intent audit failed")
            return False
        return original_log(event, **kwargs)

    def tracking_put(device_id: str, report: dict) -> None:
        puts["n"] += 1

    service.audit.log = flaky_log  # type: ignore[method-assign]
    service.store.put_latest = tracking_put  # type: ignore[method-assign]

    report = make_report(secrets.device_id)
    result = await service.handle_report(
        remote_ip="100.72.182.20",
        authorization=f"Bearer {secrets.device_token}",
        device_id_header=secrets.device_id,
        body=json.dumps(report).encode("utf-8"),
    )
    assert result.status == 503
    assert puts["n"] == 0
    assert not service.replay.seen(secrets.device_id, report["report_id"])
    assert service.audit.ready is False


@pytest.mark.asyncio
async def test_failed_final_audit_after_commit_refuses_202_retry_is_409(
    tmp_service,
) -> None:
    service, secrets = tmp_service
    original_log = service.audit.log

    def flaky_log(event: str, **kwargs):  # noqa: ANN003
        if event == "report_accepted":
            return False
        return original_log(event, **kwargs)

    service.audit.log = flaky_log  # type: ignore[method-assign]
    report = make_report(secrets.device_id)
    body = json.dumps(report).encode("utf-8")
    first = await service.handle_report(
        remote_ip="100.72.182.20",
        authorization=f"Bearer {secrets.device_token}",
        device_id_header=secrets.device_id,
        body=body,
    )
    assert first.status == 503
    assert service.store.get(secrets.device_id) is not None
    assert service.replay.seen(secrets.device_id, report["report_id"])

    service.audit.log = original_log  # type: ignore[method-assign]
    second = await service.handle_report(
        remote_ip="100.72.182.20",
        authorization=f"Bearer {secrets.device_token}",
        device_id_header=secrets.device_id,
        body=body,
    )
    assert second.status == 409


@pytest.mark.asyncio
async def test_prepare_recovers_readiness(tmp_service) -> None:
    service, secrets = tmp_service
    with service.audit._lock:
        service.audit._invalidate("break")
    assert service.audit.ready is False
    service.audit._harden = _noop_harden
    service.audit.prepare()
    assert service.audit.ready is True
    report = make_report(secrets.device_id)
    result = await service.handle_report(
        remote_ip="100.72.182.20",
        authorization=f"Bearer {secrets.device_token}",
        device_id_header=secrets.device_id,
        body=json.dumps(report).encode("utf-8"),
    )
    assert result.status == 202


def test_ready_false_after_invalidate(tmp_path: Path) -> None:
    logger = AuditLogger(
        tmp_path / "a.jsonl",
        retention_days=0,
        max_bytes=0,
        min_free_disk_bytes=1,
        disk_usage=lambda _p: DiskUsage(total=100, used=1, free=99),
        _harden=_noop_harden,
    )
    logger.prepare()
    assert logger.ready is True
    with logger._lock:
        logger._invalidate("x")
    assert logger.ready is False
    assert logger.prepared is False

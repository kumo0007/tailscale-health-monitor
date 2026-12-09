from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path

import pytest

from server.audit import AuditLogger
from server.config import ConfigError, load_server_settings, validate_bind_host, validate_tls_paths
from server.rate_limit import RateLimitConfig, RateLimiter
from tests.conftest import DiskUsage, make_report


@pytest.mark.asyncio
async def test_ip_rate_limit_before_argon2(tmp_service) -> None:
    service, secrets = tmp_service
    service.limiter.config.ip_per_minute = 1
    report = make_report(secrets.device_id)
    body = json.dumps(report).encode("utf-8")
    first = await service.handle_report(
        remote_ip="100.1.1.1",
        authorization=f"Bearer {secrets.device_token}",
        device_id_header=secrets.device_id,
        body=body,
    )
    assert first.status == 202
    started = service.limiter.argon2_started
    second = await service.handle_report(
        remote_ip="100.1.1.1",
        authorization=f"Bearer {secrets.device_token}",
        device_id_header=secrets.device_id,
        body=body,
    )
    assert second.status == 429
    assert service.limiter.argon2_started == started


@pytest.mark.asyncio
async def test_auth_failure_limits(tmp_service) -> None:
    service, secrets = tmp_service
    service.limiter.config.auth_fail_per_ip_per_5min = 2
    service.limiter.config.auth_fail_per_device_per_5min = 2
    report = make_report(secrets.device_id)
    body = json.dumps(report).encode("utf-8")
    bad = secrets.device_token[:-4] + "zzzz"
    for _ in range(2):
        result = await service.handle_report(
            remote_ip="100.2.2.2",
            authorization=f"Bearer {bad}",
            device_id_header=secrets.device_id,
            body=body,
        )
        assert result.status == 401
    started = service.limiter.argon2_started
    limited = await service.handle_report(
        remote_ip="100.2.2.2",
        authorization=f"Bearer {bad}",
        device_id_header=secrets.device_id,
        body=body,
    )
    assert limited.status == 429
    assert service.limiter.argon2_started == started


@pytest.mark.asyncio
async def test_bounded_concurrent_argon2() -> None:
    limiter = RateLimiter(RateLimitConfig(max_concurrent_argon2=1))

    def slow() -> str:
        time.sleep(0.2)
        return "ok"

    async def hold() -> None:
        await limiter.run_argon2(slow)

    task = asyncio.create_task(hold())
    await asyncio.sleep(0.05)
    acquired, _ = await limiter.try_run_argon2(lambda: "nope")
    assert acquired is False
    assert limiter.argon2_rejected >= 1
    await task


@pytest.mark.asyncio
async def test_health_authenticated(tmp_service) -> None:
    service, _ = tmp_service
    ok = await service.handle_health(
        health_header=service.health_token, remote_ip="100.120.247.42"
    )
    assert ok.status == 200
    assert ok.body == {"ok": True}


@pytest.mark.asyncio
async def test_health_missing_or_invalid_token(tmp_service) -> None:
    service, _ = tmp_service
    missing = await service.handle_health(health_header=None, remote_ip="100.120.247.42")
    assert missing.status == 401
    assert missing.body == {"ok": False}
    bad = await service.handle_health(health_header="wrong-token", remote_ip="100.120.247.42")
    assert bad.status == 401


@pytest.mark.asyncio
async def test_audit_redaction(tmp_service) -> None:
    service, secrets = tmp_service
    await service.handle_report(
        remote_ip="100.72.182.20",
        authorization=f"Bearer {secrets.device_token}",
        device_id_header=secrets.device_id,
        body=json.dumps(make_report(secrets.device_id)).encode("utf-8"),
    )
    text = service.audit.path.read_text(encoding="utf-8")
    assert secrets.device_token not in text
    assert "Authorization" not in text
    assert "Bearer " not in text


def test_audit_retention_and_disk_full(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    logger = AuditLogger(
        path,
        retention_days=30,
        max_bytes=120,
        min_free_disk_bytes=1_000_000_000_000,  # force disk-full
        disk_usage=lambda _p: DiskUsage(total=1, used=1, free=10),
    )
    # Unprepared + disk-full: refuse without creating content via log.
    assert logger.disk_ok() is False
    assert logger.log("auth_fail", detail="Bearer super-secret-token-value") is False
    assert not path.exists()

    logger2 = AuditLogger(
        path,
        retention_days=0,
        max_bytes=80,
        min_free_disk_bytes=1,
        disk_usage=lambda _p: DiskUsage(total=100, used=1, free=99),
    )
    logger2.prepare()
    for i in range(20):
        logger2.log("auth_ok", detail=f"event-{i}-padding-padding-padding")
    assert path.stat().st_size <= 80 + 40  # soft bound after truncation


def test_reject_unsafe_bind_hosts() -> None:
    with pytest.raises(ConfigError):
        validate_bind_host("0.0.0.0")
    with pytest.raises(ConfigError):
        validate_bind_host("127.0.0.1")
    with pytest.raises(ConfigError):
        validate_bind_host("100.1.1.1", require_tailscale_bind=True)
    validate_bind_host("100.120.247.42", require_tailscale_bind=True)


def test_tls_fail_closed_missing_and_expired(tmp_path: Path) -> None:
    cert = tmp_path / "c.pem"
    key = tmp_path / "k.pem"
    with pytest.raises(ConfigError, match="not found"):
        validate_tls_paths(cert, key)

    cert.write_text("not-a-cert", encoding="utf-8")
    key.write_text("not-a-key", encoding="utf-8")
    with pytest.raises(ConfigError):
        validate_tls_paths(cert, key)

    # Valid-looking paths but expired via injectable inspector after bypassing load:
    # exercise expiry branch with mocked load by providing inspector and skipping
    # OpenSSL load using a monkeypatch-style wrapper:
    from server import config as cfg

    original = cfg.ssl.SSLContext

    class _FakeCtx:
        def load_cert_chain(self, certfile, keyfile):  # noqa: ANN001
            return None

    def _fake_ssl_context(_protocol):  # noqa: ANN001
        return _FakeCtx()

    cfg.ssl.SSLContext = _fake_ssl_context  # type: ignore[assignment]
    try:
        cert.write_text("x", encoding="utf-8")
        key.write_text("y", encoding="utf-8")
        with pytest.raises(ConfigError, match="expired"):
            validate_tls_paths(
                cert,
                key,
                now_ts=2_000_000_000,
                inspect_cert=lambda _p: 1_000_000_000,
            )
    finally:
        cfg.ssl.SSLContext = original  # type: ignore[assignment]


def test_load_settings_requires_health_token_and_port(tmp_path: Path) -> None:
    data = {
        "server": {
            "host": "100.120.247.42",
            "port": 8443,
            "tls_cert": "certs/a.pem",
            "tls_key": "certs/b.pem",
            "require_tailscale_bind": True,
            "health_enabled": True,
            "health_token": "",
        },
        "auth": {},
        "reports": {},
        "audit": {},
    }
    with pytest.raises(ConfigError, match="health"):
        load_server_settings(data, base_dir=tmp_path)
    data["server"]["health_token"] = "x" * 24
    data["server"]["port"] = 8765
    with pytest.raises(ConfigError, match="8443"):
        load_server_settings(data, base_dir=tmp_path)


def test_devices_refuse_plaintext_token(hasher) -> None:
    from server.devices import DeviceRegistry
    from shared.auth_crypto import hash_device_token, mint_device_secrets

    secrets = mint_device_secrets()
    with pytest.raises(ValueError, match="plaintext"):
        DeviceRegistry.from_mapping(
            {
                "devices": [
                    {
                        "device_id": secrets.device_id,
                        "token_hash": hash_device_token(
                            secrets.device_token, hasher=hasher
                        ),
                        "device_token": secrets.device_token,
                        "status": "active",
                    }
                ]
            },
            hasher=hasher,
        )

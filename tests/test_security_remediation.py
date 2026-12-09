from __future__ import annotations

import asyncio
import json
import ssl
from pathlib import Path

import pytest

from server.audit import AuditLogger
from server.cert_expiry import CertParseError, pem_cert_not_after_epoch
from server.config import ConfigError, validate_tls_paths
from server.rate_limit import RateLimitConfig, RateLimiter
from server.tls_context import build_server_ssl_context
from tests.conftest import DiskUsage, make_report


@pytest.mark.asyncio
async def test_health_token_variants_never_500(tmp_service) -> None:
    service, _ = tmp_service
    cases = [None, "", "wrong-token", "x", service.health_token + "x"]
    for header in cases:
        result = await service.handle_health(
            health_header=header, remote_ip="100.120.247.42"
        )
        assert result.status == 401
        assert result.body == {"ok": False}
        assert service.health_token not in json.dumps(result.body)

    ok = await service.handle_health(
        health_header=service.health_token, remote_ip="100.120.247.42"
    )
    assert ok.status == 200
    assert ok.body == {"ok": True}


def test_tls_context_requires_tls12(tmp_path: Path) -> None:
    cert = tmp_path / "c.pem"
    key = tmp_path / "k.pem"
    cert.write_text("CERT", encoding="utf-8")
    key.write_text("KEY", encoding="utf-8")
    loaded: dict[str, str] = {}

    def factory(protocol: int) -> ssl.SSLContext:
        ctx = ssl.SSLContext(protocol)

        def _load(certfile, keyfile):  # noqa: ANN001
            loaded["cert"] = str(certfile)
            loaded["key"] = str(keyfile)

        ctx.load_cert_chain = _load  # type: ignore[method-assign]
        return ctx

    ctx = build_server_ssl_context(cert, key, context_factory=factory)
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
    assert loaded["cert"].endswith("c.pem")
    assert loaded["key"].endswith("k.pem")


@pytest.mark.asyncio
async def test_argon2_capacity_and_release_on_error() -> None:
    limiter = RateLimiter(RateLimitConfig(max_concurrent_argon2=1))

    def slow() -> str:
        import time

        time.sleep(0.15)
        return "ok"

    task = asyncio.create_task(limiter.run_argon2(slow))
    await asyncio.sleep(0.03)
    acquired, _ = await limiter.try_run_argon2(lambda: "nope")
    assert acquired is False
    assert limiter.argon2_rejected >= 1
    await task

    def boom() -> str:
        raise RuntimeError("verify failed")

    with pytest.raises(RuntimeError):
        await limiter.run_argon2(boom)

    ok, value = await limiter.try_run_argon2(lambda: "recovered")
    assert ok is True
    assert value == "recovered"


@pytest.mark.asyncio
async def test_auth_fail_audit_is_generic(tmp_service) -> None:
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
    text = service.audit.path.read_text(encoding="utf-8")
    assert '"result":"unauthorized"' in text
    assert '"result":"unknown"' not in text
    assert '"result":"revoked"' not in text
    assert '"result":"bad_token"' not in text
    assert secrets.device_token not in text


def test_audit_streaming_retention_and_failure_preserves_original(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    logger = AuditLogger(
        path,
        retention_days=30,
        max_bytes=10_000,
        min_free_disk_bytes=1,
        disk_usage=lambda _p: DiskUsage(total=100, used=1, free=99),
    )
    path.write_text(
        "\n".join(
            [
                json.dumps({"ts": "2020-01-01T00:00:00Z", "event": "old"}),
                "not-json",
                json.dumps({"ts": "2099-01-01T00:00:00Z", "event": "new"}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    logger.prepare()
    logger.enforce_retention(now=1_800_000_000)
    kept = path.read_text(encoding="utf-8")
    assert "old" not in kept
    assert "not-json" not in kept
    assert "new" in kept

    logger.max_bytes = 20
    for i in range(30):
        logger.log("auth_ok", detail=f"pad-{i}-xxxxxxxxxxxxxxxxxxxx")
    assert path.exists()
    assert not list(tmp_path.glob(".audit-*.tmp"))


def test_cert_expiry_parser_unreadable_and_invalid(tmp_path: Path) -> None:
    missing = tmp_path / "missing.pem"
    with pytest.raises(CertParseError):
        pem_cert_not_after_epoch(missing)

    bad = tmp_path / "bad.pem"
    bad.write_text("not-a-pem", encoding="utf-8")
    with pytest.raises(CertParseError):
        pem_cert_not_after_epoch(bad)

    cert = tmp_path / "c.pem"
    key = tmp_path / "k.pem"
    cert.write_text("x", encoding="utf-8")
    key.write_text("y", encoding="utf-8")
    from server import config as cfg

    original = cfg.ssl.SSLContext

    class _FakeCtx:
        def load_cert_chain(self, certfile, keyfile):  # noqa: ANN001
            return None

    cfg.ssl.SSLContext = lambda _p: _FakeCtx()  # type: ignore[assignment]
    try:
        with pytest.raises(ConfigError, match="expired"):
            validate_tls_paths(
                cert,
                key,
                now_ts=2_000_000_000,
                inspect_cert=lambda _p: 1_000_000_000,
            )
        validate_tls_paths(
            cert,
            key,
            now_ts=1_000_000_000,
            inspect_cert=lambda _p: 2_000_000_000,
        )
    finally:
        cfg.ssl.SSLContext = original  # type: ignore[assignment]

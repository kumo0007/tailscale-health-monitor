"""THM server entrypoint.

WARNING: Calling ``run()`` opens a TLS network listener. Do not invoke this
module unless deployment has been explicitly approved. Phase 2 tests must
never call ``run()`` / ``web.TCPSite.start``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path

from aiohttp import web

from server.app import create_app
from server.audit import AuditLogger
from server.config import (
    ConfigError,
    load_server_settings,
    validate_tls_paths,
)
from server.devices import DeviceRegistry
from server.file_acl import AclHardeningError
from server.rate_limit import RateLimitConfig, RateLimiter
from server.replay import ReplayLedger
from server.reports import ReportStore
from server.service import ReportService
from server.tls_context import build_server_ssl_context


def build_service(settings_path: Path) -> tuple[ReportService, object]:
    raw = json.loads(settings_path.read_text(encoding="utf-8"))
    settings = load_server_settings(raw, base_dir=settings_path.parent)
    validate_tls_paths(settings.tls_cert, settings.tls_key)

    devices = DeviceRegistry.load(settings.devices_file)
    store = ReportStore(settings.store_dir)
    replay = ReplayLedger(
        settings.replay_file,
        retention_seconds=settings.replay_retention_seconds,
        max_entries=settings.replay_max_entries,
    )
    replay.cleanup()
    audit = AuditLogger(
        settings.audit_path,
        retention_days=settings.audit_retention_days,
        max_bytes=settings.audit_max_bytes,
        min_free_disk_bytes=settings.min_free_disk_bytes,
    )
    limiter = RateLimiter(
        RateLimitConfig(
            ip_per_minute=settings.ip_rate_limit_per_minute,
            auth_fail_per_ip_per_5min=settings.auth_failures_per_ip_per_5min,
            auth_fail_per_device_per_5min=settings.auth_failures_per_device_per_5min,
            max_concurrent_argon2=settings.max_concurrent_argon2,
        )
    )
    service = ReportService(
        devices=devices,
        store=store,
        replay=replay,
        audit=audit,
        limiter=limiter,
        max_body_bytes=settings.max_body_bytes,
        timestamp_skew_seconds=settings.timestamp_skew_seconds,
        device_report_min_interval_seconds=settings.device_report_min_interval_seconds,
        health_enabled=settings.health_enabled,
        health_token=settings.health_token,
    )
    return service, settings


def prepare_audit_or_abort(service: ReportService) -> None:
    """Harden audit storage before any listener or audit append. Fail closed."""
    service.audit.prepare()


async def run(settings_path: Path) -> None:
    # 1–2) Config + service init
    service, settings = build_service(settings_path)
    # 3–4) Audit ACL prepare — abort before bind if protection cannot be established
    prepare_audit_or_abort(service)

    app = create_app(service)
    ssl_ctx = build_server_ssl_context(settings.tls_cert, settings.tls_key)

    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(
        runner,
        host=settings.host,
        port=settings.port,
        ssl_context=ssl_ctx,
    )
    # 5) Network listener starts only after successful audit preparation.
    await site.start()
    # 6) Startup audit event (storage already prepared)
    if not service.audit.log(
        "listen_start",
        result="ok",
        detail=f"{settings.host}:{settings.port}",
    ):
        await runner.cleanup()
        raise AclHardeningError(
            service.audit.last_acl_error or "listen_start audit write failed"
        )
    try:
        while True:
            await asyncio.sleep(3600)
    finally:
        service.audit.log("listen_stop", result="ok")
        await runner.cleanup()


def main() -> int:
    parser = argparse.ArgumentParser(description="THM HTTPS server (deployment only)")
    parser.add_argument(
        "--config",
        required=True,
        help="Path to server.config.json (not the example file with empty secrets)",
    )
    parser.add_argument(
        "--i-understand-this-opens-a-network-listener",
        action="store_true",
        help="Required safety latch before binding the Tailscale interface",
    )
    args = parser.parse_args()
    if not args.i_understand_this_opens_a_network_listener:
        raise SystemExit(
            "Refusing to start: pass --i-understand-this-opens-a-network-listener "
            "only after explicit deployment approval."
        )
    try:
        asyncio.run(run(Path(args.config)))
    except ConfigError as exc:
        raise SystemExit(f"Configuration invalid: {exc}") from exc
    except AclHardeningError as exc:
        raise SystemExit(f"Audit ACL preparation failed: {exc}") from exc
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

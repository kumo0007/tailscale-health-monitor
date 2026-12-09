"""Server configuration loading and fail-closed validation."""

from __future__ import annotations

import os
import ssl
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from shared.constants import MAX_REPORT_BYTES

ALLOWED_BIND_HOST = "100.120.247.42"
FORBIDDEN_BIND_HOSTS = frozenset(
    {"0.0.0.0", "::", "*", "127.0.0.1", "localhost", "::1"}
)

CertInspector = Callable[[Path], float]


@dataclass(frozen=True)
class ServerSettings:
    host: str
    port: int
    tls_cert: Path
    tls_key: Path
    health_enabled: bool
    health_token: str
    devices_file: Path
    max_body_bytes: int
    ip_rate_limit_per_minute: int
    auth_failures_per_ip_per_5min: int
    auth_failures_per_device_per_5min: int
    max_concurrent_argon2: int
    store_dir: Path
    timestamp_skew_seconds: int
    replay_file: Path
    replay_retention_seconds: int
    replay_max_entries: int
    device_report_min_interval_seconds: int
    audit_path: Path
    audit_retention_days: int
    audit_max_bytes: int
    min_free_disk_bytes: int


class ConfigError(ValueError):
    pass


def validate_bind_host(host: str, *, require_tailscale_bind: bool = True) -> None:
    normalized = (host or "").strip().lower()
    if not normalized:
        raise ConfigError("server.host is required")
    if normalized in FORBIDDEN_BIND_HOSTS:
        raise ConfigError(
            f"refusing unsafe bind host {host!r}; "
            f"v1 requires Tailscale IP {ALLOWED_BIND_HOST}"
        )
    if require_tailscale_bind and normalized != ALLOWED_BIND_HOST:
        raise ConfigError(
            f"server.host must be {ALLOWED_BIND_HOST} when require_tailscale_bind=true "
            f"(got {host!r})"
        )


def validate_tls_paths(
    cert: Path,
    key: Path,
    *,
    now_ts: float | None = None,
    inspect_cert: CertInspector | None = None,
) -> None:
    """Fail closed if cert/key missing, invalid, mismatched, or expired."""
    if not str(cert).strip() or not str(key).strip():
        raise ConfigError("tls_cert and tls_key are required")
    cert_p = Path(cert)
    key_p = Path(key)
    if not cert_p.is_file():
        raise ConfigError(f"TLS certificate file not found: {cert_p}")
    if not key_p.is_file():
        raise ConfigError(f"TLS private key file not found: {key_p}")
    if cert_p.stat().st_size <= 0 or key_p.stat().st_size <= 0:
        raise ConfigError("TLS certificate/key files must be non-empty")

    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert_p), keyfile=str(key_p))
    except Exception as exc:  # noqa: BLE001
        raise ConfigError(f"TLS cert/key invalid or mismatched: {exc}") from exc

    inspector = inspect_cert or default_cert_not_after
    try:
        not_after = float(inspector(cert_p))
    except ConfigError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise ConfigError(f"unable to read certificate expiry: {exc}") from exc

    now = time.time() if now_ts is None else float(now_ts)
    if not_after <= now:
        raise ConfigError("TLS certificate is expired")


def default_cert_not_after(cert_path: Path) -> float:
    """Return certificate notAfter as POSIX UTC timestamp (stdlib PEM/DER parse)."""
    from server.cert_expiry import CertParseError, pem_cert_not_after_epoch

    try:
        return pem_cert_not_after_epoch(cert_path)
    except CertParseError as exc:
        raise ConfigError(str(exc)) from exc


def load_server_settings(
    data: Mapping[str, Any], *, base_dir: Path | None = None
) -> ServerSettings:
    base = (base_dir or Path.cwd()).resolve()
    server = dict(data.get("server") or {})
    auth = dict(data.get("auth") or {})
    reports = dict(data.get("reports") or {})
    audit = dict(data.get("audit") or {})

    env_health = os.environ.get("THM_HEALTH_TOKEN", "").strip()
    if env_health:
        server["health_token"] = env_health

    host = str(server.get("host") or "").strip()
    require_bind = bool(server.get("require_tailscale_bind", True))
    validate_bind_host(host, require_tailscale_bind=require_bind)

    port = int(server.get("port") or 0)
    if port != 8443:
        raise ConfigError("server.port must be 8443 for THM v1")

    if not str(server.get("tls_cert") or "").strip() or not str(
        server.get("tls_key") or ""
    ).strip():
        raise ConfigError("server.tls_cert and server.tls_key are required")

    health_enabled = bool(server.get("health_enabled", True))
    health_token = str(server.get("health_token") or "").strip()
    if health_enabled and len(health_token) < 24:
        raise ConfigError(
            "health_enabled requires THM_HEALTH_TOKEN / server.health_token "
            "of at least 24 characters"
        )

    max_body = int(auth.get("max_body_bytes") or MAX_REPORT_BYTES)
    if max_body <= 0 or max_body > MAX_REPORT_BYTES:
        max_body = MAX_REPORT_BYTES

    return ServerSettings(
        host=host,
        port=port,
        tls_cert=_resolve(base, server.get("tls_cert")),
        tls_key=_resolve(base, server.get("tls_key")),
        health_enabled=health_enabled,
        health_token=health_token,
        devices_file=_resolve(base, auth.get("devices_file") or "data/devices.json"),
        max_body_bytes=max_body,
        ip_rate_limit_per_minute=int(auth.get("ip_rate_limit_per_minute") or 30),
        auth_failures_per_ip_per_5min=int(auth.get("auth_failures_per_ip_per_5min") or 10),
        auth_failures_per_device_per_5min=int(
            auth.get("auth_failures_per_device_per_5min") or 5
        ),
        max_concurrent_argon2=max(1, int(auth.get("max_concurrent_argon2") or 4)),
        store_dir=_resolve(base, reports.get("store_dir") or "data/reports"),
        timestamp_skew_seconds=int(reports.get("timestamp_skew_seconds") or 120),
        replay_file=_resolve(base, reports.get("replay_file") or "data/replay.jsonl"),
        replay_retention_seconds=int(reports.get("replay_retention_seconds") or 600),
        replay_max_entries=int(reports.get("replay_max_entries") or 10_000),
        device_report_min_interval_seconds=int(
            reports.get("device_report_min_interval_seconds") or 30
        ),
        audit_path=_resolve(base, audit.get("path") or "logs/server-audit.jsonl"),
        audit_retention_days=int(audit.get("retention_days") or 30),
        audit_max_bytes=int(audit.get("max_bytes") or 104_857_600),
        min_free_disk_bytes=int(audit.get("min_free_disk_bytes") or 104_857_600),
    )


def _resolve(base: Path, value: Any) -> Path:
    path = Path(str(value or "")).expanduser()
    if not path.is_absolute():
        path = (base / path).resolve()
    else:
        path = path.resolve()
    return path

"""Emit client agent configuration for a provisioned device (gitignored secrets)."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from provision.errors import ProvisionError
from provision.store import ensure_hardened_directory
from server.file_acl import AclHardeningError, harden_audit_path
from shared.constants import (
    APPROVED_REPORT_HOST,
    APPROVED_REPORT_PATH,
    APPROVED_REPORT_PORT,
    APPROVED_REPORT_URL,
)

HardenFn = Callable[..., None]

_DEFAULT_INTERVAL = 60
_DEFAULT_BACKOFF_MIN = 5
_DEFAULT_BACKOFF_MAX = 60
_DEFAULT_MAX_ATTEMPTS = 5


def build_agent_config_dict(
    *,
    device_id: str,
    device_token: str,
    tls_ca_file: str,
    consent_file: str = "data/consent.json",
    server_url: str = APPROVED_REPORT_URL,
) -> dict[str, Any]:
    """Build nested agent config matching the existing example schema."""
    _assert_approved_server_url(server_url)
    if not device_id or not device_token:
        raise ProvisionError("device_id and device_token are required for agent config")
    if not tls_ca_file:
        raise ProvisionError("tls_ca_file is required")

    parsed = urlparse(server_url)
    base = f"https://{parsed.hostname}:{parsed.port or APPROVED_REPORT_PORT}"
    return {
        "agent": {
            "server_url": base,
            "report_path": APPROVED_REPORT_PATH,
            "device_id": device_id,
            "device_token": device_token,
            "tls_ca_file": tls_ca_file,
            "report_interval_seconds": _DEFAULT_INTERVAL,
            "reconnect_backoff_seconds_min": _DEFAULT_BACKOFF_MIN,
            "reconnect_backoff_seconds_max": _DEFAULT_BACKOFF_MAX,
            "max_attempts": _DEFAULT_MAX_ATTEMPTS,
            "visible_console": True,
        },
        "security": {
            "require_installation_consent": True,
            "consent_file": consent_file,
            "recheck_consent_every_report": True,
            "revoke_stops_immediately": True,
            "require_standard_user": True,
            "never_disable_cert_verification": True,
        },
        "metrics": {
            "include": [
                "os",
                "hostname",
                "uptime_seconds",
                "cpu.percent",
                "memory.total_bytes",
                "memory.used_bytes",
                "disks",
            ],
            "exclude": ["processes", "files", "shell", "commands"],
        },
    }


def _assert_approved_server_url(server_url: str) -> None:
    parsed = urlparse(server_url)
    if parsed.scheme != "https":
        raise ProvisionError("agent server_url must use https://")
    host = (parsed.hostname or "").lower()
    port = parsed.port or 443
    path = (parsed.path or "").rstrip("/") or "/"
    if host != APPROVED_REPORT_HOST or port != APPROVED_REPORT_PORT:
        raise ProvisionError(
            f"agent server_url must target {APPROVED_REPORT_HOST}:{APPROVED_REPORT_PORT}"
        )
    if not path.endswith(APPROVED_REPORT_PATH):
        raise ProvisionError(f"agent server_url path must end with {APPROVED_REPORT_PATH}")


def write_agent_config(
    path: Path,
    *,
    device_id: str,
    device_token: str,
    tls_ca_file: str,
    consent_file: str = "data/consent.json",
    server_url: str = APPROVED_REPORT_URL,
    harden: HardenFn | None = None,
) -> Path:
    """Write agent config with ACL-hardened temp file before plaintext token bytes.

    Consistency note
    ----------------
    This is not a multi-file filesystem transaction with the devices registry.
    Callers must compensate (revoke) if this fails after registry create.

    Crash limitation
    ----------------
    A hard kill after token bytes are written to the temp file but before unlink/
    replace may leave a temp file containing plaintext. We do not claim secure
    deletion of residual plaintext from disk or memory.
    """
    harden_fn = harden or harden_audit_path
    cfg = build_agent_config_dict(
        device_id=device_id,
        device_token=device_token,
        tls_ca_file=tls_ca_file,
        consent_file=consent_file,
        server_url=server_url,
    )
    if "health_token" in cfg or "health_token" in cfg.get("agent", {}):
        raise ProvisionError("agent config must not contain health_token")
    agent_section = cfg["agent"]
    for banned in (
        "verify",
        "tls_verify",
        "insecure_skip_verify",
        "ssl_no_verify",
        "health_token",
    ):
        if banned in agent_section:
            raise ProvisionError(f"refusing agent config field {banned}")

    path = Path(path)
    ensure_hardened_directory(path.parent, harden=harden_fn)
    previous = path.read_bytes() if path.is_file() else None
    text = json.dumps(cfg, indent=2, sort_keys=True) + "\n"

    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=".agent-config-", suffix=".tmp"
    )
    tmp_path = Path(tmp_name)
    try:
        # Close empty fd, harden ACL *before* writing plaintext credentials.
        os.close(fd)
        fd = -1
        try:
            harden_fn(tmp_path, is_dir=False)
        except AclHardeningError as exc:
            raise ProvisionError(
                f"ACL hardening failed for agent config temp before write: {exc}"
            ) from exc

        with tmp_path.open("w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())

        try:
            harden_fn(tmp_path, is_dir=False)
        except AclHardeningError as exc:
            raise ProvisionError(
                f"ACL hardening failed for agent config temp after write: {exc}"
            ) from exc

        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass

    try:
        harden_fn(path, is_dir=False)
    except AclHardeningError as exc:
        try:
            if previous is None:
                path.unlink(missing_ok=True)
            else:
                _restore_previous_agent_file(path, previous, harden=harden_fn)
        except Exception as restore_exc:  # noqa: BLE001
            raise ProvisionError(
                f"ACL hardening failed for agent config and rollback also failed: "
                f"{exc}; rollback: {restore_exc}"
            ) from exc
        raise ProvisionError(
            f"ACL hardening failed for agent config; file rolled back: {exc}"
        ) from exc

    loaded = json.loads(path.read_text(encoding="utf-8"))
    agent = loaded.get("agent") if isinstance(loaded, dict) else None
    if not isinstance(agent, dict) or agent.get("device_token") != device_token:
        raise ProvisionError("agent config device_token missing after write")
    if "health_token" in json.dumps(loaded):
        path.unlink(missing_ok=True)
        raise ProvisionError("agent config must not contain health_token")
    return path


def _restore_previous_agent_file(
    path: Path, previous: bytes, *, harden: HardenFn
) -> None:
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=".agent-rollback-", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(previous)
            handle.flush()
            os.fsync(handle.fileno())
        harden(Path(tmp_name), is_dir=False)
        os.replace(tmp_name, path)
        harden(path, is_dir=False)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass

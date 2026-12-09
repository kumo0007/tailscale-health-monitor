"""Agent configuration from JSON file and/or environment (no secrets committed)."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Protocol

from urllib.parse import urlparse, urljoin

from shared.constants import (
    APPROVED_REPORT_HOST,
    APPROVED_REPORT_PATH,
    APPROVED_REPORT_PORT,
    APPROVED_REPORT_URL,
)

DEFAULT_SERVER_BASE = f"https://{APPROVED_REPORT_HOST}:{APPROVED_REPORT_PORT}"
DEFAULT_REPORT_PATH = APPROVED_REPORT_PATH
DEFAULT_INTERVAL_SECONDS = 60
DEFAULT_MAX_ATTEMPTS = 5
DEFAULT_INITIAL_BACKOFF_SECONDS = 1.0
DEFAULT_MAX_BACKOFF_SECONDS = 30.0
DEFAULT_CONSENT_FILE = "data/consent.json"
DEFAULT_TLS_CA_FILE = "certs/ca.pem"


class ConfigError(ValueError):
    """Invalid agent configuration."""


@dataclass(frozen=True)
class AgentPublicConfig:
    """Non-secret agent settings. Must not contain device_token."""

    server_url: str
    device_id: str
    tls_ca_file: Path
    consent_file: Path
    report_interval_seconds: float
    max_attempts: int
    initial_backoff_seconds: float
    max_backoff_seconds: float

    def redacted(self) -> dict[str, Any]:
        return {
            "server_url": self.server_url,
            "device_id": self.device_id,
            "tls_ca_file": str(self.tls_ca_file),
            "consent_file": str(self.consent_file),
            "report_interval_seconds": self.report_interval_seconds,
            "max_attempts": self.max_attempts,
            "initial_backoff_seconds": self.initial_backoff_seconds,
            "max_backoff_seconds": self.max_backoff_seconds,
        }


@dataclass(frozen=True)
class AgentConfig:
    """Full config including device_token (only after consent / explicit full load)."""

    server_url: str
    device_id: str
    device_token: str
    tls_ca_file: Path
    consent_file: Path
    report_interval_seconds: float
    max_attempts: int
    initial_backoff_seconds: float
    max_backoff_seconds: float

    def redacted(self) -> dict[str, Any]:
        return {
            "server_url": self.server_url,
            "device_id": self.device_id,
            "device_token": "<redacted>",
            "tls_ca_file": str(self.tls_ca_file),
            "consent_file": str(self.consent_file),
            "report_interval_seconds": self.report_interval_seconds,
            "max_attempts": self.max_attempts,
            "initial_backoff_seconds": self.initial_backoff_seconds,
            "max_backoff_seconds": self.max_backoff_seconds,
        }

    def as_public(self) -> AgentPublicConfig:
        return AgentPublicConfig(
            server_url=self.server_url,
            device_id=self.device_id,
            tls_ca_file=self.tls_ca_file,
            consent_file=self.consent_file,
            report_interval_seconds=self.report_interval_seconds,
            max_attempts=self.max_attempts,
            initial_backoff_seconds=self.initial_backoff_seconds,
            max_backoff_seconds=self.max_backoff_seconds,
        )


class DeviceTokenSource(Protocol):
    """Deferred credential source — must not be read before consent."""

    def load_token(self) -> str:
        """Return the plaintext device token. Call only after explicit YES."""


@dataclass(frozen=True)
class EnvFileDeviceTokenSource:
    """Load device_token from env and/or config file only when load_token() is called."""

    config_path: Path | None = None
    environ: Mapping[str, str] | None = None

    def load_token(self) -> str:
        return load_device_token(self.config_path, environ=self.environ)


def _as_mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _flatten_public_config(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Flatten nested example JSON without retaining device_token."""
    if "agent" in raw or "security" in raw:
        agent = _as_mapping(raw.get("agent"))
        security = _as_mapping(raw.get("security"))
        base = str(agent.get("server_url") or DEFAULT_SERVER_BASE).rstrip("/")
        path = str(agent.get("report_path") or DEFAULT_REPORT_PATH)
        if not path.startswith("/"):
            path = "/" + path
        server_url = agent.get("server_url_full") or f"{base}{path}"
        return {
            "server_url": server_url,
            "device_id": agent.get("device_id", ""),
            "tls_ca_file": agent.get("tls_ca_file", DEFAULT_TLS_CA_FILE),
            "consent_file": security.get("consent_file", DEFAULT_CONSENT_FILE),
            "report_interval_seconds": agent.get(
                "report_interval_seconds", DEFAULT_INTERVAL_SECONDS
            ),
            "max_attempts": agent.get("max_attempts", DEFAULT_MAX_ATTEMPTS),
            "initial_backoff_seconds": agent.get(
                "reconnect_backoff_seconds_min",
                agent.get("initial_backoff_seconds", DEFAULT_INITIAL_BACKOFF_SECONDS),
            ),
            "max_backoff_seconds": agent.get(
                "reconnect_backoff_seconds_max",
                agent.get("max_backoff_seconds", DEFAULT_MAX_BACKOFF_SECONDS),
            ),
        }
    # Flat object: copy only non-secret keys.
    return {
        "server_url": raw.get("server_url", APPROVED_REPORT_URL),
        "device_id": raw.get("device_id", ""),
        "tls_ca_file": raw.get("tls_ca_file", DEFAULT_TLS_CA_FILE),
        "consent_file": raw.get("consent_file", DEFAULT_CONSENT_FILE),
        "report_interval_seconds": raw.get(
            "report_interval_seconds", DEFAULT_INTERVAL_SECONDS
        ),
        "max_attempts": raw.get("max_attempts", DEFAULT_MAX_ATTEMPTS),
        "initial_backoff_seconds": raw.get(
            "initial_backoff_seconds", DEFAULT_INITIAL_BACKOFF_SECONDS
        ),
        "max_backoff_seconds": raw.get(
            "max_backoff_seconds", DEFAULT_MAX_BACKOFF_SECONDS
        ),
    }


def _flatten_example_config(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Full flatten including device_token (used only by deferred/full loaders)."""
    public = _flatten_public_config(raw)
    if "agent" in raw or "security" in raw:
        agent = _as_mapping(raw.get("agent"))
        public["device_token"] = agent.get("device_token", "")
    else:
        public["device_token"] = raw.get("device_token", "")
    return public


def _pick(
    file_data: Mapping[str, Any],
    env: Mapping[str, str],
    file_key: str,
    env_key: str,
    default: Any = None,
) -> Any:
    if env_key in env and str(env[env_key]).strip() != "":
        return env[env_key].strip()
    if file_key in file_data and file_data[file_key] not in (None, ""):
        return file_data[file_key]
    return default


def _resolve_paths(
    config_path: Path | None, tls_ca: str, consent: str
) -> tuple[Path, Path]:
    base = config_path.parent if config_path is not None else Path.cwd()
    resolve_base = base.parent if base.name == "config" else base
    tls_path = Path(tls_ca)
    if not tls_path.is_absolute():
        tls_path = (resolve_base / tls_path).resolve()
    consent_path = Path(consent)
    if not consent_path.is_absolute():
        consent_path = (resolve_base / consent_path).resolve()
    return tls_path, consent_path


def _normalize_server_url(server_url: str) -> str:
    if server_url.rstrip("/").endswith(":8443") or server_url.count("/") <= 2:
        parsed_probe = urlparse(server_url)
        if parsed_probe.path in ("", "/"):
            return urljoin(server_url.rstrip("/") + "/", "v1/reports")
    return server_url


def _read_config_file(config_path: Path) -> dict[str, Any]:
    try:
        loaded = json.loads(config_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Invalid JSON in {config_path}: {exc}") from exc
    if not isinstance(loaded, dict):
        raise ConfigError(f"Config root must be an object: {config_path}")
    return loaded


def load_agent_public_config(
    config_path: Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> AgentPublicConfig:
    """Load non-secret settings only. Does not retain device_token."""
    env = dict(environ) if environ is not None else dict(os.environ)
    file_data: dict[str, Any] = {}
    if config_path is not None and config_path.is_file():
        # Parse for public fields only; device_token is not copied into file_data.
        file_data = _flatten_public_config(_read_config_file(config_path))

    server_url = _normalize_server_url(
        str(_pick(file_data, env, "server_url", "THM_SERVER_URL", APPROVED_REPORT_URL))
    )
    device_id = str(_pick(file_data, env, "device_id", "THM_DEVICE_ID", ""))
    tls_ca = str(_pick(file_data, env, "tls_ca_file", "THM_TLS_CA_FILE", DEFAULT_TLS_CA_FILE))
    consent = str(
        _pick(file_data, env, "consent_file", "THM_CONSENT_FILE", DEFAULT_CONSENT_FILE)
    )
    interval = float(
        _pick(
            file_data,
            env,
            "report_interval_seconds",
            "THM_REPORT_INTERVAL_SECONDS",
            DEFAULT_INTERVAL_SECONDS,
        )
    )
    max_attempts = int(_pick(file_data, env, "max_attempts", "THM_MAX_ATTEMPTS", DEFAULT_MAX_ATTEMPTS))
    initial_backoff = float(
        _pick(
            file_data,
            env,
            "initial_backoff_seconds",
            "THM_INITIAL_BACKOFF_SECONDS",
            DEFAULT_INITIAL_BACKOFF_SECONDS,
        )
    )
    max_backoff = float(
        _pick(
            file_data,
            env,
            "max_backoff_seconds",
            "THM_MAX_BACKOFF_SECONDS",
            DEFAULT_MAX_BACKOFF_SECONDS,
        )
    )
    tls_path, consent_path = _resolve_paths(config_path, tls_ca, consent)
    cfg = AgentPublicConfig(
        server_url=server_url,
        device_id=device_id,
        tls_ca_file=tls_path,
        consent_file=consent_path,
        report_interval_seconds=interval,
        max_attempts=max_attempts,
        initial_backoff_seconds=initial_backoff,
        max_backoff_seconds=max_backoff,
    )
    validate_agent_public_config(cfg)
    return cfg


def load_device_token(
    config_path: Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Load plaintext device_token. Call only after explicit consent."""
    env = dict(environ) if environ is not None else dict(os.environ)
    file_data: dict[str, Any] = {}
    if config_path is not None and config_path.is_file():
        file_data = _flatten_example_config(_read_config_file(config_path))
    token = str(_pick(file_data, env, "device_token", "THM_DEVICE_TOKEN", ""))
    validate_device_token(token)
    return token


def load_agent_config(
    config_path: Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> AgentConfig:
    """Compatibility helper: public config + token (eager). Prefer deferred load in the agent."""
    public = load_agent_public_config(config_path, environ=environ)
    token = load_device_token(config_path, environ=environ)
    return AgentConfig(
        server_url=public.server_url,
        device_id=public.device_id,
        device_token=token,
        tls_ca_file=public.tls_ca_file,
        consent_file=public.consent_file,
        report_interval_seconds=public.report_interval_seconds,
        max_attempts=public.max_attempts,
        initial_backoff_seconds=public.initial_backoff_seconds,
        max_backoff_seconds=public.max_backoff_seconds,
    )


def validate_device_token(device_token: str) -> None:
    if not device_token or str(device_token).startswith("REPLACE_"):
        raise ConfigError(
            "device_token is required (set THM_DEVICE_TOKEN or config; never commit secrets)"
        )


def validate_agent_public_config(cfg: AgentPublicConfig) -> None:
    if not cfg.device_id or str(cfg.device_id).startswith("REPLACE_"):
        raise ConfigError(
            "device_id is required (set THM_DEVICE_ID or config; Phase 4 provisions real IDs)"
        )
    parsed = urlparse(cfg.server_url)
    if parsed.scheme != "https":
        raise ConfigError("server_url must use https://")
    if not parsed.netloc:
        raise ConfigError("server_url is missing host")
    path = parsed.path.rstrip("/") or "/"
    if not path.endswith(APPROVED_REPORT_PATH):
        raise ConfigError(f"server_url path must end with {APPROVED_REPORT_PATH}")
    host = (parsed.hostname or "").lower()
    port = parsed.port or 443
    if host != APPROVED_REPORT_HOST or port != APPROVED_REPORT_PORT:
        raise ConfigError(
            f"server_url host:port must be {APPROVED_REPORT_HOST}:{APPROVED_REPORT_PORT} "
            f"(got {host}:{port})"
        )
    if cfg.report_interval_seconds <= 0:
        raise ConfigError("report_interval_seconds must be > 0")
    if cfg.max_attempts < 1:
        raise ConfigError("max_attempts must be >= 1")
    if cfg.initial_backoff_seconds <= 0 or cfg.max_backoff_seconds <= 0:
        raise ConfigError("backoff seconds must be > 0")
    if cfg.max_backoff_seconds < cfg.initial_backoff_seconds:
        raise ConfigError("max_backoff_seconds must be >= initial_backoff_seconds")


def validate_agent_config(cfg: AgentConfig) -> None:
    validate_agent_public_config(cfg.as_public())
    validate_device_token(cfg.device_token)

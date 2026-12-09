"""Agent configuration loading and validation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent.config import (
    ConfigError,
    EnvFileDeviceTokenSource,
    load_agent_config,
    load_agent_public_config,
    load_device_token,
)


def test_load_nested_example_shape(tmp_path: Path) -> None:
    cfg_path = tmp_path / "agent.json"
    cfg_path.write_text(
        json.dumps(
            {
                "agent": {
                    "server_url": "https://100.120.247.42:8443",
                    "report_path": "/v1/reports",
                    "device_id": "ab" * 16,
                    "device_token": "tok" + ("x" * 40),
                    "tls_ca_file": "certs/ca.pem",
                    "report_interval_seconds": 30,
                    "reconnect_backoff_seconds_min": 2,
                    "reconnect_backoff_seconds_max": 10,
                },
                "security": {"consent_file": "data/consent.json"},
            }
        ),
        encoding="utf-8",
    )
    cfg = load_agent_config(cfg_path, environ={})
    assert cfg.server_url.endswith("/v1/reports")
    assert cfg.device_id == "ab" * 16
    assert cfg.device_token.startswith("tok")
    assert cfg.report_interval_seconds == 30
    assert cfg.initial_backoff_seconds == 2
    assert cfg.max_backoff_seconds == 10
    assert cfg.redacted()["device_token"] == "<redacted>"


def test_env_overrides_file(tmp_path: Path) -> None:
    cfg_path = tmp_path / "agent.json"
    cfg_path.write_text(
        json.dumps(
            {
                "server_url": "https://100.120.247.42:8443/v1/reports",
                "device_id": "aa" * 16,
                "device_token": "file-token-xxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                "tls_ca_file": "ca.pem",
                "consent_file": "consent.json",
            }
        ),
        encoding="utf-8",
    )
    cfg = load_agent_config(
        cfg_path,
        environ={
            "THM_DEVICE_TOKEN": "env-token-yyyyyyyyyyyyyyyyyyyyyyyyyyyy",
            "THM_REPORT_INTERVAL_SECONDS": "15",
        },
    )
    assert cfg.device_token.startswith("env-token")
    assert cfg.report_interval_seconds == 15.0


def test_rejects_http_url(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="https"):
        load_agent_config(
            None,
            environ={
                "THM_SERVER_URL": "http://100.120.247.42:8443/v1/reports",
                "THM_DEVICE_ID": "aa" * 16,
                "THM_DEVICE_TOKEN": "tok" + ("x" * 40),
                "THM_TLS_CA_FILE": str(tmp_path / "ca.pem"),
                "THM_CONSENT_FILE": str(tmp_path / "c.json"),
            },
        )


def test_rejects_unapproved_report_host(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="host:port"):
        load_agent_config(
            None,
            environ={
                "THM_SERVER_URL": "https://example.com:8443/v1/reports",
                "THM_DEVICE_ID": "aa" * 16,
                "THM_DEVICE_TOKEN": "tok" + ("x" * 40),
                "THM_TLS_CA_FILE": str(tmp_path / "ca.pem"),
                "THM_CONSENT_FILE": str(tmp_path / "c.json"),
            },
        )


def test_rejects_placeholder_secrets(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="device_token"):
        load_agent_config(
            None,
            environ={
                "THM_SERVER_URL": "https://100.120.247.42:8443/v1/reports",
                "THM_DEVICE_ID": "aa" * 16,
                "THM_DEVICE_TOKEN": "REPLACE_ME",
                "THM_TLS_CA_FILE": str(tmp_path / "ca.pem"),
                "THM_CONSENT_FILE": str(tmp_path / "c.json"),
            },
        )


def test_public_config_loads_without_token(tmp_path: Path) -> None:
    cfg_path = tmp_path / "agent.json"
    cfg_path.write_text(
        json.dumps(
            {
                "agent": {
                    "server_url": "https://100.120.247.42:8443",
                    "report_path": "/v1/reports",
                    "device_id": "ab" * 16,
                    "device_token": "should-not-be-on-public-object-xxxxxxxxxxxx",
                    "tls_ca_file": "certs/ca.pem",
                },
                "security": {"consent_file": "data/consent.json"},
            }
        ),
        encoding="utf-8",
    )
    public = load_agent_public_config(cfg_path, environ={})
    assert public.device_id == "ab" * 16
    assert not hasattr(public, "device_token")
    assert "should-not-be-on-public-object" not in repr(public)
    assert "should-not-be-on-public-object" not in str(public.redacted())


def test_deferred_token_source_reads_only_on_load(tmp_path: Path) -> None:
    cfg_path = tmp_path / "agent.json"
    token = "deferred-token-value-xxxxxxxxxxxxxxxxxxxx"
    cfg_path.write_text(
        json.dumps(
            {
                "server_url": "https://100.120.247.42:8443/v1/reports",
                "device_id": "aa" * 16,
                "device_token": token,
                "tls_ca_file": "ca.pem",
                "consent_file": "c.json",
            }
        ),
        encoding="utf-8",
    )
    public = load_agent_public_config(cfg_path, environ={})
    assert not hasattr(public, "device_token")
    source = EnvFileDeviceTokenSource(config_path=cfg_path, environ={})
    assert source.load_token() == token
    assert load_device_token(cfg_path, environ={}) == token


def test_deferred_token_missing_raises(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="device_token"):
        load_device_token(
            None,
            environ={
                "THM_DEVICE_ID": "aa" * 16,
            },
        )

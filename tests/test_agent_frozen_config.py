"""Frozen executable config-path helper (packaging only; no network)."""

from __future__ import annotations

from pathlib import Path

from agent.main import default_config_path


def test_default_config_path_none_when_not_frozen(monkeypatch) -> None:
    monkeypatch.delattr("sys.frozen", raising=False)
    assert default_config_path() is None


def test_default_config_path_beside_exe_when_frozen(
    tmp_path: Path, monkeypatch
) -> None:
    exe = tmp_path / "thm-agent.exe"
    exe.write_bytes(b"stub")
    secrets = tmp_path / "agent.secrets.json"
    secrets.write_text("{}", encoding="utf-8")
    monkeypatch.setattr("sys.frozen", True, raising=False)
    monkeypatch.setattr("sys.executable", str(exe))
    assert default_config_path() == secrets.resolve()


def test_default_config_path_missing_secrets_when_frozen(
    tmp_path: Path, monkeypatch
) -> None:
    exe = tmp_path / "thm-agent.exe"
    exe.write_bytes(b"stub")
    monkeypatch.setattr("sys.frozen", True, raising=False)
    monkeypatch.setattr("sys.executable", str(exe))
    assert default_config_path() is None

"""Phase 4 provisioning remediation tests."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest
from argon2 import PasswordHasher

from agent.config import ConfigError, load_agent_config
from provision.agent_config import build_agent_config_dict, write_agent_config
from provision.display import diag, print_secrets_once
from provision.errors import ProvisionError
from provision.main import main
from provision.store import (
    normalize_device_id,
    provision_device,
    revoke_device,
    rollback_new_device,
)
from server.devices import DeviceRegistry
from server.file_acl import AclHardeningError
from shared.auth_crypto import DeviceSecrets, mint_device_secrets, token_shape_ok
from shared.constants import APPROVED_REPORT_URL


def _fast_hasher() -> PasswordHasher:
    return PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)


def _noop_harden(path: Path, *, is_dir: bool = False) -> None:
    return None


def test_normalize_device_id_lowercases() -> None:
    assert normalize_device_id("AB" + "cd" * 15) == ("ab" + "cd" * 15)


def test_provision_stores_hash_not_plaintext(tmp_path: Path) -> None:
    devices = tmp_path / "devices.json"
    result = provision_device(devices, hasher=_fast_hasher(), harden=_noop_harden)
    assert token_shape_ok(result.device_id, result.device_token)
    raw = devices.read_text(encoding="utf-8")
    assert result.device_token not in raw
    assert "device_token" not in raw
    data = json.loads(raw)
    assert data["devices"][0]["token_hash"].startswith("$argon2id$")
    assert data["devices"][0]["device_id"] == data["devices"][0]["device_id"].lower()
    registry = DeviceRegistry.load(devices, hasher=_fast_hasher())
    assert registry.verify(result.device_id, result.device_token) == "ok"


def test_duplicate_device_id_rejected_case_insensitive(tmp_path: Path) -> None:
    devices = tmp_path / "devices.json"
    secrets = mint_device_secrets()
    provision_device(
        devices, hasher=_fast_hasher(), harden=_noop_harden, secrets=secrets
    )
    mixed = DeviceSecrets(
        device_id=secrets.device_id.upper(),
        device_token=secrets.device_token,
    )
    with pytest.raises(ProvisionError, match="duplicate"):
        provision_device(
            devices, hasher=_fast_hasher(), harden=_noop_harden, secrets=mixed
        )


def test_revoke_mixed_case_device_id(tmp_path: Path) -> None:
    devices = tmp_path / "devices.json"
    result = provision_device(devices, hasher=_fast_hasher(), harden=_noop_harden)
    rec = revoke_device(devices, result.device_id.upper(), harden=_noop_harden)
    assert rec.device_id == result.device_id.lower()
    assert rec.status == "revoked"
    registry = DeviceRegistry.load(devices, hasher=_fast_hasher())
    assert registry.verify(result.device_id, result.device_token) == "revoked"


def test_acl_failure_rolls_back_devices_file_atomically(tmp_path: Path) -> None:
    devices = tmp_path / "devices.json"
    provision_device(devices, hasher=_fast_hasher(), harden=_noop_harden)
    before = devices.read_text(encoding="utf-8")
    state = {"failed_forward": False}

    def boom(path: Path, *, is_dir: bool = False) -> None:
        if is_dir:
            return
        if path.resolve() == devices.resolve() and not state["failed_forward"]:
            state["failed_forward"] = True
            raise AclHardeningError("simulated acl failure")

    with pytest.raises(ProvisionError, match="ACL hardening failed"):
        provision_device(devices, hasher=_fast_hasher(), harden=boom)
    assert devices.read_text(encoding="utf-8") == before


def test_atomic_restore_uses_replace_not_truncate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    devices = tmp_path / "devices.json"
    provision_device(devices, hasher=_fast_hasher(), harden=_noop_harden)
    before = devices.read_bytes()
    replaces: list[tuple[str, str]] = []
    real_replace = __import__("os").replace

    def tracking_replace(src, dst):
        replaces.append((str(src), str(dst)))
        return real_replace(src, dst)

    monkeypatch.setattr("provision.store.os.replace", tracking_replace)
    state = {"failed_forward": False}

    def boom(path: Path, *, is_dir: bool = False) -> None:
        if is_dir:
            return
        # Fail only the forward harden of devices.json; allow rollback hardens.
        if path.resolve() == devices.resolve() and not state["failed_forward"]:
            state["failed_forward"] = True
            raise AclHardeningError("fail final harden")

    with pytest.raises(ProvisionError, match="rolled back"):
        provision_device(devices, hasher=_fast_hasher(), harden=boom)
    assert devices.read_bytes() == before
    assert any(str(devices) == dst for _src, dst in replaces)


def test_directory_acl_failure_fail_closed(tmp_path: Path) -> None:
    devices = tmp_path / "nested" / "devices.json"

    def boom_dir(path: Path, *, is_dir: bool = False) -> None:
        if is_dir:
            raise AclHardeningError("dir acl failed")

    with pytest.raises(ProvisionError, match="directory"):
        provision_device(devices, hasher=_fast_hasher(), harden=boom_dir)
    assert not devices.exists()


def test_agent_config_acl_fail_before_token_write(tmp_path: Path) -> None:
    secrets = mint_device_secrets()
    path = tmp_path / "out" / "agent.secrets.json"
    seen_tmp: list[Path] = []

    def boom(path_arg: Path, *, is_dir: bool = False) -> None:
        if is_dir:
            return
        if path_arg.suffix == ".tmp" or ".agent-config-" in path_arg.name:
            seen_tmp.append(path_arg)
            # Fail on first temp harden (before plaintext write).
            if len(seen_tmp) == 1:
                raise AclHardeningError("temp acl before write")

    with pytest.raises(ProvisionError, match="temp before write"):
        write_agent_config(
            path,
            device_id=secrets.device_id,
            device_token=secrets.device_token,
            tls_ca_file="certs/ca.pem",
            harden=boom,
        )
    assert not path.exists()
    leftovers = list((tmp_path / "out").glob(".agent-config-*.tmp")) if (tmp_path / "out").exists() else []
    assert leftovers == []
    # Token must not appear in any remaining files under out.
    if (tmp_path / "out").exists():
        for f in (tmp_path / "out").iterdir():
            assert secrets.device_token not in f.read_text(encoding="utf-8", errors="ignore")


def test_agent_config_cleanup_after_mid_write_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secrets = mint_device_secrets()
    path = tmp_path / "agent.secrets.json"

    def boom_replace(src, dst):
        raise OSError("replace failed")

    monkeypatch.setattr("provision.agent_config.os.replace", boom_replace)
    with pytest.raises(OSError, match="replace failed"):
        write_agent_config(
            path,
            device_id=secrets.device_id,
            device_token=secrets.device_token,
            tls_ca_file="certs/ca.pem",
            harden=_noop_harden,
        )
    assert not path.exists()
    assert list(tmp_path.glob(".agent-config-*.tmp")) == []


def test_cli_agent_out_failure_revokes_new_device(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    devices = tmp_path / "devices.json"
    agent_out = tmp_path / "readonly-dir" / "agent.secrets.json"
    monkeypatch.setattr("provision.store.default_password_hasher", _fast_hasher)
    monkeypatch.setattr("provision.store.harden_audit_path", _noop_harden)
    monkeypatch.setattr("provision.agent_config.harden_audit_path", _noop_harden)

    def boom_write(*args, **kwargs):
        raise ProvisionError("simulated agent-out failure")

    monkeypatch.setattr("provision.main.write_agent_config", boom_write)

    code = main(
        [
            "create-device",
            "--devices-file",
            str(devices),
            "--agent-out",
            str(agent_out),
            "--show-token",
        ]
    )
    assert code == 1
    assert devices.is_file()
    data = json.loads(devices.read_text(encoding="utf-8"))
    assert data["devices"][0]["status"] == "revoked"
    # Token must not have been required for success path; device not active.
    registry = DeviceRegistry.load(devices, hasher=_fast_hasher())
    assert registry.get(data["devices"][0]["device_id"]).status == "revoked"  # type: ignore[union-attr]


def test_cli_agent_out_failure_and_rollback_failure_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    devices = tmp_path / "devices.json"
    monkeypatch.setattr("provision.store.default_password_hasher", _fast_hasher)
    monkeypatch.setattr("provision.store.harden_audit_path", _noop_harden)

    def boom_write(*args, **kwargs):
        raise ProvisionError("agent-out boom")

    def boom_rollback(*args, **kwargs):
        raise ProvisionError("rollback boom")

    monkeypatch.setattr("provision.main.write_agent_config", boom_write)
    monkeypatch.setattr("provision.main.rollback_new_device", boom_rollback)

    stderr = io.StringIO()
    monkeypatch.setattr("provision.display.sys.stderr", stderr)
    code = main(
        [
            "create-device",
            "--devices-file",
            str(devices),
            "--agent-out",
            str(tmp_path / "a.json"),
        ]
    )
    assert code == 1
    err = stderr.getvalue()
    assert "compensating revoke also failed" in err or "rollback boom" in err


def test_agent_config_uses_approved_url_and_no_health_token(tmp_path: Path) -> None:
    secrets = mint_device_secrets()
    path = tmp_path / "agent.secrets.json"
    write_agent_config(
        path,
        device_id=secrets.device_id,
        device_token=secrets.device_token,
        tls_ca_file="certs/ca.pem",
        harden=_noop_harden,
    )
    data = json.loads(path.read_text(encoding="utf-8"))
    assert "health_token" not in json.dumps(data)
    cfg = load_agent_config(path, environ={})
    assert cfg.server_url == APPROVED_REPORT_URL


def test_agent_config_rejects_unapproved_destination() -> None:
    secrets = mint_device_secrets()
    with pytest.raises(ProvisionError, match="must target"):
        build_agent_config_dict(
            device_id=secrets.device_id,
            device_token=secrets.device_token,
            tls_ca_file="certs/ca.pem",
            server_url="https://evil.example/v1/reports",
        )


def test_agent_load_rejects_unapproved_host(tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    path.write_text(
        json.dumps(
            {
                "server_url": "https://evil.example:8443/v1/reports",
                "device_id": "ab" * 16,
                "device_token": "tok" + ("x" * 40),
                "tls_ca_file": "ca.pem",
                "consent_file": "c.json",
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="host:port"):
        load_agent_config(path, environ={})


def test_print_secrets_once_and_diag_redaction() -> None:
    secrets = mint_device_secrets()
    buf = io.StringIO()
    print_secrets_once(
        device_id=secrets.device_id, device_token=secrets.device_token, stream=buf
    )
    assert secrets.device_token in buf.getvalue()
    err = io.StringIO()
    diag(f"token was {secrets.device_token}", stream=err, secrets=[secrets.device_token])
    assert secrets.device_token not in err.getvalue()


def test_cli_create_and_revoke(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    devices = tmp_path / "devices.json"
    agent_out = tmp_path / "agent.secrets.json"
    monkeypatch.setattr("provision.store.default_password_hasher", _fast_hasher)
    monkeypatch.setattr("provision.store.harden_audit_path", _noop_harden)
    monkeypatch.setattr("provision.agent_config.harden_audit_path", _noop_harden)

    stdout = io.StringIO()
    stderr = io.StringIO()
    monkeypatch.setattr("provision.display.sys.stdout", stdout)
    monkeypatch.setattr("provision.display.sys.stderr", stderr)

    code = main(
        [
            "create-device",
            "--devices-file",
            str(devices),
            "--agent-out",
            str(agent_out),
            "--show-token",
        ]
    )
    assert code == 0
    token_from_file = json.loads(agent_out.read_text(encoding="utf-8"))["agent"][
        "device_token"
    ]
    assert token_from_file not in devices.read_text(encoding="utf-8")
    assert token_from_file in stdout.getvalue()
    assert token_from_file not in stderr.getvalue()
    device_id = json.loads(devices.read_text(encoding="utf-8"))["devices"][0]["device_id"]
    assert main(["revoke-device", "--devices-file", str(devices), "--device-id", device_id]) == 0


def test_cli_refuses_lost_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("provision.store.default_password_hasher", _fast_hasher)
    monkeypatch.setattr("provision.store.harden_audit_path", _noop_harden)
    code = main(
        [
            "create-device",
            "--devices-file",
            str(tmp_path / "devices.json"),
            "--no-show-token",
        ]
    )
    assert code == 1
    assert not (tmp_path / "devices.json").exists()


def test_rollback_new_device_helper(tmp_path: Path) -> None:
    devices = tmp_path / "devices.json"
    result = provision_device(devices, hasher=_fast_hasher(), harden=_noop_harden)
    rollback_new_device(devices, result.device_id, harden=_noop_harden)
    assert DeviceRegistry.load(devices, hasher=_fast_hasher()).verify(
        result.device_id, result.device_token
    ) == "revoked"

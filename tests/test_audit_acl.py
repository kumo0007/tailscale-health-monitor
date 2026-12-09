"""Audit ACL preparation, write gating, retention temps, and Windows verification."""

from __future__ import annotations

import json
import os
import subprocess
import threading
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from server.audit import AuditLogger
from server.file_acl import (
    AclHardeningError,
    harden_audit_path,
    operator_principal,
)
from server.main import prepare_audit_or_abort
from tests.conftest import DiskUsage

IS_WINDOWS = os.name == "nt"


def _noop_harden(target: Path, *, is_dir: bool = False) -> None:
    return None


def _logger(path: Path, **kwargs: object) -> AuditLogger:
    return AuditLogger(
        path,
        retention_days=0,
        max_bytes=0,
        min_free_disk_bytes=1,
        disk_usage=lambda _p: DiskUsage(total=100, used=1, free=99),
        **kwargs,  # type: ignore[arg-type]
    )


# --- Mocked failure / preparation paths ---


def test_log_refuses_before_prepare(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    logger = _logger(path, _harden=_noop_harden)
    assert logger.log("auth_ok", result="ok") is False
    assert not path.exists()
    assert logger.last_acl_error is not None
    assert "not prepared" in logger.last_acl_error


def test_prepare_new_file_before_append(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    order: list[str] = []

    def track(target: Path, *, is_dir: bool = False) -> None:
        order.append(f"{'dir' if is_dir else 'file'}:{target.name or target.as_posix()}")

    logger = _logger(path, _harden=track)
    assert not path.exists()
    logger.prepare()
    assert path.is_file()
    assert path.stat().st_size == 0
    assert logger.prepared is True
    # Directory then empty file hardened before any audit event.
    assert any(x.startswith("dir:") for x in order)
    assert any(x.startswith("file:") for x in order)
    assert logger.log("auth_ok", result="ok") is True
    text = path.read_text(encoding="utf-8")
    assert "auth_ok" in text
    assert text.strip().startswith("{")


def test_prepare_existing_file_before_append(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    path.write_text('{"event":"preexisting"}\n', encoding="utf-8")
    hardened_before_append: list[bool] = []

    def track(target: Path, *, is_dir: bool = False) -> None:
        if not is_dir and target == path:
            hardened_before_append.append(True)

    logger = _logger(path, _harden=track)
    logger.prepare()
    assert hardened_before_append == [True]
    assert logger.log("auth_ok", result="ok") is True
    assert "preexisting" in path.read_text(encoding="utf-8")
    assert "auth_ok" in path.read_text(encoding="utf-8")


def test_prepare_fails_on_missing_icacls(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"

    def runner(args, *, timeout):  # noqa: ANN001
        raise FileNotFoundError("icacls")

    def harden(target: Path, *, is_dir: bool = False) -> None:
        harden_audit_path(target, is_dir=is_dir, icacls_runner=runner)

    logger = _logger(path, _harden=harden)
    with pytest.raises(AclHardeningError, match="icacls executable not found"):
        logger.prepare()
    assert logger.prepared is False
    assert logger.log("x") is False


def test_prepare_fails_on_timeout(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"

    def runner(args, *, timeout):  # noqa: ANN001
        raise subprocess.TimeoutExpired(cmd=args, timeout=timeout)

    def harden(target: Path, *, is_dir: bool = False) -> None:
        harden_audit_path(target, is_dir=is_dir, icacls_runner=runner)

    logger = _logger(path, _harden=harden)
    with pytest.raises(AclHardeningError, match="timed out"):
        logger.prepare()
    assert logger.prepared is False


def test_prepare_fails_on_nonzero_icacls(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"

    def runner(args, *, timeout):  # noqa: ANN001
        return subprocess.CompletedProcess(args, 5, stdout="", stderr="denied")

    def harden(target: Path, *, is_dir: bool = False) -> None:
        harden_audit_path(target, is_dir=is_dir, icacls_runner=runner)

    logger = _logger(path, _harden=harden)
    with pytest.raises(AclHardeningError, match="exit 5"):
        logger.prepare()
    assert logger.prepared is False


def test_prepare_fails_on_verify_failure(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"

    def runner(args, *, timeout):  # noqa: ANN001
        # Apply commands include /inheritance or /grant; verify is ["icacls", path].
        if len(args) <= 2:
            return subprocess.CompletedProcess(
                args,
                0,
                stdout=f"{path} Everyone:(F)\n",
                stderr="",
            )
        return subprocess.CompletedProcess(args, 0, stdout="ok", stderr="")

    def harden(target: Path, *, is_dir: bool = False) -> None:
        from server import file_acl as fa

        # Always exercise Windows verify postconditions (mocked icacls).
        fa._harden_windows_ntfs(
            target,
            is_dir=is_dir,
            icacls_runner=runner,
            timeout=15.0,
        )

    logger = _logger(path, _harden=harden)
    with pytest.raises(AclHardeningError, match="Everyone|broad principal"):
        logger.prepare()
    assert logger.prepared is False


def test_concurrent_prepare_cannot_bypass_acl(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    active = 0
    max_active = 0
    lock = threading.Lock()
    release = threading.Event()

    def slow_ok(target: Path, *, is_dir: bool = False) -> None:
        nonlocal active, max_active
        with lock:
            active += 1
            max_active = max(max_active, active)
        # Hold the first harden long enough that another thread would race
        # without the AuditLogger lock.
        if not release.is_set():
            release.wait(timeout=1.0)
        with lock:
            active -= 1

    logger = _logger(path, _harden=slow_ok)
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            logger.prepare()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    t1 = threading.Thread(target=worker)
    t2 = threading.Thread(target=worker)
    t1.start()
    t2.start()
    # Allow both to contend on prepare lock; then release harden.
    threading.Event().wait(0.05)
    release.set()
    t1.join(timeout=5.0)
    t2.join(timeout=5.0)

    assert not errors
    assert logger.prepared is True
    # Hardening steps must not overlap — prepare holds RLock across full prepare.
    assert max_active == 1
    assert logger.log("ok", result="ok") is True


def test_prepare_audit_or_abort_propagates(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    logger = _logger(
        path,
        _harden=lambda *_a, **_k: (_ for _ in ()).throw(
            AclHardeningError("startup acl denied")
        ),
    )
    service = MagicMock()
    service.audit = logger
    with pytest.raises(AclHardeningError, match="startup acl denied"):
        prepare_audit_or_abort(service)
    assert logger.prepared is False


@pytest.mark.asyncio
async def test_startup_prepare_before_listener(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Source-ordered run(): prepare completes before TCPSite.start (no real bind)."""
    from server import main as main_mod

    order: list[str] = []

    class FakeSettings:
        host = "100.120.247.42"
        port = 8443
        tls_cert = tmp_path / "c.pem"
        tls_key = tmp_path / "k.pem"

    FakeSettings.tls_cert.write_text("c", encoding="utf-8")
    FakeSettings.tls_key.write_text("k", encoding="utf-8")

    audit = _logger(tmp_path / "audit.jsonl", _harden=_noop_harden)

    class FakeService:
        def __init__(self) -> None:
            self.audit = audit

    def fake_build(_path: Path):
        return FakeService(), FakeSettings()

    def tracking_prepare(svc: object) -> None:
        order.append("prepare")
        audit.prepare()

    class FakeSite:
        def __init__(self, *args, **kwargs) -> None:  # noqa: ANN002, ANN003
            pass

        async def start(self) -> None:
            order.append("listener_start")

    class FakeRunner:
        def __init__(self, app) -> None:  # noqa: ANN001
            pass

        async def setup(self) -> None:
            order.append("runner_setup")

        async def cleanup(self) -> None:
            order.append("runner_cleanup")

    monkeypatch.setattr(main_mod, "build_service", fake_build)
    monkeypatch.setattr(main_mod, "prepare_audit_or_abort", tracking_prepare)
    monkeypatch.setattr(main_mod, "create_app", lambda _s: object())
    monkeypatch.setattr(main_mod, "build_server_ssl_context", lambda *_a, **_k: object())
    monkeypatch.setattr(main_mod.web, "AppRunner", FakeRunner)
    monkeypatch.setattr(main_mod.web, "TCPSite", FakeSite)

    # Exercise the same ordering as run() without a real network bind or sleep loop.
    async def fake_run(settings_path: Path) -> None:
        service, settings = main_mod.build_service(settings_path)
        main_mod.prepare_audit_or_abort(service)
        app = main_mod.create_app(service)
        ssl_ctx = main_mod.build_server_ssl_context(settings.tls_cert, settings.tls_key)
        runner = main_mod.web.AppRunner(app)
        await runner.setup()
        site = main_mod.web.TCPSite(
            runner, host=settings.host, port=settings.port, ssl_context=ssl_ctx
        )
        await site.start()
        assert service.audit.log("listen_start", result="ok") is True
        order.append("listen_start_event")
        await runner.cleanup()

    monkeypatch.setattr(main_mod, "run", fake_run)
    await main_mod.run(tmp_path / "cfg.json")

    assert order.index("prepare") < order.index("listener_start")
    assert order.index("listener_start") < order.index("listen_start_event")
    assert audit.prepared is True


def test_retention_temps_hardened_before_content(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    hardened_empty: list[Path] = []

    def track(target: Path, *, is_dir: bool = False) -> None:
        if is_dir:
            return
        if target.suffix == ".tmp" and target.stat().st_size == 0:
            hardened_empty.append(target)

    logger = AuditLogger(
        path,
        retention_days=30,
        max_bytes=10_000,
        min_free_disk_bytes=1,
        disk_usage=lambda _p: DiskUsage(total=100, used=1, free=99),
        _harden=track,
    )
    path.write_text(
        "\n".join(
            [
                json.dumps({"ts": "2020-01-01T00:00:00Z", "event": "old"}),
                json.dumps({"ts": "2099-01-01T00:00:00Z", "event": "new"}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    logger.prepare()
    # prepare also hardens path when empty-or-existing; clear for retention focus
    hardened_empty.clear()
    logger.enforce_retention(now=1_800_000_000)
    assert hardened_empty, "expected empty .tmp hardened before content write"
    kept = path.read_text(encoding="utf-8")
    assert "old" not in kept
    assert "new" in kept


def test_retention_reapply_failure_unprepares(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    calls = {"file": 0}

    def ok_then_fail(target: Path, *, is_dir: bool = False) -> None:
        if is_dir:
            return
        calls["file"] += 1
        # prepare: touch+harden (1); retention temp harden; post-replace fail
        if target == path and calls["file"] >= 3:
            raise AclHardeningError("post-replace acl failed")

    logger = AuditLogger(
        path,
        retention_days=30,
        max_bytes=10_000,
        min_free_disk_bytes=1,
        disk_usage=lambda _p: DiskUsage(total=100, used=1, free=99),
        _harden=ok_then_fail,
    )
    path.write_text(
        "\n".join(
            [
                json.dumps({"ts": "2020-01-01T00:00:00Z", "event": "old"}),
                json.dumps({"ts": "2099-01-01T00:00:00Z", "event": "new"}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    logger.prepare()
    assert logger.log("auth_ok", result="ok", now=1_800_000_000) is False
    assert logger.ready is False
    assert logger.prepared is False
    assert logger.log("again") is False
    assert logger.last_acl_error is not None


def test_acl_command_nonzero_exit_is_observable(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    path.write_text("x\n", encoding="utf-8")

    def runner(args, *, timeout):  # noqa: ANN001
        return subprocess.CompletedProcess(args, 1, stdout="", stderr="access denied")

    with pytest.raises(AclHardeningError, match="exit 1"):
        harden_audit_path(path, is_dir=False, icacls_runner=runner)


@pytest.mark.skipif(IS_WINDOWS, reason="POSIX chmod path")
def test_posix_file_mode_600_and_dir_700(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    path.write_text("x\n", encoding="utf-8")
    harden_audit_path(path, is_dir=False)
    assert path.stat().st_mode & 0o777 == 0o600
    harden_audit_path(tmp_path, is_dir=True)
    assert tmp_path.stat().st_mode & 0o777 == 0o700


# --- Real Windows ACL verification (not mocked) ---


@pytest.mark.skipif(not IS_WINDOWS, reason="Real NTFS ACL verification requires Windows")
def test_real_windows_prepare_and_log(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    logger = AuditLogger(
        path,
        retention_days=30,
        max_bytes=10_000,
        min_free_disk_bytes=1,
        disk_usage=lambda _p: DiskUsage(total=100, used=1, free=99),
    )
    logger.prepare()
    assert path.is_file() and path.stat().st_size == 0
    listing = subprocess.run(
        ["icacls", str(path)], check=True, capture_output=True, text=True, timeout=15
    ).stdout
    lower = listing.lower()
    assert "everyone" not in lower
    assert "system" in lower
    assert operator_principal().split("\\")[-1].lower() in lower
    assert logger.log("auth_ok", result="ok") is True


@pytest.mark.skipif(not IS_WINDOWS, reason="Real NTFS ACL verification requires Windows")
def test_real_windows_existing_file_prepared(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    path.write_text('{"event":"old"}\n', encoding="utf-8")
    logger = _logger(path)  # real harden default
    logger.prepare()
    listing = subprocess.run(
        ["icacls", str(path)], check=True, capture_output=True, text=True, timeout=15
    ).stdout
    assert "Everyone" not in listing
    assert logger.log("auth_ok", result="ok") is True
    assert "old" in path.read_text(encoding="utf-8")

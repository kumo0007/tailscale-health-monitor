"""Consent gate: required before reporting; revoke stops; deferred credentials."""

from __future__ import annotations

import time
from pathlib import Path

from agent.consent import ConsentGate, consent_text_hash
from agent.main import AgentSession
from agent.config import AgentPublicConfig, ConfigError
from agent.safe_log import scrub_secrets
from agent.transport import TransportResult


class FakeClient:
    def __init__(self) -> None:
        self.posts: list[bytes] = []
        self.device_token: str | None = None

    def post_report(self, body: bytes, *, extra_headers=None) -> TransportResult:
        self.posts.append(body)
        return TransportResult(status=204, body=b"")


class TrackingFactory:
    def __init__(self) -> None:
        self.calls = 0
        self.client = FakeClient()
        self.last_token: str | None = None

    def __call__(self, public: AgentPublicConfig, device_token: str) -> FakeClient:
        self.calls += 1
        self.last_token = device_token
        self.client.device_token = device_token
        return self.client


class TrackingTokenSource:
    def __init__(self, token: str = "t" * 48, *, error: Exception | None = None) -> None:
        self.token = token
        self.error = error
        self.loads = 0

    def load_token(self) -> str:
        self.loads += 1
        if self.error is not None:
            raise self.error
        return self.token


def _public(tmp_path: Path, **overrides) -> AgentPublicConfig:
    data = {
        "server_url": "https://100.120.247.42:8443/v1/reports",
        "device_id": "a" * 32,
        "tls_ca_file": tmp_path / "ca.pem",
        "consent_file": tmp_path / "consent.json",
        "report_interval_seconds": 0.01,
        "max_attempts": 2,
        "initial_backoff_seconds": 0.01,
        "max_backoff_seconds": 0.05,
    }
    data.update(overrides)
    (tmp_path / "ca.pem").write_text("placeholder\n", encoding="utf-8")
    return AgentPublicConfig(**data)


def test_consent_required_before_any_report(tmp_path: Path) -> None:
    factory = TrackingFactory()
    source = TrackingTokenSource()
    answers = iter(["nope"])
    consent = ConsentGate(tmp_path / "consent.json", input_fn=lambda _p: next(answers))
    session = AgentSession(
        _public(tmp_path),
        token_source=source,
        consent=consent,
        client_factory=factory,
        stdin_watcher=False,
        sleep=lambda _s: None,
    )
    code = session.run()
    assert code == 2
    assert source.loads == 0
    assert factory.calls == 0
    assert session.client is None
    assert session.device_token is None
    assert factory.client.posts == []
    assert not consent.is_active()


def test_client_constructed_only_after_consent(tmp_path: Path) -> None:
    factory = TrackingFactory()
    source = TrackingTokenSource("secret-token-value-xxxxxxxxxxxxxxxxxxxx")
    answers = iter(["YES"])
    consent = ConsentGate(tmp_path / "consent.json", input_fn=lambda _p: next(answers))
    session = AgentSession(
        _public(tmp_path),
        token_source=source,
        consent=consent,
        client_factory=factory,
        stdin_watcher=False,
        once=True,
        sleep=lambda _s: None,
    )
    assert session.client is None
    assert session.device_token is None
    assert session.run() == 0
    assert source.loads == 1
    assert factory.calls == 1
    assert session.client is factory.client
    assert session.device_token == source.token
    assert factory.last_token == source.token
    assert len(factory.client.posts) == 1


def test_credential_load_failure_stops_safely(tmp_path: Path) -> None:
    factory = TrackingFactory()
    source = TrackingTokenSource(error=ConfigError("device_token is required"))
    answers = iter(["YES"])
    consent = ConsentGate(tmp_path / "consent.json", input_fn=lambda _p: next(answers))
    session = AgentSession(
        _public(tmp_path),
        token_source=source,
        consent=consent,
        client_factory=factory,
        stdin_watcher=False,
        sleep=lambda _s: None,
    )
    code = session.run()
    assert code == 1
    assert source.loads == 1
    assert factory.calls == 0
    assert session.client is None
    assert factory.client.posts == []


def test_token_redaction_after_credentials_loaded(tmp_path: Path) -> None:
    factory = TrackingFactory()
    token = "redact-me-token-value-abcdefghijklmnop"
    source = TrackingTokenSource(token)
    answers = iter(["YES"])
    consent = ConsentGate(tmp_path / "consent.json", input_fn=lambda _p: next(answers))
    session = AgentSession(
        _public(tmp_path),
        token_source=source,
        consent=consent,
        client_factory=factory,
        stdin_watcher=False,
        once=True,
        sleep=lambda _s: None,
    )
    assert session.run() == 0
    assert session.device_token == token
    scrubbed = scrub_secrets(f"leak {token}", extra_secrets=session._secrets)
    assert token not in scrubbed
    assert "[REDACTED]" in scrubbed


def test_stop_revocation_prevents_subsequent_reports(tmp_path: Path) -> None:
    factory = TrackingFactory()
    source = TrackingTokenSource()
    answers = iter(["YES"])
    consent = ConsentGate(tmp_path / "consent.json", input_fn=lambda _p: next(answers))
    sleeps = {"n": 0}

    def sleep(_s: float) -> None:
        sleeps["n"] += 1
        if sleeps["n"] >= 1 and factory.client.posts:
            consent.revoke(reason="test")

    session = AgentSession(
        _public(tmp_path),
        token_source=source,
        consent=consent,
        client_factory=factory,
        stdin_watcher=False,
        sleep=sleep,
    )
    code = session.run()
    assert code == 0
    assert source.loads == 1
    assert len(factory.client.posts) == 1
    assert not consent.is_active()


def test_no_automatic_restart_after_revocation(tmp_path: Path) -> None:
    factory = TrackingFactory()
    source = TrackingTokenSource()
    path = tmp_path / "consent.json"
    answers = iter(["YES"])
    consent = ConsentGate(path, input_fn=lambda _p: next(answers))
    session = AgentSession(
        _public(tmp_path, consent_file=path),
        token_source=source,
        consent=consent,
        client_factory=factory,
        stdin_watcher=False,
        once=True,
        sleep=lambda _s: None,
    )
    assert session.run() == 0
    assert len(factory.client.posts) == 1
    assert not consent.is_active()

    consent2 = ConsentGate(
        path, input_fn=lambda _p: (_ for _ in ()).throw(AssertionError("no prompt"))
    )
    assert consent2._read_file().revoked is True
    assert consent2.is_active() is False

    answers2 = iter(["YES"])
    consent3 = ConsentGate(path, input_fn=lambda _p: next(answers2))
    session3 = AgentSession(
        _public(tmp_path, consent_file=path),
        token_source=source,
        consent=consent3,
        client_factory=factory,
        stdin_watcher=False,
        once=True,
        sleep=lambda _s: None,
    )
    assert session3.run() == 0
    assert len(factory.client.posts) == 2
    assert source.loads == 2


def test_stdin_watcher_exception_stops_reporting(tmp_path: Path) -> None:
    factory = TrackingFactory()
    source = TrackingTokenSource()
    answers = iter(["YES"])
    consent = ConsentGate(tmp_path / "consent.json", input_fn=lambda _p: next(answers))
    holder: dict[str, AgentSession] = {}

    def bad_input(_prompt: str) -> str:
        raise RuntimeError("stdin broken")

    def sleep(_s: float) -> None:
        for _ in range(200):
            if holder["s"]._stop_event.is_set():
                return
            time.sleep(0.01)

    session = AgentSession(
        _public(tmp_path),
        token_source=source,
        consent=consent,
        client_factory=factory,
        input_fn=bad_input,
        stdin_watcher=True,
        sleep=sleep,
        once=False,
    )
    holder["s"] = session
    code = session.run()
    assert code == 0
    assert not consent.is_active()
    assert len(factory.client.posts) <= 1


def test_consent_file_stores_hash_not_token(tmp_path: Path) -> None:
    path = tmp_path / "consent.json"
    gate = ConsentGate(path, input_fn=lambda _p: "YES")
    assert gate.prompt_and_accept() is True
    text = path.read_text(encoding="utf-8")
    assert consent_text_hash() in text
    assert "device_token" not in text
    assert "Bearer" not in text

"""End-to-end PEM → DER → ASN.1 notAfter tests (stdlib parser, static fixtures)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from server import config as cfg
from server.cert_expiry import CertParseError, pem_cert_not_after_epoch
from server.config import ConfigError, validate_tls_paths

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _meta_epoch(stem: str) -> int:
    text = (FIXTURES / f"{stem}.meta").read_text(encoding="ascii")
    for line in text.splitlines():
        if line.startswith("not_after_epoch="):
            return int(line.split("=", 1)[1])
    raise AssertionError(f"missing not_after_epoch in {stem}.meta")


class _FakeCtx:
    """Skip OpenSSL chain load; fixtures intentionally omit private keys."""

    def load_cert_chain(self, certfile, keyfile):  # noqa: ANN001
        return None


@pytest.fixture
def skip_ssl_chain_load(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(cfg.ssl, "SSLContext", lambda _p: _FakeCtx())


def test_fixture_pems_have_no_private_key() -> None:
    for name in ("cert_valid.pem", "cert_expired.pem", "cert_boundary.pem"):
        text = (FIXTURES / name).read_text(encoding="ascii")
        assert "BEGIN CERTIFICATE" in text
        assert "PRIVATE KEY" not in text
        assert "BEGIN RSA" not in text


def test_pem_to_der_asn1_success_path_valid() -> None:
    path = FIXTURES / "cert_valid.pem"
    expected = _meta_epoch("cert_valid")
    got = pem_cert_not_after_epoch(path)
    assert got == float(expected)
    assert datetime.fromtimestamp(got, tz=timezone.utc) == datetime(
        2030, 6, 15, 12, 30, 0, tzinfo=timezone.utc
    )


def test_pem_to_der_asn1_expired_fixture() -> None:
    path = FIXTURES / "cert_expired.pem"
    expected = _meta_epoch("cert_expired")
    got = pem_cert_not_after_epoch(path)
    assert got == float(expected)
    assert datetime.fromtimestamp(got, tz=timezone.utc) == datetime(
        2021, 3, 1, 0, 0, 0, tzinfo=timezone.utc
    )


def test_utc_timezone_normalization_on_boundary_fixture() -> None:
    path = FIXTURES / "cert_boundary.pem"
    expected = _meta_epoch("cert_boundary")
    got = pem_cert_not_after_epoch(path)
    assert got == float(expected)
    parsed = datetime.fromtimestamp(got, tz=timezone.utc)
    assert parsed.tzinfo is timezone.utc
    assert parsed == datetime(2025, 1, 15, 18, 45, 30, tzinfo=timezone.utc)
    # Epoch must not shift if treated as local-naive elsewhere.
    assert int(got) == 1736966730


def test_expiry_boundary_fail_closed(tmp_path: Path, skip_ssl_chain_load) -> None:
    """notAfter <= now is expired (inclusive boundary)."""
    cert = FIXTURES / "cert_boundary.pem"
    key = tmp_path / "k.pem"
    key.write_text("placeholder-key", encoding="utf-8")
    not_after = pem_cert_not_after_epoch(cert)

    with pytest.raises(ConfigError, match="expired"):
        validate_tls_paths(
            cert,
            key,
            now_ts=not_after,
            inspect_cert=pem_cert_not_after_epoch,
        )

    with pytest.raises(ConfigError, match="expired"):
        validate_tls_paths(
            cert,
            key,
            now_ts=not_after + 1,
            inspect_cert=pem_cert_not_after_epoch,
        )

    # One second before notAfter remains acceptable for expiry check.
    validate_tls_paths(
        cert,
        key,
        now_ts=not_after - 1,
        inspect_cert=pem_cert_not_after_epoch,
    )


def test_expired_fixture_rejected_by_validate_tls_paths(
    tmp_path: Path, skip_ssl_chain_load
) -> None:
    cert = FIXTURES / "cert_expired.pem"
    key = tmp_path / "k.pem"
    key.write_text("placeholder-key", encoding="utf-8")
    with pytest.raises(ConfigError, match="expired"):
        validate_tls_paths(
            cert,
            key,
            now_ts=1_700_000_000,  # 2023-11-14 UTC, after expiry
            inspect_cert=pem_cert_not_after_epoch,
        )


def test_valid_fixture_accepted_before_expiry(
    tmp_path: Path, skip_ssl_chain_load
) -> None:
    cert = FIXTURES / "cert_valid.pem"
    key = tmp_path / "k.pem"
    key.write_text("placeholder-key", encoding="utf-8")
    validate_tls_paths(
        cert,
        key,
        now_ts=1_700_000_000,  # well before 2030-06-15
        inspect_cert=pem_cert_not_after_epoch,
    )


def test_malformed_and_unreadable_fail_closed(tmp_path: Path) -> None:
    missing = tmp_path / "missing.pem"
    with pytest.raises(CertParseError, match="unreadable"):
        pem_cert_not_after_epoch(missing)

    no_pem = tmp_path / "no_pem.pem"
    no_pem.write_text("hello", encoding="ascii")
    with pytest.raises(CertParseError, match="PEM not found"):
        pem_cert_not_after_epoch(no_pem)

    bad_b64 = tmp_path / "bad_b64.pem"
    bad_b64.write_text(
        "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
        encoding="ascii",
    )
    with pytest.raises(CertParseError, match="base64"):
        pem_cert_not_after_epoch(bad_b64)

    truncated = tmp_path / "truncated.pem"
    # Valid PEM wrapper around too-short DER (SEQUENCE claiming length).
    truncated.write_text(
        "-----BEGIN CERTIFICATE-----\nMAo=\n-----END CERTIFICATE-----\n",
        encoding="ascii",
    )
    with pytest.raises(CertParseError):
        pem_cert_not_after_epoch(truncated)

    binary = tmp_path / "binary.pem"
    binary.write_bytes(b"\xff\xfe\x00\x01-----BEGIN CERTIFICATE-----\n")
    with pytest.raises(CertParseError):
        pem_cert_not_after_epoch(binary)

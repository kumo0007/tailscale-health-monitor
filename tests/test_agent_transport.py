"""TLS verification, private CA, auth headers, no insecure fallback, no token leaks."""

from __future__ import annotations

import ssl
import urllib.error
from pathlib import Path

import pytest

from agent.safe_log import scrub_secrets
from agent.transport import (
    HttpsReportClient,
    TLSConfigurationError,
    TransportError,
    auth_headers,
    build_ssl_context,
)


def _secure_ctx() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def test_auth_headers_device_id_and_bearer() -> None:
    headers = auth_headers("a" * 32, "secret-token-value-xxxxxxxxxxxxxxxxxxxx")
    assert headers["X-Device-Id"] == "a" * 32
    assert headers["Authorization"] == "Bearer secret-token-value-xxxxxxxxxxxxxxxxxxxx"
    assert headers["Content-Type"] == "application/json"


def test_build_ssl_context_requires_verification(tmp_path: Path) -> None:
    missing = tmp_path / "missing-ca.pem"
    with pytest.raises(TLSConfigurationError, match="not found"):
        build_ssl_context(missing)

    ctx = build_ssl_context(None)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2


def test_https_only_url() -> None:
    with pytest.raises(TLSConfigurationError, match="https"):
        HttpsReportClient(
            "http://100.120.247.42:8443/v1/reports",
            device_id="a" * 32,
            device_token="t" * 48,
            tls_ca_file=Path("nope.pem"),
            ssl_context=_secure_ctx(),
        )


def test_tls_verification_remains_enabled(tmp_path: Path) -> None:
    client = HttpsReportClient(
        "https://100.120.247.42:8443/v1/reports",
        device_id="a" * 32,
        device_token="t" * 48,
        tls_ca_file=tmp_path / "ca.pem",
        ssl_context=_secure_ctx(),
    )
    assert client.verify_mode == ssl.CERT_REQUIRED
    assert client.check_hostname is True
    assert client.minimum_version == ssl.TLSVersion.TLSv1_2


def test_refuses_insecure_context(tmp_path: Path) -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with pytest.raises(TLSConfigurationError, match="verification disabled"):
        HttpsReportClient(
            "https://100.120.247.42:8443/v1/reports",
            device_id="a" * 32,
            device_token="t" * 48,
            tls_ca_file=tmp_path / "ca.pem",
            ssl_context=ctx,
        )


def test_refuses_hostname_verification_disabled(tmp_path: Path) -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = False
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    with pytest.raises(TLSConfigurationError, match="hostname verification disabled"):
        HttpsReportClient(
            "https://100.120.247.42:8443/v1/reports",
            device_id="a" * 32,
            device_token="t" * 48,
            tls_ca_file=tmp_path / "ca.pem",
            ssl_context=ctx,
        )


def test_refuses_tls_below_1_2(tmp_path: Path) -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    ctx.minimum_version = ssl.TLSVersion.TLSv1
    with pytest.raises(TLSConfigurationError, match="TLS minimum"):
        HttpsReportClient(
            "https://100.120.247.42:8443/v1/reports",
            device_id="a" * 32,
            device_token="t" * 48,
            tls_ca_file=tmp_path / "ca.pem",
            ssl_context=ctx,
        )


class _FakeResponse:
    def __init__(self, status: int = 204, body: bytes = b"") -> None:
        self.status = status
        self._body = body

    def read(self) -> bytes:
        return self._body

    def getcode(self) -> int:
        return self.status

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _FakeOpener:
    def __init__(self, handler) -> None:
        self._handler = handler
        self.last_request = None

    def open(self, request, timeout=None):
        self.last_request = request
        return self._handler(request, timeout)


def test_post_sets_auth_headers(tmp_path: Path) -> None:
    token = "super-secret-device-token-value-1234567890"
    opener = _FakeOpener(lambda req, timeout: _FakeResponse(204))
    client = HttpsReportClient(
        "https://100.120.247.42:8443/v1/reports",
        device_id="ab" * 16,
        device_token=token,
        tls_ca_file=tmp_path / "ca.pem",
        opener=opener,  # type: ignore[arg-type]
        ssl_context=_secure_ctx(),
    )
    result = client.post_report(b'{"ok":true}')
    assert result.status == 204
    req = opener.last_request
    header_map = {str(k).lower(): v for k, v in req.header_items()}
    assert header_map.get("x-device-id") == "ab" * 16
    assert header_map.get("authorization") == f"Bearer {token}"


def test_tls_error_is_not_retryable_and_no_fallback(tmp_path: Path) -> None:
    def boom(request, timeout):
        raise urllib.error.URLError(ssl.SSLCertVerificationError("certificate verify failed"))

    opener = _FakeOpener(boom)
    client = HttpsReportClient(
        "https://100.120.247.42:8443/v1/reports",
        device_id="a" * 32,
        device_token="token-should-not-appear-in-errors-xxxxxxxxxx",
        tls_ca_file=tmp_path / "ca.pem",
        opener=opener,  # type: ignore[arg-type]
        ssl_context=_secure_ctx(),
    )
    with pytest.raises(TransportError) as ei:
        client.post_report(b"{}")
    err = ei.value
    assert err.retryable is False
    assert client.verify_mode == ssl.CERT_REQUIRED
    assert "token-should-not-appear" not in str(err)


def test_network_failure_scrubs_token_from_message(tmp_path: Path) -> None:
    token = "leakable-token-value-abcdefghijklmnop"

    def boom(request, timeout):
        raise urllib.error.URLError(f"failed using {token}")

    opener = _FakeOpener(boom)
    client = HttpsReportClient(
        "https://100.120.247.42:8443/v1/reports",
        device_id="a" * 32,
        device_token=token,
        tls_ca_file=tmp_path / "ca.pem",
        opener=opener,  # type: ignore[arg-type]
        ssl_context=_secure_ctx(),
    )
    with pytest.raises(TransportError) as ei:
        client.post_report(b"{}")
    assert token not in str(ei.value)
    assert "[REDACTED]" in str(ei.value) or "network error" in str(ei.value)


def test_scrub_secrets_redacts_bearer() -> None:
    text = scrub_secrets("Authorization: Bearer abcdefghijklmnop", ["abcdefghijklmnop"])
    assert "abcdefghijklmnop" not in text
    assert "Bearer [REDACTED]" in text or "[REDACTED]" in text


def test_private_ca_file_passed_to_ssl_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ca = tmp_path / "ca.pem"
    ca.write_text("not-a-real-pem\n", encoding="utf-8")
    seen: dict[str, str] = {}

    def fake_create_default_context(cafile=None, **kwargs):
        seen["cafile"] = cafile
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.check_hostname = True
        return ctx

    monkeypatch.setattr(ssl, "create_default_context", fake_create_default_context)
    ctx = build_ssl_context(ca)
    assert seen["cafile"] == str(ca)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2


def test_tls_error_never_disables_verification(tmp_path: Path) -> None:
    def boom(request, timeout):
        raise ssl.SSLCertVerificationError("verify failed")

    opener = _FakeOpener(boom)
    client = HttpsReportClient(
        "https://100.120.247.42:8443/v1/reports",
        device_id="a" * 32,
        device_token="t" * 48,
        tls_ca_file=tmp_path / "ca.pem",
        opener=opener,  # type: ignore[arg-type]
        ssl_context=_secure_ctx(),
    )
    with pytest.raises(TransportError, match="TLS"):
        client.post_report(b"{}")
    assert client.verify_mode == ssl.CERT_REQUIRED
    assert client.check_hostname is True
    assert not hasattr(client, "disable_verification")

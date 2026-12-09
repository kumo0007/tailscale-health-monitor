"""HTTPS report transport with mandatory certificate verification."""

from __future__ import annotations

import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping
from urllib.parse import urlparse

from agent.safe_log import scrub_secrets


class TransportError(Exception):
    """Non-success HTTP or network failure (message must not contain tokens)."""

    def __init__(self, message: str, *, retryable: bool = False, status: int | None = None) -> None:
        super().__init__(message)
        self.retryable = retryable
        self.status = status


class TLSConfigurationError(TransportError):
    """TLS could not be configured securely; never falls back to insecure."""

    def __init__(self, message: str) -> None:
        super().__init__(message, retryable=False)


@dataclass(frozen=True)
class TransportResult:
    status: int
    body: bytes


def _assert_secure_ssl_context(ctx: ssl.SSLContext) -> None:
    """Reject CERT_NONE and disabled hostname verification (injected contexts included)."""
    if ctx.verify_mode != ssl.CERT_REQUIRED:
        raise TLSConfigurationError("refusing transport with verification disabled")
    if not ctx.check_hostname:
        raise TLSConfigurationError("refusing transport with hostname verification disabled")
    minimum = getattr(ctx, "minimum_version", None)
    if minimum is not None and minimum != ssl.TLSVersion.MAXIMUM_SUPPORTED:
        if minimum < ssl.TLSVersion.TLSv1_2:
            raise TLSConfigurationError("refusing transport with TLS minimum below 1.2")


def build_ssl_context(ca_file: Path | None) -> ssl.SSLContext:
    """Build a verifying SSL context (CERT_REQUIRED, hostname check, TLS 1.2+).

    Hostname verification cannot be disabled through this helper.
    """
    if ca_file is not None:
        if not ca_file.is_file():
            raise TLSConfigurationError(f"tls_ca_file not found: {ca_file}")
        try:
            ctx = ssl.create_default_context(cafile=str(ca_file))
        except ssl.SSLError as exc:
            raise TLSConfigurationError(f"failed to load CA file: {exc}") from exc
    else:
        ctx = ssl.create_default_context()
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    _assert_secure_ssl_context(ctx)
    return ctx


def auth_headers(device_id: str, device_token: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {device_token}",
        "X-Device-Id": device_id,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }


class HttpsReportClient:
    """POST reports to /v1/reports over verified HTTPS only."""

    def __init__(
        self,
        server_url: str,
        *,
        device_id: str,
        device_token: str,
        tls_ca_file: Path,
        opener: urllib.request.OpenerDirector | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        parsed = urlparse(server_url)
        if parsed.scheme != "https":
            raise TLSConfigurationError("server_url must be https://")
        self.server_url = server_url
        self.device_id = device_id
        self._device_token = device_token
        self.tls_ca_file = tls_ca_file
        self._ssl_context = ssl_context or build_ssl_context(tls_ca_file)
        _assert_secure_ssl_context(self._ssl_context)
        self._opener = opener or urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=self._ssl_context)
        )

    @property
    def verify_mode(self) -> ssl.VerifyMode:
        return self._ssl_context.verify_mode

    @property
    def check_hostname(self) -> bool:
        return bool(self._ssl_context.check_hostname)

    @property
    def minimum_version(self) -> ssl.TLSVersion:
        return self._ssl_context.minimum_version

    def post_report(self, body: bytes, *, extra_headers: Mapping[str, str] | None = None) -> TransportResult:
        headers = auth_headers(self.device_id, self._device_token)
        if extra_headers:
            headers.update(dict(extra_headers))
        request = urllib.request.Request(
            self.server_url,
            data=body,
            headers=headers,
            method="POST",
        )
        try:
            with self._opener.open(request, timeout=30) as response:
                status = int(getattr(response, "status", response.getcode()))
                data = response.read()
                if status >= 500:
                    raise TransportError(
                        f"server error HTTP {status}",
                        retryable=True,
                        status=status,
                    )
                if status >= 400:
                    raise TransportError(
                        f"client error HTTP {status}",
                        retryable=False,
                        status=status,
                    )
                return TransportResult(status=status, body=data)
        except TransportError:
            raise
        except ssl.SSLCertVerificationError as exc:
            raise TransportError(
                f"TLS verification failed: {scrub_secrets(str(exc))}",
                retryable=False,
            ) from exc
        except ssl.SSLError as exc:
            raise TransportError(
                f"TLS error: {scrub_secrets(str(exc))}",
                retryable=False,
            ) from exc
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            retryable = status >= 500 or status == 429
            raise TransportError(
                f"HTTP {status}",
                retryable=retryable,
                status=status,
            ) from exc
        except urllib.error.URLError as exc:
            reason = scrub_secrets(str(exc.reason), [self._device_token])
            if isinstance(exc.reason, ssl.SSLError):
                raise TransportError(
                    f"TLS error: {reason}",
                    retryable=False,
                ) from exc
            raise TransportError(
                f"network error: {reason}",
                retryable=True,
            ) from exc
        except OSError as exc:
            raise TransportError(
                f"network error: {scrub_secrets(str(exc), [self._device_token])}",
                retryable=True,
            ) from exc

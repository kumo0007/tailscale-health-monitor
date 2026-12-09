"""TLS context construction (no network bind)."""

from __future__ import annotations

import ssl
from pathlib import Path
from typing import Callable


def build_server_ssl_context(
    cert: Path | str,
    key: Path | str,
    *,
    context_factory: Callable[[int], ssl.SSLContext] | None = None,
) -> ssl.SSLContext:
    """Build a fail-closed server SSLContext requiring TLS 1.2+.

    Does not start a listener. ``context_factory`` is injectable for unit tests.
    """
    factory = context_factory or ssl.SSLContext
    ctx = factory(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
    return ctx

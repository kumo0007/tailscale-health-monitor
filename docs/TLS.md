# TLS (planning stub)

- Private CA supported; client trusts via `tls_ca_file` (PEM) or OS store.
- Server certificate **must** include **IP SAN** `100.120.247.42` if that address is in `server_url`.
- Add DNS SAN only if MagicDNS hostname is used in the URL.
- Certificate verification is **always required**; no insecure skip-verify option.
- Server SSL context requires **TLS 1.2+** (`server/tls_context.py`).
- Server refuses start if cert is missing, mismatched, unreadable, or expired (stdlib PEM/DER notAfter parse; no private CPython SSL APIs).
- Private key stays on Dev PC only; never copy to Client PC.
- Renewal: re-issue before expiry; replace server PEM; restart server; CA unchanged ⇒ client unchanged.

Client agent loads `tls_ca_file` into a verifying `SSLContext` with:

- `ssl.CERT_REQUIRED`
- `check_hostname=True` (injected contexts with hostname verification disabled are refused)
- `minimum_version = TLSv1_2`

Verification failures never disable checks or trigger insecure fallback. See `docs/AGENT.md`.

Phase 4 device provisioning records `tls_ca_file` in agent config but **does not** generate CA or server certificates. Certificate issuance remains a separately authorized DEPLOY step. See `docs/PROVISION.md`.

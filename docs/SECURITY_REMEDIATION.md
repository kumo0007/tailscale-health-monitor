# Phase 2 security remediation (2026-11-26)

Authorized seven-finding remediation (Phase 2 only). No listener, no deployment.

| Finding | Change |
|---------|--------|
| Health-token compare | `server/safe_compare.py` + `handle_health` — length-safe compare; always 401 on failure; never 500 |
| TLS minimum version | `server/tls_context.py` — `minimum_version = TLSv1_2` |
| Argon2 capacity race | `server/rate_limit.py` — `_SlotGate` with `asyncio.Lock` (no Semaphore private APIs) |
| Device timing | `server/devices.py` — one dummy Argon2id verify for unknown/revoked (same hasher/params) |
| Auth audit leak | `server/service.py` — generic audit `result=unauthorized` |
| Audit retention memory | `server/audit.py` — streaming rewrite via temp file + atomic replace |
| Cert expiry portability | `server/cert_expiry.py` — stdlib PEM/DER notAfter parser (no private `_ssl` API) |

## Phase 2 residual hardening (authorized follow-up)

| Item | Change |
|------|--------|
| Cert expiry success path | Parser unwraps `TBSCertificate` inside the Certificate SEQUENCE; static test PEMs under `tests/fixtures/` (public cert only, no private keys) |
| Argon2 cancel / slot release | Slot ownership is bound to `concurrent.futures.Future` completion (dedicated executor). Cancelling an awaiter does **not** free capacity while the worker thread still runs; release happens exactly once in the CF done callback. Cancelling a task does not terminate a running executor thread. |
| Audit NTFS ACL | Fail-closed, observable hardening: `AclHardeningError` on failure; `AuditLogger.log()` returns `False` and sets `last_acl_error` (never claims success when unprotected). Hardens audit **directory** and **file**; disables inheritance; grants operator `(M)`, SYSTEM/Administrators `(F)`; removes Everyone/Users; verifies postconditions; re-applies after retention replace. POSIX: file `0600`, dir `0700`. |
| Audit ACL startup | `AuditLogger.prepare()` creates/hardens/verifies dir + file **before** any append. `server.main.run` calls `prepare_audit_or_abort` **before** `TCPSite.start`. `log()` refuses writes unless `prepared`. Retention temps are hardened before content is written. |
| Runtime audit fail-closed | `AuditLogger.ready` gates health/report handling (service + app). Unavailable → HTTP 503 without paths/ACL details. `audit.log` False / ACL invalidation is honored. |
| Accept consistency | Process-local `asyncio.Lock` serializes replay check → `report_accept_intent` → `put_latest` → `replay.record` → `report_accepted` → 202. Concurrent same `report_id` → one 202, others 409. Final `report_accepted` only after commit. Guarantee is **single-process**, not multi-host. |

## Residual limitations

- Argon2id remains variable-cost; local side channels may still exist.
- Replay accept-then-crash gap unchanged (see `REPLAY_CRASH_SAFETY.md`).
- Share-level / parent-volume permissions remain operator-owned.
- Unit tests passing does **not** mean production-ready deployment.

## Tests

See `tests/test_security_remediation.py`, `tests/test_cert_expiry.py`, `tests/test_argon2_cancellation.py`, `tests/test_audit_acl.py`, plus the existing suite.

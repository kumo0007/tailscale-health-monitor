# Test-only certificate fixtures

Static, non-production X.509 certificates (public cert PEM only).

- No private keys.
- No production hostnames, tokens, or credentials.
- Used solely by unit tests for `server/cert_expiry.py`.

| File | Purpose | notAfter (UTC) |
|------|---------|----------------|
| `cert_valid.pem` | Unexpired success path | 2030-06-15T12:30:00Z |
| `cert_expired.pem` | Expired fail-closed path | 2021-03-01T00:00:00Z |
| `cert_boundary.pem` | Exact-second boundary | 2025-01-15T18:45:30Z |

Matching `*.meta` files record the expected epoch for assertions.

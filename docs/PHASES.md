# Implementation phases

| Phase | Status | Notes |
|-------|--------|-------|
| 0 Scaffold | Complete | Tree, docs, example configs only |
| 1 Shared schema & crypto helpers | Complete | schema / Argon2id / redaction + unit tests |
| 2 Server core | Complete | HTTPS API, auth, schema, replay, audit; tests use no live listeners |
| 3 Agent core | Complete | Visible consent-gated Windows console agent; mock tests only |
| 4 Provisioning CLI | Complete | Offline create/revoke device; agent config emit; mock/unit tests only |
| 5 Same-PC lab | Blocked | Needs explicit approval |
| 6 Two-PC verification | Blocked | Needs explicit approval |
| 7 Hardening | Blocked | Needs explicit approval |

Stop after each approved phase.

Phase 4 does **not** authorize production provisioning runs, certificate generation, deployment, listeners, or live network reporting.

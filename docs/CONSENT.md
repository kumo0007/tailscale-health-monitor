# Consent and revocation

## Client agent (Phase 3)

- Agent shows purpose and metric allowlist; user must type `YES` before any collection/reporting in a session.
- Non-secret config loads before consent; the device token is read and the HTTPS client is built **only after** successful `YES`.
- Consent file stores acceptance metadata and consent-text hash (**no tokens**).
- Consent is required on every process start (`YES`) and re-checked before every report iteration and during retry backoff.
- Client revoke (`STOP` / `QUIT` / `EXIT` / `REVOKE`, or session end): stop immediately; **no automatic reconnect**.
- If the interactive stdin watcher fails unexpectedly, the session requests stop (fail closed).
- A new session always requires a new explicit `YES`.

There is **no** remote consent API and **no** server-controlled agent behavior in v1.

## Server device revoke (Phase 2+)

- Server device status `revoked` / remove hash: subsequent POSTs return 401.
- Neither revocation path may silently reactivate the other side alone.

See also: `docs/AGENT.md` and `docs/PROVISION.md`.

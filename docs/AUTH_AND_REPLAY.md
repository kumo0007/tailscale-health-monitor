# Auth, retention, replay, abuse controls (planning stub)

## Tokens

- Generate high-entropy `device_id` + `device_token` offline (Phase 4 tooling).
- Server stores **Argon2id hash only** in `data/devices.json` (gitignored).
- Client holds bearer token in locked local secrets (gitignored).
- Rotation: replace hash on server, update client, restart agent.
- Revocation: set device `revoked`; client consent revoke is separate.

## Report retention (v1)

- Keep **only the latest accepted report per device**.
- Overwrite on success; no historical metric series.
- Never store tokens, Authorization headers, or raw credentials.

## Replay (survives restart)

- Persistent ledger `data/replay.jsonl` (or equivalent): `(device_id, report_id, seen_at)`.
- Retention **600 seconds**; cleanup on start and on accept; max **10000** entries.
- Duplicate → HTTP 409; audit `replay`.
- Within one server process, accept critical section is serialized (`asyncio.Lock`):
  replay check → `report_accept_intent` → latest store → replay record →
  `report_accepted` → HTTP 202. Concurrent same `report_id` yields one 202 and
  409 for the others. This does **not** synchronize multiple processes/hosts.

## Auth abuse protection (order)

1. Source-IP rate limit  
2. Request size limit (16 KiB)  
3. Cheap header shape checks  
4. Per-IP and per-device auth-failure limits  
5. Cap concurrent Argon2id verifications  
6. Only then Argon2id verify  
7. Schema / skew  
8. (Under accept lock) replay / intent audit / store latest / replay record / final accept audit  

Unauthenticated traffic must not drive unbounded Argon2 CPU use.
Argon2 runs **outside** the accept lock.

## Health

- `GET /v1/health/live` + `X-Health-Token` only.
- Success body: `{"ok":true}` only.
- Failed health auth always returns HTTP 401 (never 500), using length-safe compare.
- Health token is never written to responses or audit detail.

## Device verify timing

- Unknown/revoked paths still perform one Argon2id verify against a process-local dummy hash (same production parameters, same concurrency gate).
- HTTP bodies do not disclose unknown vs revoked vs bad_token.
- Audit auth failures use generic `result=unauthorized`.
- Residual: Argon2id is variable-cost; sophisticated local timing may remain.

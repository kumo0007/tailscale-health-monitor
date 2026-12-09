# Windows client agent (Phase 3)

Visible, consent-gated console agent that pushes read-only health reports to the THM server.

**Phase 3 implements the agent only.** It does not authorize deployment, live connectivity, or production credential provisioning (Phase 4).

## What this agent is

- A **visible Windows console** process (`python -m agent`)
- **Outbound-only** HTTPS `POST /v1/reports`
- **Consent-gated** (type `YES` before any report)
- **Stoppable** immediately by typing `STOP` (also `QUIT` / `EXIT` / `REVOKE`)

## What this agent is not

- Not a Windows service
- Not an administrator-required installer
- Not hidden, background, stealth, or auto-start
- Not a remote command channel (no shell, files, process kill, power)
- Not a process-list collector

## Manual start / stop

```powershell
cd E:\project\tailscale-health-monitor
.\.venv\Scripts\Activate.ps1

# Required: placeholders until Phase 4 provisions real values
$env:THM_DEVICE_ID = "<32-hex-device-id>"
$env:THM_DEVICE_TOKEN = "<high-entropy-token>"
$env:THM_TLS_CA_FILE = "E:\project\tailscale-health-monitor\certs\ca.pem"

python -m agent --config config\agent.example.json
```

1. Read the on-screen consent text.
2. Type `YES` (all caps) to begin reporting.
3. Type `STOP` and press Enter to revoke consent and exit immediately.
4. Closing the console window also ends the session.
5. Starting again requires a **new** `YES` — there is no automatic reconnect after stop/revoke.

Single-shot (still requires `YES`):

```powershell
python -m agent --config config\agent.example.json --once
```

## Configuration

Prefer environment variables for secrets. Never commit real tokens or private keys.

| Variable / field | Purpose |
|------------------|---------|
| `THM_SERVER_URL` / `agent.server_url` + `report_path` | Must resolve to `https://…/v1/reports` (default host `100.120.247.42:8443`) |
| `THM_DEVICE_ID` / `agent.device_id` | Provisioned device id (Phase 4) |
| `THM_DEVICE_TOKEN` / `agent.device_token` | Provisioned bearer token (Phase 4); never logged |
| `THM_TLS_CA_FILE` / `agent.tls_ca_file` | Private CA PEM for server cert verification |
| `THM_CONSENT_FILE` / `security.consent_file` | Local consent metadata (no tokens) |
| `THM_REPORT_INTERVAL_SECONDS` | Seconds between successful report cycles |
| `THM_MAX_ATTEMPTS` | Bounded retry attempts for transient failures |
| `THM_INITIAL_BACKOFF_SECONDS` / `THM_MAX_BACKOFF_SECONDS` | Exponential backoff bounds |

Example file: `config/agent.example.json`.

**Phase 4** provides `python -m provision` for offline device id/token minting and agent config emission (see `docs/PROVISION.md`). Certificate issuance remains separate. Reporting destination is pinned to `https://100.120.247.42:8443/v1/reports`. Do not point at a live server until separately authorized.

## Explicit consent workflow

1. Agent prints purpose, metric allowlist, and non-goals.
2. User types `YES` — only then may collection/reporting begin.
3. Consent metadata (accepted flag, UTC time, consent-text hash) may be written to `consent_file` (**never** the device token).
4. Before every report and during backoff, consent is re-checked.
5. `STOP` / revoke writes `revoked=true`, stops the loop, and does **not** reconnect.
6. A new process/session must obtain a new `YES`.

There is no remote consent and no server-controlled agent behavior.

## Read-only collection scope

Collected (allowlist only):

- OS name, version, build, architecture
- Hostname
- System uptime (seconds)
- CPU percent
- Memory total/used bytes
- Disk mount, total/used bytes

Excluded: process lists, running applications, command lines, files, credentials, browser data, and any non-allowlisted fields. Schema version remains **1**; unknown fields are rejected.

## Reporting protocol

- Endpoint: `POST https://100.120.247.42:8443/v1/reports`
- HTTPS only; certificate verification **always** enabled
- Trust private CA via `tls_ca_file` when provided
- Auth: `Authorization: Bearer <device_token>` and `X-Device-Id: <device_id>`
- Payload: shared v1 JSON, max **16 KiB**
- Fresh `report_id` (UUID v4) and UTC `created_at` per report
- Bounded retry/backoff for transient network/HTTP 5xx/429 only
- TLS verification failures are **not** retried insecurely and never disable verification
- No server-to-client commands

## TLS and CA

- `ssl.CERT_REQUIRED`, hostname verification required, TLS minimum 1.2
- Injected SSL contexts that disable verify or hostname checks are refused
- Private CA: load PEM with `ssl.create_default_context(cafile=…)`
- Missing/unreadable CA → hard configuration error
- After TLS errors, verification remains enabled (no `verify=False` fallback)

## Consent and STOP behavior

- Non-secret settings (`server_url`, `device_id`, TLS CA path, intervals, consent path) load before the consent prompt
- The **device token is not read** from env/config credential sources until after successful `YES`
- HTTPS client is constructed only after consent **and** successful credential load
- Declining consent exits without reading the token or creating the transport client
- Typing `STOP` / `QUIT` / `EXIT` / `REVOKE` revokes immediately
- If the stdin watcher hits an unexpected error, the session requests stop (fail closed) rather than continuing without interactive revoke

**Residual:** When non-secret settings come from a combined JSON file that also contains `device_token`, the JSON parser may transiently observe that key while building public settings; the token is not retained on `AgentPublicConfig`. Prefer `THM_DEVICE_TOKEN` or a secrets-only file for stricter separation.

## Retry behavior

- Default: up to 5 attempts, exponential backoff from `initial_backoff_seconds` capped by `max_backoff_seconds`
- Non-retryable: TLS failures, HTTP 4xx (except policy may treat 429 as retryable)
- Consent withdrawal / `STOP` cancels further attempts and backoff waits

## Production credentials

**Not part of Phase 3.** Use Phase 4 provisioning for real `device_id`, `device_token`, and CA/server certificates. Do not commit secrets.

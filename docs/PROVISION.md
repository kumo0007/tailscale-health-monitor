# Device provisioning (Phase 4)

Offline local tooling to mint device credentials and update the server registry.

**This phase implements the provisioning CLI and tests only.** It does **not** authorize running provisioning against production data, starting the server/agent, live network use, or deploying.

## What Phase 4 does

- Mint `device_id` (`secrets.token_hex(16)` → 32 hex chars) and `device_token` (`secrets.token_urlsafe(32)`)
- Normalize device IDs to lowercase hex on create/load/revoke (case-variant duplicates rejected)
- Validate shapes via existing `token_shape_ok`
- Store **Argon2id hash only** in `data/devices.json` (production parameters: 64 MiB, time=3, parallelism=1)
- Support device revocation (`status: revoked`)
- Atomically replace the registry (temp + `os.replace`); ACL-harden parent directory and file; **fail closed** with atomic rollback if ACL hardening fails
- Optionally write a client agent config (includes plaintext token once on disk for transfer)
- Print `device_id` + plaintext token **once** to stdout only after registry success and successful agent-out (when requested)

## Consistency guarantees (honest)

`create-device` is **not** a multi-file filesystem transaction across `devices.json` and agent-out.

Actual guarantees:

1. Registry writes use temp + `os.replace` (single-file atomic replace).
2. If `--agent-out` fails after the registry was updated, the new device is **revoked** (compensating action) so it is not left **active**. Pre-existing entries are preserved.
3. The plaintext token is **not** printed until registry success and, when `--agent-out` is set, successful agent config write.
4. If compensating revoke also fails, the CLI reports that explicitly (no secrets in the message). Manual revoke may be required.
5. Registry ACL rollback restores the previous file bytes via temp + harden + `os.replace` (not in-place `write_bytes`).

## Temporary credential-file limitations

Agent config writing:

1. Creates an empty temp file in the destination directory.
2. Applies ACL hardening **before** writing plaintext token bytes.
3. Writes content, re-hardens, then `os.replace`s into the final path.
4. Removes the temp path on ordinary failures.

**Crash/kill residual:** A hard process kill after plaintext is written to the temp file but before cleanup/`replace` may leave a temp file containing the token. THM does **not** claim secure deletion of plaintext from disk or memory.

## Directory ACLs

Sensitive parent directories (`data/` for the registry, agent-out parent) are created and hardened with `harden_audit_path(..., is_dir=True)` before writing secrets/registry files. Failure fails closed.

## Commands

```powershell
cd E:\project\tailscale-health-monitor
.\.venv\Scripts\Activate.ps1

# Only when separately authorized to write real data/:
python -m provision create-device `
  --devices-file data\devices.json `
  --agent-out agent.secrets.json `
  --tls-ca-file certs\ca.pem

python -m provision revoke-device `
  --devices-file data\devices.json `
  --device-id <32-hex-id>
```

- `--show-token` is the default. Use `--no-show-token` only with `--agent-out`.
- Transfer the token / `agent.secrets.json` to the client out-of-band over a secure channel.

`agent.secrets.json` is gitignored. Never commit it.

## Agent configuration output

- Approved server base `https://100.120.247.42:8443` + `/v1/reports`
- `device_id` / `device_token`
- Explicit `tls_ca_file`
- `never_disable_cert_verification: true`
- **No** `health_token` or insecure TLS skip-verify fields

## Destination trust

Pinned to `https://100.120.247.42:8443/v1/reports`. Arbitrary hosts rejected.

## TLS trust

- Agent config records HTTPS + CA path only; cert issuance is separate (`docs/TLS.md`).

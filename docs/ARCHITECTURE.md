# THM architecture (Phase 0 stub)

Push-only health reports over verified HTTPS on Tailscale.

```text
Client PC 100.72.182.20          Dev PC 100.120.247.42:8443
  visible agent                    HTTPS API (Tailscale bind only)
  consent gate                     size/IP/auth-fail limits → Argon2id
  collectors (readonly)            schema allowlist + replay ledger
  POST /v1/reports                 latest report overwrite only
                                   audit JSONL (no secrets)
```

See the approved planning conversation for full security model. Implementation begins at Phase 1 only after explicit approval.

## Explicit non-goals

Discord, remote commands, shell, file transfer, process termination, power control, persistence, stealth, mTLS (v1), process lists, server-to-client command channel.

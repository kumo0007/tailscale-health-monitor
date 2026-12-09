# Tailscale Health Monitor 


Consent-based, **read-only** system health reporting between two Windows PCs over **Tailscale** using **verified HTTPS**.

This repository is **independent** of `Discord-RAT-Tool`. Do not copy runtime code, configs, secrets, or ports from that project.

## Installation Guide

1. Clone this repository.
2. Open the project folder.
3. Follow the setup instructions.
4. Configure your environment.
5. Run the application.

## Contribution

Contributions and suggestions are welcome!

## Project Overview

Tailscale Health Monitor helps monitor
system health across connected devices.

## Features

- Health monitoring
- System status reporting
- Secure connectivity
- Easy configuration

## v1 scope

| In scope | Out of scope |
|----------|----------------|
| Outbound HTTPS reports from a visible client agent | Discord / remote command channel |
| OS, hostname, uptime, CPU, memory, disk metrics | Process lists, shell, files, kill, power |
| Per-device high-entropy token (server stores Argon2id hash only) | mTLS (deferred) |
| Explicit local consent; revoke stops reporting | Persistence, stealth, concealed execution |
| Latest report per device only | Historical metric retention |
| Server bind to Tailscale IP `:8443` only | Public bind (`0.0.0.0`) |

## Topology (lab)

| Role | Tailscale IP | Component |
|------|--------------|-----------|
| Server (Dev PC) | `100.120.247.42` | HTTPS API on port **8443** |
| Client PC | `100.72.182.20` | Visible console agent (outbound only) |

## Repository layout

- `server/` — HTTPS report API (Phase 2)
- `agent/` — visible Windows console agent (Phase 3)
- `provision/` — offline device provisioning CLI (Phase 4)
- `shared/` — schema / crypto / redaction helpers (Phase 1)
- `tests/` — unit and mocked integration tests (no live network)
- `config/` — **example** configs only (no real secrets)
- `docs/` — planning and runbook stubs
- `certs/`, `data/`, `logs/` — local only; gitignored contents

## Phase status

**Phase 0 (scaffold)** — complete.  
**Phase 1 (shared schema & crypto)** — complete (`shared/`, unit tests).  
**Phase 2 (server core)** — complete (`server/`; tests do not open listeners).  
**Phase 3 (agent core)** — complete (`agent/`; visible consent-gated console; mock tests only).  
**Phase 4 (provisioning CLI)** — complete (`provision/`; offline device mint/revoke + agent config emit; unit tests only).  
**Phase 5+** — not started; requires separate explicit approval (lab, two-PC, etc.).

Do not run `python -m server.main` until deployment is explicitly approved.  
Do not perform live agent→server reporting until separately authorized.  
Do not run provisioning against production data or generate TLS certs until separately authorized.

Standalone Windows agent executable build: `docs/AGENT_EXE.md` / `scripts/build-agent-exe.ps1`
(secrets and `ca.pem` remain external; never bundled).

Agent setup: [`docs/AGENT.md`](docs/AGENT.md). Provisioning: [`docs/PROVISION.md`](docs/PROVISION.md).

```powershell
cd E:\project\tailscale-health-monitor
.\.venv\Scripts\Activate.ps1
pytest
```

## Non-negotiables

- Never disable TLS certificate verification.
- Never store plaintext device tokens on the server.
- Never retain historical metric reports in v1 (latest only).
- Never log tokens, `Authorization` headers, or full credentials.
# tailscale-health-monitor
# tailscale-health-monitor
# tailscale-health-monitor

# THM agent standalone executable (Windows)

Build a visible-console `thm-agent.exe` that runs the Phase 3 agent without a
local Python install. **Secrets and the public CA stay external** — they are
never embedded in the binary.

## Build (on the Dev PC)

```powershell
cd E:\project\tailscale-health-monitor
.\.venv\Scripts\Activate.ps1
powershell -File scripts\build-agent-exe.ps1
```

Output: `dist\thm-agent.exe`

Equivalent manual command:

```powershell
python -m pip install -r requirements-build.txt
python -m PyInstaller --noconfirm --clean packaging\thm-agent.spec
```

## Client PC layout

Place files in one directory (example):

```text
C:\THM\
  thm-agent.exe          # from dist\
  agent.secrets.json     # from provision --agent-out (contains device token)
  certs\
    ca.pem               # public CA only (copy certs\ca.pem from the server PC)
  data\                  # created at runtime for consent metadata
```

Notes:

- Copy **only** the public CA (`ca.pem`). Never copy `server-key.pem` or `certs\private\ca-key.pem`.
- Keep `agent.secrets.json` ACL-restricted on the client; do not commit it.
- Default frozen config path: `agent.secrets.json` beside the `.exe` (or pass `--config`).
- Relative `tls_ca_file` values (e.g. `certs\ca.pem`) resolve from the config file’s directory (project-style layout).

## Run on the client (manual)

```powershell
cd C:\THM
.\thm-agent.exe
# type YES to consent; type STOP to revoke and exit
```

Single report after consent:

```powershell
.\thm-agent.exe --once
```

## Security invariants (unchanged)

- Visible console (`console=True`)
- Explicit `YES` consent before any report
- `STOP` / `QUIT` / `EXIT` / `REVOKE` stop immediately
- Read-only metric allowlist only
- HTTPS with certificate verification always required
- Pinned destination `https://100.120.247.42:8443/v1/reports`
- TLS minimum 1.2

# Deploy sequence (planning stub — not authorized to execute)

1. Phase 1–4 implementation (separate approvals).
2. Create private CA + server cert with IP SAN `100.120.247.42` (separate approval).
3. Place server cert/key only on Dev PC; CA PEM on both (client `tls_ca_file`).
4. Provision device: print token once; store Argon2id hash on server; deliver token to client out-of-band.
5. Start server on `100.120.247.42:8443` only (separate approval).
6. Run visible agent on Client PC; complete consent; confirm report.
7. Test consent revoke and server device revoke independently.

Do not open public ports. Prefer Tailscale-only firewall rules when that step is authorized.

# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.
Instead, use GitHub's **Private Vulnerability Reporting** ("Security" → "Report a vulnerability") or contact the maintainers directly with:

- Affected version / commit
- Minimal reproduction steps
- Impact assessment

We aim to acknowledge reports within 72 hours and ship fixes promptly.

## Threat Model & Protections

Keyweir is designed to protect API keys and external credentials from:

1. **LLM context / transcript leakage**: Real keys never enter prompts, MCP tool results, `mcp.json`, or stdout/stderr. Responses (including SSE streams) pass through a rolling-buffer scrubber handling raw, URL-encoded, Base64, and JSON-escaped variants.
2. **Over-privileged / runaway agents**: Scoped grants restrict allowed handles, upstream hosts, HTTP methods, requests/min, total requests, estimated USD budget, and TTL, with an instant global kill switch (`keyweir halt`).
3. **SSRF & credential exfiltration**: Upstream requests require HTTPS, resolve DNS before connecting, block private/loopback/link-local/metadata IP ranges (including IPv4-mapped IPv6), disable automatic HTTP redirects, and fail closed when no host allowlist is configured.
4. **Local disk exposure**: Vault contents (including handle names and notes) are encrypted with AES-256-GCM + `scrypt` (N=32768, r=8, p=1) and written atomically with restrictive file permissions (`0o600` on POSIX, user-only `icacls` best-effort on Windows).
5. **Localhost dashboard attacks**: The UI binds exclusively to `127.0.0.1`, gates every `/api/*` call behind a CSPRNG ephemeral session token (`#fragment` delivery), rejects cross-origin browser requests, and sets strict CSP + `X-Frame-Options: DENY`.

## Explicit Non-Goals

- Keyweir does **not** defend against a fully compromised host OS running malware under the same user account while the vault is unlocked in memory.
- `--trust-device` trades passphrase prompts for convenience by storing the unlock key with user-only filesystem permissions; omit `--trust-device` if you want passphrase-gated unlocks.
- Token-cost budgeting is conservative and estimated from response `usage` metadata; always keep provider-side hard billing caps enabled as defense-in-depth.

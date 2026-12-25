# Changelog

All notable changes to [dev-piyushrawat/keyweir](https://github.com/dev-piyushrawat/keyweir) are documented in this file.

## 0.1.0 — Initial Release

- **Encrypted Local Vault**: AES-256-GCM + `scrypt` vault encrypting all secrets, handles, notes, and grants at rest with atomic writes and buffer zeroing.
- **Zero-Leak Secret Scanner**: Detects 20+ provider token formats plus linear-time $O(n)$ entropy-scored assignment parsing across workspaces and AI editor configs (Claude, Cursor, Gemini, Codex, Windsurf, VS Code, OpenCode), with realpath `allowedScanRoots` enforcement and collision-safe `--migrate`.
- **Scoped Agent Grants & Proxy**: Ephemeral SHA-256-hashed `kw_ag_...` tokens with explicit zero-vs-`"unlimited"` numeric caps, cross-process `QuotaLedger` reservations, host/secret/method allowlists, strict wildcard rules, DNS-pinned SSRF guard, default-port and userinfo rejection, `Host`/forwarding-header hardening, shared bounded decompression (`gzip`/`deflate`/`br`), streaming/binary/encoding scrubbing (including `kw_ag_...` tokens and UTF-16BE), abort/backpressure cleanup, and fail-closed vault-deletion kill switch.
- **Subprocess Injector (`keyweir run`)**: Allowlisted minimal child environment (`shell: false`) resolving `kwref://` handles strictly into child RAM with live stdout/stderr scrubbing.
- **Tamper-Evident Audit Log**: Append-only HMAC-SHA256 chained `audit.jsonl` with 32-byte key, `.audit.anchor` head tracking, $O(1)$ reverse-seek appends, expanded query-key scrubbing, and `keyweir audit verify`.
- **MCP Server, Sync & Plugin Bridge**: Zero-dependency stdio JSON-RPC 2.0 MCP server, pinned-command AI client sync with encrypted vault-key backups, starter bridges (`blender-headless`, `godot-cli`, `rest-api`, `script-runner`), constructor validation, normalized executable blocking/allowlisting, stack-based ReDoS checks, embedded CLI flag guards, junction-safe path sandboxing, out-of-band single-use CSPRNG confirmation tokens (bounded), and hardened OpenAPI 3.x → MCP converter.
- **Local Web Dashboard (`keyweir ui`)**: Zero-CDN dark-mode dashboard on `127.0.0.1` protected by expiring `#fragment` session token, strict `Host`/port-pinned `Origin` checks, `allowedScanRoots`-scoped scan and client detection, and per-response nonce-only CSP (zero `'unsafe-inline'`).

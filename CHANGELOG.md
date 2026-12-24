# Changelog

## 0.1.0 — Initial Release

- **Encrypted Local Vault**: AES-256-GCM + `scrypt` vault encrypting all secrets, handles, notes, and grants at rest with atomic writes and buffer zeroing.
- **Zero-Leak Secret Scanner**: Detects 20+ provider token formats plus entropy-scored assignments across workspaces and AI editor configs (Claude, Cursor, Gemini, Codex, Windsurf, VS Code, OpenCode) without ever printing raw values.
- **Scoped Agent Grants & Proxy**: Ephemeral SHA-256-hashed `kw_ag_...` tokens with host/secret/method allowlists, sliding-window rate limits, estimated USD budget caps, TTLs, SSRF guard, redirect blocking, streaming SSE/text scrubbing, and instant global kill switch.
- **Subprocess Injector (`keyweir run`)**: Resolves `kwref://` handles strictly into child RAM (`shell: false`) with live stdout/stderr scrubbing.
- **Tamper-Evident Audit Log**: Append-only HMAC-SHA256 chained `audit.jsonl` with `keyweir audit verify`.
- **MCP Server, Sync & Plugin Bridge**: Zero-dependency stdio JSON-RPC 2.0 MCP server, one-click AI client config sync/migration with timestamped backups, starter bridges (`blender-headless`, `godot-cli`, `rest-api`, `script-runner`), path sandboxing, confirmation gates, and OpenAPI 3.x → MCP converter.
- **Local Web Dashboard (`keyweir ui`)**: Zero-CDN dark-mode dashboard on `127.0.0.1` protected by ephemeral hash-fragment session token, origin check, and strict CSP.

<p align="center">
  <img src="assets/banner.svg" alt="Keyweir — Zero-Trust Local AI Key Vault, Proxy, MCP Sync & Plugin Bridge" width="100%" />
</p>

<p align="center">
  <strong>Zero-trust local API key vault, scoped HTTP proxy, MCP config sync, and plugin bridge for AI agents.</strong><br/>
  Zero Docker. Zero cloud. <strong>Zero runtime dependencies.</strong>
</p>

<p align="center">
  <a href="https://github.com/dev-piyushrawat/keyweir/actions/workflows/ci.yml"><img src="https://github.com/dev-piyushrawat/keyweir/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/node-%3E%3D20.11.0-339933.svg" alt="Node.js >= 20.11.0" />
  <img src="https://img.shields.io/badge/runtime%20deps-0-brightgreen.svg" alt="Zero runtime dependencies" />
</p>

<p align="center">
  <a href="#30-second-quickstart">Quickstart</a> •
  <a href="#why-keyweir">Why Keyweir</a> •
  <a href="#plugin--3dgame-mcp-bridge">Plugin &amp; 3D/Game Bridge</a> •
  <a href="#cli-reference">CLI</a> •
  <a href="#security-model">Security Model</a>
</p>

---

## The Problem

Every AI developer now juggles **Claude Code, Cursor, Gemini CLI, Codex, Windsurf, VS Code MCP**, custom automations, and 3D/game scripts. Right now:

- Plaintext API keys live inside `.env`, `~/.cursor/mcp.json`, `~/.claude.json`, and random scripts where any agent can read, echo, or commit them.
- A runaway agent loop can burn through your API budget overnight.
- Copying MCP configs and keys across 5 editors is tedious and error-prone.
- Most "AI gateways" expect Docker, Postgres, Redis, and a Kubernetes cluster.

**Keyweir** is a single, local-first TypeScript/Node package with **zero runtime dependencies** that locks down your keys behind an engineered gate (*a weir*): agents get scoped handles (`kwref://openai`) and ephemeral tokens (`kw_ag_...`), while your real keys stay encrypted at rest and never enter an LLM's context window.

---

## Architecture

```mermaid
flowchart LR
  Agent["AI Agent\n(Claude Code / Cursor / Gemini / Script)"] -->|"kw_ag_... scoped token\n(never sees real key)"| Gate["Keyweir Local Gate\n(127.0.0.1)"]
  Gate --> Policy["Policy Engine\n• Host allowlist\n• Rate limit & USD cap\n• Kill switch\n• SSRF guard"]
  Vault[("Encrypted Vault\nAES-256-GCM + scrypt")] -.->|"In-memory inject\n(outbound only)"| Gate
  Policy --> Upstream["Upstream APIs\nOpenAI / Anthropic / Gemini\nGitHub / Meshy / Tripo / Custom"]
  Upstream --> Scrub["Streaming Scrubber\n(raw + URL + Base64 + SSE chunks)"]
  Scrub -->|"[REDACTED:keyweir:...]"| Agent
  Gate --> Audit[("HMAC-Chained\nAudit Log")]
  Gate --> Bridge["Sandboxed MCP Bridge\nBlender • Godot • REST • Scripts"]
```

---

## Why Keyweir

| Capability | Plain `.env` / `mcp.json` | Enterprise Docker Gateways | **Keyweir** |
|---|:---:|:---:|:---:|
| Encrypted local vault (AES-256-GCM + scrypt) | ❌ | ⚠️ External DB | ✅ Single local file |
| Zero Docker / zero cloud / zero runtime deps | ✅ | ❌ Heavy stack | ✅ **0 runtime deps** |
| Scoped agent tokens (`kw_ag_...`) + TTL | ❌ | ✅ | ✅ Built-in |
| Hard rate limits, USD budget cap & kill switch | ❌ | ✅ | ✅ Built-in |
| Split-chunk SSE / stdout secret scrubbing | ❌ | ⚠️ Partial | ✅ Rolling-buffer scrubber |
| SSRF guard (blocks RFC1918, `169.254.169.254`, non-HTTPS) | ❌ | ⚠️ Manual | ✅ On by default |
| One-command leak scanner + AI editor MCP sync | ❌ | ❌ | ✅ `scan` + `sync --migrate` |
| OpenAPI / Blender / Godot / Script → MCP bridge | ❌ | ❌ | ✅ Built-in templates |
| Local web dashboard (offline, session-token gated) | ❌ | ✅ | ✅ `keyweir ui` |

---

## 30-Second Quickstart

Requires Node.js `>= 20.11.0`.

```bash
# 1. Scan your project & AI editor configs for leaked plaintext keys (read-only!)
npx keyweir scan . --ai-configs

# 2. Initialize your encrypted local vault
npx keyweir init

# 3. Seal real API keys into the vault
npx keyweir set openai
npx keyweir set github
npx keyweir set meshy

# 4. Mint a least-privilege scoped grant for an agent
npx keyweir grant create claude-code --secrets openai,github --rpm 60 --budget 5 --ttl 24h

# 5. Launch the local zero-leak proxy + live dark-mode web dashboard
npx keyweir ui
```

Point any unmodified SDK at Keyweir — **no code changes needed**:

```bash
OPENAI_BASE_URL=http://127.0.0.1:4747/v1/proxy/openai/v1
OPENAI_API_KEY=kw_ag_YOUR_SCOPED_GRANT
```

Or run any local tool / script / game build with keys injected strictly in RAM and stdout/stderr scrubbed live:

```bash
npx keyweir run --grant claude-code --env MESHY_API_KEY=meshy -- node my-asset-script.mjs
```

---

## One-Click AI Client Sync

Automatically detects **Claude Desktop, Claude Code, Cursor, Gemini CLI, Windsurf, and VS Code MCP**, backs up existing configs into `~/.keyweir/backups/`, registers the `keyweir` stdio MCP server, and optionally migrates plaintext API keys inside other MCP servers into `kwref://` handles:

```bash
# Preview first (no writes)
npx keyweir sync --migrate --dry-run

# Apply with automatic timestamped backups
npx keyweir sync --migrate
```

---

## Plugin & 3D/Game MCP Bridge

Turn any local CLI, game engine, 3D pipeline, or REST API into a **schema-validated, path-confined, zero-shell-injection MCP tool** in seconds:

```bash
# Starter templates: blender-headless, godot-cli, rest-api, script-runner
npx keyweir bridge init --template blender-headless --out blender.bridge.json
npx keyweir bridge init --template godot-cli --out godot.bridge.json
npx keyweir bridge init --template rest-api --out meshy.bridge.json

# Or convert any OpenAPI 3.x spec straight into a vault-backed MCP bridge!
npx keyweir bridge from-openapi examples/sample-openapi.json --secret meshy --out api.bridge.json

# Serve it to Claude Code / Cursor / Gemini CLI as a scoped MCP server
npx keyweir mcp --grant asset-bot --bridge blender.bridge.json
```

Bridge guardrails:
- Arguments are passed as literal `argv` arrays (`shell: false`) — shell metacharacters like `; rm -rf` stay harmless data.
- `path` parameters are sandboxed inside `workspaceRoot` — `../../` traversal is rejected.
- Destructive tools support `requireConfirm: true` (two-step dry-run + single-use CSPRNG confirm token printed out-of-band to stderr by default).
- HTTP actions use vault secret handles, strict host allowlists, SSRF blocking, and response scrubbing.

See ready-to-use manifests in [`examples/`](examples/).

---

## Built-In MCP Tools

When running `keyweir mcp`, agents receive:
- `keyweir_list_handles` — lists handle names, providers, masked fingerprints, and allowed hosts (**never values**)
- `keyweir_usage_status` — kill-switch state + remaining request/budget quotas
- `keyweir_http_request` — blind authenticated HTTP call via grant policy + SSRF guard + scrubber
- `keyweir_scan_path` — scans a folder/file for leaked keys and returns masked findings only
- Plus every tool mounted from `--bridge <manifest.json>`

---

## CLI Reference

| Command | Description |
|---|---|
| `keyweir init [--trust-device] [--force]` | Create encrypted AES-256-GCM vault in `~/.keyweir/vault.enc.json` |
| `keyweir set <handle> [--hosts a,b] [--provider p]` | Seal or rotate an API key (hidden TTY prompt) |
| `keyweir list [--json]` | List masked handles & fingerprints (never values) |
| `keyweir rm <handle>` | Remove a secret handle and prune it from grants |
| `keyweir scan [dir] [--ai-configs] [--fail-on-leak] [--migrate]` | Detect exposed keys in repos and editor configs |
| `keyweir grant create <name> --secrets a,b [--rpm N] [--budget USD] [--ttl 24h]` | Mint a SHA-256-hashed scoped agent token |
| `keyweir grant list` / `revoke <id-or-name>` | Inspect or instantaneously revoke grants |
| `keyweir run [--grant g] [--env VAR=handle] -- <cmd> [args...]` | Inject secrets in RAM & scrub stdout/stderr |
| `keyweir proxy [--port 4747]` | Start loopback zero-leak HTTP proxy (`/v1/proxy/<handle>/*` & `/v1/relay`) |
| `keyweir ui [--port 4748] [--proxy-port 4747]` | Start proxy + hardened local web dashboard |
| `keyweir mcp [--grant g] [--bridge file]` | Start stdio JSON-RPC 2.0 MCP server |
| `keyweir sync [--client id] [--migrate] [--dry-run]` | Sync Keyweir into AI editors & migrate plaintext MCP keys |
| `keyweir bridge init / from-openapi / validate` | Generate & validate plugin/game/3D/API MCP manifests |
| `keyweir halt [--reason text]` / `resume` | Global emergency kill switch |
| `keyweir audit [verify]` | Inspect logs or verify HMAC integrity chain |

---

## Security Model

- **Vault encryption**: AES-256-GCM with per-write CSPRNG 12-byte IV, `scrypt` KDF (N=32768, r=8, p=1), and AAD binding `(version, vaultId)`. Entire secret map (including names & notes) is encrypted.
- **Grant tokens**: CSPRNG `kw_ag_...` tokens are shown once and persisted strictly as SHA-256 digests compared via `crypto.timingSafeEqual`.
- **Anti-exfiltration & SSRF**: Outbound proxy enforces HTTPS-only, rejects loopback/RFC1918/link-local/cloud-metadata IPs (including IPv4-mapped IPv6), validates local `Host` headers, disables automatic redirects, pins resolved DNS IPs, strips client auth/forwarding headers, enforces safe `gzip`/`deflate`/`br` decompression and UTF-16LE/BE/charset/BOM validation across Proxy/MCP/Bridge, and fails closed if no `allowedHosts` are set.
- **Dashboard hardening**: Binds strictly to `127.0.0.1`, requires an ephemeral session token delivered via URL `#fragment` (or session cookie), rejects cross-origin browser requests, sends a nonce-only CSP (no `unsafe-inline`) + `X-Frame-Options: DENY`, and **never** returns plaintext secrets from any endpoint.
- **Tamper-evident logs**: Every event is appended to `audit.jsonl` chained with HMAC-SHA256 and tracked by `.audit.anchor` (with query-parameter secret scrubbing); run `keyweir audit verify` to detect edits, truncation, or anchor removal. (Note: a same-user attacker with full write access to `~/.keyweir` can remove both files across restarts unless events are forwarded externally.)

See [SECURITY.md](SECURITY.md) for full threat model, non-goals, and responsible disclosure.

---

## Local Development

```bash
git clone https://github.com/dev-piyushrawat/keyweir.git
cd keyweir
npm install       # installs only 2 devDeps: typescript & @types/node
npm test          # builds & runs the full node:test suite
npm run scan:self # dogfoods Keyweir's own leak scanner against this repo
```

---

## Roadmap

- [x] Optional OS keychain adapters (macOS Keychain, Windows DPAPI, Linux Secret Service)
- [ ] Local OpenAI-compatible multi-provider fallback & automatic failover routing
- [ ] Interactive `keyweir bridge play` tool tester inside the web dashboard
- [ ] Pre-commit git hook installer (`keyweir hook install`)
- [ ] Packaged single-file standalone binaries (Node SEA)

---

## Contributing & License

PRs, bridge templates (Unity, Unreal, FFmpeg, ComfyUI, etc.), and security audits are warmly welcome! See [CONTRIBUTING.md](CONTRIBUTING.md), open an issue on [GitHub Issues](https://github.com/dev-piyushrawat/keyweir/issues), or report security issues privately via [GitHub Security Advisories](https://github.com/dev-piyushrawat/keyweir/security/advisories/new).

Licensed under [MIT](LICENSE). If Keyweir saves your API keys or your weekend, consider leaving a ⭐ on [dev-piyushrawat/keyweir](https://github.com/dev-piyushrawat/keyweir)!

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
flowchart TD
  Agent["AI agent<br/>Claude Code · Cursor · Gemini · scripts"] -->|"Scoped kw_ag token"| Gate["Local Keyweir gate<br/>127.0.0.1"]
  Vault[("Encrypted vault<br/>AES-256-GCM + scrypt")] -.->|"In-memory injection"| Gate
  Gate --> Policy["Policy engine<br/>Host allowlist · rate limits · spend cap · kill switch · SSRF guard"]
  Policy --> Upstream["Approved upstream APIs<br/>OpenAI · Anthropic · Gemini · custom"]
  Upstream --> Scrub["Streaming secret scrubber<br/>Raw · URL · Base64 · SSE"]
  Scrub -->|"Redacted response"| Agent
  Gate --> Audit[("HMAC-chained audit log")]
  Gate --> Bridge["Sandboxed MCP bridge<br/>Blender · Godot · REST · scripts"]
```

---

## Why Keyweir

| Capability | Plain `.env` / MCP files | Docker gateways | **Keyweir** |
|---|:---:|:---:|:---:|
| Encrypted local vault | ❌ | ⚠️ External DB | ✅ Local file |
| No Docker / cloud / runtime deps | ✅ | ❌ Heavy stack | ✅ Zero deps |
| Scoped agent tokens + TTL | ❌ | ✅ | ✅ Built-in |
| Rate limits, spend caps, kill switch | ❌ | ✅ | ✅ Built-in |
| Streaming secret scrubbing | ❌ | ⚠️ Partial | ✅ Rolling buffer |
| SSRF protection | ❌ | ⚠️ Manual | ✅ Default on |
| Leak scanner + MCP config sync | ❌ | ❌ | ✅ Built-in |
| OpenAPI / Blender / Godot bridges | ❌ | ❌ | ✅ Templates |
| Local web dashboard | ❌ | ✅ | ✅ Built-in |

*GitHub may horizontally scroll this four-column comparison table on narrow mobile screens.*

---

## 30-Second Quickstart

Requires Node.js `>= 20.11.0`. **`keyweir@0.1.0` is published on npm** — run it directly with `npx keyweir` or install globally with `npm install -g keyweir`:

> **Security advisory note:** Published `keyweir@0.1.0` on npm does **not** yet include the post-`v0.1.0` audit hardening fixes (Phases 2–5 and final audit remediation). Those fixes are included in `v0.1.1` on this repository, pending final CI verification and npm publication. See [Local Development](#local-development) if you want to run the current repository checkout from source.

```bash
# Scan this project and supported AI editor configs (read-only)
npx keyweir scan . --ai-configs

# Initialize the encrypted local vault
npx keyweir init

# Add secrets (prompts securely in an interactive terminal)
npx keyweir set openai
npx keyweir set github

# Create a scoped agent grant
npx keyweir grant create claude-code --secrets openai,github --rpm 60 --budget 5 --ttl 24h

# Start the local dashboard and proxy
npx keyweir ui
```

Or install once globally:

```bash
npm install -g keyweir
keyweir --version
```

Point any unmodified SDK at Keyweir — **no code changes needed**:

```bash
OPENAI_BASE_URL=http://127.0.0.1:4747/v1/proxy/openai/v1
OPENAI_API_KEY=kw_ag_YOUR_SCOPED_GRANT
```

Or run a local tool / script / game build with keys injected in RAM and stdout/stderr scrubbed live:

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

# Convert an OpenAPI 3.x spec into an MCP bridge
npx keyweir bridge from-openapi examples/sample-openapi.json --secret meshy --out api.bridge.json

# Serve a bridge as a scoped MCP server
npx keyweir mcp --grant asset-bot --bridge blender.bridge.json
```

Bridge guardrails:
- Arguments are passed as literal `argv` arrays (`shell: false`) — shell metacharacters like `; rm -rf` stay harmless data.
- `path` parameters are sandboxed inside `workspaceRoot` — `../../` traversal is rejected.
- Destructive tools support `requireConfirm: true` (two-step dry-run + single-use CSPRNG confirm token printed out-of-band to stderr by default).
- HTTP actions use vault secret handles, strict host allowlists, SSRF blocking, and response scrubbing.

See ready-to-use manifests in [`examples/`](examples/), including the [Blender bridge manifest](examples/blender.bridge.json). It defines `blender_run_script` with workspace-confined `.blend` and Python script paths, literal `argv` arguments, a 120-second timeout, and a 12-calls-per-minute limit.

Example self-scan output (captured from `npm run scan:self`):

```text
Scanned 65 workspace file(s) and 0 AI config file(s).
CLEAN: zero exposed secrets detected.
```

This is an example result for that scan, not a guarantee that every workspace will be clean.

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
| `keyweir mcp [--grant g] [--unscoped] [--bridge file]` | Start stdio JSON-RPC 2.0 MCP server |
| `keyweir sync [--client id] [--grant g] [--bridge file] [--migrate] [--dry-run]` | Sync Keyweir into AI editors & migrate plaintext MCP keys |
| `keyweir bridge init / from-openapi / validate` | Generate & validate plugin/game/3D/API MCP manifests |
| `keyweir halt [--reason text]` / `resume` | Global emergency kill switch |
| `keyweir audit [verify]` | Inspect logs or verify HMAC integrity chain |

---

## Security Model

- **Vault encryption**: AES-256-GCM with per-write CSPRNG 12-byte IV, `scrypt` KDF (N=32768, r=8, p=1), and AAD binding `(version, vaultId)`. Entire secret map (including names & notes) is encrypted.
- **Grant tokens**: CSPRNG `kw_ag_...` tokens are shown once and persisted strictly as SHA-256 digests compared via `crypto.timingSafeEqual`.
- **Anti-exfiltration & SSRF**: Outbound proxy enforces HTTPS-only, rejects loopback/RFC1918/link-local/cloud-metadata IPs (including IPv4-mapped IPv6), validates local `Host` headers, disables automatic redirects, pins resolved DNS IPs, strips client auth/forwarding headers, enforces safe `gzip`/`deflate`/`br` decompression and UTF-16LE/BE/charset/BOM validation across Proxy/MCP/Bridge, and fails closed if no `allowedHosts` are set.
- **Dashboard hardening**: Binds strictly to `127.0.0.1`, requires an ephemeral session token delivered via URL `#fragment` (sent on API requests via the `x-keyweir-session` header), rejects cross-origin browser requests, sends a nonce-only CSP (no `unsafe-inline`) + `X-Frame-Options: DENY`, and **never** returns plaintext secrets from any endpoint.
- **Tamper-evident logs**: Every event is appended to `audit.jsonl` chained with HMAC-SHA256 and tracked by `.audit.anchor` (with query-parameter secret scrubbing); run `keyweir audit verify` to detect edits, truncation, or anchor removal. (Note: a same-user attacker with full write access to `~/.keyweir` can remove both files across restarts unless events are forwarded externally.)

See [SECURITY.md](SECURITY.md) for full threat model, non-goals, and responsible disclosure.

---

## Local Development

To run the current repository checkout from source (including `v0.1.1` security fixes, pending npm publication):

```bash
git clone https://github.com/dev-piyushrawat/keyweir.git
cd keyweir
npm install       # installs the development dependencies
npm run build     # compile the CLI to dist/
node dist/cli.js --help
npm test          # build & run the node:test suite
npm run scan:self # scan this repository for exposed secrets
```

Optionally run `npm link` from this checkout to test your local build via the `keyweir` command.

---

## v0.1.0 Scope & Roadmap

### Included in v0.1.0

- Published on npm as `keyweir@0.1.0` (`npx keyweir` / `npm install -g keyweir`). Note: `v0.1.0` does **not** include the post-`v0.1.0` audit hardening fixes in this checkout.
- OS-backed device-key storage adapters are implemented: Windows DPAPI, macOS Keychain (`/usr/bin/security`), and Linux Secret Service (`secret-tool`). Windows DPAPI has been verified locally; macOS and Linux execution still require testing on those operating systems.

### Planned (not included in published v0.1.0)

- `v0.1.1` security hardening release (Phases 2–5 and final audit remediation — prepared in this repository, pending final CI verification and npm publication).
- OpenAI-compatible multi-provider fallback and automatic failover routing.
- Interactive `keyweir bridge play` tester in the web dashboard.
- Pre-commit Git hook installer (`keyweir hook install`).
- Packaged single-file standalone binaries using Node SEA.

---

## Contributing & License

PRs, bridge templates (Unity, Unreal, FFmpeg, ComfyUI, etc.), and security audits are warmly welcome! See [CONTRIBUTING.md](CONTRIBUTING.md), open an issue on [GitHub Issues](https://github.com/dev-piyushrawat/keyweir/issues), or report security issues privately via [GitHub Security Advisories](https://github.com/dev-piyushrawat/keyweir/security/advisories/new).

Licensed under [MIT](LICENSE). If Keyweir saves your API keys or your weekend, consider leaving a ⭐ on [dev-piyushrawat/keyweir](https://github.com/dev-piyushrawat/keyweir)!

<p align="center">
  <img src="assets/banner.svg" alt="Keyweir — Local AI Key Vault, Scoped Proxy, MCP Sync & Plugin Bridge" width="100%" />
</p>

<p align="center">
  <strong>Local API key vault, scoped HTTP proxy, MCP config sync, and approval-pinned plugin bridge for AI agents.</strong><br/>
  Zero Docker. Zero cloud. <strong>Zero runtime dependencies.</strong>
</p>

<p align="center">
  <a href="https://github.com/dev-piyushrawat/keyweir/actions/workflows/ci.yml"><img src="https://github.com/dev-piyushrawat/keyweir/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://www.npmjs.com/package/keyweir"><img src="https://img.shields.io/npm/v/keyweir.svg" alt="npm version" /></a>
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

**Keyweir** is a single, local-first TypeScript/Node package with **zero runtime dependencies** that puts a controlled local gate (*a weir*) in front of your API keys: agents get scoped handles (`kwref://openai`) and short-lived tokens (`kw_ag_...`), while real keys stay encrypted at rest and out of prompts and editor configs. Output scrubbing catches accidental leaks, **not** deliberate exfiltration. For real isolation from a prompt-injected agent, run the vault and proxy under a separate OS user (see [docs/isolation.md](docs/isolation.md)).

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
  Gate --> Bridge["Approval-pinned MCP bridge<br/>Blender · Godot · REST · scripts<br/>(trusted code, not sandboxed)"]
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

Requires Node.js `>= 20.11.0`. **`keyweir@0.1.1` is published on npm** — run it directly with `npx keyweir` or install globally with `npm install -g keyweir`:

> **Upgrade note:** If you previously installed `keyweir@0.1.0`, upgrade to `0.1.1` (`npm install -g keyweir@latest` or `npx keyweir@latest`) to get the Phases 2–5 and final audit security hardening. See [CHANGELOG.md](CHANGELOG.md) for details.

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

Example self-scan output (captured from `npm run scan:self`):

```text
Scanned 65 workspace file(s) and 0 AI config file(s).
CLEAN: zero exposed secrets detected.
```

This is an example result for that scan, not a guarantee that every workspace will be clean.

---

## One-Click AI Client Sync

Automatically detects **Claude Desktop, Claude Code, Cursor, Gemini CLI, Windsurf, and VS Code MCP**, backs up existing configs into `~/.keyweir/backups/`, registers the `keyweir` stdio MCP server, detects old `keyweir run` entries missing `--grant`, and safely migrates plaintext API keys inside other MCP servers:

- **Proxy mode (default when safe):** Used **only** for providers whose base URL can be redirected (`openai`, `anthropic`, `gemini`, `openrouter`, `groq`, `xai`, `deepseek`, `mistral`) when `--grant <name>` covers every migrated handle, no custom `*_BASE_URL` is already set, and no two handles share the same provider base URL.
- **Programs that need the real key:** Non-redirectable providers (e.g. GitHub, Stripe, Slack, Meshy, custom APIs) require an explicit approval pinned to the **exact command, arguments, and handles** (`keyweir sync --migrate --grant <name> --approve-raw` or `keyweir run approve --env VAR=<handle> -- <cmd> [args...]`, typing the vault passphrase once). **Warning:** this gives that program the real plaintext API key. Any change to the command, arguments, or handles requires re-approval.
- **Unsafe or uncovered servers:** If no `--grant` is passed, the grant does not cover the migrated handle(s), a secret is under 6 characters in raw mode, or a non-redirectable server is not approved, Keyweir leaves that server **unchanged** and prints why.

```bash
# 1. Import existing keys into the vault (original configs untouched)
npx keyweir scan --ai-configs --migrate

# 2. Create a grant covering the imported handle(s)
npx keyweir grant create claude-code --secrets openai

# 3. Preview first (no writes; also flags legacy `keyweir run` entries without --grant)
npx keyweir sync --migrate --grant claude-code --dry-run

# 4. Apply proxy-mode migration with encrypted backup (reuses matching vault handles)
npx keyweir sync --migrate --grant claude-code

# Opt in to pinned real-key approval for non-redirectable servers (gives those programs the real key)
npx keyweir sync --migrate --grant claude-code --approve-raw
```

> **Upgrading old `keyweir run` entries:** Entries created by `0.1.x` without `--grant` fail to start in `0.2.0`. Both `keyweir sync` and `keyweir doctor` detect them (including when `--grant` only appears after `--`) and show how to fix them: add `--grant <grant> --env VAR=<handle>` before `--` for redirectable providers, or approve the exact command with `keyweir run approve --env VAR=<handle> -- <cmd> [args...]` and pass `--grant <grant> --env VAR=<handle> --inject-raw`.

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

See ready-to-use manifests and demos in [`examples/`](examples/):
- [`examples/blender.bridge.json`](examples/blender.bridge.json) — `blender_run_script` with workspace-confined `.blend` and Python script paths, literal `argv` arguments, a 120-second timeout, and a 12-calls-per-minute limit.
- [`examples/godot.bridge.json`](examples/godot.bridge.json) — headless Godot project check and confirmation-gated release export.
- [`examples/sample-openapi.json`](examples/sample-openapi.json) — sample OpenAPI 3.x spec for `keyweir bridge from-openapi`.
- [`examples/openai-proxy-demo.mjs`](examples/openai-proxy-demo.mjs) — calling OpenAI through the local proxy using only a scoped `kw_ag_...` grant token.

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
| `keyweir --version` (`-v`) / `--help` (`-h`) | Print CLI version or usage reference |
| `keyweir init [--trust-device] [--force]` | Create encrypted AES-256-GCM vault in `~/.keyweir/vault.enc.json` |
| `keyweir set <handle> [--value-stdin] [--hosts a,b] [--provider p] [--note text]` | Seal or rotate an API key (hidden TTY prompt or stdin) |
| `keyweir list [--json]` | List masked handles & fingerprints (never values) |
| `keyweir rm <handle>` | Remove a secret handle and prune it from grants |
| `keyweir scan [dir] [--ai-configs] [--all] [--json] [--fail-on-leak] [--migrate]` | Detect exposed keys in repos and editor configs |
| `keyweir grant create <name> --secrets a,b [--hosts h1,h2] [--rpm N] [--max-requests N] [--budget USD] [--ttl 24h]` | Mint a SHA-256-hashed scoped agent token |
| `keyweir grant list [--json]` / `revoke <id-or-name>` | Inspect or instantaneously revoke grants |
| `keyweir run --grant <name> [--env VAR=handle] [--inject-raw] -- <cmd> [args...]` | Run tool with revocable ephemeral proxy token (raw keys require typed passphrase or matching `run approve` pin) |
| `keyweir run approve --env VAR=handle [--env ...] -- <cmd> [args...]` | Approve an exact command, argument list, and handle set to receive real API key(s) (requires typed passphrase) |
| `keyweir run approvals [--json]` / `revoke-approval <id-or-sha256>` | List or revoke pinned raw-run approvals |
| `keyweir proxy [--port 4747]` | Start loopback scoped HTTP proxy (`/v1/proxy/<handle>/*` & `/v1/relay`) |
| `keyweir ui [--port 4748] [--proxy-port 4747]` | Start proxy + hardened local web dashboard |
| `keyweir mcp [--grant g] [--unscoped] [--bridge file] [--allowed-executables a,b]` | Start stdio JSON-RPC 2.0 MCP server (requires approved bridge manifest) |
| `keyweir sync [--client id] [--grant g] [--bridge file] [--migrate] [--approve-raw] [--dry-run]` | Sync Keyweir into AI editors, flag legacy `keyweir run` entries, and safely migrate MCP keys |
| `keyweir bridge init --template <name> [--out file] [--force]` | Scaffold a starter bridge manifest |
| `keyweir bridge from-openapi <spec.json> --secret <handle> [--base-url <url>] [--out file] [--force]` | Convert OpenAPI 3.x specs into an MCP bridge |
| `keyweir bridge validate [file]` | Validate a bridge manifest schema |
| `keyweir bridge approve <path> [--kind manifest\|script]` | Pin a bridge manifest or Blender script by SHA-256 (requires passphrase) |
| `keyweir bridge approvals [--json]` / `revoke-approval <path>` | List or revoke SHA-256 approvals |
| `keyweir halt [--reason text]` / `resume` | Global emergency kill switch (`resume` requires typed passphrase) |
| `keyweir audit [verify]` | Inspect logs or verify HMAC integrity chain |
| `keyweir doctor [--json]` | Warn on `KEYWEIR_MASTER_KEY`, `--trust-device`, plaintext device keys, loose permissions, and stuck quotas |

> **Breaking changes in `0.2.0` (unreleased):** `keyweir run` now requires `--grant <name>` and uses revocable ephemeral proxy tokens by default instead of injecting real API keys. Raw key injection (`--inject-raw`) requires either typing the vault passphrase in an interactive terminal or an explicit approval pinned to the exact command, arguments, and handles (`keyweir run approve`, which gives that program the real plaintext key). `sync --migrate` uses proxy mode only for base-URL-redirectable providers with a covering `--grant`; non-redirectable or uncovered servers are left unchanged unless explicitly approved (`--approve-raw`). Old `keyweir run` entries without `--grant` are flagged by `keyweir sync` and `keyweir doctor`. Widening vault mutations (`set`, `rm`, `grant create`, `resume`, `scan --migrate`, `sync --migrate`), `run approve`, and bridge approvals require typing the vault passphrase in an interactive terminal (`KEYWEIR_MASTER_KEY` and `--trust-device` are ignored). Bridge manifests and Blender `--python` scripts require SHA-256 approval via `keyweir bridge approve`. See [CHANGELOG.md](CHANGELOG.md) and [docs/isolation.md](docs/isolation.md).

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

To run this repository checkout from source or contribute changes:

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

## Release Scope & Roadmap

### Included in v0.1.1 (latest on npm)

- Published on npm as `keyweir@0.1.1` (`npx keyweir` / `npm install -g keyweir`), including Phases 2–5 and final audit remediation. See [CHANGELOG.md](CHANGELOG.md).
- OS-backed device-key storage adapters are implemented: Windows DPAPI, macOS Keychain (`/usr/bin/security`), and Linux Secret Service (`secret-tool`). Windows DPAPI has been verified locally; macOS and Linux execution still require testing on those operating systems.

### Planned (not yet released)

- OpenAI-compatible multi-provider fallback and automatic failover routing.
- Interactive `keyweir bridge play` tester in the web dashboard.
- Pre-commit Git hook installer (`keyweir hook install`).
- Packaged single-file standalone binaries using Node SEA.

---

## Contributing & License

PRs, bridge templates (Unity, Unreal, FFmpeg, ComfyUI, etc.), and security audits are warmly welcome! See [CONTRIBUTING.md](CONTRIBUTING.md), open an issue on [GitHub Issues](https://github.com/dev-piyushrawat/keyweir/issues), or report security issues privately via [GitHub Security Advisories](https://github.com/dev-piyushrawat/keyweir/security/advisories/new).

Licensed under [MIT](LICENSE). If Keyweir saves your API keys or your weekend, consider leaving a ⭐ on [dev-piyushrawat/keyweir](https://github.com/dev-piyushrawat/keyweir)!

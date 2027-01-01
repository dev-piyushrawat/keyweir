# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.
Use GitHub's **Private Vulnerability Reporting** ([Report a vulnerability](https://github.com/dev-piyushrawat/keyweir/security/advisories/new)) and include:

- Affected version / commit
- Minimal reproduction steps
- Impact assessment

We aim to acknowledge reports within 72 hours and ship fixes promptly.

## Supported Versions

| Version | Supported | Notes |
|---|---|---|
| `0.2.0` | Unreleased | Prepared on branch `hardening/v0.2.0` (not yet published) |
| `0.1.1` | Yes | Current published release on npm and GitHub |
| `0.1.0` | No | Missing later security hardening — upgrade |
| `< 0.1.0` | No | Pre-release / staging builds |

---

## Plain-English Summary

Keyweir helps stop **accidental** API key leaks and limits what a scoped token can do. It is **not** a sandbox against a hostile or prompt-injected process running as the **same OS user** with shell access.

If you want real separation between your keys and an AI coding agent, run Keyweir's vault and proxy under a **separate OS user** and give the agent only a scoped `kw_ag_...` token. See [docs/isolation.md](docs/isolation.md).

---

## What Keyweir Protects

1. **Keys at rest on disk**: Vault contents (keys, handle names, notes, grants) are encrypted with AES-256-GCM and `scrypt` (`N=32768`, `r=8`, `p=1`). Files are written atomically with restrictive permissions (`0600`/`0700` on POSIX; `System32\icacls.exe` restricted to the current user SID on Windows).
2. **Everyday proxy & MCP usage**: When an agent talks to `http://127.0.0.1:4747/v1/proxy/<handle>/...` (or `/v1/relay` or `keyweir_http_request`) with a scoped `kw_ag_...` token, Keyweir injects the real API key on the outbound HTTPS call so the client never has to store or send the raw key. Grant tokens are passed in headers (`Authorization`, `x-keyweir-grant`, `x-api-key`, `x-goog-api-key`, `xi-api-key`), never URL query strings (`?key=kw_ag_...` is rejected).
3. **`keyweir run` defaults to proxy-token mode**: `--grant <name>` is required. By default, the child process gets a short-lived ephemeral `kw_ag_...` token tied to that grant plus `KEYWEIR_PROXY_URL`, **not** the real API key. The ephemeral token is revoked as soon as the child exits (and shares the parent grant's limits, expiry, and revocation). Raw key injection (`--inject-raw`) **always** requires typing the vault passphrase in an interactive terminal (`KEYWEIR_MASTER_KEY` and `--trust-device` are ignored; Keyweir does not store non-interactive raw-run approvals because command/args matching alone can be bypassed via `cwd`, script edits, or `PATH` spoofing). `keyweir sync --migrate` rewrites only base-URL-redirectable providers with a covering `--grant` and leaves servers needing a real key unchanged.
4. **Accidental output leaks (scrubbing)**: Responses and subprocess output are scrubbed against known provider token patterns, Keyweir grant tokens (`kw_ag_...`), and vault secret values across raw, URL-encoded, Base64, hex, JSON-escaped, Unicode-escaped, UTF-16LE/BE, and compressed (`gzip`/`deflate`/`br`) formats. **Scrubbing catches accidental leaks, not deliberate exfiltration.**
5. **Runaway agents and over-broad access**: Grants enforce explicit secret handles, allowed HTTPS hostnames (no `"*"`, no bare TLDs, no common public/hosting suffixes), non-empty HTTP methods, requests/min, total requests, conservative estimated USD spend caps, and expiry. `keyweir halt` stops all traffic across running processes; `grant revoke` disables a token immediately.
6. **Widening actions need the vault passphrase**: Creating grants, adding or overwriting secrets, deleting secrets or grants, migrating secrets into the vault, resuming after `halt`, approving bridge files, and `keyweir run --inject-raw` require the real vault passphrase (verified against the encrypted vault via `scrypt`). `KEYWEIR_MASTER_KEY` and `--trust-device` are ignored for these actions. `halt` and `grant revoke` remain fast to run.
7. **Network / SSRF & local dashboard defenses**: Upstream calls require HTTPS on port `443`, reject URL userinfo, block private/loopback/link-local/metadata/IPv4-mapped/NAT64/Teredo/6to4/reserved IPs, pin the validated DNS IP on the socket, strip client auth/forwarding headers and response `Set-Cookie`, disable auto-redirects, and validate request/response headers against CRLF and conflicts. Both proxy and UI reject unexpected `Host` headers. The proxy requires grant authentication before checking whether a secret handle exists (preventing unauthenticated handle enumeration). The dashboard binds to `127.0.0.1`, uses an expiring `x-keyweir-session` token and strict nonce-only CSP (no `'unsafe-inline'`), and defaults new grants to finite limits and expiry.
8. **Bridge manifests & Blender scripts**: `keyweir mcp --bridge` and `keyweir sync --bridge` refuse manifests that have not been approved by exact SHA-256 hash in `<KEYWEIR_HOME>/approvals.json`. Blender invocations opening a `.blend` file must pass `--factory-startup` and `--disable-autoexec` before the `.blend` argument, and `--python` scripts must be approved by SHA-256 (editing even one byte forces re-approval). Inline `--python-expr` is blocked.
9. **Tamper-evident local audit logs**: `audit.jsonl` uses an HMAC-SHA256 hash chain anchored by `.audit.anchor`, with `fsync`, rollback on append/anchor failures, and query-key/secret scrubbing.
10. **Local hygiene checks**: `keyweir doctor` warns when `KEYWEIR_MASTER_KEY` is set or `--trust-device` is enabled, flags plaintext `.device.key` files as a failure, checks POSIX permissions, verifies the audit chain, and flags unsettled quota reservations.

---

## What Keyweir Does NOT Protect

- **A same-OS-user attacker**: If a malicious or prompt-injected agent runs as the **same OS user** with shell access and workspace write access, it can read your memory, sniff or drive a terminal/PTY, swap local scripts between a hash check and execution (TOCTOU), tamper with `~/.keyweir`, or replace the `keyweir` binary. Interactive passphrase prompts prevent *accidental* or unattended escalation via env vars or `.device.key`, not a determined same-user attacker.
- **Deliberate secret exfiltration**: Once a process holds a raw key (`--inject-raw`) or makes an authorized API call, **scrubbing cannot stop deliberate encoding** (reversing strings, adding spaces, XOR/ROT13, writing to disk, or sending data to an allowed host).
- **Blender, Godot, and Node bridge scripts are NOT sandboxed**: They run as **trusted code with the current OS user's permissions**. SHA-256 pinning only verifies that a file matches what you previously approved; it does not restrict what that approved code can do once it starts.
- **Exact provider billing caps**: Token budgets are **conservative estimates**, because real token usage is only known after the provider responds. Always set hard billing caps directly with your API providers.
- **Unprotected audit key locality**: `.audit.key`, `audit.jsonl`, and `.audit.anchor` live in the same local folder. Forwarding audit logs to an external store is needed to defend against deleting all three files.
- **JavaScript/V8 heap strings**: `zeroBuffer()` wipes decrypted `Buffer` copies, but JavaScript strings (passphrases, secret values, serialized JSON) remain in V8 memory until garbage collection.
- **Known platform gaps & heuristics**:
  - `KEYWEIR_MASTER_KEY` and `--trust-device` remain available for unattended proxy startup and read commands — avoid them on shared accounts.
  - On macOS, `saveDeviceKey()` stores the passphrase via `/usr/bin/security -i` stdin with hex encoding (`-X`) instead of `-w <passphrase>` CLI arguments; non-ASCII/newline passphrases are not yet verified against `security find-generic-password -w`. Linux `secret-tool` (D-Bus Secret Service) is not exercised in headless CI.
  - Windows ACL tightening relies on `System32\icacls.exe`; `doctor` does not independently parse full Windows DACLs.
  - On Windows without Developer Mode or elevation, `fs.symlinkSync` tests cannot run locally (`EPERM`).
  - Wildcard host validation uses a built-in static list of common multi-label public/hosting suffixes (not the full Mozilla Public Suffix List).
  - Secret scanner placeholder filtering uses heuristics and may miss unusual low-entropy secrets or secrets formatted like placeholder words.

---

## How to Set Up Real Isolation

Follow [docs/isolation.md](docs/isolation.md) for Linux, macOS, and Windows steps to run:
1. `keyweir proxy` (and your vault directory) under a **dedicated OS user** (`keyweir-vault`).
2. Your AI agent under a **different OS user** holding only `OPENAI_BASE_URL=http://127.0.0.1:4747/...` and a short-lived, capped `kw_ag_...` token.
3. `keyweir doctor` as `keyweir-vault` to confirm `KEYWEIR_MASTER_KEY` is unset and `.device.key` is absent.

# Running Keyweir with Real OS-User Isolation

Running Keyweir and an AI coding agent under **the same OS account** cannot stop a malicious or prompt-injected agent from reading process memory, replacing local scripts, driving a terminal/PTY, or tampering with `~/.keyweir`.

To get genuine credential isolation, run the **Keyweir vault and loopback proxy under a separate OS user** and give the AI agent **only a scoped grant token** (`kw_ag_...`) and the local proxy URL (`http://127.0.0.1:4747`).

## What the agent user gets vs. does not get

- **Agent user receives:**
  - `OPENAI_BASE_URL=http://127.0.0.1:4747/v1/proxy/openai/v1` (or equivalent handle route)
  - `OPENAI_API_KEY=kw_ag_<scoped-grant-token>` (short TTL, explicit hosts, RPM, request cap, spend cap)
- **Agent user never receives:**
  - Read/write access to `KEYWEIR_HOME` (`vault.enc.json`, `.audit.key`, `audit.jsonl`, `.device.key`, `quotas.json`, `backups/`)
  - `KEYWEIR_MASTER_KEY` or the vault passphrase
  - Raw provider API keys

---

## Linux Setup

1. Create a dedicated non-login account for the vault and proxy:

   ```bash
   sudo useradd --system --create-home --home-dir /var/lib/keyweir --shell /usr/sbin/nologin keyweir-vault
   sudo chmod 700 /var/lib/keyweir
   ```

2. Initialize the vault, add secrets, and mint a tight scoped grant **as `keyweir-vault`** (omit `--trust-device` and type the passphrase interactively):

   ```bash
   sudo -u keyweir-vault KEYWEIR_HOME=/var/lib/keyweir/.keyweir keyweir init
   sudo -u keyweir-vault KEYWEIR_HOME=/var/lib/keyweir/.keyweir keyweir set openai --hosts api.openai.com
   sudo -u keyweir-vault KEYWEIR_HOME=/var/lib/keyweir/.keyweir \
     keyweir grant create agent-dev \
       --secrets openai \
       --hosts api.openai.com \
       --rpm 30 \
       --max-requests 200 \
       --budget 5 \
       --ttl 8h
   ```

3. Start the loopback proxy as `keyweir-vault` (bound to `127.0.0.1:4747`):

   ```bash
   sudo -u keyweir-vault KEYWEIR_HOME=/var/lib/keyweir/.keyweir keyweir proxy --port 4747
   ```

4. Check permissions and hygiene as `keyweir-vault`:

   ```bash
   sudo -u keyweir-vault KEYWEIR_HOME=/var/lib/keyweir/.keyweir keyweir doctor
   ```

5. Run your AI coding agent under **your normal user account** (or a dedicated `agent` account) with **no** `KEYWEIR_HOME`:

   ```bash
   OPENAI_BASE_URL=http://127.0.0.1:4747/v1/proxy/openai/v1 \
   OPENAI_API_KEY=kw_ag_PASTE_SCOPED_TOKEN_HERE \
   my-ai-agent
   ```

6. Verify the agent account cannot read the vault:

   ```bash
   cat /var/lib/keyweir/.keyweir/vault.enc.json  # must fail with Permission denied
   ```

---

## macOS Setup

Use a second Standard macOS user account (e.g., `keyweir-vault` created in *System Settings → Users & Groups*):

1. Switch to or `su - keyweir-vault`, run `keyweir init`, `keyweir set openai --hosts api.openai.com`, `keyweir grant create ... --ttl 8h`, and start `keyweir proxy --port 4747`.
2. Ensure `/Users/keyweir-vault/.keyweir` has mode `0700` (run `keyweir doctor`).
3. Run your AI agent from your primary user (or another Standard account) using only `OPENAI_BASE_URL` and `OPENAI_API_KEY=kw_ag_...`.

---

## Windows Setup

1. Create a separate local **Standard** account (e.g. `keyweir-vault`) via *Settings → Accounts → Other users* or an elevated PowerShell prompt (`New-LocalUser`).
2. Log in as `keyweir-vault` (or run a terminal as `keyweir-vault` via `runas /user:keyweir-vault powershell`), then run:

   ```powershell
   keyweir init
   keyweir set openai --hosts api.openai.com
   keyweir grant create agent-dev --secrets openai --hosts api.openai.com --rpm 30 --max-requests 200 --budget 5 --ttl 8h
   keyweir proxy --port 4747
   ```

3. Keyweir applies `System32\icacls.exe` restricting `vault.enc.json`, `audit.jsonl`, `.audit.key`, `.device.key`, and `backups\` to the `keyweir-vault` SID. Confirm with:

   ```powershell
   icacls "$env:USERPROFILE\.keyweir"
   keyweir doctor
   ```

4. In your normal developer session (where your agent runs), set only the proxy base URL and the scoped grant token — **do not** set `KEYWEIR_HOME` or `KEYWEIR_MASTER_KEY`:

   ```powershell
   $env:OPENAI_BASE_URL = "http://127.0.0.1:4747/v1/proxy/openai/v1"
   $env:OPENAI_API_KEY  = "kw_ag_PASTE_SCOPED_TOKEN_HERE"
   ```

---

## Important Caveats

- **Loopback is shared across local OS users.** Any local user who obtains a `kw_ag_...` token can talk to `127.0.0.1:4747` until that token expires or is revoked. Keep TTLs short, revoke tokens when done, and enable `--budget` and `--max-requests` caps plus **provider-side hard billing caps**.
- **Do not use `--trust-device` or `KEYWEIR_MASTER_KEY` on shared accounts.** Run `keyweir doctor` to verify both are off.
- **This guide does not isolate the agent from your own workspace files.** If the agent runs under your normal user account and only the vault runs as `keyweir-vault`, the agent still has access to everything your normal user owns. For untrusted agents, run the agent in its own container, VM, or low-privilege account too.
- **Platform verification note:** Automated tests verify a separate child process with no `KEYWEIR_HOME` and no `KEYWEIR_MASTER_KEY` using only the loopback proxy and a scoped grant token. Multi-account OS ACL enforcement across real second OS accounts has not been exercised automatically in headless CI.

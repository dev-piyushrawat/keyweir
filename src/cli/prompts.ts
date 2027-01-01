import readline from "node:readline";
import {
  DEFAULT_PROXY_PORT,
  DEFAULT_UI_PORT,
  KEYWEIR_VERSION,
  getKeyweirHome,
} from "../paths.js";
import { KeyweirVault, resolvePassphrase, vaultExists } from "../vault/store.js";

export function promptLine(question: string, hidden = false): Promise<string> {
  return new Promise((resolve) => {
    const rl = readline.createInterface({
      input: process.stdin,
      output: process.stderr,
      terminal: process.stdin.isTTY,
    });
    if (hidden && process.stdin.isTTY) {
      const origWrite = (rl as unknown as { _writeToOutput: (s: string) => void })._writeToOutput;
      (rl as unknown as { _writeToOutput: (s: string) => void })._writeToOutput = (s: string) => {
        if (s.includes(question)) origWrite.call(rl, s);
      };
    }
    rl.question(question, (ans) => {
      if (hidden && process.stdin.isTTY) process.stderr.write("\n");
      rl.close();
      resolve(ans.trim());
    });
  });
}

export async function promptAdminPassphrase(actionLabel: string): Promise<string> {
  const home = getKeyweirHome();
  if (!vaultExists(home)) {
    throw new Error("No Keyweir vault found. Run `keyweir init` first.");
  }
  if (!process.stdin.isTTY) {
    throw new Error(
      `Interactive terminal (TTY) required to type the vault passphrase for ${actionLabel}. KEYWEIR_MASTER_KEY and --trust-device are ignored.`
    );
  }
  const pass = await promptLine(`Keyweir master passphrase (required for ${actionLabel}): `, true);
  if (!pass) {
    throw new Error(`Vault passphrase is required for ${actionLabel}.`);
  }
  return pass;
}

export async function openVaultInteractive(onOpen?: (vault: KeyweirVault) => void): Promise<KeyweirVault> {
  const home = getKeyweirHome();
  if (!vaultExists(home)) {
    throw new Error("No Keyweir vault found. Run `keyweir init` first.");
  }
  let pass = resolvePassphrase(undefined, home);
  if (!pass) {
    if (!process.stdin.isTTY) {
      throw new Error("Set KEYWEIR_MASTER_KEY or initialize with `--trust-device`.");
    }
    pass = await promptLine("Keyweir master passphrase: ", true);
  }
  const vault = KeyweirVault.open({ home, passphrase: pass });
  onOpen?.(vault);
  return vault;
}

export function printHelp(): void {
  console.log(`
  ██╗  ██╗███████╗██╗   ██╗██╗    ██╗███████╗██╗██████╗
  ██║ ██╔╝██╔════╝╚██╗ ██╔╝██║    ██║██╔════╝██║██╔══██╗
  █████╔╝ █████╗   ╚████╔╝ ██║ █╗ ██║█████╗  ██║██████╔╝
  ██╔═██╗ ██╔══╝    ╚██╔╝  ██║███╗██║██╔══╝  ██║██╔══██╗
  ██║  ██╗███████╗   ██║   ╚███╔███╔╝███████╗██║██║  ██║
  ╚═╝  ╚═╝╚══════╝   ╚═╝    ╚══╝╚══╝ ╚══════╝╚═╝╚═╝  ╚═╝
  Local API key vault, scoped proxy, MCP sync & plugin bridge  (v${KEYWEIR_VERSION})

USAGE
  keyweir init [--trust-device] [--force]         Initialize encrypted AES-256-GCM vault
  keyweir set <handle> [--value-stdin] [--hosts a,b] [--provider <p>]
  keyweir list                                     List masked vault handles (never values)
  keyweir rm <handle>                              Delete a secret handle

  keyweir scan [dir] [--ai-configs] [--json] [--fail-on-leak] [--migrate]
                                                   Scan workspace & AI configs for leaked keys

  keyweir grant create <name> --secrets a,b [--hosts h1,h2] [--rpm 60] [--budget 5] [--ttl 24h]
  keyweir grant list                               List scoped agent grants
  keyweir grant revoke <id-or-name>                Revoke a grant instantly

  keyweir run --grant <name> [--env VAR=handle] [--inject-raw] -- <cmd> [args...]
                                                   Run tool with ephemeral proxy token (no raw keys by default)
  keyweir run approve --env VAR=handle [--env ...] -- <cmd> [args...]
                                                   Pin exact command/args/handles to receive real key(s)
  keyweir run approvals [--json]                   List pinned raw-run approvals
  keyweir run revoke-approval <id-or-sha256>       Revoke a pinned raw-run approval
  keyweir proxy [--port ${DEFAULT_PROXY_PORT}]                      Start loopback scoped HTTP proxy
  keyweir ui [--port ${DEFAULT_UI_PORT}] [--proxy-port ${DEFAULT_PROXY_PORT}]        Launch local web dashboard + proxy
  keyweir mcp --grant <name> [--bridge file] [--allowed-executables a,b]
                                                   Start scoped stdio MCP server (--unscoped to opt out)

  keyweir sync [--client <id>] [--grant <name>] [--migrate] [--approve-raw] [--dry-run]
                                                   Wire Keyweir into Claude/Cursor/Gemini/VS Code
  keyweir bridge init --template <name> [--out keyweir.bridge.json] [--force]
                                                   Templates: blender-headless, godot-cli, rest-api, script-runner
  keyweir bridge from-openapi <spec.json> --secret <handle> [--base-url <url>] [--out file] [--force]
  keyweir bridge validate <manifest.json>          Validate a bridge manifest
  keyweir bridge approve <path> [--kind manifest|script]
                                                   Pin a manifest or Blender script by SHA-256 (requires passphrase)
  keyweir bridge approvals [--json]                List approved manifests and scripts
  keyweir bridge revoke-approval <path>            Revoke a SHA-256 approval

  keyweir halt [--reason <text>]                   Emergency global kill switch ON
  keyweir resume                                   Emergency global kill switch OFF
  keyweir audit verify                             Verify HMAC-chained audit log integrity
  keyweir doctor [--json]                          Check env vars, device key, permissions & ledger health
`);
}

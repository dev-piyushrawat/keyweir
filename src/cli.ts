#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import {
  DEFAULT_PROXY_PORT,
  DEFAULT_UI_PORT,
  KEYWEIR_VERSION,
  getKeyweirHome,
} from "./paths.js";
import { KeyweirVault, normalizeHandleName, resolvePassphrase, vaultExists } from "./vault/store.js";
import { secretFingerprint } from "./vault/crypto.js";
import { AuditLogger } from "./vault/audit.js";
import { runScan, runScanInternal } from "./scanner/scanner.js";
import { KeyweirProxyServer } from "./proxy/server.js";
import { KeyweirUiServer } from "./ui/server.js";
import { runWithVault } from "./runner/exec.js";
import { KeyweirMcpServer } from "./mcp/server.js";
import {
  MAX_OPENAPI_SPEC_BYTES,
  bridgeFromOpenApi,
  getBridgeTemplate,
  validateBridgeManifest,
  type BridgeTemplateName,
} from "./bridge/manifest.js";
import { BridgeRunner, loadBridgeManifest } from "./bridge/runner.js";
import {
  approveBridgeFile,
  listBridgeApprovals,
  revokeBridgeApproval,
  type ApprovalKind,
} from "./bridge/approvals.js";
import { detectClients, resolveUniqueHandle, syncClientConfig } from "./sync/clients.js";
import { atomicWriteFile } from "./vault/crypto.js";
import { matchesKnownSecretPattern, scrubErrorText } from "./security/scrub.js";
import { runDoctor } from "./cli/doctor.js";
import type { SecretEntry } from "./types.js";

let activeSecretsProvider: (() => SecretEntry[]) | undefined;

type CommandFlagSpec = {
  valueFlags?: readonly string[];
  booleanFlags?: readonly string[];
  repeatableValueFlags?: readonly string[];
};

type ParsedArgs = {
  cmd: string | undefined;
  sub: string | undefined;
  positionals: string[];
  flags: Record<string, string | boolean>;
  multiFlags: Record<string, string[]>;
  passthrough: string[];
};

const VALID_BRIDGE_TEMPLATES: readonly BridgeTemplateName[] = [
  "blender-headless",
  "godot-cli",
  "rest-api",
  "script-runner",
];

const GLOBAL_FLAG_SPEC: CommandFlagSpec = {
  booleanFlags: ["help", "version"],
};

const SUBCOMMAND_COMMANDS = new Set(["grant", "bridge", "audit"]);

const COMMAND_FLAG_SPECS: Record<string, CommandFlagSpec> = {
  help: { booleanFlags: ["help"] },
  init: { booleanFlags: ["trust-device", "force", "help"] },
  set: { valueFlags: ["value", "hosts", "provider", "note"], booleanFlags: ["value-stdin", "help"] },
  list: { booleanFlags: ["json", "help"] },
  rm: { booleanFlags: ["help"] },
  scan: { booleanFlags: ["ai-configs", "all", "json", "fail-on-leak", "migrate", "help"] },
  grant: { booleanFlags: ["help"] },
  "grant create": {
    valueFlags: ["secrets", "hosts", "rpm", "max-requests", "budget", "ttl"],
    booleanFlags: ["help"],
  },
  "grant list": { booleanFlags: ["json", "help"] },
  "grant revoke": { booleanFlags: ["help"] },
  run: {
    valueFlags: ["grant"],
    repeatableValueFlags: ["env"],
    booleanFlags: ["inject-raw", "allow-unscrubbable-short-secret", "help"],
  },
  proxy: { valueFlags: ["port"], booleanFlags: ["help"] },
  ui: { valueFlags: ["port", "proxy-port"], booleanFlags: ["help"] },
  serve: { valueFlags: ["port", "proxy-port"], booleanFlags: ["help"] },
  mcp: { valueFlags: ["grant", "bridge", "allowed-executables"], booleanFlags: ["unscoped", "help"] },
  sync: { valueFlags: ["client", "grant", "bridge"], booleanFlags: ["migrate", "dry-run", "help"] },
  bridge: { booleanFlags: ["help"] },
  "bridge init": { valueFlags: ["template", "out"], booleanFlags: ["force", "help"] },
  "bridge from-openapi": { valueFlags: ["secret", "base-url", "out"], booleanFlags: ["force", "help"] },
  "bridge validate": { booleanFlags: ["help"] },
  "bridge approve": { valueFlags: ["kind"], booleanFlags: ["help"] },
  "bridge approvals": { booleanFlags: ["json", "help"] },
  "bridge revoke-approval": { booleanFlags: ["help"] },
  halt: { valueFlags: ["reason"], booleanFlags: ["help"] },
  resume: { booleanFlags: ["help"] },
  audit: { booleanFlags: ["help"] },
  "audit verify": { booleanFlags: ["help"] },
  doctor: { booleanFlags: ["json", "help"] },
};

function parseFlagsForSpec(
  tokens: string[],
  spec: CommandFlagSpec,
  cmdLabel: string
): { positionals: string[]; flags: Record<string, string | boolean>; multiFlags: Record<string, string[]> } {
  const valueSet = new Set(spec.valueFlags ?? []);
  const boolSet = new Set(spec.booleanFlags ?? []);
  const multiSet = new Set(spec.repeatableValueFlags ?? []);
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};
  const multiFlags: Record<string, string[]> = {};

  for (let i = 0; i < tokens.length; i++) {
    const arg = tokens[i]!;
    if (arg === "-h") {
      if (!boolSet.has("help")) {
        throw new Error(`Unknown flag "-h" for "${cmdLabel}".`);
      }
      flags.help = true;
      continue;
    }
    if (arg === "-v") {
      if (!boolSet.has("version")) {
        throw new Error(`Unknown flag "-v" for "${cmdLabel}". Run \`keyweir --help\`.`);
      }
      flags.version = true;
      continue;
    }
    if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      const key = eq === -1 ? arg.slice(2) : arg.slice(2, eq);
      const hasInline = eq !== -1;
      const inlineVal = hasInline ? arg.slice(eq + 1) : undefined;
      if (!key) {
        throw new Error(`Invalid empty flag "${arg}".`);
      }
      if (boolSet.has(key)) {
        if (hasInline) {
          throw new Error(`Boolean flag "--${key}" does not accept a value.`);
        }
        flags[key] = true;
        continue;
      }
      if (valueSet.has(key) || multiSet.has(key)) {
        let value: string;
        if (hasInline) {
          value = inlineVal!;
        } else {
          const next = tokens[i + 1];
          if (next === undefined || next.startsWith("--")) {
            throw new Error(`Flag "--${key}" requires a value.`);
          }
          value = next;
          i++;
        }
        if (value.trim() === "") {
          throw new Error(`Flag "--${key}" must not be empty.`);
        }
        if (multiSet.has(key)) {
          (multiFlags[key] ??= []).push(value);
        } else {
          if (Object.hasOwn(flags, key)) {
            throw new Error(`Duplicate flag "--${key}" is not allowed.`);
          }
          flags[key] = value;
        }
        continue;
      }
      throw new Error(`Unknown flag "--${key}" for command "${cmdLabel}". Run \`keyweir --help\`.`);
    }
    if (arg.startsWith("-") && arg.length > 1) {
      throw new Error(`Unknown flag "${arg}" for command "${cmdLabel}". Run \`keyweir --help\`.`);
    }
    positionals.push(arg);
  }
  return { positionals, flags, multiFlags };
}

function parseArgs(argv: string[]): ParsedArgs {
  const dashDash = argv.indexOf("--");
  const head = dashDash === -1 ? argv : argv.slice(0, dashDash);
  const passthrough = dashDash === -1 ? [] : argv.slice(dashDash + 1);

  if (head.length === 0 || head[0]!.startsWith("-")) {
    const parsed = parseFlagsForSpec(head, GLOBAL_FLAG_SPEC, "keyweir");
    if (parsed.positionals.length > 0 && !parsed.flags.help && !parsed.flags.version) {
      throw new Error(`Unexpected argument "${parsed.positionals[0]}" before command. Run \`keyweir --help\`.`);
    }
    return { cmd: undefined, sub: undefined, ...parsed, passthrough };
  }

  const cmd = head[0]!;
  let sub: string | undefined;
  let restStart = 1;
  if (SUBCOMMAND_COMMANDS.has(cmd) && head.length > 1 && !head[1]!.startsWith("-")) {
    sub = head[1]!;
    restStart = 2;
  }

  const specKey = sub && Object.hasOwn(COMMAND_FLAG_SPECS, `${cmd} ${sub}`)
    ? `${cmd} ${sub}`
    : Object.hasOwn(COMMAND_FLAG_SPECS, cmd)
      ? cmd
      : undefined;

  if (!specKey) {
    throw new Error(`Unknown command "${cmd}". Run \`keyweir --help\`.`);
  }

  const parsed = parseFlagsForSpec(head.slice(restStart), COMMAND_FLAG_SPECS[specKey]!, specKey);
  return { cmd, sub, ...parsed, passthrough };
}

function promptLine(question: string, hidden = false): Promise<string> {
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

async function promptAdminPassphrase(actionLabel: string): Promise<string> {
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

async function openVaultInteractive(): Promise<KeyweirVault> {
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
  activeSecretsProvider = () => vault.getAllSecretsInternal();
  return vault;
}

function printHelp(): void {
  console.log(`
  ██╗  ██╗███████╗██╗   ██╗██╗    ██╗███████╗██╗██████╗
  ██║ ██╔╝██╔════╝╚██╗ ██╔╝██║    ██║██╔════╝██║██╔══██╗
  █████╔╝ █████╗   ╚████╔╝ ██║ █╗ ██║█████╗  ██║██████╔╝
  ██╔═██╗ ██╔══╝    ╚██╔╝  ██║███╗██║██╔══╝  ██║██╔══██╗
  ██║  ██╗███████╗   ██║   ╚███╔███╔╝███████╗██║██║  ██║
  ╚═╝  ╚═╝╚══════╝   ╚═╝    ╚══╝╚══╝ ╚══════╝╚═╝╚═╝  ╚═╝
  Zero-trust local API key vault, scoped proxy, MCP sync & plugin bridge  (v${KEYWEIR_VERSION})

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
  keyweir proxy [--port ${DEFAULT_PROXY_PORT}]                      Start zero-leak loopback HTTP proxy
  keyweir ui [--port ${DEFAULT_UI_PORT}] [--proxy-port ${DEFAULT_PROXY_PORT}]        Launch local web dashboard + proxy
  keyweir mcp --grant <name> [--bridge file] [--allowed-executables a,b]
                                                   Start scoped stdio MCP server (--unscoped to opt out)

  keyweir sync [--client <id>] [--migrate] [--dry-run]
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

function parseLimitArg(
  raw: string | boolean | undefined,
  fallback: number | "unlimited",
  flagName: string,
  options?: { integer?: boolean }
): number | "unlimited" {
  if (raw === undefined) return fallback;
  if (typeof raw !== "string") {
    throw new Error(`Invalid --${flagName} value "${String(raw)}". Provide a non-negative number or "unlimited".`);
  }
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) {
    throw new Error(`Flag "--${flagName}" must not be empty. Provide a non-negative number or "unlimited".`);
  }
  if (trimmed === "unlimited") return "unlimited";
  if (!/^\d+(?:\.\d+)?$/.test(trimmed)) {
    throw new Error(`Invalid --${flagName} value "${raw}". Provide a finite non-negative number or "unlimited".`);
  }
  const n = Number(trimmed);
  if (!Number.isFinite(n) || n < 0) {
    throw new Error(`Invalid --${flagName} value "${raw}". Provide a finite non-negative number or "unlimited".`);
  }
  if (options?.integer && !Number.isSafeInteger(n)) {
    throw new Error(`Invalid --${flagName} value "${raw}". Must be a safe non-negative integer or "unlimited".`);
  }
  return n;
}

function parseTtlSeconds(raw: string | boolean | undefined): number | null {
  if (raw === undefined) return null;
  if (typeof raw !== "string") {
    throw new Error(`Invalid --ttl value "${String(raw)}". Examples: 30m, 24h, 7d.`);
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error('Flag "--ttl" must not be empty. Examples: 30m, 24h, 7d.');
  }
  const m = trimmed.match(/^(\d+)(s|m|h|d)?$/i);
  if (!m) throw new Error(`Invalid --ttl "${raw}". Examples: 30m, 24h, 7d.`);
  const n = Number(m[1]);
  const unit = (m[2] ?? "s").toLowerCase();
  const mult = unit === "d" ? 86400 : unit === "h" ? 3600 : unit === "m" ? 60 : 1;
  const total = n * mult;
  if (!Number.isSafeInteger(total) || total <= 0) {
    throw new Error(`Invalid --ttl "${raw}": must be a positive duration (e.g. 30m, 24h, 7d).`);
  }
  return total;
}

function parsePortArg(raw: string | boolean | undefined, fallback: number, flagName: string): number {
  if (raw === undefined) return fallback;
  if (typeof raw !== "string") {
    throw new Error(`Invalid --${flagName} value "${String(raw)}". Must be an integer between 1 and 65535.`);
  }
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`Invalid --${flagName} value "${raw}". Must be an integer between 1 and 65535.`);
  }
  const port = Number(trimmed);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid --${flagName} value "${raw}". Must be an integer between 1 and 65535.`);
  }
  return port;
}

function parseEnvBindings(rawValues: string[] | undefined): Record<string, string> {
  const envBindings: Record<string, string> = {};
  if (!rawValues) return envBindings;
  for (const rawEntry of rawValues) {
    const items = rawEntry.split(",");
    for (const item of items) {
      const trimmedItem = item.trim();
      if (!trimmedItem) {
        throw new Error(`Invalid --env value "${rawEntry}": empty assignment entry.`);
      }
      const eq = trimmedItem.indexOf("=");
      if (eq === -1) {
        throw new Error(`Invalid --env assignment "${trimmedItem}": expected VAR=handle.`);
      }
      const key = trimmedItem.slice(0, eq).trim();
      const val = trimmedItem.slice(eq + 1).trim();
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
        throw new Error(`Invalid --env variable name "${key}" in "${trimmedItem}".`);
      }
      if (!val) {
        throw new Error(`Invalid --env assignment "${trimmedItem}": handle value must not be empty.`);
      }
      envBindings[key] = val;
    }
  }
  return envBindings;
}

function parseCommaListFlag(raw: string | boolean | undefined, flagName: string): string[] | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== "string") {
    throw new Error(`Flag "--${flagName}" requires a comma-separated value.`);
  }
  const items = raw.split(",").map((s) => s.trim()).filter(Boolean);
  if (items.length === 0) {
    throw new Error(`Flag "--${flagName}" must contain at least one non-empty entry.`);
  }
  return items;
}

function readBoundedUtf8File(filePath: string, maxBytes: number, label: string): string {
  const fd = fs.openSync(filePath, "r");
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) {
      throw new Error(`${label} "${filePath}" is not a regular file.`);
    }
    if (stat.size > maxBytes) {
      throw new Error(
        `${label} "${filePath}" exceeds maximum allowed size (${maxBytes} bytes).`
      );
    }
    const chunks: Buffer[] = [];
    const buf = Buffer.alloc(64 * 1024);
    let total = 0;
    while (true) {
      const bytesRead = fs.readSync(fd, buf, 0, buf.byteLength, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) {
        throw new Error(
          `${label} "${filePath}" grew beyond maximum allowed size (${maxBytes} bytes) while reading.`
        );
      }
      chunks.push(Buffer.from(buf.subarray(0, bytesRead)));
    }
    return Buffer.concat(chunks, total).toString("utf8");
  } finally {
    fs.closeSync(fd);
  }
}

function refuseOverwriteWithoutForce(outPath: string, force: boolean): void {
  if (fs.existsSync(outPath) && !force) {
    throw new Error(`Output file "${outPath}" already exists. Pass --force to overwrite.`);
  }
}

async function main(): Promise<void> {
  const { cmd, sub, positionals, flags, multiFlags, passthrough } = parseArgs(process.argv.slice(2));

  if (flags.version) {
    console.log(KEYWEIR_VERSION);
    return;
  }
  if (!cmd || flags.help || cmd === "help") {
    printHelp();
    return;
  }

  const home = getKeyweirHome();
  const audit = new AuditLogger(home);

  switch (cmd) {
    case "init": {
      let pass = process.env.KEYWEIR_MASTER_KEY?.trim() ?? "";
      if (!pass) {
        if (!process.stdin.isTTY) {
          throw new Error("Provide KEYWEIR_MASTER_KEY env var in non-interactive shells.");
        }
        pass = await promptLine("Choose master passphrase: ", true);
        const confirm = await promptLine("Confirm master passphrase: ", true);
        if (pass !== confirm) throw new Error("Passphrases did not match.");
      }
      const trustDevice = Boolean(flags["trust-device"]);
      const vault = KeyweirVault.init({
        home,
        passphrase: pass,
        force: Boolean(flags.force),
        trustDevice,
      });
      audit.log({ kind: "vault_op", detail: "Initialized encrypted vault" });
      console.log(`Initialized encrypted Keyweir vault at ${vault.vaultPath}`);
      if (trustDevice) {
        console.log("Local device unlock key saved with restricted user permissions (--trust-device).");
      }
      return;
    }

    case "set": {
      const handle = positionals[0];
      if (!handle) throw new Error("Usage: keyweir set <handle> [--value-stdin]");
      const adminPass = await promptAdminPassphrase("adding or overwriting a secret");
      const vault = KeyweirVault.open({ home: getKeyweirHome(), passphrase: adminPass });
      activeSecretsProvider = () => vault.getAllSecretsInternal();
      let val: string;
      if (flags["value-stdin"]) {
        val = fs.readFileSync(0, "utf8").replace(/\r?\n$/, "");
      } else if (typeof flags.value === "string") {
        // Warn loudly when --value is used since CLI arguments leak into shell history/process table (M-7).
        console.error(
          "Warning: passing secrets via --value exposes them in shell history and process listings. Prefer interactive prompt or --value-stdin."
        );
        val = flags.value;
      } else {
        val = await promptLine(`Value for kwref://${handle}: `, true);
      }
      const allowedHosts = parseCommaListFlag(flags.hosts, "hosts");
      const masked = vault.setSecret(
        {
          name: handle,
          value: val,
          provider: typeof flags.provider === "string" ? flags.provider : undefined,
          allowedHosts,
          note: typeof flags.note === "string" ? flags.note : undefined,
        },
        adminPass
      );
      audit.log({ kind: "vault_op", secretName: masked.name, detail: `Set kwref://${masked.name}` });
      console.log(
        `Sealed kwref://${masked.name} (${masked.provider}, fingerprint ${masked.fingerprint}, hosts: ${masked.allowedHosts.join(", ") || "none"})`
      );
      return;
    }

    case "list": {
      const vault = await openVaultInteractive();
      const secrets = vault.listSecrets();
      if (flags.json) {
        console.log(JSON.stringify(secrets, null, 2));
        return;
      }
      if (secrets.length === 0) {
        console.log("Vault is empty. Add a key with `keyweir set openai`.");
        return;
      }
      for (const s of secrets) {
        console.log(
          `kwref://${s.name.padEnd(18)}  ${s.provider.padEnd(12)}  ${s.fingerprint}  hosts=[${s.allowedHosts.join(", ")}]`
        );
      }
      return;
    }

    case "rm": {
      const handle = positionals[0];
      if (!handle) throw new Error("Usage: keyweir rm <handle>");
      const adminPass = await promptAdminPassphrase("removing a secret");
      const vault = KeyweirVault.open({ home: getKeyweirHome(), passphrase: adminPass });
      activeSecretsProvider = () => vault.getAllSecretsInternal();
      const ok = vault.deleteSecret(handle, adminPass);
      if (!ok) throw new Error(`Secret handle "${handle}" not found.`);
      audit.log({ kind: "vault_op", secretName: handle, detail: `Removed kwref://${handle}` });
      console.log(`Removed kwref://${handle}`);
      return;
    }

    case "scan": {
      const targetDir = positionals[0] ?? process.cwd();
      const includeAiConfigs = Boolean(flags["ai-configs"] || flags.all);
      const { report, internalHits } = runScanInternal({ targetDir, includeAiConfigs });
      audit.log({ kind: "scan", detail: `${targetDir} (${report.findings.length} findings)` });

      if (flags.migrate) {
        const adminPass = await promptAdminPassphrase("migrating discovered secrets into the vault");
        const vault = KeyweirVault.open({ home: getKeyweirHome(), passphrase: adminPass });
        activeSecretsProvider = () => vault.getAllSecretsInternal();
        let migrated = 0;
        let skippedDuplicates = 0;
        let renamedCollisions = 0;
        const absTarget = path.resolve(targetDir);
        const existingByName = new Map(
          vault.listSecrets().map((s) => [s.name, s.fingerprint])
        );
        for (const hit of internalHits) {
          if (hit.ruleId === "private-key-pem") continue;
          if (!includeAiConfigs) {
            const rel = path.relative(absTarget, path.resolve(hit.file));
            if (rel.startsWith("..") || path.isAbsolute(rel)) continue;
          }
          const baseHandle = normalizeHandleName(hit.suggestedHandle);
          const fp = secretFingerprint(hit.rawValue);
          const resolved = resolveUniqueHandle(baseHandle, fp, (h) => existingByName.get(h));
          if (resolved.status === "duplicate") {
            skippedDuplicates++;
            continue;
          }
          if (resolved.status === "renamed") {
            renamedCollisions++;
          }
          const finalHandle = resolved.handle;
          vault.setSecret(
            {
              name: finalHandle,
              value: hit.rawValue,
              provider: hit.provider,
              note: `Imported from ${hit.file}:${hit.line}`,
            },
            adminPass
          );
          existingByName.set(finalHandle, fp);
          migrated++;
        }
        console.log(
          `Imported ${migrated} discovered key(s) into encrypted vault` +
            (skippedDuplicates ? `, skipped ${skippedDuplicates} duplicate(s)` : "") +
            (renamedCollisions ? `, renamed ${renamedCollisions} colliding handle(s)` : "") +
            ` (original files untouched; use \`keyweir sync --migrate\` to rewrite AI client configs).`
        );
      }

      if (flags.json) {
        console.log(JSON.stringify(report, null, 2));
      } else {
        console.log(
          `Scanned ${report.filesScanned} workspace file(s) and ${report.aiConfigsScanned} AI config file(s).`
        );
        if (report.findings.length === 0) {
          console.log("CLEAN: zero exposed secrets detected.");
        } else {
          for (const f of report.findings) {
            console.log(
              `[${f.severity.toUpperCase().padEnd(8)}] ${f.provider.padEnd(12)} ${f.maskedMatch}  ${f.file}:${f.line} (entropy ${f.entropy})`
            );
          }
          console.log(
            `\nSummary: critical=${report.summary.critical} high=${report.summary.high} medium=${report.summary.medium} low=${report.summary.low}`
          );
        }
      }
      if (flags["fail-on-leak"] && report.findings.length > 0) {
        process.exitCode = 2;
      }
      return;
    }

    case "grant": {
      if (sub === "create") {
        const name = positionals[0];
        if (!name || typeof flags.secrets !== "string") {
          throw new Error("Usage: keyweir grant create <name> --secrets openai,github [--hosts ...] [--rpm 60] [--budget 5] [--ttl 24h]");
        }
        const allowedSecrets = parseCommaListFlag(flags.secrets, "secrets")!;
        const allowedHosts = parseCommaListFlag(flags.hosts, "hosts");
        const maxRequestsPerMinute = parseLimitArg(flags.rpm, 60, "rpm", { integer: true });
        const maxRequestsTotal = parseLimitArg(flags["max-requests"], "unlimited", "max-requests", { integer: true });
        const maxBudgetUsd = parseLimitArg(flags.budget, "unlimited", "budget");
        const ttlSeconds = parseTtlSeconds(flags.ttl);
        const adminPass = await promptAdminPassphrase("creating a grant");
        const vault = KeyweirVault.open({ home: getKeyweirHome(), passphrase: adminPass });
        activeSecretsProvider = () => vault.getAllSecretsInternal();
        const { grant, rawToken } = vault.createGrant(
          {
            name,
            allowedSecrets,
            allowedHosts,
            maxRequestsPerMinute,
            maxRequestsTotal,
            maxBudgetUsd,
            ttlSeconds,
          },
          adminPass
        );
        audit.log({ kind: "grant_op", grantId: grant.id, grantName: grant.name, detail: "Created grant" });
        console.log(`Created grant "${grant.name}" (${grant.id})`);
        console.log(`Token (shown ONCE — store safely for your agent):\n${rawToken}`);
        return;
      }
      if (sub === "list") {
        const vault = await openVaultInteractive();
        const grants = vault.listGrants();
        if (flags.json) {
          // Never expose tokenHash digests in CLI JSON output (B-L1, matching UI /api/overview).
          const safeGrants = grants.map(({ tokenHash: _omit, ...rest }) => rest);
          return console.log(JSON.stringify(safeGrants, null, 2));
        }
        if (grants.length === 0) return console.log("No grants created yet.");
        for (const g of grants) {
          console.log(
            `${g.revoked ? "[REVOKED]" : "[ACTIVE] "} ${g.name.padEnd(18)} ${g.tokenHint}  secrets=[${g.allowedSecrets.join(",")}]  req=${g.requestsUsed}  spend=$${g.spendUsd.toFixed(4)}`
          );
        }
        return;
      }
      if (sub === "revoke") {
        const target = positionals[0];
        if (!target) throw new Error("Usage: keyweir grant revoke <id-or-name>");
        if (matchesKnownSecretPattern(target)) {
          throw new Error("Grant not found (value redacted; pass a grant name or ID, not a raw secret).");
        }
        const vault = await openVaultInteractive();
        if (!vault.revokeGrant(target)) throw new Error(`Grant "${target}" not found.`);
        audit.log({ kind: "grant_op", detail: `Revoked grant ${target}` });
        console.log(`Revoked grant "${target}".`);
        return;
      }
      throw new Error("Usage: keyweir grant <create|list|revoke>");
    }

    case "run": {
      if (passthrough.length === 0) {
        throw new Error("Usage: keyweir run --grant <name> [--env VAR=handle] [--inject-raw] -- <cmd> [args...]");
      }
      const grantName = typeof flags.grant === "string" ? flags.grant.trim() : "";
      if (!grantName) {
        throw new Error(
          "`--grant <name>` is required for `keyweir run`. Create a scoped grant with `keyweir grant create` first."
        );
      }
      const injectRaw = Boolean(flags["inject-raw"]);
      const allowShort = Boolean(flags["allow-unscrubbable-short-secret"]);
      const envBindings = parseEnvBindings(multiFlags.env);
      let vault: KeyweirVault;
      let adminPassphrase: string | undefined;
      if (injectRaw) {
        adminPassphrase = await promptAdminPassphrase("raw secret injection (--inject-raw)");
        vault = KeyweirVault.open({ home: getKeyweirHome(), passphrase: adminPassphrase });
        activeSecretsProvider = () => vault.getAllSecretsInternal();
        console.error(
          "[keyweir] WARNING: --inject-raw places real plaintext API key(s) into the child process environment. Output scrubbing only catches accidental leaks, not deliberate exfiltration."
        );
      } else {
        vault = await openVaultInteractive();
      }
      audit.setSecretProvider(() => vault.getAllSecretsInternal());
      const res = await runWithVault({
        vault,
        audit,
        command: passthrough[0]!,
        args: passthrough.slice(1),
        envBindings,
        grantNameOrId: grantName,
        injectRaw,
        adminPassphrase,
        allowUnscrubbableShortSecret: allowShort,
        stdout: process.stdout,
        stderr: process.stderr,
      });
      process.exitCode = res.exitCode;
      return;
    }

    case "proxy": {
      const port = parsePortArg(flags.port, DEFAULT_PROXY_PORT, "port");
      const vault = await openVaultInteractive();
      audit.setSecretProvider(() => vault.getAllSecretsInternal());
      const proxy = new KeyweirProxyServer({ vault, audit, port });
      const info = await proxy.start();
      console.log(`Keyweir zero-leak proxy listening on ${info.url}`);
      console.log(`Drop-in example: OPENAI_BASE_URL=${info.url}/v1/proxy/openai/v1`);
      console.log("Press Ctrl+C to stop.");
      await new Promise(() => {});
      return;
    }

    case "ui":
    case "serve": {
      const proxyPort = parsePortArg(flags["proxy-port"], DEFAULT_PROXY_PORT, "proxy-port");
      const uiPort = parsePortArg(flags.port, DEFAULT_UI_PORT, "port");
      const vault = await openVaultInteractive();
      audit.setSecretProvider(() => vault.getAllSecretsInternal());
      const proxy = new KeyweirProxyServer({ vault, audit, port: proxyPort });
      const proxyInfo = await proxy.start();
      const ui = new KeyweirUiServer({
        vault,
        audit,
        port: uiPort,
        proxyUrl: proxyInfo.url,
      });
      const uiInfo = await ui.start();
      console.log(`Keyweir proxy     : ${proxyInfo.url}`);
      console.log(`Keyweir dashboard : ${uiInfo.url}`);
      console.log("Press Ctrl+C to stop.");
      await new Promise(() => {});
      return;
    }

    case "mcp": {
      const vault = await openVaultInteractive();
      audit.setSecretProvider(() => vault.getAllSecretsInternal());
      const grantArg = typeof flags.grant === "string" ? flags.grant : undefined;
      if (!grantArg && !flags.unscoped) {
        throw new Error(
          "Refusing to start unscoped MCP server (H-6). Pass `--grant <name>` for least-privilege access, or `--unscoped` to explicitly allow all vault handles."
        );
      }
      const bridges: BridgeRunner[] = [];
      const allowedExecutables = parseCommaListFlag(
        flags["allowed-executables"],
        "allowed-executables"
      );
      if (typeof flags.bridge === "string") {
        const { manifest, manifestDir } = loadBridgeManifest(flags.bridge, { home });
        bridges.push(
          new BridgeRunner(
            manifest,
            manifestDir,
            allowedExecutables ? { allowedExecutables } : undefined
          )
        );
      }
      const mcp = new KeyweirMcpServer({
        vault,
        audit,
        grantNameOrId: grantArg,
        bridges,
      });
      mcp.serveStdio();
      return;
    }

    case "sync": {
      const dryRun = Boolean(flags["dry-run"]);
      const migrate = Boolean(flags.migrate);
      let adminPass: string | undefined;
      let vault: KeyweirVault | undefined;
      if (migrate && !dryRun) {
        adminPass = await promptAdminPassphrase("migrating secrets into the vault");
        vault = KeyweirVault.open({ home: getKeyweirHome(), passphrase: adminPass });
        activeSecretsProvider = () => vault!.getAllSecretsInternal();
      }
      const clients = detectClients();
      const targetFilter = typeof flags.client === "string" ? flags.client.toLowerCase() : null;
      const targets = clients.filter((c) =>
        targetFilter ? c.id === targetFilter : c.exists
      );
      if (targets.length === 0) {
        console.log("No matching AI client config files detected. Pass --client <claude-desktop|claude-code|cursor|gemini-cli|windsurf|vscode>.");
        return;
      }
      if (typeof flags.bridge === "string") {
        // Refuse to register an unapproved or tampered bridge manifest in AI client configs.
        loadBridgeManifest(flags.bridge, { home });
      }
      for (const c of targets) {
        const res = syncClientConfig({
          clientLabel: c.label,
          configPath: c.configPath,
          serverKey: c.serverKey,
          vault,
          adminPassphrase: adminPass,
          migratePlaintext: migrate,
          dryRun,
          grantName: typeof flags.grant === "string" ? flags.grant : undefined,
          bridgePath: typeof flags.bridge === "string" ? flags.bridge : undefined,
          keyweirHome: home,
        });
        console.log(
          `${dryRun ? "[DRY-RUN] " : ""}${res.client}: registered keyweir MCP (${res.migratedSecrets.length} secret(s) migrated)${res.backupPath ? ` [backup${res.backupEncrypted ? " encrypted" : ""}: ${res.backupPath}]` : ""}`
        );
        if (res.warning) {
          console.error(`Warning: ${res.warning}`);
        }
      }
      if (!dryRun) {
        audit.log({ kind: "sync", detail: `Synced ${targets.length} AI client(s)` });
      }
      return;
    }

    case "bridge": {
      if (sub === "init") {
        const tplRaw = typeof flags.template === "string" ? flags.template : "blender-headless";
        if (!VALID_BRIDGE_TEMPLATES.includes(tplRaw as BridgeTemplateName)) {
          throw new Error(
            `Unknown bridge template "${tplRaw}". Valid templates: ${VALID_BRIDGE_TEMPLATES.join(", ")}.`
          );
        }
        const tpl = tplRaw as BridgeTemplateName;
        const manifest = getBridgeTemplate(tpl);
        const outPath = path.resolve(
          typeof flags.out === "string" ? flags.out : "keyweir.bridge.json"
        );
        refuseOverwriteWithoutForce(outPath, Boolean(flags.force));
        atomicWriteFile(outPath, JSON.stringify(manifest, null, 2));
        console.log(`Created ${tpl} bridge manifest at ${outPath}`);
        return;
      }
      if (sub === "from-openapi") {
        const specFile = positionals[0];
        const secretHandle = typeof flags.secret === "string" ? flags.secret : "";
        if (!specFile || !secretHandle) {
          throw new Error("Usage: keyweir bridge from-openapi <spec.json> --secret <handle> [--base-url <url>] [--out file] [--force]");
        }
        const outPath = path.resolve(
          typeof flags.out === "string" ? flags.out : "keyweir.bridge.json"
        );
        refuseOverwriteWithoutForce(outPath, Boolean(flags.force));
        const specText = readBoundedUtf8File(
          path.resolve(specFile),
          MAX_OPENAPI_SPEC_BYTES,
          "OpenAPI spec"
        );
        let raw: unknown;
        try {
          raw = JSON.parse(specText);
        } catch {
          throw new Error(`OpenAPI spec "${specFile}" is not valid JSON.`);
        }
        const manifest = bridgeFromOpenApi(raw as Record<string, unknown>, {
          secretHandle,
          baseUrl: typeof flags["base-url"] === "string" ? flags["base-url"] : undefined,
        });
        atomicWriteFile(outPath, JSON.stringify(manifest, null, 2));
        console.log(`Converted OpenAPI spec into ${manifest.tools.length} MCP bridge tool(s) at ${outPath}`);
        return;
      }
      if (sub === "validate") {
        const file = positionals[0] ?? "keyweir.bridge.json";
        const { manifest } = loadBridgeManifest(file, { home, requireApproval: false });
        console.log(`VALID: "${manifest.name}" (${manifest.tools.length} tool(s))`);
        return;
      }
      if (sub === "approve") {
        const target = positionals[0];
        if (!target) throw new Error("Usage: keyweir bridge approve <path> [--kind manifest|script]");
        const kindRaw = typeof flags.kind === "string" ? flags.kind.trim().toLowerCase() : (target.toLowerCase().endsWith(".json") ? "manifest" : "script");
        if (kindRaw !== "manifest" && kindRaw !== "script") {
          throw new Error('Invalid --kind value. Use "manifest" or "script".');
        }
        const adminPass = await promptAdminPassphrase(`approving bridge ${kindRaw}`);
        const vault = KeyweirVault.open({ home, passphrase: adminPass });
        activeSecretsProvider = () => vault.getAllSecretsInternal();
        const entry = approveBridgeFile({
          filePath: target,
          kind: kindRaw as ApprovalKind,
          vault,
          adminPassphrase: adminPass,
          home,
        });
        audit.log({ kind: "vault_op", detail: `Approved bridge ${entry.kind} ${entry.path} (sha256:${entry.sha256.slice(0, 12)})` });
        console.log(`Approved ${entry.kind}: ${entry.path}\nSHA-256: ${entry.sha256}`);
        return;
      }
      if (sub === "approvals") {
        const list = listBridgeApprovals(home);
        if (flags.json) {
          console.log(JSON.stringify(list, null, 2));
          return;
        }
        if (list.length === 0) {
          console.log("No approved bridge manifests or scripts.");
          return;
        }
        for (const e of list) {
          console.log(`${e.kind.padEnd(8)}  ${e.sha256.slice(0, 16)}…  ${e.path}`);
        }
        return;
      }
      if (sub === "revoke-approval") {
        const target = positionals[0];
        if (!target) throw new Error("Usage: keyweir bridge revoke-approval <path>");
        const ok = revokeBridgeApproval(target, home);
        if (!ok) throw new Error(`No approval found for "${target}".`);
        audit.log({ kind: "vault_op", detail: `Revoked bridge approval for ${target}` });
        console.log(`Revoked approval for ${target}`);
        return;
      }
      throw new Error("Usage: keyweir bridge <init|from-openapi|validate|approve|approvals|revoke-approval>");
    }

    case "doctor": {
      const report = runDoctor(home);
      if (flags.json) {
        console.log(JSON.stringify(report, null, 2));
      } else {
        console.log(`Keyweir doctor (${report.platform}) — home: ${report.home}`);
        for (const c of report.checks) {
          const tag = c.status.toUpperCase().padEnd(4);
          console.log(`[${tag}] ${c.id}: ${c.message}`);
          if (c.remediation) console.log(`       Fix: ${c.remediation}`);
        }
        console.log(`Overall: ${report.overall.toUpperCase()}`);
      }
      if (report.overall === "fail") {
        process.exitCode = 1;
      }
      return;
    }

    case "halt": {
      const vault = await openVaultInteractive();
      const reason = typeof flags.reason === "string" ? flags.reason : "Manual CLI halt";
      vault.setKillSwitch(true, reason);
      audit.log({ kind: "kill_switch", detail: `Emergency halt: ${reason}` });
      console.log(`EMERGENCY HALT ACTIVE: ${reason}`);
      return;
    }

    case "resume": {
      const adminPass = await promptAdminPassphrase("resuming traffic after halt");
      const vault = KeyweirVault.open({ home: getKeyweirHome(), passphrase: adminPass });
      activeSecretsProvider = () => vault.getAllSecretsInternal();
      vault.setKillSwitch(false, undefined, adminPass);
      audit.log({ kind: "kill_switch", detail: "Traffic resumed" });
      console.log("Keyweir traffic resumed.");
      return;
    }

    case "audit": {
      if (sub === "verify") {
        const res = audit.verify();
        if (res.valid) {
          // Never report missing audit log + anchor files as a clean "INTACT" history (B-L2).
          if (res.count === 0 && res.note && /no audit log or anchor/i.test(res.note)) {
            console.log(`NO AUDIT LOG: 0 event(s) verified.`);
          } else {
            console.log(`INTACT: HMAC audit chain verified across ${res.count} event(s).`);
          }
          if (res.note) {
            console.log(`Note: ${res.note}`);
          }
        } else {
          const where = res.brokenAtLine !== undefined ? ` at line ${res.brokenAtLine}` : "";
          console.error(`TAMPERED${where}: ${res.reason}`);
          if (res.note) {
            console.error(`Note: ${res.note}`);
          }
          process.exitCode = 1;
        }
        return;
      }
      if (sub !== undefined) {
        throw new Error(`Unknown audit subcommand "${sub}". Usage: keyweir audit [verify]`);
      }
      const events = audit.readRecent(30);
      for (const e of events) {
        console.log(`${e.timestamp}  ${e.kind.padEnd(14)}  ${e.grantName ?? "-"}  ${e.host ?? e.detail ?? ""}`);
      }
      return;
    }

    default:
      throw new Error(`Unknown command "${cmd}". Run \`keyweir --help\`.`);
  }
}

main().catch((err) => {
  console.error(`Error: ${scrubErrorText(err, activeSecretsProvider, "Command failed.")}`);
  process.exitCode = 1;
});

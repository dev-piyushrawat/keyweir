import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { getBackupsDir, getKeyweirHome, HANDLE_PREFIX, KEYWEIR_VERSION } from "../paths.js";
import { normalizeHandleName, type KeyweirVault } from "../vault/store.js";
import { atomicWriteFile, maskSecret, secretFingerprint, tightenPermissions } from "../vault/crypto.js";
import { isPathInsideRoots, scanText } from "../scanner/scanner.js";

/** Maximum AI client configuration file size read by `detectClients()` and `syncClientConfig()` (2 MiB — B-M3). */
export const MAX_CLIENT_CONFIG_BYTES = 2 * 1024 * 1024;
const FORBIDDEN_SERVER_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function readFileBounded(filePath: string, maxBytes: number, label: string): Buffer {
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
    return Buffer.concat(chunks, total);
  } finally {
    fs.closeSync(fd);
  }
}

export type ClientId =
  | "claude-desktop"
  | "claude-code"
  | "cursor"
  | "gemini-cli"
  | "windsurf"
  | "vscode";

export type DetectedClient = {
  id: ClientId;
  label: string;
  configPath: string;
  exists: boolean;
  hasKeyweir: boolean;
  plaintextKeyCount: number;
  serverKey: "mcpServers" | "servers";
};

function getClientCandidates(): Array<{
  id: ClientId;
  label: string;
  configPath: string;
  serverKey: "mcpServers" | "servers";
}> {
  const home = os.homedir();
  const appData = process.env.APPDATA ?? path.join(home, "AppData", "Roaming");
  const claudeDesktopPath =
    process.platform === "darwin"
      ? path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
      : process.platform === "win32"
        ? path.join(appData, "Claude", "claude_desktop_config.json")
        : path.join(home, ".config", "Claude", "claude_desktop_config.json");
  const vscodePath =
    process.platform === "darwin"
      ? path.join(home, "Library", "Application Support", "Code", "User", "mcp.json")
      : process.platform === "win32"
        ? path.join(appData, "Code", "User", "mcp.json")
        : path.join(home, ".config", "Code", "User", "mcp.json");

  return [
    { id: "claude-desktop", label: "Claude Desktop", configPath: claudeDesktopPath, serverKey: "mcpServers" },
    { id: "claude-code", label: "Claude Code", configPath: path.join(home, ".claude.json"), serverKey: "mcpServers" },
    { id: "cursor", label: "Cursor", configPath: path.join(home, ".cursor", "mcp.json"), serverKey: "mcpServers" },
    { id: "gemini-cli", label: "Gemini CLI", configPath: path.join(home, ".gemini", "settings.json"), serverKey: "mcpServers" },
    { id: "windsurf", label: "Windsurf", configPath: path.join(home, ".codeium", "windsurf", "mcp_config.json"), serverKey: "mcpServers" },
    { id: "vscode", label: "VS Code MCP", configPath: vscodePath, serverKey: "servers" },
  ];
}

export type DetectClientsOptions = {
  /** When provided, only inspect editor configs strictly inside allowed scan roots (N-M2). */
  allowedRoots?: string[];
};

export function detectClients(options?: DetectClientsOptions): DetectedClient[] {
  const allowedRoots = options?.allowedRoots;
  return getClientCandidates()
    .filter((c) => {
      if (!allowedRoots) return true;
      return isPathInsideRoots(c.configPath, allowedRoots);
    })
    .map((c) => {
      const exists = fs.existsSync(c.configPath);
      let hasKeyweir = false;
      let plaintextKeyCount = 0;
      if (exists) {
        try {
          const raw = readFileBounded(c.configPath, MAX_CLIENT_CONFIG_BYTES, "Client config").toString("utf8");
          plaintextKeyCount = scanText(raw, c.configPath, "ai-config").length;
          const parsed = JSON.parse(raw) as Record<string, unknown>;
          const servers = Object.hasOwn(parsed, c.serverKey) ? parsed[c.serverKey] : undefined;
          if (
            servers &&
            typeof servers === "object" &&
            !Array.isArray(servers) &&
            Object.hasOwn(servers, "keyweir")
          ) {
            hasKeyweir = true;
          }
        } catch {
          // leave defaults
        }
      }
      return {
        ...c,
        exists,
        hasKeyweir,
        plaintextKeyCount,
      };
    });
}

export type SyncClientResult = {
  client: string;
  configPath: string;
  dryRun: boolean;
  backupPath?: string;
  backupEncrypted?: boolean;
  warning?: string;
  addedKeyweir: boolean;
  migratedSecrets: Array<{
    serverName: string;
    envKey: string;
    handle: string;
    maskedValue: string;
  }>;
};

/**
 * Resolves a safe, pinned command invocation for Keyweir (M-10).
 * Prefers the local absolute `node <dist/cli.js>` when installed locally,
 * falling back to an exact version-pinned `npx -y keyweir@<version>` (never unpinned!).
 */
export function resolveKeyweirCommand(): { command: string; args: string[] } {
  try {
    const moduleDir = path.dirname(fileURLToPath(import.meta.url));
    const localCli = path.resolve(moduleDir, "..", "cli.js");
    if (fs.existsSync(localCli)) {
      return { command: process.execPath, args: [localCli] };
    }
  } catch {
    // Fall back to exact version-pinned npx below.
  }
  return { command: "npx", args: ["-y", `keyweir@${KEYWEIR_VERSION}`] };
}

/**
 * Resolves a collision-free vault handle for a migrated secret fingerprint, safely
 * handling 2-way and 3+-way hash-prefix collisions without overwriting distinct secrets (B-L7).
 */
export function resolveUniqueHandle(
  baseHandle: string,
  fingerprint: string,
  lookupFingerprint: (handle: string) => string | undefined
): { handle: string; status: "new" | "duplicate" | "renamed" } {
  const baseFp = lookupFingerprint(baseHandle);
  if (baseFp === undefined) {
    return { handle: baseHandle, status: "new" };
  }
  if (baseFp === fingerprint) {
    return { handle: baseHandle, status: "duplicate" };
  }
  const candidates: string[] = [
    normalizeHandleName(`${baseHandle.slice(0, 57)}_${fingerprint.slice(0, 6)}`),
    normalizeHandleName(`${baseHandle.slice(0, 51)}_${fingerprint.slice(0, 12)}`),
  ];
  for (const candidate of candidates) {
    const existingFp = lookupFingerprint(candidate);
    if (existingFp === undefined) {
      return { handle: candidate, status: "renamed" };
    }
    if (existingFp === fingerprint) {
      return { handle: candidate, status: "duplicate" };
    }
  }
  for (let n = 2; n <= 10_000; n++) {
    const suffix = `_${fingerprint.slice(0, 8)}_${n}`;
    const maxBase = Math.max(1, 64 - suffix.length);
    const candidate = normalizeHandleName(`${baseHandle.slice(0, maxBase)}${suffix}`);
    const existingFp = lookupFingerprint(candidate);
    if (existingFp === undefined) {
      return { handle: candidate, status: "renamed" };
    }
    if (existingFp === fingerprint) {
      return { handle: candidate, status: "duplicate" };
    }
  }
  throw new Error(`Could not allocate a unique handle for "${baseHandle}" after 10000 collisions.`);
}

function isKeyweirRunInvocation(command: string, args: unknown): boolean {
  const base = path.basename(command).toLowerCase().replace(/\.(?:exe|cmd|bat)$/i, "");
  const argList = Array.isArray(args) ? args.map(String) : [];
  if (base === "keyweir") return argList[0] === "run";
  if ((base === "node" || base === "npx") && argList.length >= 2) {
    const first = argList[0]!.toLowerCase();
    if (
      (first.endsWith("cli.js") && first.includes("keyweir")) ||
      (first === "-y" && argList[1]?.toLowerCase().startsWith("keyweir"))
    ) {
      return argList.includes("run");
    }
  }
  return false;
}

/**
 * Registers the Keyweir MCP server into an AI client config file and optionally migrates
 * plaintext secrets in sibling MCP server `env` blocks into the encrypted Keyweir vault.
 */
export function syncClientConfig(options: {
  clientLabel: string;
  configPath: string;
  serverKey: "mcpServers" | "servers";
  vault?: KeyweirVault;
  adminPassphrase?: string;
  migratePlaintext?: boolean;
  dryRun?: boolean;
  grantName?: string;
  bridgePath?: string;
  keyweirHome?: string;
  commandOverride?: { command: string; args: string[] };
}): SyncClientResult {
  const result: SyncClientResult = {
    client: options.clientLabel,
    configPath: options.configPath,
    dryRun: Boolean(options.dryRun),
    addedKeyweir: false,
    migratedSecrets: [],
  };

  let rawOrig: Buffer | null = null;
  let config: Record<string, unknown> = {};
  const exists = fs.existsSync(options.configPath);
  if (exists) {
    const lst = fs.lstatSync(options.configPath);
    if (lst.isSymbolicLink()) {
      throw new Error(`Refusing to modify symlinked client config "${options.configPath}".`);
    }
    // Enforce MAX_CLIENT_CONFIG_BYTES before parsing and keep exact bytes for atomic backup (B-M3).
    rawOrig = readFileBounded(options.configPath, MAX_CLIENT_CONFIG_BYTES, "Client config");
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawOrig.toString("utf8"));
    } catch {
      throw new Error(
        `Malformed JSON in client config "${options.configPath}"; refusing to overwrite.`
      );
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error(
        `Malformed client config "${options.configPath}": root JSON value must be an object.`
      );
    }
    config = parsed as Record<string, unknown>;
  }

  if (
    Object.hasOwn(config, options.serverKey) &&
    config[options.serverKey] !== undefined &&
    (!config[options.serverKey] ||
      typeof config[options.serverKey] !== "object" ||
      Array.isArray(config[options.serverKey]))
  ) {
    throw new Error(
      `Malformed client config "${options.configPath}": "${options.serverKey}" must be a JSON object.`
    );
  }

  const servers = (
    Object.hasOwn(config, options.serverKey) &&
    config[options.serverKey] &&
    typeof config[options.serverKey] === "object"
      ? config[options.serverKey]
      : {}
  ) as Record<string, Record<string, unknown>>;

  // Refuse unencrypted `.bak` backups when plaintext secrets are detected and no vault is provided (B-M3).
  const foundPlaintextLeaks =
    exists && rawOrig && !options.vault
      ? scanText(rawOrig.toString("utf8"), options.configPath, "ai-config")
      : [];
  if (!options.dryRun && exists && !options.vault && foundPlaintextLeaks.length > 0) {
    throw new Error(
      `Refusing to create an unencrypted backup of "${options.configPath}" containing ${foundPlaintextLeaks.length} potential secret(s). Re-run with \`--migrate\` (or supply a vault) to encrypt backups and migrate plaintext keys, or remove the plaintext keys first.`
    );
  }

  // Stage vault secret writes so failed parsing, backup, or validation never partially mutates the vault (B-M3).
  const pendingVaultWrites: Array<{
    name: string;
    value: string;
    provider: string;
    note: string;
  }> = [];
  const stagedFingerprints = new Map<string, string>();
  const lookupHandleFp = (h: string): string | undefined => {
    const staged = stagedFingerprints.get(h);
    if (staged !== undefined) return staged;
    const existing = options.vault?.getSecret(h);
    return existing ? secretFingerprint(existing.value) : undefined;
  };

  // Optionally migrate plaintext API keys sitting inside other MCP server env blocks.
  if (options.migratePlaintext && options.vault) {
    for (const [serverName, entry] of Object.entries(servers)) {
      if (
        serverName === "keyweir" ||
        FORBIDDEN_SERVER_KEYS.has(serverName) ||
        !entry ||
        typeof entry !== "object" ||
        Array.isArray(entry)
      ) {
        continue;
      }
      const envObj = entry.env;
      if (!envObj || typeof envObj !== "object" || Array.isArray(envObj)) continue;
      let serverModified = false;
      const envMap = envObj as Record<string, unknown>;
      for (const [envKey, envVal] of Object.entries(envMap)) {
        if (FORBIDDEN_SERVER_KEYS.has(envKey)) continue;
        if (typeof envVal !== "string" || envVal.startsWith(HANDLE_PREFIX)) continue;
        // Scan as JSON property so generic quoted assignments match consistently with rawOrig scan (B-M3).
        const hits = scanText(JSON.stringify({ [envKey]: envVal }), options.configPath, "ai-config");
        if (hits.length === 0) continue;
        const hit = hits[0]!;
        const baseHandle = normalizeHandleName(
          `${serverName.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "") || "mcp"}_${hit.suggestedHandle}`
        );
        const fp = secretFingerprint(envVal);
        const resolved = resolveUniqueHandle(baseHandle, fp, lookupHandleFp);
        const handle = resolved.handle;
        result.migratedSecrets.push({
          serverName,
          envKey,
          handle,
          maskedValue: maskSecret(envVal),
        });
        if (!options.dryRun && resolved.status !== "duplicate") {
          pendingVaultWrites.push({
            name: handle,
            value: envVal,
            provider: hit.provider,
            note: `Migrated from ${options.clientLabel} (${serverName}.${envKey})`,
          });
        }
        stagedFingerprints.set(handle, fp);
        envMap[envKey] = `${HANDLE_PREFIX}${handle}`;
        serverModified = true;
      }

      if (serverModified && typeof entry.command === "string" && !isKeyweirRunInvocation(entry.command, entry.args)) {
        const origCmd = entry.command;
        const origArgs = Array.isArray(entry.args) ? entry.args.map(String) : [];
        const inv = options.commandOverride ?? resolveKeyweirCommand();
        entry.command = inv.command;
        entry.args = [
          ...inv.args,
          "run",
          // Propagate `--grant` to wrapped sibling MCP servers so they stay scoped (B-M3).
          ...(options.grantName ? ["--grant", options.grantName] : []),
          "--",
          origCmd,
          ...origArgs,
        ];
      }
    }
  }

  // Register Keyweir itself as a stdio MCP server (zero plaintext keys, pinned command — M-10).
  const inv = options.commandOverride ?? resolveKeyweirCommand();
  const mcpArgs = [
    ...inv.args,
    "mcp",
  ];
  if (options.grantName) {
    mcpArgs.push("--grant", options.grantName);
  }
  if (options.bridgePath) {
    mcpArgs.push("--bridge", path.resolve(options.bridgePath));
  }
  servers.keyweir = {
    command: inv.command,
    args: mcpArgs,
  };
  result.addedKeyweir = true;
  config[options.serverKey] = servers;

  // Serialize before touching disk or vault so any error leaves config and vault unchanged (B-M3).
  const nextConfigJson = JSON.stringify(config, null, 2);

  if (options.dryRun && !options.vault && foundPlaintextLeaks.length > 0) {
    result.warning = `Dry run: ${foundPlaintextLeaks.length} potential plaintext secret(s) detected. Re-run with \`--migrate\` (or supply a vault) to encrypt backups and migrate keys safely.`;
  }

  // Verify admin passphrase BEFORE creating backups or mutating vault/config when migrating secrets.
  if (!options.dryRun && options.vault && pendingVaultWrites.length > 0) {
    options.vault.assertAdminPassphrase(options.adminPassphrase, "migrating secrets into the vault");
  }

  if (!options.dryRun) {
    if (exists && rawOrig) {
      const backupsDir = getBackupsDir(options.keyweirHome ?? getKeyweirHome());
      if (!fs.existsSync(backupsDir)) {
        fs.mkdirSync(backupsDir, { recursive: true, mode: 0o700 });
      }
      tightenPermissions(backupsDir, true);
      const stamp = new Date().toISOString().replace(/[:.]/g, "-");
      if (options.vault) {
        // Encrypt backups using vault key so zero plaintext API keys remain in ~/.keyweir/backups (H-9).
        const safeName = `${path.basename(options.configPath)}.${stamp}.enc.json`;
        const backupPath = path.join(backupsDir, safeName);
        const enc = options.vault.encryptAuxBuffer(rawOrig, path.basename(options.configPath));
        atomicWriteFile(backupPath, JSON.stringify(enc, null, 2));
        tightenPermissions(backupPath, false);
        result.backupPath = backupPath;
        result.backupEncrypted = true;
      } else {
        // Safe to keep a `.bak` copy only because `foundPlaintextLeaks.length === 0` above (B-M3).
        const safeName = `${path.basename(options.configPath)}.${stamp}.bak`;
        const backupPath = path.join(backupsDir, safeName);
        atomicWriteFile(backupPath, rawOrig);
        tightenPermissions(backupPath, false);
        result.backupPath = backupPath;
        result.backupEncrypted = false;
      }
    }

    // Persist staged secrets only AFTER backup creation succeeds and BEFORE rewriting configPath (B-M3).
    // Roll back any newly written handles on mid-loop failure so the vault is not left partially mutated (R-3).
    if (options.vault && pendingVaultWrites.length > 0) {
      const writtenHandles: string[] = [];
      try {
        for (const item of pendingVaultWrites) {
          options.vault.setSecret(item, options.adminPassphrase!);
          writtenHandles.push(item.name);
        }
      } catch (err) {
        for (let i = writtenHandles.length - 1; i >= 0; i--) {
          try {
            options.vault.deleteSecret(writtenHandles[i]!, options.adminPassphrase!);
          } catch {
            // Best-effort rollback; preserve original error below.
          }
        }
        const msg = err instanceof Error ? err.message : String(err);
        throw new Error(
          `Migration failed while writing secrets to vault (${msg}). Client config "${options.configPath}" was left untouched${result.backupPath ? ` (encrypted backup saved at "${result.backupPath}")` : ""}.`
        );
      }
    }

    atomicWriteFile(options.configPath, nextConfigJson);
  }

  return result;
}

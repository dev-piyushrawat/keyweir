import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { getBackupsDir, getKeyweirHome, HANDLE_PREFIX, KEYWEIR_VERSION } from "../paths.js";
import { normalizeHandleName, type KeyweirVault } from "../vault/store.js";
import { atomicWriteFile, maskSecret, secretFingerprint, tightenPermissions } from "../vault/crypto.js";
import { isPathInsideRoots, scanText } from "../scanner/scanner.js";

const MAX_CLIENT_CONFIG_BYTES = 2 * 1024 * 1024;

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
          const stat = fs.statSync(c.configPath);
          if (stat.size <= MAX_CLIENT_CONFIG_BYTES) {
            const raw = fs.readFileSync(c.configPath, "utf8");
            plaintextKeyCount = scanText(raw, c.configPath, "ai-config").length;
            const parsed = JSON.parse(raw) as Record<string, unknown>;
            const servers = parsed[c.serverKey];
            if (servers && typeof servers === "object" && "keyweir" in (servers as object)) {
              hasKeyweir = true;
            }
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
 * Registers the Keyweir MCP server into an AI client config file and optionally migrates
 * plaintext secrets in sibling MCP server `env` blocks into the encrypted Keyweir vault.
 */
export function syncClientConfig(options: {
  clientLabel: string;
  configPath: string;
  serverKey: "mcpServers" | "servers";
  vault?: KeyweirVault;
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

  let config: Record<string, unknown> = {};
  const exists = fs.existsSync(options.configPath);
  if (exists) {
    const raw = fs.readFileSync(options.configPath, "utf8");
    config = JSON.parse(raw) as Record<string, unknown>;
  }

  const servers = (
    config[options.serverKey] && typeof config[options.serverKey] === "object"
      ? config[options.serverKey]
      : {}
  ) as Record<string, Record<string, unknown>>;

  // Optionally migrate plaintext API keys sitting inside other MCP server env blocks.
  if (options.migratePlaintext && options.vault) {
    for (const [serverName, entry] of Object.entries(servers)) {
      if (serverName === "keyweir" || !entry || typeof entry !== "object") continue;
      const envObj = entry.env;
      if (!envObj || typeof envObj !== "object") continue;
      let serverModified = false;
      const envMap = envObj as Record<string, unknown>;
      for (const [envKey, envVal] of Object.entries(envMap)) {
        if (typeof envVal !== "string" || envVal.startsWith(HANDLE_PREFIX)) continue;
        const hits = scanText(`${envKey}=${envVal}`, options.configPath, "ai-config");
        if (hits.length === 0) continue;
        const hit = hits[0]!;
        const baseHandle = normalizeHandleName(
          `${serverName.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "") || "mcp"}_${hit.suggestedHandle}`
        );
        const fp = secretFingerprint(envVal);
        let handle = baseHandle;
        const existing = options.vault.getSecret(baseHandle);
        if (existing && secretFingerprint(existing.value) !== fp) {
          handle = normalizeHandleName(`${baseHandle.slice(0, 57)}_${fp.slice(0, 6)}`);
        }
        result.migratedSecrets.push({
          serverName,
          envKey,
          handle,
          maskedValue: maskSecret(envVal),
        });
        if (!options.dryRun && (!existing || secretFingerprint(existing.value) !== fp)) {
          options.vault.setSecret({
            name: handle,
            value: envVal,
            provider: hit.provider,
            note: `Migrated from ${options.clientLabel} (${serverName}.${envKey})`,
          });
        }
        envMap[envKey] = `${HANDLE_PREFIX}${handle}`;
        serverModified = true;
      }

      if (serverModified && typeof entry.command === "string" && entry.command !== "keyweir") {
        const origCmd = entry.command;
        const origArgs = Array.isArray(entry.args) ? entry.args.map(String) : [];
        const inv = options.commandOverride ?? resolveKeyweirCommand();
        entry.command = inv.command;
        entry.args = [
          ...inv.args,
          "run",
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

  if (!options.dryRun) {
    if (exists) {
      const backupsDir = getBackupsDir(options.keyweirHome ?? getKeyweirHome());
      if (!fs.existsSync(backupsDir)) {
        fs.mkdirSync(backupsDir, { recursive: true, mode: 0o700 });
      }
      tightenPermissions(backupsDir, true);
      const stamp = new Date().toISOString().replace(/[:.]/g, "-");
      const rawOrig = fs.readFileSync(options.configPath);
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
        const safeName = `${path.basename(options.configPath)}.${stamp}.bak`;
        const backupPath = path.join(backupsDir, safeName);
        atomicWriteFile(backupPath, rawOrig);
        tightenPermissions(backupPath, false);
        result.backupPath = backupPath;
        result.backupEncrypted = false;
        const foundLeaks = scanText(rawOrig.toString("utf8"), options.configPath, "ai-config");
        if (foundLeaks.length > 0) {
          result.warning = `Unencrypted backup created at ${backupPath} containing ${foundLeaks.length} potential secret(s); pass vault/migrate to encrypt backups or delete it after verifying.`;
        }
      }
    }
    atomicWriteFile(options.configPath, JSON.stringify(config, null, 2));
  }

  return result;
}

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { getBackupsDir, getKeyweirHome, HANDLE_PREFIX } from "../paths.js";
import type { KeyweirVault } from "../vault/store.js";
import { atomicWriteFile, maskSecret } from "../vault/crypto.js";
import { scanText } from "../scanner/scanner.js";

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

export function detectClients(): DetectedClient[] {
  return getClientCandidates().map((c) => {
    const exists = fs.existsSync(c.configPath);
    let hasKeyweir = false;
    let plaintextKeyCount = 0;
    if (exists) {
      try {
        const raw = fs.readFileSync(c.configPath, "utf8");
        plaintextKeyCount = scanText(raw, c.configPath, "ai-config").length;
        const parsed = JSON.parse(raw) as Record<string, unknown>;
        const servers = parsed[c.serverKey];
        if (servers && typeof servers === "object" && "keyweir" in (servers as object)) {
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
  addedKeyweir: boolean;
  migratedSecrets: Array<{
    serverName: string;
    envKey: string;
    handle: string;
    maskedValue: string;
  }>;
};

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
        const handle = `${serverName.toLowerCase().replace(/[^a-z0-9]+/g, "_")}_${hit.suggestedHandle}`;
        result.migratedSecrets.push({
          serverName,
          envKey,
          handle,
          maskedValue: maskSecret(envVal),
        });
        if (!options.dryRun) {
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
        entry.command = options.commandOverride?.command ?? "npx";
        entry.args = [
          ...(options.commandOverride?.args ?? ["-y", "keyweir"]),
          "run",
          "--",
          origCmd,
          ...origArgs,
        ];
      }
    }
  }

  // Register Keyweir itself as a stdio MCP server (zero plaintext keys in config!).
  const mcpArgs = [
    ...(options.commandOverride?.args ?? ["-y", "keyweir"]),
    "mcp",
  ];
  if (options.grantName) {
    mcpArgs.push("--grant", options.grantName);
  }
  if (options.bridgePath) {
    mcpArgs.push("--bridge", path.resolve(options.bridgePath));
  }
  servers.keyweir = {
    command: options.commandOverride?.command ?? "npx",
    args: mcpArgs,
  };
  result.addedKeyweir = true;
  config[options.serverKey] = servers;

  if (!options.dryRun) {
    if (exists) {
      const backupsDir = getBackupsDir(options.keyweirHome ?? getKeyweirHome());
      fs.mkdirSync(backupsDir, { recursive: true, mode: 0o700 });
      const stamp = new Date().toISOString().replace(/[:.]/g, "-");
      const safeName = `${path.basename(options.configPath)}.${stamp}.bak`;
      const backupPath = path.join(backupsDir, safeName);
      fs.copyFileSync(options.configPath, backupPath);
      result.backupPath = backupPath;
    }
    atomicWriteFile(options.configPath, JSON.stringify(config, null, 2));
  }

  return result;
}

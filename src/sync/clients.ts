import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { getBackupsDir, getKeyweirHome, HANDLE_PREFIX, KEYWEIR_VERSION } from "../paths.js";
import { normalizeHandleName, type KeyweirVault } from "../vault/store.js";
import { atomicWriteFile, maskSecret, secretFingerprint, tightenPermissions } from "../vault/crypto.js";
import { isPathInsideRoots, scanText } from "../scanner/scanner.js";
import { canRedirectProviderBaseUrl, getProviderBaseUrlEnv } from "../runner/process-utils.js";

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
  legacyRunCount: number;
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
      let legacyRunCount = 0;
      if (exists) {
        try {
          const raw = readFileBounded(c.configPath, MAX_CLIENT_CONFIG_BYTES, "Client config").toString("utf8");
          plaintextKeyCount = scanText(raw, c.configPath, "ai-config").length;
          const parsed = JSON.parse(raw) as Record<string, unknown>;
          const servers = Object.hasOwn(parsed, c.serverKey) ? parsed[c.serverKey] : undefined;
          if (servers && typeof servers === "object" && !Array.isArray(servers)) {
            if (Object.hasOwn(servers, "keyweir")) {
              hasKeyweir = true;
            }
            legacyRunCount = findLegacyKeyweirRunEntries(servers as Record<string, unknown>).length;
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
        legacyRunCount,
      };
    });
}

export type SyncSkippedServer = {
  serverName: string;
  reason: string;
};

export type SyncRawApprovedServer = {
  serverName: string;
  command: string;
  args: string[];
  handles: string[];
  approvalId?: string;
  newlyApproved: boolean;
};

export type LegacyRunEntry = {
  serverName: string;
  command: string;
  args: string[];
  message: string;
};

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
  skippedServers: SyncSkippedServer[];
  rawApprovedServers: SyncRawApprovedServer[];
  legacyRunEntries: LegacyRunEntry[];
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

function getKeyweirRunArgIndex(command: string, args: unknown): number | null {
  const base = path.basename(command).toLowerCase().replace(/\.(?:exe|cmd|bat)$/i, "");
  const argList = Array.isArray(args) ? args.map(String) : [];
  if (base === "keyweir") return argList[0] === "run" ? 0 : null;
  if (base === "node" && argList.length >= 2) {
    const first = argList[0]!.toLowerCase();
    if (first.endsWith("cli.js") && first.includes("keyweir") && argList[1] === "run") {
      return 1;
    }
  }
  if (base === "npx" && argList.length >= 3) {
    const first = argList[0]!.toLowerCase();
    if (first === "-y" && argList[1]?.toLowerCase().startsWith("keyweir") && argList[2] === "run") {
      return 2;
    }
  }
  return null;
}

function isKeyweirRunInvocation(command: string, args: unknown): boolean {
  return getKeyweirRunArgIndex(command, args) !== null;
}

function hasGrantFlagBeforeSeparator(args: string[], startIdx: number): boolean {
  for (let i = startIdx; i < args.length; i++) {
    const a = args[i]!;
    if (a === "--") return false;
    if (a === "--grant") {
      const next = args[i + 1];
      return typeof next === "string" && next.trim().length > 0 && !next.startsWith("--");
    }
    if (a.startsWith("--grant=")) {
      return a.slice("--grant=".length).trim().length > 0;
    }
  }
  return false;
}

/**
 * Detects old `keyweir run` MCP config entries that omit `--grant <name>` before `--`.
 * Those entries fail to launch in Keyweir v0.2.0+.
 */
export function findLegacyKeyweirRunEntries(servers: Record<string, unknown>): LegacyRunEntry[] {
  const out: LegacyRunEntry[] = [];
  for (const [serverName, rawEntry] of Object.entries(servers)) {
    if (
      serverName === "keyweir" ||
      FORBIDDEN_SERVER_KEYS.has(serverName) ||
      !rawEntry ||
      typeof rawEntry !== "object" ||
      Array.isArray(rawEntry)
    ) {
      continue;
    }
    const entry = rawEntry as Record<string, unknown>;
    if (typeof entry.command !== "string") continue;
    const args = Array.isArray(entry.args) ? entry.args.map(String) : [];
    const runIdx = getKeyweirRunArgIndex(entry.command, args);
    if (runIdx === null) continue;
    if (!hasGrantFlagBeforeSeparator(args, runIdx + 1)) {
      out.push({
        serverName,
        command: entry.command,
        args,
        message:
          `Server "${serverName}" uses an old \`keyweir run\` entry without \`--grant\`, which fails to start in v0.2.0. ` +
          `Fix it by adding \`--grant <grant> --env VAR=<handle>\` before \`--\` for proxy-redirectable providers ` +
          `(openai, anthropic, gemini, openrouter, groq, xai, deepseek, mistral). For programs that need the real key, ` +
          `approve the exact command with \`keyweir run approve --env VAR=<handle> -- <cmd> [args...]\` and pass \`--grant <grant> --env VAR=<handle> --inject-raw\`.`,
      });
    }
  }
  return out;
}

/**
 * Registers the Keyweir MCP server into an AI client config file and optionally migrates
 * plaintext secrets in sibling MCP server `env` blocks into the encrypted Keyweir vault.
 *
 * Proxy mode is used ONLY for providers whose base URL can be redirected and when `--grant`
 * covers every migrated handle. Servers that need the real key require explicit approval
 * (pinned to exact command, arguments, and handles); otherwise they are left unchanged with
 * an explanation in `result.skippedServers`.
 */
export function syncClientConfig(options: {
  clientLabel: string;
  configPath: string;
  serverKey: "mcpServers" | "servers";
  vault?: KeyweirVault;
  adminPassphrase?: string;
  migratePlaintext?: boolean;
  approveRaw?: boolean;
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
    skippedServers: [],
    rawApprovedServers: [],
    legacyRunEntries: [],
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

  // Detect old `keyweir run` entries missing `--grant` (without mutating them silently).
  result.legacyRunEntries = findLegacyKeyweirRunEntries(servers);

  // Stage vault secret writes & raw-run approvals so failed parsing, backup, or validation
  // never partially mutates the vault (B-M3, R-3).
  const pendingVaultWrites: Array<{
    name: string;
    value: string;
    provider: string;
    note: string;
  }> = [];
  const pendingRawApprovals: Array<{
    command: string;
    args: string[];
    envBindings: Record<string, string>;
    serverName: string;
  }> = [];
  const stagedFingerprints = new Map<string, string>();
  const lookupHandleFp = (h: string): string | undefined => {
    const staged = stagedFingerprints.get(h);
    if (staged !== undefined) return staged;
    const existing = options.vault?.getSecret(h);
    return existing ? secretFingerprint(existing.value) : undefined;
  };

  // Resolve target grant once (if supplied) for safe migration eligibility checks.
  const requestedGrantName = options.grantName?.trim();
  const targetGrant = requestedGrantName && options.vault
    ? options.vault.getGrant(requestedGrantName)
    : undefined;
  let grantBlockReason: string | null = null;
  if (!requestedGrantName) {
    grantBlockReason =
      "No --grant specified. Pass --grant <name> whose allowedSecrets covers the migrated handle(s) so the rewritten `keyweir run` entry can start.";
  } else if (!targetGrant) {
    grantBlockReason = `Grant "${requestedGrantName}" was not found in the vault.`;
  } else if (targetGrant.revoked) {
    grantBlockReason = `Grant "${targetGrant.name}" is revoked.`;
  } else if (targetGrant.expiresAt && new Date(targetGrant.expiresAt).getTime() <= Date.now()) {
    grantBlockReason = `Grant "${targetGrant.name}" has expired.`;
  } else if (targetGrant.ephemeral || targetGrant.parentGrantId) {
    grantBlockReason = `Grant "${targetGrant.name}" is an ephemeral run grant and cannot be used in MCP configs.`;
  }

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
      const envMap = envObj as Record<string, unknown>;

      // Stage hits per server so a skipped server leaves zero partial writes or edits.
      const tentativeFp = new Map<string, string>();
      const lookupWithTentative = (h: string): string | undefined => {
        const local = tentativeFp.get(h);
        if (local !== undefined) return local;
        return lookupHandleFp(h);
      };

      const plaintextHits: Array<{
        envKey: string;
        envVal: string;
        handle: string;
        provider: string;
        duplicate: boolean;
      }> = [];
      const existingRefs: Array<{
        envKey: string;
        handle: string;
        provider: string;
        valueLength: number;
      }> = [];

      const allowedSet = targetGrant ? new Set(targetGrant.allowedSecrets) : undefined;
      const allVaultSecrets = options.vault.listSecrets();
      for (const [envKey, envVal] of Object.entries(envMap)) {
        if (FORBIDDEN_SERVER_KEYS.has(envKey)) continue;
        if (typeof envVal !== "string") continue;
        if (envVal.startsWith(HANDLE_PREFIX)) {
          const refHandle = envVal.slice(HANDLE_PREFIX.length).trim().toLowerCase();
          if (refHandle) {
            const existingSec = options.vault.getSecret(refHandle);
            existingRefs.push({
              envKey,
              handle: refHandle,
              provider: existingSec?.provider ?? "custom",
              valueLength: existingSec?.value.length ?? 0,
            });
          }
          continue;
        }
        // Scan as JSON property so generic quoted assignments match consistently with rawOrig scan (B-M3).
        const hits = scanText(JSON.stringify({ [envKey]: envVal }), options.configPath, "ai-config");
        if (hits.length === 0) continue;
        const hit = hits[0]!;
        const fp = secretFingerprint(envVal);
        // Reuse an existing vault handle with the identical secret fingerprint (preferring
        // one already covered by targetGrant) so `scan --migrate` / `set` -> `grant create`
        // -> `sync --migrate --grant` works cleanly without duplicate handles.
        const matchedPreferred = allowedSet
          ? allVaultSecrets.find((s) => s.fingerprint === fp && allowedSet.has(s.name))
          : undefined;
        const matchedAny = matchedPreferred ?? allVaultSecrets.find((s) => s.fingerprint === fp);
        if (matchedAny) {
          tentativeFp.set(matchedAny.name, fp);
          plaintextHits.push({
            envKey,
            envVal,
            handle: matchedAny.name,
            provider: matchedAny.provider,
            duplicate: true,
          });
          continue;
        }
        const baseHandle = normalizeHandleName(
          `${serverName.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "") || "mcp"}_${hit.suggestedHandle}`
        );
        const resolved = resolveUniqueHandle(baseHandle, fp, lookupWithTentative);
        tentativeFp.set(resolved.handle, fp);
        plaintextHits.push({
          envKey,
          envVal,
          handle: resolved.handle,
          provider: hit.provider,
          duplicate: resolved.status === "duplicate",
        });
      }

      if (plaintextHits.length === 0) continue;

      if (typeof entry.command !== "string" || !entry.command.trim()) {
        result.skippedServers.push({
          serverName,
          reason: "Left unchanged: entry has no command to wrap with `keyweir run`.",
        });
        continue;
      }

      // Never double-wrap existing `keyweir run` entries (R-4).
      if (isKeyweirRunInvocation(entry.command, entry.args)) {
        continue;
      }

      const origCmd = entry.command;
      const origArgs = Array.isArray(entry.args) ? entry.args.map(String) : [];

      if (grantBlockReason || !targetGrant) {
        result.skippedServers.push({
          serverName,
          reason: `Left unchanged: ${grantBlockReason} Needed handle(s): ${plaintextHits.map((h) => h.handle).join(", ")}.`,
        });
        continue;
      }

      const allBindings = [
        ...existingRefs.map((r) => ({ envKey: r.envKey, handle: r.handle, provider: r.provider, valueLength: r.valueLength })),
        ...plaintextHits.map((p) => ({ envKey: p.envKey, handle: p.handle, provider: p.provider, valueLength: p.envVal.length })),
      ];
      const missingHandles = [...new Set(allBindings.map((b) => b.handle))].filter((h) => !allowedSet!.has(h));
      if (missingHandles.length > 0) {
        const missingInVault = missingHandles.filter((h) => !options.vault!.getSecret(h));
        const hint =
          missingInVault.length > 0
            ? ` Import or add ${missingInVault.join(", ")} first (\`keyweir scan --ai-configs --migrate\` or \`keyweir set <handle>\`), create a grant covering ${missingHandles.join(", ")}, and re-run \`keyweir sync --migrate --grant <grant>\`.`
            : ` Create a grant covering ${missingHandles.join(", ")} (\`keyweir grant create <grant> --secrets ${missingHandles.join(",")}\`) and re-run \`keyweir sync --migrate --grant <grant>\`.`;
        result.skippedServers.push({
          serverName,
          reason: `Left unchanged: grant "${targetGrant.name}" does not cover handle(s): ${missingHandles.join(", ")}.${hint}`,
        });
        continue;
      }

      // Determine whether ALL bindings in this server can safely use proxy base-URL redirection.
      const envKeysUpper = new Set(Object.keys(envMap).map((k) => k.toUpperCase()));
      const handlesByRedirectProvider = new Map<string, string>();
      const proxyBlockers: string[] = [];
      for (const b of allBindings) {
        if (!canRedirectProviderBaseUrl(b.provider)) {
          proxyBlockers.push(`provider "${b.provider}" (${b.envKey}) does not support base-URL redirection`);
          continue;
        }
        const baseCfg = getProviderBaseUrlEnv(b.provider)!;
        if (envKeysUpper.has(baseCfg.envVar.toUpperCase())) {
          proxyBlockers.push(`${b.envKey} already sets a custom ${baseCfg.envVar}`);
          continue;
        }
        const prevHandle = handlesByRedirectProvider.get(b.provider);
        if (prevHandle && prevHandle !== b.handle) {
          proxyBlockers.push(`multiple handles (${prevHandle}, ${b.handle}) share ${baseCfg.envVar}`);
          continue;
        }
        handlesByRedirectProvider.set(b.provider, b.handle);
      }

      const inv = options.commandOverride ?? resolveKeyweirCommand();
      const envArgs = allBindings.flatMap((b) => ["--env", `${b.envKey}=${b.handle}`]);

      if (proxyBlockers.length === 0) {
        // Safe proxy mode: child receives only an ephemeral `kw_ag_` token + loopback proxy URL.
        for (const p of plaintextHits) {
          result.migratedSecrets.push({
            serverName,
            envKey: p.envKey,
            handle: p.handle,
            maskedValue: maskSecret(p.envVal),
          });
          if (!options.dryRun && !p.duplicate) {
            pendingVaultWrites.push({
              name: p.handle,
              value: p.envVal,
              provider: p.provider,
              note: `Migrated from ${options.clientLabel} (${serverName}.${p.envKey})`,
            });
          }
          stagedFingerprints.set(p.handle, secretFingerprint(p.envVal));
          envMap[p.envKey] = `${HANDLE_PREFIX}${p.handle}`;
        }
        entry.command = inv.command;
        entry.args = [
          ...inv.args,
          "run",
          "--grant",
          targetGrant.name,
          ...envArgs,
          "--",
          origCmd,
          ...origArgs,
        ];
        continue;
      }

      // Non-redirectable (needs the real key): require explicit raw-run approval pinned to
      // the exact command, arguments, and handles.
      const shortSecret = allBindings.find((b) => b.valueLength > 0 && b.valueLength < 6);
      if (shortSecret) {
        result.skippedServers.push({
          serverName,
          reason: `Left unchanged: ${proxyBlockers.join("; ")}, and "${shortSecret.handle}" is shorter than 6 characters (cannot be reliably scrubbed in raw mode).`,
        });
        continue;
      }

      const rawEnvBindings: Record<string, string> = {};
      for (const b of allBindings) {
        rawEnvBindings[b.envKey] = b.handle;
      }
      const existingApproval = options.vault.findRawRunApproval({
        command: origCmd,
        args: origArgs,
        envBindings: rawEnvBindings,
      });

      if (!existingApproval && !options.approveRaw) {
        result.skippedServers.push({
          serverName,
          reason:
            `Left unchanged: ${proxyBlockers.join("; ")}. Giving this program the real key requires explicit approval pinned to its exact command, arguments, and handles ` +
            `(re-run with \`keyweir sync --migrate --grant ${targetGrant.name} --approve-raw\` or run \`keyweir run approve ${envArgs.join(" ")} -- ${origCmd}${origArgs.length ? " " + origArgs.join(" ") : ""}\`).`,
        });
        continue;
      }

      for (const p of plaintextHits) {
        result.migratedSecrets.push({
          serverName,
          envKey: p.envKey,
          handle: p.handle,
          maskedValue: maskSecret(p.envVal),
        });
        if (!options.dryRun && !p.duplicate) {
          pendingVaultWrites.push({
            name: p.handle,
            value: p.envVal,
            provider: p.provider,
            note: `Migrated from ${options.clientLabel} (${serverName}.${p.envKey})`,
          });
        }
        stagedFingerprints.set(p.handle, secretFingerprint(p.envVal));
        envMap[p.envKey] = `${HANDLE_PREFIX}${p.handle}`;
      }
      if (!existingApproval) {
        pendingRawApprovals.push({
          command: origCmd,
          args: origArgs,
          envBindings: rawEnvBindings,
          serverName,
        });
      }
      result.rawApprovedServers.push({
        serverName,
        command: origCmd,
        args: origArgs,
        handles: [...new Set(allBindings.map((b) => b.handle))].sort(),
        approvalId: existingApproval?.id,
        newlyApproved: !existingApproval,
      });
      entry.command = inv.command;
      entry.args = [
        ...inv.args,
        "run",
        "--grant",
        targetGrant.name,
        ...envArgs,
        "--inject-raw",
        "--",
        origCmd,
        ...origArgs,
      ];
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

  // Verify admin passphrase BEFORE creating backups or mutating vault/config when migrating secrets or approving raw runs.
  if (!options.dryRun && options.vault && (pendingVaultWrites.length > 0 || pendingRawApprovals.length > 0)) {
    options.vault.assertAdminPassphrase(
      options.adminPassphrase,
      pendingRawApprovals.length > 0
        ? "migrating secrets and approving raw-key execution"
        : "migrating secrets into the vault"
    );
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

    // Persist staged secrets & raw-run approvals only AFTER backup creation succeeds and BEFORE rewriting configPath (B-M3).
    // Roll back any newly written handles/approvals on mid-loop failure so the vault is not left partially mutated (R-3).
    if (options.vault && (pendingVaultWrites.length > 0 || pendingRawApprovals.length > 0)) {
      const writtenHandles: string[] = [];
      const writtenApprovalIds: string[] = [];
      try {
        for (const item of pendingVaultWrites) {
          options.vault.setSecret(item, options.adminPassphrase!);
          writtenHandles.push(item.name);
        }
        for (const item of pendingRawApprovals) {
          const created = options.vault.approveRawRun(
            { command: item.command, args: item.args, envBindings: item.envBindings },
            options.adminPassphrase!
          );
          writtenApprovalIds.push(created.id);
          const summary = result.rawApprovedServers.find(
            (r) => r.serverName === item.serverName && r.newlyApproved && !r.approvalId
          );
          if (summary) summary.approvalId = created.id;
        }
      } catch (err) {
        for (let i = writtenApprovalIds.length - 1; i >= 0; i--) {
          try {
            options.vault.revokeRawRunApproval(writtenApprovalIds[i]!);
          } catch {
            // Best-effort rollback; preserve original error below.
          }
        }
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

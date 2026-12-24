import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  DEFAULT_PROXY_PORT,
  DEFAULT_UI_PORT,
  GRANT_TOKEN_PREFIX,
  getDeviceKeyPath,
  getKeyweirHome,
  getVaultPath,
} from "../paths.js";
import type {
  AgentGrant,
  AuthInjection,
  EncryptedVaultEnvelope,
  MaskedSecret,
  SecretEntry,
  TokenPricing,
  VaultData,
} from "../types.js";
import {
  DEFAULT_SCRYPT_PARAMS,
  type ScryptParams,
  atomicWriteFile,
  decryptVault,
  encryptVault,
  generateToken,
  maskSecret,
  secretFingerprint,
  sha256Hex,
  tightenPermissions,
  timingSafeEqualStr,
} from "./crypto.js";
import { inferProvider } from "./providers.js";

const HANDLE_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;

export function normalizeHandleName(raw: string): string {
  const cleaned = raw
    .trim()
    .replace(/^kwref:\/\//i, "")
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "_")
    .replace(/^[^a-z0-9]+/, "")
    .slice(0, 64);
  if (!cleaned || !HANDLE_REGEX.test(cleaned)) {
    throw new Error(`Invalid secret handle name: "${raw}". Use letters, digits, "_", "-", or ".".`);
  }
  return cleaned;
}

export function createEmptyVault(): VaultData {
  return {
    vaultId: crypto.randomUUID(),
    secrets: {},
    grants: {},
    settings: {
      killSwitch: false,
      defaultProxyPort: DEFAULT_PROXY_PORT,
      defaultUiPort: DEFAULT_UI_PORT,
    },
  };
}

export function vaultExists(home = getKeyweirHome()): boolean {
  return fs.existsSync(getVaultPath(home));
}

export function saveDeviceKey(passphrase: string, home = getKeyweirHome()): string {
  const deviceKeyPath = getDeviceKeyPath(home);
  atomicWriteFile(deviceKeyPath, passphrase);
  tightenPermissions(deviceKeyPath, false);
  return deviceKeyPath;
}

export function readDeviceKey(home = getKeyweirHome()): string | null {
  const deviceKeyPath = getDeviceKeyPath(home);
  if (!fs.existsSync(deviceKeyPath)) return null;
  const val = fs.readFileSync(deviceKeyPath, "utf8").trim();
  return val.length > 0 ? val : null;
}

export function resolvePassphrase(explicit?: string, home = getKeyweirHome()): string | null {
  if (explicit && explicit.length > 0) return explicit;
  const fromEnv = process.env.KEYWEIR_MASTER_KEY?.trim();
  if (fromEnv && fromEnv.length > 0) return fromEnv;
  return readDeviceKey(home);
}

export type AddSecretOptions = {
  name: string;
  value: string;
  provider?: string;
  allowedHosts?: string[];
  inject?: AuthInjection;
  note?: string;
  pricing?: TokenPricing;
};

export type CreateGrantOptions = {
  name: string;
  allowedSecrets: string[];
  allowedHosts?: string[];
  allowedMethods?: string[];
  maxRequestsPerMinute?: number;
  maxRequestsTotal?: number;
  maxBudgetUsd?: number;
  ttlSeconds?: number | null;
  allowedBridgeTools?: string[];
};

export class KeyweirVault {
  readonly home: string;
  readonly vaultPath: string;
  private passphrase: string;
  private scryptParams: ScryptParams;
  private data: VaultData;

  private constructor(
    home: string,
    passphrase: string,
    data: VaultData,
    scryptParams: ScryptParams
  ) {
    this.home = home;
    this.vaultPath = getVaultPath(home);
    this.passphrase = passphrase;
    this.data = data;
    this.scryptParams = scryptParams;
  }

  static init(options: {
    home?: string;
    passphrase: string;
    force?: boolean;
    trustDevice?: boolean;
    scryptParams?: ScryptParams;
  }): KeyweirVault {
    const home = options.home ?? getKeyweirHome();
    const vaultPath = getVaultPath(home);
    if (fs.existsSync(vaultPath) && !options.force) {
      throw new Error(`Vault already exists at ${vaultPath}. Pass --force to overwrite.`);
    }
    if (!fs.existsSync(home)) {
      fs.mkdirSync(home, { recursive: true, mode: 0o700 });
      tightenPermissions(home, true);
    }
    const scryptParams = options.scryptParams ?? DEFAULT_SCRYPT_PARAMS;
    const vault = new KeyweirVault(home, options.passphrase, createEmptyVault(), scryptParams);
    vault.save();
    if (options.trustDevice) {
      saveDeviceKey(options.passphrase, home);
    }
    return vault;
  }

  static open(options: { home?: string; passphrase: string }): KeyweirVault {
    const home = options.home ?? getKeyweirHome();
    const vaultPath = getVaultPath(home);
    if (!fs.existsSync(vaultPath)) {
      throw new Error(`No Keyweir vault found at ${vaultPath}. Run \`keyweir init\` first.`);
    }
    const raw = fs.readFileSync(vaultPath, "utf8");
    let envelope: EncryptedVaultEnvelope;
    try {
      envelope = JSON.parse(raw) as EncryptedVaultEnvelope;
    } catch {
      throw new Error(`Vault file at ${vaultPath} is corrupted (invalid JSON).`);
    }
    const data = decryptVault(envelope, options.passphrase);
    const scryptParams: ScryptParams = {
      N: envelope.kdf.N,
      r: envelope.kdf.r,
      p: envelope.kdf.p,
      keyLen: envelope.kdf.keyLen,
    };
    return new KeyweirVault(home, options.passphrase, data, scryptParams);
  }

  reload(): void {
    const raw = fs.readFileSync(this.vaultPath, "utf8");
    const envelope = JSON.parse(raw) as EncryptedVaultEnvelope;
    this.data = decryptVault(envelope, this.passphrase);
  }

  save(): void {
    const envelope = encryptVault(this.data, this.passphrase, this.scryptParams);
    atomicWriteFile(this.vaultPath, JSON.stringify(envelope, null, 2));
  }

  getVaultId(): string {
    return this.data.vaultId;
  }

  getSettings(): VaultData["settings"] {
    return { ...this.data.settings };
  }

  setKillSwitch(enabled: boolean, reason?: string): VaultData["settings"] {
    this.data.settings.killSwitch = enabled;
    if (enabled) {
      this.data.settings.killSwitchReason = reason ?? "Manual emergency halt";
      this.data.settings.killSwitchAt = new Date().toISOString();
    } else {
      delete this.data.settings.killSwitchReason;
      delete this.data.settings.killSwitchAt;
    }
    this.save();
    return this.getSettings();
  }

  setSecret(opts: AddSecretOptions): MaskedSecret {
    const name = normalizeHandleName(opts.name);
    if (!opts.value || opts.value.length === 0) {
      throw new Error("Secret value cannot be empty.");
    }
    const inferred = inferProvider(opts.provider ?? name, opts.value);
    const now = new Date().toISOString();
    const existing = this.data.secrets[name];
    const entry: SecretEntry = {
      name,
      value: opts.value,
      provider: opts.provider?.trim().toLowerCase() || inferred.id,
      allowedHosts:
        opts.allowedHosts && opts.allowedHosts.length > 0
          ? opts.allowedHosts.map((h) => h.trim().toLowerCase()).filter(Boolean)
          : inferred.defaultHosts,
      inject: opts.inject ?? existing?.inject ?? inferred.inject,
      note: opts.note ?? existing?.note,
      pricing: opts.pricing ?? existing?.pricing ?? inferred.pricing,
      createdAt: existing?.createdAt ?? now,
      updatedAt: now,
    };
    this.data.secrets[name] = entry;
    this.save();
    return toMaskedSecret(entry);
  }

  getSecret(name: string): SecretEntry | undefined {
    const normalized = normalizeHandleName(name);
    return this.data.secrets[normalized];
  }

  /**
   * Returns all raw secrets ONLY for internal scrubbers / runtime injection.
   */
  getAllSecretsInternal(): SecretEntry[] {
    return Object.values(this.data.secrets);
  }

  listSecrets(): MaskedSecret[] {
    return Object.values(this.data.secrets)
      .sort((a, b) => a.name.localeCompare(b.name))
      .map(toMaskedSecret);
  }

  deleteSecret(name: string): boolean {
    const normalized = normalizeHandleName(name);
    if (!(normalized in this.data.secrets)) return false;
    delete this.data.secrets[normalized];
    // Automatically remove deleted secret from grants to prevent stale references.
    for (const grant of Object.values(this.data.grants)) {
      grant.allowedSecrets = grant.allowedSecrets.filter((s) => s !== normalized);
    }
    this.save();
    return true;
  }

  createGrant(opts: CreateGrantOptions): { grant: AgentGrant; rawToken: string } {
    const cleanName = opts.name.trim();
    if (!cleanName) throw new Error("Grant name is required.");
    const allowedSecrets = [...new Set(opts.allowedSecrets.map((s) => normalizeHandleName(s)))];
    if (allowedSecrets.length === 0) {
      throw new Error("A grant must allow at least one secret handle.");
    }
    const missing = allowedSecrets.filter((s) => !(s in this.data.secrets));
    if (missing.length > 0) {
      throw new Error(`Unknown secret handle(s): ${missing.join(", ")}`);
    }

    // Derive conservative default host allowlist from permitted secrets when unspecified.
    const defaultHosts = new Set<string>();
    for (const s of allowedSecrets) {
      for (const h of this.data.secrets[s]!.allowedHosts) {
        defaultHosts.add(h.toLowerCase());
      }
    }
    const allowedHosts =
      opts.allowedHosts && opts.allowedHosts.length > 0
        ? [...new Set(opts.allowedHosts.map((h) => h.trim().toLowerCase()).filter(Boolean))]
        : [...defaultHosts];

    const rawToken = generateToken(GRANT_TOKEN_PREFIX, 24);
    const id = `gr_${crypto.randomBytes(8).toString("hex")}`;
    const now = Date.now();
    const expiresAt =
      opts.ttlSeconds && opts.ttlSeconds > 0
        ? new Date(now + opts.ttlSeconds * 1000).toISOString()
        : null;

    const grant: AgentGrant = {
      id,
      name: cleanName,
      tokenHash: sha256Hex(rawToken),
      tokenHint: `${rawToken.slice(0, 12)}…${rawToken.slice(-4)}`,
      allowedSecrets,
      allowedHosts,
      allowedMethods:
        opts.allowedMethods && opts.allowedMethods.length > 0
          ? [...new Set(opts.allowedMethods.map((m) => m.trim().toUpperCase()))]
          : ["GET", "POST", "PUT", "PATCH", "DELETE"],
      maxRequestsPerMinute: Math.max(0, opts.maxRequestsPerMinute ?? 60),
      maxRequestsTotal: Math.max(0, opts.maxRequestsTotal ?? 0),
      maxBudgetUsd: Math.max(0, opts.maxBudgetUsd ?? 0),
      expiresAt,
      revoked: false,
      requestsUsed: 0,
      spendUsd: 0,
      allowedBridgeTools: opts.allowedBridgeTools,
      createdAt: new Date(now).toISOString(),
      lastUsedAt: null,
    };
    this.data.grants[id] = grant;
    this.save();
    return { grant: { ...grant }, rawToken };
  }

  listGrants(): AgentGrant[] {
    return Object.values(this.data.grants)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((g) => ({ ...g }));
  }

  getGrant(idOrName: string): AgentGrant | undefined {
    const direct = this.data.grants[idOrName];
    if (direct) return direct;
    return Object.values(this.data.grants).find(
      (g) => g.name.toLowerCase() === idOrName.toLowerCase()
    );
  }

  verifyGrantToken(rawToken: string): AgentGrant | null {
    if (!rawToken || !rawToken.startsWith(GRANT_TOKEN_PREFIX)) return null;
    const candidateHash = sha256Hex(rawToken);
    let matched: AgentGrant | null = null;
    for (const grant of Object.values(this.data.grants)) {
      if (timingSafeEqualStr(grant.tokenHash, candidateHash)) {
        matched = grant;
      }
    }
    return matched;
  }

  recordGrantUsage(grantId: string, addRequests: number, addSpendUsd: number): void {
    const grant = this.data.grants[grantId];
    if (!grant) return;
    grant.requestsUsed += addRequests;
    grant.spendUsd = Number((grant.spendUsd + addSpendUsd).toFixed(6));
    grant.lastUsedAt = new Date().toISOString();
    this.save();
  }

  revokeGrant(idOrName: string): boolean {
    const grant = this.getGrant(idOrName);
    if (!grant) return false;
    grant.revoked = true;
    this.save();
    return true;
  }

  deleteGrant(idOrName: string): boolean {
    const grant = this.getGrant(idOrName);
    if (!grant) return false;
    delete this.data.grants[grant.id];
    this.save();
    return true;
  }

  /**
   * Rotates master passphrase in-place while preserving all secrets, grants, and settings.
   */
  rotateMasterPassphrase(newPassphrase: string, trustDevice = false): void {
    if (!newPassphrase || newPassphrase.length < 1) {
      throw new Error("New passphrase must not be empty.");
    }
    this.passphrase = newPassphrase;
    this.save();
    if (trustDevice) {
      saveDeviceKey(newPassphrase, this.home);
    }
  }

  exportBackupPath(): string {
    return path.join(this.home, "backups");
  }
}

export function toMaskedSecret(entry: SecretEntry): MaskedSecret {
  return {
    name: entry.name,
    provider: entry.provider,
    allowedHosts: [...entry.allowedHosts],
    inject: { ...entry.inject },
    note: entry.note,
    pricing: entry.pricing ? { ...entry.pricing } : undefined,
    createdAt: entry.createdAt,
    updatedAt: entry.updatedAt,
    fingerprint: secretFingerprint(entry.value),
    length: entry.value.length,
  };
}

export { maskSecret };

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  DEFAULT_PROXY_PORT,
  DEFAULT_UI_PORT,
  GRANT_TOKEN_PREFIX,
  getKeyweirHome,
  getVaultPath,
} from "../paths.js";
import type {
  AgentGrant,
  AuthInjection,
  EncryptedVaultEnvelope,
  MaskedSecret,
  RawRunApproval,
  SecretEntry,
  TokenPricing,
  VaultData,
} from "../types.js";
import {
  DEFAULT_SCRYPT_PARAMS,
  MIN_PASSPHRASE_LENGTH,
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
  validateScryptParams,
} from "./crypto.js";
import { inferProvider } from "./providers.js";
import { withFileLock } from "./lock.js";
import { assertValidHostPattern } from "../security/netguard.js";
import {
  isDeviceKeyPlaintext,
  readDeviceKey,
  resolvePassphrase,
  saveDeviceKey,
} from "./device-key.js";
import {
  MAX_SAFE_BUDGET_USD,
  MAX_SAFE_TTL_SECONDS,
  assertNonNegativeFiniteNumber,
  normalizeHandleName,
  parseGrantLimit,
  validateGrantRecord,
  validateVaultData,
  type GrantLimitInput,
} from "./validation.js";

export function computeRawRunDigest(input: {
  command: string;
  args: string[];
  envBindings: Record<string, string>;
}): string {
  const sortedEntries = Object.entries(input.envBindings)
    .map(([k, v]) => [k, normalizeHandleName(v)] as const)
    .sort(([a], [b]) => a.localeCompare(b));
  return sha256Hex(
    JSON.stringify({
      v: 1,
      command: input.command,
      args: input.args,
      envBindings: sortedEntries,
    })
  );
}

const RESERVED_RAW_ENV_KEYS = new Set(["KEYWEIR_MASTER_KEY", "KEYWEIR_HOME"]);

function canonicalizeRawEnvBindings(raw: Record<string, string>): {
  envBindings: Record<string, string>;
  handles: string[];
} {
  const entries = Object.entries(raw);
  if (entries.length === 0) {
    throw new Error("At least one --env VAR=handle binding is required for raw-run approval.");
  }
  const envBindings: Record<string, string> = {};
  const handleSet = new Set<string>();
  for (const [envKey, rawHandle] of entries.sort(([a], [b]) => a.localeCompare(b))) {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(envKey)) {
      throw new Error(`Invalid environment variable name "${envKey}" in raw-run approval.`);
    }
    if (RESERVED_RAW_ENV_KEYS.has(envKey.toUpperCase())) {
      throw new Error(`Refusing to approve secret binding into reserved variable "${envKey}".`);
    }
    const handle = normalizeHandleName(rawHandle);
    envBindings[envKey] = handle;
    handleSet.add(handle);
  }
  return { envBindings, handles: [...handleSet].sort() };
}

function exactStringArrayEqual(a: string[], b: string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function exactBindingMapEqual(a: Record<string, string>, b: Record<string, string>): boolean {
  const ka = Object.keys(a).sort();
  const kb = Object.keys(b).sort();
  if (!exactStringArrayEqual(ka, kb)) return false;
  for (const k of ka) {
    if (a[k] !== b[k]) return false;
  }
  return true;
}

export {
  isDeviceKeyPlaintext,
  readDeviceKey,
  resolvePassphrase,
  saveDeviceKey,
  assertNonNegativeFiniteNumber,
  normalizeHandleName,
  validateGrantRecord,
  type GrantLimitInput,
};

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
  /** Non-negative safe integer, or `"unlimited"` (omitted defaults to 60). */
  maxRequestsPerMinute?: GrantLimitInput;
  /** Non-negative safe integer, or `"unlimited"` (omitted defaults to `"unlimited"`). */
  maxRequestsTotal?: GrantLimitInput;
  /** Finite non-negative USD cap, or `"unlimited"` (omitted defaults to `"unlimited"`). */
  maxBudgetUsd?: GrantLimitInput;
  ttlSeconds?: number | null;
  allowedBridgeTools?: string[];
};

export class KeyweirVault {
  readonly home: string;
  readonly vaultPath: string;
  readonly lockPath: string;
  private passphrase: string;
  private scryptParams: ScryptParams;
  private data: VaultData;
  private lastDiskDigest = "";
  private lastStatSig = "";

  private invalidated = false;
  private initializedOnDisk = false;

  private constructor(
    home: string,
    passphrase: string,
    data: VaultData,
    scryptParams: ScryptParams,
    initializedOnDisk = false
  ) {
    this.home = home;
    this.vaultPath = getVaultPath(home);
    this.lockPath = `${this.vaultPath}.lock`;
    this.passphrase = passphrase;
    this.data = data;
    this.scryptParams = scryptParams;
    this.initializedOnDisk = initializedOnDisk;
    this.recordDiskSignature();
  }

  private invalidateState(): void {
    this.invalidated = true;
    this.lastStatSig = "";
    this.lastDiskDigest = "";
    this.data = {
      vaultId: "",
      secrets: {},
      grants: {},
      settings: {
        killSwitch: true,
        killSwitchReason: "Vault file missing or invalidated.",
        defaultProxyPort: DEFAULT_PROXY_PORT,
        defaultUiPort: DEFAULT_UI_PORT,
      },
    };
  }

  private recordDiskSignature(): void {
    try {
      const stat = fs.statSync(this.vaultPath);
      const raw = fs.readFileSync(this.vaultPath);
      this.lastStatSig = `${stat.ino}:${stat.size}:${stat.mtimeMs}`;
      this.lastDiskDigest = sha256Hex(raw);
    } catch {
      this.lastStatSig = "";
      this.lastDiskDigest = "";
    }
  }

  /**
   * Checks whether another process modified vault.enc.json on disk and reloads
   * immediately so `keyweir halt`, revocations, and secret rotations take effect
   * across all running processes (C-2).
   */
  reloadIfChanged(): boolean {
    if (this.invalidated) {
      throw new Error("Vault file was deleted or invalidated; refusing to serve stale state.");
    }
    if (!fs.existsSync(this.vaultPath)) {
      if (this.initializedOnDisk) {
        this.invalidateState();
        throw new Error(
          `Vault file "${this.vaultPath}" was deleted from disk; stale in-memory state invalidated.`
        );
      }
      return false;
    }
    try {
      const stat = fs.statSync(this.vaultPath);
      const sig = `${stat.ino}:${stat.size}:${stat.mtimeMs}`;
      if (sig === this.lastStatSig) {
        // Also verify raw digest when coarse filesystem mtime granularity could collide.
        const raw = fs.readFileSync(this.vaultPath);
        const digest = sha256Hex(raw);
        if (digest === this.lastDiskDigest) return false;
        const envelope = JSON.parse(raw.toString("utf8")) as EncryptedVaultEnvelope;
        const decrypted = decryptVault(envelope, this.passphrase);
        validateVaultData(decrypted);
        this.data = decrypted;
        this.lastStatSig = sig;
        this.lastDiskDigest = digest;
        return true;
      }
      const raw = fs.readFileSync(this.vaultPath);
      const digest = sha256Hex(raw);
      if (digest === this.lastDiskDigest) {
        this.lastStatSig = sig;
        return false;
      }
      const envelope = JSON.parse(raw.toString("utf8")) as EncryptedVaultEnvelope;
      const decrypted = decryptVault(envelope, this.passphrase);
      validateVaultData(decrypted);
      this.data = decrypted;
      this.lastStatSig = sig;
      this.lastDiskDigest = digest;
      return true;
    } catch {
      // Fail closed if vault file became unreadable/corrupted while running.
      throw new Error("Failed to reload vault state from disk; refusing to serve stale state.");
    }
  }

  /**
   * Executes a mutating vault operation atomically under a cross-process file lock,
   * reloading the latest on-disk state first so concurrent writers never clobber
   * kill switches, revocations, secrets, or spend counters.
   */
  private mutateLocked<T>(fn: () => T): T {
    if (this.invalidated) {
      throw new Error("Vault file was deleted or invalidated; refusing to mutate stale state.");
    }
    return withFileLock(this.lockPath, () => {
      if (!fs.existsSync(this.vaultPath)) {
        if (this.initializedOnDisk) {
          this.invalidateState();
          throw new Error(
            `Vault file "${this.vaultPath}" was deleted from disk; refusing to recreate from stale state.`
          );
        }
      } else {
        this.reload();
      }
      const result = fn();
      this.saveUnlocked();
      return result;
    });
  }

  private saveUnlocked(): void {
    // Reject any NaN / Infinity / negative / null numeric state BEFORE JSON.stringify (N-H3).
    validateVaultData(this.data);
    const envelope = encryptVault(this.data, this.passphrase, this.scryptParams);
    atomicWriteFile(this.vaultPath, JSON.stringify(envelope, null, 2));
    this.initializedOnDisk = true;
    this.recordDiskSignature();
  }

  static init(options: {
    home?: string;
    passphrase: string;
    force?: boolean;
    trustDevice?: boolean;
    scryptParams?: ScryptParams;
  }): KeyweirVault {
    if (!options.passphrase || options.passphrase.length < MIN_PASSPHRASE_LENGTH) {
      throw new Error(
        `Master passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters long.`
      );
    }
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
    validateScryptParams(scryptParams);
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
    validateVaultData(data);
    const scryptParams: ScryptParams = {
      N: envelope.kdf.N,
      r: envelope.kdf.r,
      p: envelope.kdf.p,
      keyLen: envelope.kdf.keyLen,
    };
    return new KeyweirVault(home, options.passphrase, data, scryptParams, true);
  }

  reload(): void {
    if (!fs.existsSync(this.vaultPath)) {
      if (this.initializedOnDisk) {
        this.invalidateState();
      }
      throw new Error(`Vault file "${this.vaultPath}" is missing.`);
    }
    const raw = fs.readFileSync(this.vaultPath);
    const envelope = JSON.parse(raw.toString("utf8")) as EncryptedVaultEnvelope;
    const decrypted = decryptVault(envelope, this.passphrase);
    validateVaultData(decrypted);
    this.data = decrypted;
    const stat = fs.statSync(this.vaultPath);
    this.lastStatSig = `${stat.ino}:${stat.size}:${stat.mtimeMs}`;
    this.lastDiskDigest = sha256Hex(raw);
  }

  save(): void {
    withFileLock(this.lockPath, () => {
      this.saveUnlocked();
    });
  }

  /**
   * Encrypts an arbitrary buffer using the vault passphrase & scrypt params.
   */
  encryptAuxBuffer(plaintext: Buffer, label: string): EncryptedVaultEnvelope {
    const payload: VaultData = {
      vaultId: `aux:${label}:${this.data.vaultId}`,
      secrets: {
        __blob: {
          name: "__blob",
          value: plaintext.toString("base64"),
          provider: "custom",
          allowedHosts: [],
          inject: { kind: "bearer" },
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
        },
      },
      grants: {},
      settings: {
        killSwitch: false,
        defaultProxyPort: DEFAULT_PROXY_PORT,
        defaultUiPort: DEFAULT_UI_PORT,
      },
    };
    return encryptVault(payload, this.passphrase, this.scryptParams);
  }

  getVaultId(): string {
    return this.data.vaultId;
  }

  getSettings(): VaultData["settings"] {
    this.reloadIfChanged();
    return { ...this.data.settings };
  }

  setKillSwitch(enabled: boolean, reason?: string, adminPassphrase?: string): VaultData["settings"] {
    if (!enabled) {
      this.assertAdminPassphrase(adminPassphrase, "resuming after halt");
    }
    return this.mutateLocked(() => {
      this.data.settings.killSwitch = enabled;
      if (enabled) {
        this.data.settings.killSwitchReason = reason ?? "Manual emergency halt";
        this.data.settings.killSwitchAt = new Date().toISOString();
      } else {
        delete this.data.settings.killSwitchReason;
        delete this.data.settings.killSwitchAt;
      }
      return { ...this.data.settings };
    });
  }

  setSecret(opts: AddSecretOptions, adminPassphrase: string): MaskedSecret {
    this.assertAdminPassphrase(adminPassphrase, "adding or overwriting a secret");
    const name = normalizeHandleName(opts.name);
    if (!opts.value || opts.value.length === 0) {
      throw new Error("Secret value cannot be empty.");
    }
    return this.mutateLocked(() => {
      const inferred = inferProvider(opts.provider ?? name, opts.value);
      const now = new Date().toISOString();
      const existing = Object.hasOwn(this.data.secrets, name) ? this.data.secrets[name] : undefined;
      if (opts.pricing !== undefined) {
        if (!opts.pricing || typeof opts.pricing !== "object" || Array.isArray(opts.pricing)) {
          throw new Error("Invalid pricing configuration.");
        }
        assertNonNegativeFiniteNumber(opts.pricing.inputPerMillionUsd, "pricing.inputPerMillionUsd", {
          max: MAX_SAFE_BUDGET_USD,
        });
        assertNonNegativeFiniteNumber(opts.pricing.outputPerMillionUsd, "pricing.outputPerMillionUsd", {
          max: MAX_SAFE_BUDGET_USD,
        });
      }
      const entry: SecretEntry = {
        name,
        value: opts.value,
        provider: opts.provider?.trim().toLowerCase() || inferred.id,
        allowedHosts:
          opts.allowedHosts && opts.allowedHosts.length > 0
            ? opts.allowedHosts.map((h) => assertValidHostPattern(h))
            : inferred.defaultHosts,
        inject: opts.inject ?? existing?.inject ?? inferred.inject,
        note: opts.note ?? existing?.note,
        pricing: opts.pricing ?? existing?.pricing ?? inferred.pricing,
        createdAt: existing?.createdAt ?? now,
        updatedAt: now,
      };
      this.data.secrets[name] = entry;
      return toMaskedSecret(entry);
    });
  }

  getSecret(name: string): SecretEntry | undefined {
    this.reloadIfChanged();
    const normalized = normalizeHandleName(name);
    return Object.hasOwn(this.data.secrets, normalized) ? this.data.secrets[normalized] : undefined;
  }

  /**
   * Returns all raw secrets ONLY for internal scrubbers / runtime injection.
   */
  getAllSecretsInternal(): SecretEntry[] {
    this.reloadIfChanged();
    return Object.values(this.data.secrets);
  }

  listSecrets(): MaskedSecret[] {
    this.reloadIfChanged();
    return Object.values(this.data.secrets)
      .sort((a, b) => a.name.localeCompare(b.name))
      .map(toMaskedSecret);
  }

  deleteSecret(name: string, adminPassphrase: string): boolean {
    this.assertAdminPassphrase(adminPassphrase, "removing a secret");
    const normalized = normalizeHandleName(name);
    return this.mutateLocked(() => {
      if (!Object.hasOwn(this.data.secrets, normalized)) return false;
      delete this.data.secrets[normalized];
      // Automatically remove deleted secret from grants to prevent stale references.
      for (const grant of Object.values(this.data.grants)) {
        grant.allowedSecrets = grant.allowedSecrets.filter((s) => s !== normalized);
      }
      return true;
    });
  }

  createGrant(opts: CreateGrantOptions, adminPassphrase: string): { grant: AgentGrant; rawToken: string } {
    this.assertAdminPassphrase(adminPassphrase, "creating a grant");
    const cleanName = opts.name.trim();
    if (!cleanName) throw new Error("Grant name is required.");
    const allowedSecrets = [...new Set(opts.allowedSecrets.map((s) => normalizeHandleName(s)))];
    if (allowedSecrets.length === 0) {
      throw new Error("A grant must allow at least one secret handle.");
    }

    return this.mutateLocked(() => {
      const normalizedName = cleanName.toLowerCase();
      const duplicate = Object.values(this.data.grants).find(
        (g) => g.name.toLowerCase() === normalizedName
      );
      if (duplicate) {
        throw new Error(
          `Grant "${cleanName}" already exists (conflicts with "${duplicate.name}"; grant names must be unique, case-insensitive).`
        );
      }
      const missing = allowedSecrets.filter((s) => !Object.hasOwn(this.data.secrets, s));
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
          ? [...new Set(opts.allowedHosts.map((h) => assertValidHostPattern(h)))]
          : [...defaultHosts];

      const rawToken = generateToken(GRANT_TOKEN_PREFIX, 24);
      const id = `gr_${crypto.randomBytes(8).toString("hex")}`;
      const now = Date.now();

      const rpm = parseGrantLimit(opts.maxRequestsPerMinute, "maxRequestsPerMinute", 60, {
        integer: true,
      });
      const maxReq = parseGrantLimit(opts.maxRequestsTotal, "maxRequestsTotal", "unlimited", {
        integer: true,
      });
      const budget = parseGrantLimit(opts.maxBudgetUsd, "maxBudgetUsd", "unlimited", {
        max: MAX_SAFE_BUDGET_USD,
      });

      let expiresAt: string | null = null;
      if (opts.ttlSeconds !== undefined && opts.ttlSeconds !== null) {
        const ttl = assertNonNegativeFiniteNumber(opts.ttlSeconds, "ttlSeconds", {
          max: MAX_SAFE_TTL_SECONDS,
        });
        if (ttl <= 0) {
          throw new Error("Invalid ttlSeconds: must be > 0, or null/undefined for no expiry.");
        }
        expiresAt = new Date(now + ttl * 1000).toISOString();
      }

      let allowedMethods: string[];
      if (opts.allowedMethods === undefined) {
        allowedMethods = ["GET", "POST", "PUT", "PATCH", "DELETE"];
      } else {
        if (!Array.isArray(opts.allowedMethods) || opts.allowedMethods.length === 0) {
          throw new Error("allowedMethods must be a non-empty array of HTTP methods (empty array is forbidden).");
        }
        allowedMethods = [...new Set(opts.allowedMethods.map((m) => m.trim().toUpperCase()).filter(Boolean))];
        if (allowedMethods.length === 0) {
          throw new Error("allowedMethods must contain at least one valid HTTP method.");
        }
      }

      const grant: AgentGrant = {
        id,
        name: cleanName,
        tokenHash: sha256Hex(rawToken),
        tokenHint: `${rawToken.slice(0, 12)}…${rawToken.slice(-4)}`,
        allowedSecrets,
        allowedHosts,
        allowedMethods,
        maxRequestsPerMinute: rpm.value,
        unlimitedRpm: rpm.unlimited,
        maxRequestsTotal: maxReq.value,
        unlimitedRequests: maxReq.unlimited,
        maxBudgetUsd: budget.value,
        unlimitedBudget: budget.unlimited,
        expiresAt,
        revoked: false,
        requestsUsed: 0,
        spendUsd: 0,
        allowedBridgeTools: opts.allowedBridgeTools,
        createdAt: new Date(now).toISOString(),
        lastUsedAt: null,
      };
      validateGrantRecord(grant, id);
      this.data.grants[id] = grant;
      return { grant: { ...grant }, rawToken };
    });
  }

  /**
   * Verifies a user-supplied passphrase directly against the vault's on-disk encrypted
   * envelope via scrypt + AES-GCM authentication tag. Never consults KEYWEIR_MASTER_KEY
   * or `.device.key`.
   */
  verifyPassphrase(candidate: string | undefined): boolean {
    if (!candidate || typeof candidate !== "string") return false;
    try {
      if (this.initializedOnDisk && fs.existsSync(this.vaultPath)) {
        const envelope = JSON.parse(fs.readFileSync(this.vaultPath, "utf8")) as EncryptedVaultEnvelope;
        decryptVault(envelope, candidate);
        return true;
      }
      return timingSafeEqualStr(candidate, this.passphrase);
    } catch {
      return false;
    }
  }

  /**
   * Requires an explicit valid vault passphrase for privileged operations.
   * Never falls back to KEYWEIR_MASTER_KEY or trusted-device unlock.
   */
  assertAdminPassphrase(candidate: string | undefined, actionLabel: string): void {
    if (!candidate || typeof candidate !== "string") {
      throw new Error(
        `Vault passphrase is required for ${actionLabel}. Provide it interactively (KEYWEIR_MASTER_KEY and --trust-device are ignored).`
      );
    }
    if (!this.verifyPassphrase(candidate)) {
      throw new Error(`Invalid vault passphrase for ${actionLabel}.`);
    }
  }

  /**
   * Mints a short-lived ephemeral child grant token strictly scoped to an existing
   * active parent grant (used by `keyweir run` proxy mode). Never widens permissions,
   * never extends parent expiry, and shares the parent's quota accounting.
   */
  createEphemeralRunGrant(
    parentIdOrName: string,
    ttlSeconds = 3600
  ): { grant: AgentGrant; rawToken: string } {
    const ttl = assertNonNegativeFiniteNumber(ttlSeconds, "ttlSeconds", {
      max: MAX_SAFE_TTL_SECONDS,
    });
    if (ttl <= 0) {
      throw new Error("Invalid ephemeral ttlSeconds: must be > 0.");
    }
    return this.mutateLocked(() => {
      const direct = Object.hasOwn(this.data.grants, parentIdOrName)
        ? this.data.grants[parentIdOrName]
        : undefined;
      const parent =
        direct ??
        Object.values(this.data.grants).find(
          (g) => g.name.toLowerCase() === parentIdOrName.toLowerCase()
        );
      if (!parent) {
        throw new Error(`Grant "${parentIdOrName}" not found.`);
      }
      validateGrantRecord(parent, parent.id);
      if (parent.ephemeral || parent.parentGrantId) {
        throw new Error("Cannot mint an ephemeral run grant from another ephemeral grant.");
      }
      if (parent.revoked) {
        throw new Error(`Grant "${parent.name}" is revoked.`);
      }
      const now = Date.now();
      let expiresAtMs = now + ttl * 1000;
      if (parent.expiresAt) {
        const parentExpMs = new Date(parent.expiresAt).getTime();
        if (parentExpMs <= now) {
          throw new Error(`Grant "${parent.name}" has expired.`);
        }
        expiresAtMs = Math.min(expiresAtMs, parentExpMs);
      }
      const rawToken = generateToken(GRANT_TOKEN_PREFIX, 24);
      const id = `gr_run_${crypto.randomBytes(8).toString("hex")}`;
      const childGrant: AgentGrant = {
        id,
        name: `${parent.name}#run-${crypto.randomBytes(4).toString("hex")}`,
        tokenHash: sha256Hex(rawToken),
        tokenHint: `${rawToken.slice(0, 12)}…${rawToken.slice(-4)}`,
        allowedSecrets: [...parent.allowedSecrets],
        allowedHosts: [...parent.allowedHosts],
        allowedMethods: [...parent.allowedMethods],
        maxRequestsPerMinute: parent.maxRequestsPerMinute,
        unlimitedRpm: Boolean(parent.unlimitedRpm),
        maxRequestsTotal: parent.maxRequestsTotal,
        unlimitedRequests: Boolean(parent.unlimitedRequests),
        maxBudgetUsd: parent.maxBudgetUsd,
        unlimitedBudget: Boolean(parent.unlimitedBudget),
        expiresAt: new Date(expiresAtMs).toISOString(),
        revoked: false,
        requestsUsed: 0,
        spendUsd: 0,
        allowedBridgeTools: parent.allowedBridgeTools ? [...parent.allowedBridgeTools] : undefined,
        ephemeral: true,
        parentGrantId: parent.id,
        createdAt: new Date(now).toISOString(),
        lastUsedAt: null,
      };
      validateGrantRecord(childGrant, id);
      this.data.grants[id] = childGrant;
      return { grant: { ...childGrant }, rawToken };
    });
  }

  listGrants(options?: { includeEphemeral?: boolean }): AgentGrant[] {
    this.reloadIfChanged();
    const includeEphemeral = Boolean(options?.includeEphemeral);
    return Object.values(this.data.grants)
      .filter((g) => includeEphemeral || !g.ephemeral)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((g) => ({ ...g }));
  }

  getGrant(idOrName: string): AgentGrant | undefined {
    this.reloadIfChanged();
    const direct = Object.hasOwn(this.data.grants, idOrName)
      ? this.data.grants[idOrName]
      : undefined;
    if (direct) return direct;
    return Object.values(this.data.grants).find(
      (g) => g.name.toLowerCase() === idOrName.toLowerCase()
    );
  }

  verifyGrantToken(rawToken: string): AgentGrant | null {
    this.reloadIfChanged();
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

  recordGrantUsage(
    grantId: string,
    addRequests: number,
    addSpendUsd: number,
    options?: { leaseId?: string; pinUntilCleared?: boolean }
  ): void {
    const reqDelta = assertNonNegativeFiniteNumber(addRequests, "addRequests", { integer: true });
    const spendDelta = assertNonNegativeFiniteNumber(addSpendUsd, "addSpendUsd", {
      max: MAX_SAFE_BUDGET_USD,
    });
    const leaseId = options?.leaseId;
    const pinUntilCleared = Boolean(options?.pinUntilCleared);
    this.mutateLocked(() => {
      const grant = Object.hasOwn(this.data.grants, grantId)
        ? this.data.grants[grantId]
        : undefined;
      if (!grant) return;
      validateGrantRecord(grant, grantId);
      // Idempotency guard (FA-M1): check BOTH non-evictable pinned IDs (for unresolved
      // leases still present in quotas.json) AND the bounded 1024-entry ring.
      if (
        leaseId &&
        (grant.pinnedReservationIds?.includes(leaseId) ||
          grant.committedReservationIds?.includes(leaseId))
      ) {
        return;
      }
      const nextReq = grant.requestsUsed + reqDelta;
      const nextSpend = Number((grant.spendUsd + spendDelta).toFixed(6));
      assertNonNegativeFiniteNumber(nextReq, "requestsUsed", { integer: true });
      assertNonNegativeFiniteNumber(nextSpend, "spendUsd", { max: MAX_SAFE_BUDGET_USD });
      grant.requestsUsed = nextReq;
      grant.spendUsd = nextSpend;
      grant.lastUsedAt = new Date().toISOString();
      if (leaseId) {
        if (pinUntilCleared) {
          const pinned = grant.pinnedReservationIds ?? [];
          if (!pinned.includes(leaseId)) {
            grant.pinnedReservationIds = [...pinned, leaseId];
          }
        } else {
          // Bounded idempotency ring intended for QuotaLedger commit/reconciliation retries.
          const ring = [...(grant.committedReservationIds ?? []), leaseId];
          grant.committedReservationIds = ring.length > 1024 ? ring.slice(ring.length - 1024) : ring;
        }
      }
    });
  }

  /**
   * Unpins a reservation ID ONLY after `QuotaLedger` has durably deleted the
   * corresponding lease from `quotas.json`, retaining a copy in the bounded ring.
   */
  clearPinnedReservationId(grantId: string, leaseId: string): void {
    if (!leaseId) return;
    this.mutateLocked(() => {
      const grant = Object.hasOwn(this.data.grants, grantId)
        ? this.data.grants[grantId]
        : undefined;
      if (!grant) return;
      const hadPin = Boolean(grant.pinnedReservationIds?.includes(leaseId));
      if (hadPin) {
        const nextPinned = grant.pinnedReservationIds!.filter((id) => id !== leaseId);
        if (nextPinned.length === 0) delete grant.pinnedReservationIds;
        else grant.pinnedReservationIds = nextPinned;
      }
      if (!grant.committedReservationIds?.includes(leaseId)) {
        const ring = [...(grant.committedReservationIds ?? []), leaseId];
        grant.committedReservationIds = ring.length > 1024 ? ring.slice(ring.length - 1024) : ring;
      }
    });
  }

  revokeGrant(idOrName: string): boolean {
    return this.mutateLocked(() => {
      const direct = Object.hasOwn(this.data.grants, idOrName)
        ? this.data.grants[idOrName]
        : undefined;
      const grant =
        direct ??
        Object.values(this.data.grants).find(
          (g) => g.name.toLowerCase() === idOrName.toLowerCase()
        );
      if (!grant) return false;
      grant.revoked = true;
      return true;
    });
  }

  deleteGrant(idOrName: string, adminPassphrase: string): boolean {
    this.assertAdminPassphrase(adminPassphrase, "deleting a grant");
    return this.mutateLocked(() => {
      const direct = Object.hasOwn(this.data.grants, idOrName)
        ? this.data.grants[idOrName]
        : undefined;
      const grant =
        direct ??
        Object.values(this.data.grants).find(
          (g) => g.name.toLowerCase() === idOrName.toLowerCase()
        );
      if (!grant) return false;
      delete this.data.grants[grant.id];
      return true;
    });
  }

  /**
   * Rotates master passphrase in-place while preserving all secrets, grants, and settings.
   */
  rotateMasterPassphrase(
    newPassphrase: string,
    trustDevice = false,
    currentPassphrase?: string
  ): void {
    this.assertAdminPassphrase(currentPassphrase, "rotating the master passphrase");
    if (!newPassphrase || newPassphrase.length < MIN_PASSPHRASE_LENGTH) {
      throw new Error(
        `New passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters long.`
      );
    }
    withFileLock(this.lockPath, () => {
      if (fs.existsSync(this.vaultPath)) {
        this.reload();
      }
      this.passphrase = newPassphrase;
      this.saveUnlocked();
    });
    if (trustDevice) {
      saveDeviceKey(newPassphrase, this.home);
    }
  }

  /**
   * Explicitly pins a `(command, args, envBindings)` tuple inside the encrypted vault
   * so that exact program can receive its bound real API key(s) without re-typing the
   * passphrase on every launch. Any change to command, arguments, or handles changes
   * the SHA-256 digest and requires re-approval.
   */
  approveRawRun(
    opts: { command: string; args: string[]; envBindings: Record<string, string> },
    adminPassphrase: string
  ): RawRunApproval {
    this.assertAdminPassphrase(
      adminPassphrase,
      `approving raw key injection for "${opts.command}"`
    );
    if (!opts.command || typeof opts.command !== "string" || !opts.command.trim()) {
      throw new Error("Command must not be empty for raw-run approval.");
    }
    if (!Array.isArray(opts.args) || opts.args.some((a) => typeof a !== "string")) {
      throw new Error("Command args must be an array of strings for raw-run approval.");
    }
    const { envBindings, handles } = canonicalizeRawEnvBindings(opts.envBindings);
    const argsCopy = [...opts.args];
    const digest = computeRawRunDigest({ command: opts.command, args: argsCopy, envBindings });
    const id = `raw_${digest.slice(0, 16)}`;
    const entry: RawRunApproval = {
      id,
      digest,
      command: opts.command,
      args: argsCopy,
      envBindings,
      handles,
      approvedAt: new Date().toISOString(),
    };
    return this.mutateLocked(() => {
      this.data.rawRunApprovals ??= {};
      this.data.rawRunApprovals[id] = entry;
      return { ...entry, args: [...entry.args], envBindings: { ...entry.envBindings }, handles: [...entry.handles] };
    });
  }

  /**
   * Returns a matching raw-run approval only when command, args, and env bindings
   * match byte-for-byte. Returns `null` on any mismatch or malformed input.
   */
  findRawRunApproval(opts: {
    command: string;
    args: string[];
    envBindings: Record<string, string>;
  }): RawRunApproval | null {
    if (!opts.command || !Array.isArray(opts.args) || opts.args.some((a) => typeof a !== "string")) {
      return null;
    }
    let canonical: { envBindings: Record<string, string>; handles: string[] };
    let digest: string;
    try {
      canonical = canonicalizeRawEnvBindings(opts.envBindings);
      digest = computeRawRunDigest({
        command: opts.command,
        args: opts.args,
        envBindings: canonical.envBindings,
      });
    } catch {
      return null;
    }
    this.reloadIfChanged();
    const map = this.data.rawRunApprovals;
    if (!map) return null;
    for (const entry of Object.values(map)) {
      if (
        timingSafeEqualStr(entry.digest, digest) &&
        entry.command === opts.command &&
        exactStringArrayEqual(entry.args, opts.args) &&
        exactBindingMapEqual(entry.envBindings, canonical.envBindings)
      ) {
        return {
          ...entry,
          args: [...entry.args],
          envBindings: { ...entry.envBindings },
          handles: [...entry.handles],
        };
      }
    }
    return null;
  }

  listRawRunApprovals(): RawRunApproval[] {
    this.reloadIfChanged();
    const map = this.data.rawRunApprovals;
    if (!map) return [];
    return Object.values(map)
      .map((entry) => ({
        ...entry,
        args: [...entry.args],
        envBindings: { ...entry.envBindings },
        handles: [...entry.handles],
      }))
      .sort((a, b) => a.command.localeCompare(b.command) || a.id.localeCompare(b.id));
  }

  revokeRawRunApproval(idOrDigest: string): boolean {
    const target = idOrDigest.trim().toLowerCase();
    if (!target) return false;
    return this.mutateLocked(() => {
      const map = this.data.rawRunApprovals;
      if (!map) return false;
      for (const [k, entry] of Object.entries(map)) {
        if (entry.id.toLowerCase() === target || entry.digest.toLowerCase() === target) {
          delete map[k];
          return true;
        }
      }
      return false;
    });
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


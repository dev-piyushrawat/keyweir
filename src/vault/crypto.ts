import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import type { EncryptedVaultEnvelope, VaultData } from "../types.js";

export const DEFAULT_SCRYPT_PARAMS = {
  N: 32768,
  r: 8,
  p: 1,
  keyLen: 32,
} as const;

export const MIN_SCRYPT_N = 16384;
export const MAX_SCRYPT_N = 1048576;
export const MAX_SCRYPT_MEMORY_BYTES = 256 * 1024 * 1024;
export const MIN_PASSPHRASE_LENGTH = 12;

export type ScryptParams = {
  N: number;
  r: number;
  p: number;
  keyLen: number;
};

function isPowerOfTwo(n: number): boolean {
  return Number.isInteger(n) && n > 0 && (n & (n - 1)) === 0;
}

/**
 * Validates scrypt KDF parameters to prevent downgrade attacks (e.g. N=2) and
 * memory-exhaustion DoS attacks via attacker-crafted vault envelopes (M-1).
 */
export function validateScryptParams(params: ScryptParams): void {
  if (!params || typeof params !== "object") {
    throw new Error("Invalid scrypt KDF parameters.");
  }
  const { N, r, p, keyLen } = params;
  if (!isPowerOfTwo(N) || N < MIN_SCRYPT_N || N > MAX_SCRYPT_N) {
    throw new Error(
      `Invalid scrypt cost parameter N=${String(N)}. Must be a power of 2 in [${MIN_SCRYPT_N}, ${MAX_SCRYPT_N}].`
    );
  }
  if (!Number.isInteger(r) || r < 1 || r > 32) {
    throw new Error(`Invalid scrypt block size r=${String(r)}. Must be an integer in [1, 32].`);
  }
  if (!Number.isInteger(p) || p < 1 || p > 8) {
    throw new Error(`Invalid scrypt parallelization p=${String(p)}. Must be an integer in [1, 8].`);
  }
  if (!Number.isInteger(keyLen) || keyLen !== 32) {
    throw new Error(`Invalid derived key length keyLen=${String(keyLen)}. Must be 32.`);
  }
  const requiredBytes = 128 * N * r;
  if (!Number.isFinite(requiredBytes) || requiredBytes > MAX_SCRYPT_MEMORY_BYTES) {
    throw new Error(
      `scrypt memory requirement (${requiredBytes} bytes) exceeds maximum allowed limit (${MAX_SCRYPT_MEMORY_BYTES} bytes).`
    );
  }
}

/**
 * Overwrites a Buffer's contents with zeros to reduce secret lifetime in RAM.
 */
export function zeroBuffer(buf: Buffer | Uint8Array | undefined | null): void {
  if (buf && buf.byteLength > 0) {
    buf.fill(0);
  }
}

export function sha256Hex(input: string | Buffer): string {
  return crypto.createHash("sha256").update(input).digest("hex");
}

/**
 * Returns a short, non-reversible fingerprint for UI/log correlation.
 */
export function secretFingerprint(secret: string): string {
  return sha256Hex(secret).slice(0, 12);
}

/**
 * Masks a secret so plaintext is never echoed to logs or terminals.
 * Example: "sk-proj-abcdef123456" -> "sk-p…3456"
 */
export function maskSecret(secret: string): string {
  if (!secret) return "";
  if (secret.length <= 6) {
    return "•".repeat(secret.length);
  }
  if (secret.length <= 12) {
    return `${secret.slice(0, 2)}…${secret.slice(-2)}`;
  }
  return `${secret.slice(0, 4)}…${secret.slice(-4)}`;
}

/**
 * Constant-time string comparison via SHA-256 digests so length never leaks.
 */
export function timingSafeEqualStr(a: string, b: string): boolean {
  const hashA = crypto.createHash("sha256").update(a, "utf8").digest();
  const hashB = crypto.createHash("sha256").update(b, "utf8").digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

export function deriveKey(
  passphrase: string,
  salt: Buffer,
  params: ScryptParams = DEFAULT_SCRYPT_PARAMS
): Buffer {
  validateScryptParams(params);
  // Bound scrypt maxmem safely within MAX_SCRYPT_MEMORY_BYTES (M-1).
  const maxmem = Math.min(
    MAX_SCRYPT_MEMORY_BYTES,
    Math.max(64 * 1024 * 1024, 256 * params.N * params.r)
  );
  return crypto.scryptSync(passphrase, salt, params.keyLen, {
    N: params.N,
    r: params.r,
    p: params.p,
    maxmem,
  });
}

function buildAad(vaultId: string, version: number): Buffer {
  return Buffer.from(`keyweir-vault:v${version}:${vaultId}`, "utf8");
}

export function encryptVault(
  data: VaultData,
  passphrase: string,
  params: ScryptParams = DEFAULT_SCRYPT_PARAMS
): EncryptedVaultEnvelope {
  if (!passphrase || passphrase.length < 1) {
    throw new Error("Master passphrase must not be empty.");
  }
  const salt = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const key = deriveKey(passphrase, salt, params);
  try {
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    const aad = buildAad(data.vaultId, 1);
    cipher.setAAD(aad);
    const plaintext = Buffer.from(JSON.stringify(data), "utf8");
    try {
      const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
      const tag = cipher.getAuthTag();
      return {
        format: "keyweir-vault",
        version: 1,
        vaultId: data.vaultId,
        kdf: {
          algorithm: "scrypt",
          salt: salt.toString("base64"),
          N: params.N,
          r: params.r,
          p: params.p,
          keyLen: params.keyLen,
        },
        cipher: {
          algorithm: "aes-256-gcm",
          iv: iv.toString("base64"),
          tag: tag.toString("base64"),
        },
        ciphertext: ciphertext.toString("base64"),
        updatedAt: new Date().toISOString(),
      };
    } finally {
      zeroBuffer(plaintext);
    }
  } finally {
    zeroBuffer(key);
  }
}

export function decryptVault(
  envelope: EncryptedVaultEnvelope,
  passphrase: string
): VaultData {
  if (
    !envelope ||
    envelope.format !== "keyweir-vault" ||
    envelope.version !== 1 ||
    envelope.kdf?.algorithm !== "scrypt" ||
    envelope.cipher?.algorithm !== "aes-256-gcm"
  ) {
    throw new Error("Unrecognized or unsupported Keyweir vault format.");
  }
  if (!passphrase || passphrase.length < 1) {
    throw new Error("Master passphrase is required to unlock the vault.");
  }

  if (
    typeof envelope.kdf.salt !== "string" ||
    typeof envelope.cipher.iv !== "string" ||
    typeof envelope.cipher.tag !== "string" ||
    typeof envelope.ciphertext !== "string" ||
    typeof envelope.vaultId !== "string"
  ) {
    throw new Error("Corrupted vault envelope field types.");
  }

  const salt = Buffer.from(envelope.kdf.salt, "base64");
  const iv = Buffer.from(envelope.cipher.iv, "base64");
  const tag = Buffer.from(envelope.cipher.tag, "base64");
  const ciphertext = Buffer.from(envelope.ciphertext, "base64");

  if (iv.byteLength !== 12 || tag.byteLength !== 16 || salt.byteLength < 16) {
    throw new Error("Corrupted vault envelope cryptographic parameters.");
  }

  const key = deriveKey(passphrase, salt, {
    N: envelope.kdf.N,
    r: envelope.kdf.r,
    p: envelope.kdf.p,
    keyLen: envelope.kdf.keyLen,
  });

  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAAD(buildAad(envelope.vaultId, envelope.version));
    decipher.setAuthTag(tag);
    let plaintext: Buffer;
    try {
      plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    } catch {
      throw new Error("Invalid passphrase or vault file has been tampered with.");
    }
    try {
      const parsed = JSON.parse(plaintext.toString("utf8")) as VaultData;
      if (!parsed || typeof parsed !== "object" || parsed.vaultId !== envelope.vaultId) {
        throw new Error("Vault payload integrity mismatch.");
      }
      return parsed;
    } finally {
      zeroBuffer(plaintext);
    }
  } finally {
    zeroBuffer(key);
  }
}

/**
 * Generates a cryptographically strong random bearer token with a prefix.
 */
export function generateToken(prefix: string, bytes = 24): string {
  return `${prefix}${crypto.randomBytes(bytes).toString("base64url")}`;
}

let cachedWindowsSid: string | null | undefined;
let permissionWarningEmitted = false;

function getWindowsSystem32Tool(exeName: string): string {
  const sysRoot = process.env.SystemRoot || process.env.WINDIR || "C:\\Windows";
  return path.join(sysRoot, "System32", exeName);
}

/**
 * Resolves the current Windows user's unambiguous SID (`*S-1-...`) using the
 * absolute path to `whoami.exe` so `icacls` never relies on bare `PATH` lookup
 * or spoofable/domain-ambiguous `%USERNAME%` (M-6).
 */
export function resolveWindowsUserPrincipal(): string | null {
  if (cachedWindowsSid !== undefined) return cachedWindowsSid;
  try {
    const whoamiPath = getWindowsSystem32Tool("whoami.exe");
    const out = execFileSync(whoamiPath, ["/user", "/fo", "csv", "/nh"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 3000,
      windowsHide: true,
    }).trim();
    // Format: "DOMAIN\User","S-1-5-21-..."
    const m = out.match(/"(S-1-[0-9-]+)"/);
    if (m?.[1]) {
      cachedWindowsSid = `*${m[1]}`;
      return cachedWindowsSid;
    }
  } catch {
    // Fall back to qualified domain\username below.
  }
  const username = process.env.USERNAME || process.env.USER;
  if (username) {
    const domain = process.env.USERDOMAIN;
    cachedWindowsSid = domain ? `${domain}\\${username}` : username;
    return cachedWindowsSid;
  }
  cachedWindowsSid = null;
  return null;
}

/**
 * Restricts file/directory permissions (POSIX `0o600`/`0o700`; Windows absolute
 * `System32\icacls.exe` granted strictly to current user SID — M-6).
 * Returns `true` on success, `false` on failure (logging a warning unless strict throws).
 */
export function tightenPermissions(
  targetPath: string,
  isDirectory = false,
  strict = false
): boolean {
  try {
    if (process.platform === "win32") {
      const principal = resolveWindowsUserPrincipal();
      if (!principal) {
        throw new Error("Could not determine current Windows user SID for ACL hardening.");
      }
      const icaclsPath = getWindowsSystem32Tool("icacls.exe");
      const perm = isDirectory ? `${principal}:(OI)(CI)F` : `${principal}:F`;
      execFileSync(icaclsPath, [targetPath, "/inheritance:r", "/grant:r", perm], {
        stdio: "ignore",
        timeout: 4000,
        windowsHide: true,
      });
    } else {
      fs.chmodSync(targetPath, isDirectory ? 0o700 : 0o600);
    }
    return true;
  } catch (err) {
    if (strict) {
      throw err;
    }
    if (!permissionWarningEmitted) {
      permissionWarningEmitted = true;
      const msg = err instanceof Error ? err.message : String(err);
      try {
        process.stderr.write(
          `[keyweir] Warning: failed to tighten filesystem permissions on "${targetPath}": ${msg}\n`
        );
      } catch {
        // Non-strict permission warning must never throw (e.g., after atomic rename).
      }
    }
    return false;
  }
}

/**
 * Atomically writes a file with restrictive permissions via temp file created and
 * ACL-tightened *before* writing secret bytes, followed by fsync + rename (M-6).
 */
export function atomicWriteFile(filePath: string, content: string | Buffer): void {
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    tightenPermissions(dir, true);
  }
  const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`;
  const fd = fs.openSync(tmpPath, "w", 0o600);
  let fdClosed = false;
  try {
    // Tighten ACL on the empty temp file BEFORE writing any sensitive bytes (M-6).
    tightenPermissions(tmpPath, false);
    const buf = typeof content === "string" ? Buffer.from(content, "utf8") : content;
    fs.writeFileSync(fd, buf);
    fs.fsyncSync(fd);
    fdClosed = true;
    fs.closeSync(fd);
  } catch (err) {
    if (!fdClosed) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // ignore
    }
    throw err;
  }
  try {
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    // Best-effort cleanup of orphaned temp file without masking the original rename error (AA-L1).
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // ignore cleanup error
    }
    throw err;
  }
  tightenPermissions(filePath, false);
}

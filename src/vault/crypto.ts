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

export type ScryptParams = {
  N: number;
  r: number;
  p: number;
  keyLen: number;
};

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
  // Compute scrypt memory requirement safely (128 * N * r, with generous headroom).
  const maxmem = Math.max(64 * 1024 * 1024, 256 * params.N * params.r);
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

/**
 * Best-effort restrictive file permissions (POSIX 0o600, Windows icacls current user).
 */
export function tightenPermissions(targetPath: string, isDirectory = false): void {
  try {
    if (process.platform === "win32") {
      const username = process.env.USERNAME || process.env.USER;
      if (username) {
        const perm = isDirectory ? `${username}:(OI)(CI)F` : `${username}:F`;
        execFileSync("icacls", [targetPath, "/inheritance:r", "/grant:r", perm], {
          stdio: "ignore",
          timeout: 3000,
        });
      }
    } else {
      fs.chmodSync(targetPath, isDirectory ? 0o700 : 0o600);
    }
  } catch {
    // Best effort: never crash if filesystem/ACL command does not support chmod/icacls.
  }
}

/**
 * Atomically writes a file with restrictive permissions via temp file + fsync + rename.
 */
export function atomicWriteFile(filePath: string, content: string | Buffer): void {
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    tightenPermissions(dir, true);
  }
  const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`;
  const fd = fs.openSync(tmpPath, "w", 0o600);
  try {
    const buf = typeof content === "string" ? Buffer.from(content, "utf8") : content;
    fs.writeFileSync(fd, buf);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmpPath, filePath);
  tightenPermissions(filePath, false);
}

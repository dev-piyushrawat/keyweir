import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { getAuditKeyPath } from "../paths.js";
import type { AuditEvent } from "../types.js";
import { atomicWriteFile } from "./crypto.js";
import { withFileLock } from "./lock.js";
import { SecretScrubber } from "../security/scrub.js";

export const GENESIS_HASH = "0".repeat(64);
export const HEX_64_RE = /^[0-9a-f]{64}$/i;
export const MAX_LINE_BYTES = 1024 * 1024;

export type AuditAnchor = {
  count: number;
  lastHash: string;
};

export function getAnchorPath(home: string): string {
  return path.join(home, ".audit.anchor");
}

function readValidatedAuditKey(keyPath: string): Buffer {
  const raw = fs.readFileSync(keyPath, "utf8").trim();
  // Enforce exact 64 hex characters (32-byte HMAC-SHA256 key) — M-2.
  if (!HEX_64_RE.test(raw)) {
    throw new Error(
      `Corrupted audit HMAC key at ${keyPath}: expected 64 hex characters (32 bytes).`
    );
  }
  return Buffer.from(raw, "hex");
}

export function ensureAuditKey(home: string): Buffer {
  const keyPath = getAuditKeyPath(home);
  if (fs.existsSync(keyPath)) {
    return readValidatedAuditKey(keyPath);
  }
  // Serialize initial .audit.key creation across processes so concurrent startups
  // never generate distinct keys or collide on Windows NTFS rename.
  return withFileLock(`${keyPath}.lock`, () => {
    if (fs.existsSync(keyPath)) {
      return readValidatedAuditKey(keyPath);
    }
    const key = crypto.randomBytes(32);
    atomicWriteFile(keyPath, key.toString("hex"));
    return key;
  });
}

export function computeEventHash(key: Buffer, payloadWithoutHash: Omit<AuditEvent, "hash">): string {
  return crypto
    .createHmac("sha256", key)
    .update(JSON.stringify(payloadWithoutHash))
    .digest("hex");
}

export function timingSafeHexEqual(a: string, b: string): boolean {
  if (!HEX_64_RE.test(a) || !HEX_64_RE.test(b)) return false;
  return crypto.timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

/**
 * Reads lines sequentially from disk in bounded chunks so large audit logs never
 * exhaust heap memory during verify() or tail reads (M-2).
 */
export function forEachLineStreaming(filePath: string, onLine: (line: string, lineNumber: number) => boolean | void): void {
  const fd = fs.openSync(filePath, "r");
  const chunkBuf = Buffer.alloc(64 * 1024);
  let carry = "";
  let lineNumber = 0;

  try {
    while (true) {
      const bytesRead = fs.readSync(fd, chunkBuf, 0, chunkBuf.byteLength, null);
      if (bytesRead === 0) break;
      const combined = carry + chunkBuf.subarray(0, bytesRead).toString("utf8");
      const parts = combined.split("\n");
      carry = parts.pop() ?? "";
      if (carry.length > MAX_LINE_BYTES) {
        throw new Error(`Audit log line exceeds ${MAX_LINE_BYTES} bytes.`);
      }
      for (const line of parts) {
        if (!line.trim()) continue;
        lineNumber += 1;
        if (onLine(line, lineNumber) === false) return;
      }
    }
    if (carry.trim()) {
      lineNumber += 1;
      onLine(carry, lineNumber);
    }
  } finally {
    fs.closeSync(fd);
  }
}

export function readAnchorFile(home: string): AuditAnchor | null {
  const anchorPath = getAnchorPath(home);
  if (!fs.existsSync(anchorPath)) return null;
  try {
    const parsed = JSON.parse(fs.readFileSync(anchorPath, "utf8")) as Partial<AuditAnchor>;
    if (typeof parsed.count === "number" && typeof parsed.lastHash === "string" && HEX_64_RE.test(parsed.lastHash)) {
      return { count: parsed.count, lastHash: parsed.lastHash };
    }
  } catch {
    // Treat unreadable/corrupt anchor as tampered during verify.
  }
  return { count: -1, lastHash: GENESIS_HASH };
}

export function writeAnchorFile(home: string, anchor: AuditAnchor): void {
  atomicWriteFile(getAnchorPath(home), JSON.stringify(anchor));
}

const SENSITIVE_QUERY_KEYS =
  "key|api_key|apikey|token|access_token|refresh_token|id_token|secret|client_secret|password|passwd|pwd|auth|authorization|sig|signature|bearer|x-amz-signature|x-amz-security-token|x-amz-credential|sas";
const QUERY_SECRET_RE = new RegExp(`([?&](?:${SENSITIVE_QUERY_KEYS})(?:=|%3d))[^&\\s]+`, "gi");

function scrubQuerySecrets(value: string): string {
  return value.replace(QUERY_SECRET_RE, "$1[REDACTED:keyweir:query]");
}

/**
 * Reads the last non-empty line of a file in O(1) bounded reverse seeks from EOF
 * instead of scanning the entire audit log on every append (N-L4).
 */
export function readLastNonEmptyLine(filePath: string): string {
  const fd = fs.openSync(filePath, "r");
  const chunkSize = 64 * 1024;
  try {
    const stat = fs.fstatSync(fd);
    let pos = stat.size;
    let tail = "";
    while (pos > 0 && tail.length <= MAX_LINE_BYTES) {
      const readLen = Math.min(chunkSize, pos);
      pos -= readLen;
      const buf = Buffer.alloc(readLen);
      fs.readSync(fd, buf, 0, readLen, pos);
      tail = buf.toString("utf8") + tail;
      const trimmedEnd = tail.replace(/[\r\n]+$/, "");
      if (!trimmedEnd) {
        tail = "";
        continue;
      }
      const lastNl = trimmedEnd.lastIndexOf("\n");
      if (lastNl !== -1) {
        return trimmedEnd.slice(lastNl + 1);
      }
      if (pos === 0) {
        return trimmedEnd;
      }
    }
    if (tail.length > MAX_LINE_BYTES) {
      throw new Error(`Audit log tail line exceeds ${MAX_LINE_BYTES} bytes.`);
    }
    return "";
  } finally {
    fs.closeSync(fd);
  }
}

export function sanitizeEventFields(
  event: Omit<AuditEvent, "id" | "timestamp" | "prevHash" | "hash">,
  scrubber: SecretScrubber
): Omit<AuditEvent, "id" | "timestamp" | "prevHash" | "hash"> {
  const cleanStr = (s: string | undefined): string | undefined => {
    if (s === undefined) return undefined;
    return scrubber.scrub(scrubQuerySecrets(s)).text;
  };
  return {
    ...event,
    path: cleanStr(event.path),
    host: cleanStr(event.host),
    blockedReason: cleanStr(event.blockedReason),
    detail: cleanStr(event.detail),
  };
}

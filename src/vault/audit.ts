import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { getAuditKeyPath, getAuditLogPath, getKeyweirHome } from "../paths.js";
import type { AuditEvent, SecretEntry } from "../types.js";
import { atomicWriteFile, tightenPermissions } from "./crypto.js";
import { withFileLock } from "./lock.js";
import { SecretScrubber } from "../security/scrub.js";

const GENESIS_HASH = "0".repeat(64);
const HEX_64_RE = /^[0-9a-f]{64}$/i;
const MAX_LINE_BYTES = 1024 * 1024;

export type AuditAnchor = {
  count: number;
  lastHash: string;
};

function getAnchorPath(home: string): string {
  return path.join(home, ".audit.anchor");
}

function ensureAuditKey(home: string): Buffer {
  const keyPath = getAuditKeyPath(home);
  if (fs.existsSync(keyPath)) {
    const raw = fs.readFileSync(keyPath, "utf8").trim();
    // Enforce exact 64 hex characters (32-byte HMAC-SHA256 key) — M-2.
    if (!HEX_64_RE.test(raw)) {
      throw new Error(
        `Corrupted audit HMAC key at ${keyPath}: expected 64 hex characters (32 bytes).`
      );
    }
    return Buffer.from(raw, "hex");
  }
  const key = crypto.randomBytes(32);
  atomicWriteFile(keyPath, key.toString("hex"));
  tightenPermissions(keyPath, false);
  return key;
}

function computeEventHash(key: Buffer, payloadWithoutHash: Omit<AuditEvent, "hash">): string {
  return crypto
    .createHmac("sha256", key)
    .update(JSON.stringify(payloadWithoutHash))
    .digest("hex");
}

function timingSafeHexEqual(a: string, b: string): boolean {
  if (!HEX_64_RE.test(a) || !HEX_64_RE.test(b)) return false;
  return crypto.timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

/**
 * Reads lines sequentially from disk in bounded chunks so large audit logs never
 * exhaust heap memory during verify() or tail reads (M-2).
 */
function forEachLineStreaming(filePath: string, onLine: (line: string, lineNumber: number) => boolean | void): void {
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

function readAnchorFile(home: string): AuditAnchor | null {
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

function writeAnchorFile(home: string, anchor: AuditAnchor): void {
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
function readLastNonEmptyLine(filePath: string): string {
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

function sanitizeEventFields(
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

export class AuditLogger {
  readonly home: string;
  readonly logPath: string;
  readonly lockPath: string;
  private readonly key: Buffer;
  private secretProvider?: () => SecretEntry[];
  private observedCount = 0;

  constructor(home = getKeyweirHome()) {
    this.home = home;
    this.logPath = getAuditLogPath(home);
    this.lockPath = `${this.logPath}.lock`;
    if (!fs.existsSync(home)) {
      fs.mkdirSync(home, { recursive: true, mode: 0o700 });
      tightenPermissions(home, true);
    }
    this.key = ensureAuditKey(home);
  }

  /**
   * Optional provider supplying live vault secrets so log fields are scrubbed
   * against known vault values in addition to provider token regexes (M-2).
   */
  setSecretProvider(provider: () => SecretEntry[]): void {
    this.secretProvider = provider;
  }

  private readTailStateUnlocked(): { lastHash: string; count: number } {
    const logExists = fs.existsSync(this.logPath);
    const anchor = readAnchorFile(this.home);

    if (anchor && anchor.count === -1) {
      throw new Error("Audit anchor file is corrupted or tampered with; refusing to append.");
    }
    if (anchor && anchor.count > this.observedCount) {
      this.observedCount = anchor.count;
    }

    if (!logExists) {
      if ((anchor && anchor.count > 0) || this.observedCount > 0) {
        throw new Error(
          `Audit log "${this.logPath}" was deleted or is missing (expected ${Math.max(anchor?.count ?? 0, this.observedCount)} anchored event(s)).`
        );
      }
      return { lastHash: GENESIS_HASH, count: 0 };
    }

    const stat = fs.statSync(this.logPath);
    if (stat.size === 0) {
      if ((anchor && anchor.count > 0) || this.observedCount > 0) {
        throw new Error(
          `Audit log "${this.logPath}" was truncated (expected ${Math.max(anchor?.count ?? 0, this.observedCount)} anchored event(s)).`
        );
      }
      return { lastHash: GENESIS_HASH, count: 0 };
    }

    // O(1) reverse-seek tail read instead of streaming the entire log on every write (N-L4).
    const lastLine = readLastNonEmptyLine(this.logPath);
    if (!lastLine) {
      if ((anchor && anchor.count > 0) || this.observedCount > 0) {
        throw new Error("Audit log appears emptied relative to anchor; refusing to fork chain.");
      }
      return { lastHash: GENESIS_HASH, count: 0 };
    }
    let parsed: AuditEvent;
    try {
      parsed = JSON.parse(lastLine) as AuditEvent;
    } catch {
      // Never silently reset to GENESIS_HASH on corrupt tail (M-2).
      throw new Error("Audit log tail entry is corrupted (invalid JSON); refusing to fork chain.");
    }
    if (!parsed.hash || !HEX_64_RE.test(parsed.hash)) {
      throw new Error("Audit log tail entry is missing a valid HMAC hash; refusing to fork chain.");
    }

    if (anchor) {
      if (!timingSafeHexEqual(anchor.lastHash, parsed.hash)) {
        throw new Error("Audit log tail hash does not match anchor head; refusing to fork chain.");
      }
      return { lastHash: parsed.hash, count: anchor.count };
    }

    // Anchor file missing while log is non-empty: fail closed against anchor removal (N-L4).
    throw new Error(
      `Audit anchor file is missing while audit log "${this.logPath}" is non-empty; refusing to append.`
    );
  }

  /**
   * Returns current anchored head `{ count, lastHash }` for external verification (e.g. vault).
   */
  getAnchor(): AuditAnchor | null {
    return readAnchorFile(this.home);
  }

  log(event: Omit<AuditEvent, "id" | "timestamp" | "prevHash" | "hash">): AuditEvent {
    const scrubber = new SecretScrubber(this.secretProvider ? this.secretProvider() : []);
    const sanitized = sanitizeEventFields(event, scrubber);

    return withFileLock(this.lockPath, () => {
      const { lastHash, count } = this.readTailStateUnlocked();
      const body: Omit<AuditEvent, "hash"> = {
        id: `ev_${crypto.randomBytes(6).toString("hex")}`,
        timestamp: new Date().toISOString(),
        ...sanitized,
        prevHash: lastHash,
      };
      const hash = computeEventHash(this.key, body);
      const full: AuditEvent = { ...body, hash };
      const dir = path.dirname(this.logPath);
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
        tightenPermissions(dir, true);
      }
      const existed = fs.existsSync(this.logPath);
      if (!existed) {
        const fd = fs.openSync(this.logPath, "w", 0o600);
        try {
          tightenPermissions(this.logPath, false);
          fs.writeFileSync(fd, `${JSON.stringify(full)}\n`, "utf8");
          fs.fsyncSync(fd);
        } finally {
          fs.closeSync(fd);
        }
      } else {
        fs.appendFileSync(this.logPath, `${JSON.stringify(full)}\n`, {
          encoding: "utf8",
          mode: 0o600,
        });
      }
      writeAnchorFile(this.home, { count: count + 1, lastHash: hash });
      this.observedCount = count + 1;
      return full;
    });
  }

  readRecent(limit = 200): AuditEvent[] {
    if (!fs.existsSync(this.logPath)) return [];
    const maxItems = Math.max(1, Math.min(limit, 5000));
    const ring: AuditEvent[] = [];
    forEachLineStreaming(this.logPath, (line) => {
      try {
        ring.push(JSON.parse(line) as AuditEvent);
        if (ring.length > maxItems) {
          ring.shift();
        }
      } catch {
        // skip corrupted line; verify() will report tampering
      }
    });
    return ring.reverse();
  }

  /**
   * Stream-verifies the HMAC hash chain and checks against the anchored head (M-2)
   * so modification, deletion, reordering, AND full-file truncation/deletion are detected.
   */
  verify(expectedAnchor?: AuditAnchor): {
    valid: boolean;
    count: number;
    brokenAtLine?: number;
    reason?: string;
    note?: string;
  } {
    const rawAnchor = expectedAnchor ?? readAnchorFile(this.home);
    if (rawAnchor && rawAnchor.count === -1) {
      return {
        valid: false,
        count: 0,
        reason: "Audit anchor file is corrupted or tampered with.",
      };
    }
    if (rawAnchor && rawAnchor.count > this.observedCount) {
      this.observedCount = rawAnchor.count;
    }

    const logExists = fs.existsSync(this.logPath);
    if (!logExists) {
      if ((rawAnchor && rawAnchor.count > 0) || this.observedCount > 0) {
        return {
          valid: false,
          count: 0,
          reason: `Audit log file was deleted (expected ${Math.max(rawAnchor?.count ?? 0, this.observedCount)} anchored event(s)).`,
        };
      }
      return {
        valid: true,
        count: 0,
        note:
          "No audit log or anchor file is present. If events were previously logged, both files may have been deleted; use an external immutable store for deletion immunity.",
      };
    }
    const anchor = rawAnchor;
    if (!anchor && fs.statSync(this.logPath).size > 0) {
      return {
        valid: false,
        count: 0,
        reason: "Audit anchor file is missing while audit log is non-empty (possible anchor deletion).",
      };
    }

    let expectedPrev = GENESIS_HASH;
    let count = 0;
    let failure: { valid: false; count: number; brokenAtLine?: number; reason: string } | null = null;

    try {
      forEachLineStreaming(this.logPath, (line, lineNum) => {
        let parsed: AuditEvent;
        try {
          parsed = JSON.parse(line) as AuditEvent;
        } catch {
          failure = { valid: false, count, brokenAtLine: lineNum, reason: "Invalid JSON line" };
          return false;
        }
        if (parsed.prevHash !== expectedPrev) {
          failure = {
            valid: false,
            count,
            brokenAtLine: lineNum,
            reason: "Chain link mismatch (entry deleted, reordered, or replaced)",
          };
          return false;
        }
        const { hash, ...body } = parsed;
        const recomputed = computeEventHash(this.key, body);
        if (!timingSafeHexEqual(recomputed, hash)) {
          failure = {
            valid: false,
            count,
            brokenAtLine: lineNum,
            reason: "HMAC signature mismatch (entry modified)",
          };
          return false;
        }
        expectedPrev = hash;
        count += 1;
      });
    } catch (err) {
      return {
        valid: false,
        count,
        reason: err instanceof Error ? err.message : "Failed to read audit log.",
      };
    }

    if (failure) return failure;

    if (anchor && (count < anchor.count || (count === anchor.count && !timingSafeHexEqual(expectedPrev, anchor.lastHash)))) {
      return {
        valid: false,
        count,
        reason: `Audit log truncation or rollback detected (found ${count} event(s), anchored ${anchor.count}).`,
      };
    }

    return {
      valid: true,
      count,
      note:
        "HMAC key is stored locally alongside the log; for tamper-resistance against a compromised same-user account, forward audit events to an external immutable store.",
    };
  }
}

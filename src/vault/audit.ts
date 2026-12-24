import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { getAuditKeyPath, getAuditLogPath, getKeyweirHome } from "../paths.js";
import type { AuditEvent } from "../types.js";
import { atomicWriteFile, tightenPermissions } from "./crypto.js";

const GENESIS_HASH = "0".repeat(64);

function ensureAuditKey(home: string): Buffer {
  const keyPath = getAuditKeyPath(home);
  if (fs.existsSync(keyPath)) {
    const raw = fs.readFileSync(keyPath, "utf8").trim();
    if (raw.length >= 32) {
      return Buffer.from(raw, "hex");
    }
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

export class AuditLogger {
  readonly home: string;
  readonly logPath: string;
  private readonly key: Buffer;
  private lastHash: string;

  constructor(home = getKeyweirHome()) {
    this.home = home;
    this.logPath = getAuditLogPath(home);
    if (!fs.existsSync(home)) {
      fs.mkdirSync(home, { recursive: true, mode: 0o700 });
      tightenPermissions(home, true);
    }
    this.key = ensureAuditKey(home);
    this.lastHash = this.readTailHash();
  }

  private readTailHash(): string {
    if (!fs.existsSync(this.logPath)) return GENESIS_HASH;
    const raw = fs.readFileSync(this.logPath, "utf8").trim();
    if (!raw) return GENESIS_HASH;
    const lines = raw.split("\n");
    const last = lines[lines.length - 1];
    if (!last) return GENESIS_HASH;
    try {
      const parsed = JSON.parse(last) as AuditEvent;
      return parsed.hash || GENESIS_HASH;
    } catch {
      return GENESIS_HASH;
    }
  }

  log(event: Omit<AuditEvent, "id" | "timestamp" | "prevHash" | "hash">): AuditEvent {
    const body: Omit<AuditEvent, "hash"> = {
      id: `ev_${crypto.randomBytes(6).toString("hex")}`,
      timestamp: new Date().toISOString(),
      ...event,
      prevHash: this.lastHash,
    };
    const hash = computeEventHash(this.key, body);
    const full: AuditEvent = { ...body, hash };
    const dir = path.dirname(this.logPath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    }
    fs.appendFileSync(this.logPath, `${JSON.stringify(full)}\n`, { encoding: "utf8", mode: 0o600 });
    this.lastHash = hash;
    return full;
  }

  readRecent(limit = 200): AuditEvent[] {
    if (!fs.existsSync(this.logPath)) return [];
    const raw = fs.readFileSync(this.logPath, "utf8").trim();
    if (!raw) return [];
    const lines = raw.split("\n");
    const slice = lines.slice(-Math.max(1, limit));
    const events: AuditEvent[] = [];
    for (const line of slice.reverse()) {
      if (!line.trim()) continue;
      try {
        events.push(JSON.parse(line) as AuditEvent);
      } catch {
        // skip corrupted line; verify() will flag tampering
      }
    }
    return events;
  }

  /**
   * Verifies the HMAC hash chain across the entire audit log to detect tampering or deletion.
   */
  verify(): { valid: boolean; count: number; brokenAtLine?: number; reason?: string } {
    if (!fs.existsSync(this.logPath)) {
      return { valid: true, count: 0 };
    }
    const raw = fs.readFileSync(this.logPath, "utf8");
    const lines = raw.split("\n").filter((l) => l.trim().length > 0);
    let expectedPrev = GENESIS_HASH;
    for (let i = 0; i < lines.length; i++) {
      let parsed: AuditEvent;
      try {
        parsed = JSON.parse(lines[i]!) as AuditEvent;
      } catch {
        return { valid: false, count: i, brokenAtLine: i + 1, reason: "Invalid JSON line" };
      }
      if (parsed.prevHash !== expectedPrev) {
        return {
          valid: false,
          count: i,
          brokenAtLine: i + 1,
          reason: "Chain link mismatch (entry deleted, reordered, or replaced)",
        };
      }
      const { hash, ...body } = parsed;
      const recomputed = computeEventHash(this.key, body);
      if (recomputed !== hash) {
        return {
          valid: false,
          count: i,
          brokenAtLine: i + 1,
          reason: "HMAC signature mismatch (entry modified)",
        };
      }
      expectedPrev = hash;
    }
    return { valid: true, count: lines.length };
  }
}

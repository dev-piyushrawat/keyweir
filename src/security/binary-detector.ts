import type { SecretEntry } from "../types.js";
import {
  ESCAPE_SEQ_RE,
  KNOWN_KEY_REGEXES,
  KNOWN_KEY_TAIL_FLOOR,
  MAX_STREAM_TAIL,
  buildNeedles,
  scrubEscapedSequences,
  scrubWrappedBase64,
  type BinaryNeedle,
} from "./scrub-patterns.js";
import { SecretScrubber } from "./scrub.js";

/**
 * Streaming byte-level detector for non-textual/binary HTTP responses (H-4, N-M5, FA-M6).
 * Scans raw UTF-8, UTF-16LE, UTF-16BE, Base64, URL-encoded, and hex secret byte sequences
 * across chunk boundaries. Needles longer than MAX_STREAM_TAIL (64 KB) are matched by their
 * exact 64 KB byte prefix so oversized custom secrets cannot leak past the overlap window.
 */
export class BinarySecretDetector {
  private readonly needles: BinaryNeedle[];
  private readonly oversizedB64Prefixes: Array<{ prefix: string; label: string }> = [];
  private readonly overlapBytes: number;
  private carry: Buffer = Buffer.alloc(0);
  private matchedLabel: string | null = null;
  private readonly textScrubber: SecretScrubber;

  constructor(secrets: SecretEntry[]) {
    const textScrubber = new SecretScrubber(secrets);
    const seen = new Set<string>();
    const seenB64 = new Set<string>();
    this.needles = [];
    let maxLen = KNOWN_KEY_TAIL_FLOOR;

    const add = (buf: Buffer, label: string) => {
      if (buf.byteLength < 6) return;
      const target =
        buf.byteLength > MAX_STREAM_TAIL ? buf.subarray(0, MAX_STREAM_TAIL) : buf;
      const key = `${target.byteLength}:${target.subarray(0, 64).toString("hex")}:${target.subarray(Math.max(0, target.byteLength - 64)).toString("hex")}`;
      if (buf.byteLength <= 128) {
        const fullKey = buf.toString("hex");
        if (seen.has(fullKey)) return;
        seen.add(fullKey);
      } else {
        if (seen.has(key)) return;
        seen.add(key);
      }
      this.needles.push({ bytes: target, label });
      if (target.byteLength > maxLen) maxLen = target.byteLength;
    };

    for (const n of textScrubber.getNeedlesInternal()) {
      add(Buffer.from(n.needle, "utf8"), n.label);
      if (n.needle.length > MAX_STREAM_TAIL && /^[A-Za-z0-9+/=_-]+$/.test(n.needle)) {
        const pfx = n.needle.slice(0, MAX_STREAM_TAIL);
        if (!seenB64.has(pfx)) {
          seenB64.add(pfx);
          this.oversizedB64Prefixes.push({ prefix: pfx, label: n.label });
        }
      }
    }
    for (const s of secrets) {
      if (!s.value || s.value.length < 6) continue;
      const utf16le = Buffer.from(s.value, "utf16le");
      add(utf16le, s.name);
      const utf16be = Buffer.from(utf16le);
      utf16be.swap16();
      add(utf16be, s.name);
    }
    const baseOverlap = Math.min(maxLen, MAX_STREAM_TAIL);
    // Leave room for CRLF wrapping inside a 64 KB Base64 prefix (FA-M6).
    this.overlapBytes =
      this.oversizedB64Prefixes.length > 0
        ? Math.ceil((baseOverlap * 80) / 76)
        : baseOverlap;
    this.textScrubber = textScrubber;
  }

  getMatchedLabel(): string | null {
    return this.matchedLabel;
  }

  private detectIn(buf: Buffer): string | null {
    for (const n of this.needles) {
      if (buf.indexOf(n.bytes) !== -1) {
        return n.label;
      }
    }
    const latin1 = buf.toString("latin1");
    for (const { label, regex } of KNOWN_KEY_REGEXES) {
      regex.lastIndex = 0;
      if (regex.test(latin1)) {
        return label;
      }
    }
    if (latin1.includes("\n") || latin1.includes("\r")) {
      if (this.oversizedB64Prefixes.length > 0) {
        const compact = latin1.replace(/[\r\n]+/g, "");
        for (const entry of this.oversizedB64Prefixes) {
          if (compact.indexOf(entry.prefix) !== -1) {
            return entry.label;
          }
        }
      }
      if (scrubWrappedBase64(latin1, this.textScrubber.getNeedlesInternal()).count > 0) {
        return "encoded_secret";
      }
    }
    if (ESCAPE_SEQ_RE.test(latin1)) {
      if (scrubEscapedSequences(latin1, this.textScrubber.getNeedlesInternal()).count > 0) {
        return "escaped_secret";
      }
    }
    return null;
  }

  push(chunk: Buffer): Buffer | null {
    const combined = this.carry.byteLength > 0 ? Buffer.concat([this.carry, chunk]) : chunk;
    const hit = this.detectIn(combined);
    if (hit) {
      this.matchedLabel = hit;
      this.carry = Buffer.alloc(0);
      return null;
    }
    if (combined.byteLength <= this.overlapBytes) {
      this.carry = combined;
      return Buffer.alloc(0);
    }
    const emitEnd = combined.byteLength - this.overlapBytes;
    const emit = combined.subarray(0, emitEnd);
    this.carry = Buffer.from(combined.subarray(emitEnd));
    return emit;
  }

  flush(): Buffer | null {
    if (this.carry.byteLength === 0) return Buffer.alloc(0);
    const hit = this.detectIn(this.carry);
    if (hit) {
      this.matchedLabel = hit;
      this.carry = Buffer.alloc(0);
      return null;
    }
    const out = this.carry;
    this.carry = Buffer.alloc(0);
    return out;
  }
}


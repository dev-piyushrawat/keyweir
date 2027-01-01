import type { SecretEntry } from "../types.js";
import {
  ESCAPE_SEQ_RE,
  KNOWN_KEY_REGEXES,
  KNOWN_KEY_TAIL_FLOOR,
  MAX_STREAM_TAIL,
  buildNeedles,
  matchesKnownSecretPattern,
  replaceDecodedMatches,
  scrubEscapedSequences,
  scrubWrappedBase64,
  type BinaryNeedle,
  type OversizedNeedle,
  type ScrubNeedle,
  type ScrubResult,
} from "./scrub-patterns.js";
import { BinarySecretDetector } from "./binary-detector.js";

export {
  MAX_STREAM_TAIL,
  matchesKnownSecretPattern,
  BinarySecretDetector,
  type ScrubResult,
};

/**
 * Scrubs an arbitrary error message against live vault secrets (when available)
 * and known secret token patterns, falling back to `fallback` if scrubbing fails.
 */
export function scrubErrorText(
  raw: unknown,
  getSecrets?: () => SecretEntry[],
  fallback = "Operation failed."
): string {
  try {
    const msg = raw instanceof Error ? raw.message : typeof raw === "string" ? raw : fallback;
    let secrets: SecretEntry[] = [];
    if (getSecrets) {
      try {
        secrets = getSecrets();
      } catch {
        // Still scrub known provider/grant token patterns even if vault cannot be read.
        secrets = [];
      }
    }
    return new SecretScrubber(secrets).scrub(msg).text;
  } catch {
    return fallback;
  }
}


type InternalScrubResult = ScrubResult & {
  deferredStart: number;
  deferredLabel?: string;
};

export class SecretScrubber {
  private readonly needles: ScrubNeedle[];
  readonly maxNeedleLength: number;
  private totalRedactions = 0;

  constructor(secrets: SecretEntry[]) {
    this.needles = buildNeedles(secrets);
    this.maxNeedleLength = this.needles.reduce(
      (max, n) => Math.max(max, n.needle.length),
      KNOWN_KEY_TAIL_FLOOR
    );
  }

  getNeedlesInternal(): ScrubNeedle[] {
    return this.needles;
  }

  getTotalRedactions(): number {
    return this.totalRedactions;
  }

  scrub(input: string, deferEndMatches = false): ScrubResult {
    const res = this.scrubInternal(input, deferEndMatches);
    return { text: res.text, redactionCount: res.redactionCount };
  }

  scrubInternal(input: string, deferEndMatches = false): InternalScrubResult {
    if (!input) return { text: input, redactionCount: 0, deferredStart: 0 };
    let text = input;
    let count = 0;

    for (const { needle, label } of this.needles) {
      if (text.includes(needle)) {
        const parts = text.split(needle);
        count += parts.length - 1;
        text = parts.join(`[REDACTED:keyweir:${label}]`);
      }
    }

    if (ESCAPE_SEQ_RE.test(text)) {
      const esc = scrubEscapedSequences(text, this.needles);
      text = esc.text;
      count += esc.count;
    }

    if (text.includes("\n") || text.includes("\r")) {
      const mime = scrubWrappedBase64(text, this.needles);
      text = mime.text;
      count += mime.count;
    }

    let deferredStart = text.length;
    let deferredLabel: string | undefined;
    for (const { label, regex } of KNOWN_KEY_REGEXES) {
      regex.lastIndex = 0;
      text = text.replace(regex, (match, offset: number, full: string) => {
        if (match.includes("REDACTED:keyweir:")) return match;
        // During streaming push(), defer regex matches touching the chunk end AND
        // report `deferredStart` so StreamingScrubber NEVER emits a partial prefix (N-M5).
        if (deferEndMatches && offset + match.length >= full.length) {
          if (offset < deferredStart) {
            deferredStart = offset;
            deferredLabel = label;
          }
          return match;
        }
        count += 1;
        return `[REDACTED:keyweir:${label}]`;
      });
    }

    this.totalRedactions += count;
    return { text, redactionCount: count, deferredStart, deferredLabel };
  }

  addRedactions(n: number): void {
    this.totalRedactions += n;
  }
}

const TOKEN_CONTINUE_RE = /^[A-Za-z0-9_-]+/;

/**
 * Streaming-safe scrubber retaining a bounded sliding tail buffer (<= 64 KB) AND
 * holding back the full start offset of any end-touching regex match (N-M5).
 * For custom secrets exceeding `MAX_STREAM_TAIL` (64 KB, 64 KB+1, 128 KB, etc.),
 * exact 64 KB prefix matchers redact in place and suppress continuation bytes
 * statefully so ZERO prefix bytes ever leak while RAM stays strictly bounded (FA-M6).
 */
function unwrapNewlinesWithMap(text: string): { compact: string; origStarts: Int32Array } {
  const origStarts = new Int32Array(text.length);
  const parts: string[] = [];
  let compactLen = 0;
  let segStart = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code === 10 || code === 13) {
      if (i > segStart) parts.push(text.slice(segStart, i));
      segStart = i + 1;
      continue;
    }
    origStarts[compactLen] = i;
    compactLen++;
  }
  if (segStart < text.length) parts.push(text.slice(segStart));
  return { compact: parts.join(""), origStarts };
}

export class StreamingScrubber {
  private readonly scrubber: SecretScrubber;
  private readonly tailSize: number;
  private readonly oversizedMatchers: OversizedNeedle[];
  private readonly hasOversizedB64: boolean;
  private carry = "";
  private suppressingLongToken = false;
  private activeOversized: {
    candidates: Array<{ full: string; pos: number }>;
    ignoreNewlines: boolean;
  } | null = null;

  constructor(secrets: SecretEntry[]) {
    this.scrubber = new SecretScrubber(secrets);
    const desired = Math.max(this.scrubber.maxNeedleLength, KNOWN_KEY_TAIL_FLOOR);
    this.tailSize = Math.min(desired, MAX_STREAM_TAIL);
    this.oversizedMatchers = [];
    const byPrefix = new Map<string, OversizedNeedle>();
    let hasB64 = false;
    for (const n of this.scrubber.getNeedlesInternal()) {
      if (n.needle.length > MAX_STREAM_TAIL) {
        const prefix = n.needle.slice(0, MAX_STREAM_TAIL);
        const existing = byPrefix.get(prefix);
        if (existing) {
          if (!existing.fulls.includes(n.needle)) {
            existing.fulls.push(n.needle);
          }
          continue;
        }
        const isB64 = /^[A-Za-z0-9+/=_-]+$/.test(n.needle);
        if (isB64) hasB64 = true;
        const entry: OversizedNeedle = {
          prefix,
          head64: prefix.slice(0, 64),
          fulls: [n.needle],
          label: n.label,
          isB64,
        };
        byPrefix.set(prefix, entry);
        this.oversizedMatchers.push(entry);
      }
    }
    this.hasOversizedB64 = hasB64;
  }

  private consumeActiveOversized(input: string): string {
    if (!this.activeOversized || !input) return input;
    const { candidates, ignoreNewlines } = this.activeOversized;
    const stillActive: Array<{ full: string; pos: number }> = [];
    let maxConsumed = 0;

    for (const cand of candidates) {
      let pos = cand.pos;
      let idx = 0;
      while (idx < input.length && pos < cand.full.length) {
        const ch = input.charCodeAt(idx);
        if (ignoreNewlines && (ch === 10 || ch === 13)) {
          idx++;
          continue;
        }
        if (ch !== cand.full.charCodeAt(pos)) break;
        idx++;
        pos++;
      }
      if (idx > maxConsumed) maxConsumed = idx;
      if (pos < cand.full.length && idx >= input.length) {
        stillActive.push({ full: cand.full, pos });
      }
    }

    if (stillActive.length > 0) {
      this.activeOversized.candidates = stillActive;
      return "";
    }
    this.activeOversized = null;
    return input.slice(maxConsumed);
  }

  private findOversizedPrefix(
    text: string
  ): { origIdx: number; consumeEnd: number; matcher: OversizedNeedle; ignoreNewlines: boolean } | null {
    if (this.oversizedMatchers.length === 0 || text.length < MAX_STREAM_TAIL) return null;
    let best: { origIdx: number; consumeEnd: number; matcher: OversizedNeedle; ignoreNewlines: boolean } | null = null;
    for (const matcher of this.oversizedMatchers) {
      const idx = text.indexOf(matcher.prefix);
      if (idx !== -1 && (best === null || idx < best.origIdx)) {
        best = {
          origIdx: idx,
          consumeEnd: idx + matcher.prefix.length,
          matcher,
          ignoreNewlines: false,
        };
      }
    }
    if (!best && this.hasOversizedB64 && (text.includes("\n") || text.includes("\r"))) {
      const { compact, origStarts } = unwrapNewlinesWithMap(text);
      if (compact.length >= MAX_STREAM_TAIL) {
        for (const matcher of this.oversizedMatchers) {
          if (!matcher.isB64) continue;
          const idx = compact.indexOf(matcher.prefix);
          if (idx !== -1) {
            const origIdx = origStarts[idx]!;
            const lastMatchOrig = origStarts[idx + matcher.prefix.length - 1]!;
            if (best === null || origIdx < best.origIdx) {
              best = {
                origIdx,
                consumeEnd: lastMatchOrig + 1,
                matcher,
                ignoreNewlines: true,
              };
            }
          }
        }
      }
    }
    return best;
  }

  /**
   * Finds the earliest unmutated start offset of a 64-byte oversized-secret head
   * whose remaining bytes still match `matcher.prefix`, so `scrubInternal()` never
   * corrupts `this.carry` before the 64 KB prefix completes (FA-M6).
   */
  private findRawHoldStart(text: string): number {
    if (this.oversizedMatchers.length === 0 || text.length < 64) return -1;
    let earliest = -1;
    for (const matcher of this.oversizedMatchers) {
      let from = 0;
      while (from <= text.length - 64) {
        const idx = text.indexOf(matcher.head64, from);
        if (idx === -1) break;
        const avail = text.length - idx;
        if (avail < MAX_STREAM_TAIL && matcher.prefix.startsWith(text.slice(idx))) {
          if (earliest === -1 || idx < earliest) earliest = idx;
          break;
        }
        from = idx + 1;
      }
    }
    if (this.hasOversizedB64 && (text.includes("\n") || text.includes("\r"))) {
      const { compact, origStarts } = unwrapNewlinesWithMap(text);
      if (compact.length >= 64) {
        for (const matcher of this.oversizedMatchers) {
          if (!matcher.isB64) continue;
          let from = 0;
          while (from <= compact.length - 64) {
            const idx = compact.indexOf(matcher.head64, from);
            if (idx === -1) break;
            const avail = compact.length - idx;
            if (avail < MAX_STREAM_TAIL && matcher.prefix.startsWith(compact.slice(idx))) {
              const origIdx = origStarts[idx]!;
              if (earliest === -1 || origIdx < earliest) earliest = origIdx;
              break;
            }
            from = idx + 1;
          }
        }
      }
    }
    return earliest;
  }

  push(chunk: string): string {
    let incoming = chunk;
    const emittedParts: string[] = [];

    if (this.activeOversized) {
      incoming = this.consumeActiveOversized(incoming);
      if (!incoming) return "";
    }

    if (this.suppressingLongToken) {
      const m = incoming.match(TOKEN_CONTINUE_RE);
      if (m) {
        if (m[0].length === incoming.length) {
          return "";
        }
        incoming = incoming.slice(m[0].length);
      }
      this.suppressingLongToken = false;
    }

    let combined = this.carry + incoming;
    this.carry = "";

    // Loop handles consecutive oversized secrets or trailing data after an oversized match.
    while (combined.length > 0) {
      // Check raw oversized 64 KB prefixes (incl. wrapped Base64) BEFORE regex scrubbing
      // so embedded known-key substrings or line wraps cannot break prefix matching (FA-M6).
      const ovHitRaw = this.findOversizedPrefix(combined);
      if (ovHitRaw) {
        const before = combined.slice(0, ovHitRaw.origIdx);
        const safeBefore = before ? this.scrubber.scrub(before).text : "";
        emittedParts.push(safeBefore, `[REDACTED:keyweir:${ovHitRaw.matcher.label}]`);
        this.scrubber.addRedactions(1);
        const rest = combined.slice(ovHitRaw.consumeEnd);
        this.activeOversized = {
          candidates: ovHitRaw.matcher.fulls.map((full) => ({
            full,
            pos: ovHitRaw.matcher.prefix.length,
          })),
          ignoreNewlines: ovHitRaw.ignoreNewlines,
        };
        combined = this.consumeActiveOversized(rest);
        if (this.activeOversized) {
          // Still inside the oversized secret; carry is empty and wait for next chunk.
          return emittedParts.join("");
        }
        continue;
      }

      // Hold back any active unmutated 64-byte oversized-prefix candidate before running regexes.
      const holdIdx = this.findRawHoldStart(combined);
      if (holdIdx !== -1) {
        if (holdIdx > 0) {
          const safeBefore = this.scrubber.scrub(combined.slice(0, holdIdx)).text;
          emittedParts.push(safeBefore);
        }
        this.carry = combined.slice(holdIdx);
        return emittedParts.join("");
      }

      const scrubbed = this.scrubber.scrubInternal(combined, true);
      const ovHit = this.findOversizedPrefix(scrubbed.text);
      if (ovHit) {
        const before = scrubbed.text.slice(0, ovHit.origIdx);
        const safeBefore = before ? this.scrubber.scrub(before).text : "";
        emittedParts.push(safeBefore, `[REDACTED:keyweir:${ovHit.matcher.label}]`);
        this.scrubber.addRedactions(1);
        const rest = scrubbed.text.slice(ovHit.consumeEnd);
        this.activeOversized = {
          candidates: ovHit.matcher.fulls.map((full) => ({
            full,
            pos: ovHit.matcher.prefix.length,
          })),
          ignoreNewlines: ovHit.ignoreNewlines,
        };
        combined = this.consumeActiveOversized(rest);
        if (this.activeOversized) {
          return emittedParts.join("");
        }
        continue;
      }

      const tailFloorEmitEnd = scrubbed.text.length - this.tailSize;
      const safeEmitEnd = Math.min(tailFloorEmitEnd, scrubbed.deferredStart);

      if (safeEmitEnd <= 0) {
        if (
          scrubbed.text.length - scrubbed.deferredStart > MAX_STREAM_TAIL &&
          scrubbed.deferredLabel
        ) {
          const prefix = scrubbed.text.slice(0, scrubbed.deferredStart);
          this.scrubber.addRedactions(1);
          this.carry = "";
          this.suppressingLongToken = true;
          emittedParts.push(prefix, `[REDACTED:keyweir:${scrubbed.deferredLabel}]`);
          return emittedParts.join("");
        }
        this.carry = scrubbed.text;
        return emittedParts.join("");
      }

      emittedParts.push(scrubbed.text.slice(0, safeEmitEnd));
      this.carry = scrubbed.text.slice(safeEmitEnd);
      return emittedParts.join("");
    }

    return emittedParts.join("");
  }

  flush(): string {
    this.suppressingLongToken = false;
    this.activeOversized = null;
    if (!this.carry) return "";
    const out = this.scrubber.scrub(this.carry).text;
    this.carry = "";
    return out;
  }

  getTotalRedactions(): number {
    return this.scrubber.getTotalRedactions();
  }
}

import type { SecretEntry } from "../types.js";

export type ScrubResult = {
  text: string;
  redactionCount: number;
};

type ScrubNeedle = {
  needle: string;
  label: string;
};

type OversizedNeedle = {
  prefix: string;
  head64: string;
  fulls: string[];
  label: string;
  isB64: boolean;
};

type BinaryNeedle = {
  bytes: Buffer;
  label: string;
};

const KNOWN_KEY_REGEXES: Array<{ label: string; regex: RegExp }> = [
  { label: "openai_key", regex: /sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{24,}/g },
  { label: "anthropic_key", regex: /sk-ant-[A-Za-z0-9_-]{24,}/g },
  { label: "openrouter_key", regex: /sk-or-v1-[a-f0-9]{32,}/g },
  { label: "google_key", regex: /AIza[0-9A-Za-z_-]{35}/g },
  { label: "github_pat", regex: /(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}/g },
  { label: "github_fg_pat", regex: /github_pat_[A-Za-z0-9_]{30,}/g },
  { label: "aws_access_key", regex: /(?:AKIA|ASIA)[0-9A-Z]{16}/g },
  { label: "groq_key", regex: /gsk_[A-Za-z0-9]{30,}/g },
  { label: "xai_key", regex: /xai-[A-Za-z0-9]{30,}/g },
  { label: "hf_token", regex: /hf_[A-Za-z0-9]{30,}/g },
  { label: "stripe_key", regex: /(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{24,}/g },
  { label: "slack_token", regex: /xox[baprs]-[0-9A-Za-z-]{20,}/g },
  { label: "replicate_token", regex: /r8_[A-Za-z0-9]{30,}/g },
  { label: "keyweir_grant", regex: /kw_ag_[A-Za-z0-9_-]{16,}/g },
];

/**
 * Returns true if `value` contains any known provider or Keyweir grant secret format.
 * Reused by CLI error redaction and handle validation (EXT-7).
 */
export function matchesKnownSecretPattern(value: string): boolean {
  if (!value) return false;
  for (const { regex } of KNOWN_KEY_REGEXES) {
    regex.lastIndex = 0;
    if (regex.test(value)) {
      regex.lastIndex = 0;
      return true;
    }
  }
  return false;
}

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

// Minimum streaming holdback for known-prefix provider key regexes (H-5).
const KNOWN_KEY_TAIL_FLOOR = 512;
// Bounded sliding holdback ceiling for streaming scrubbing (H-5, FA-M6).
// Needles exceeding MAX_STREAM_TAIL are matched by their exact 64 KB prefix + stateful
// continuation suppression so ZERO prefix bytes ever leak while RAM stays bounded at 64 KB.
export const MAX_STREAM_TAIL = 64 * 1024;

/**
 * Computes Base64 alignment-invariant interior substrings for byte offsets 0, 1, 2
 * so `base64("x" + secret)` and `base64("xx" + secret)` are also caught (H-5).
 */
function buildOffsetBase64Needles(valBuf: Buffer): string[] {
  const out: string[] = [];
  for (let pad = 0; pad < 3; pad++) {
    const padded = Buffer.concat([Buffer.alloc(pad, 0), valBuf]);
    const enc = padded.toString("base64");
    const startChars = pad === 0 ? 0 : pad === 1 ? 2 : 3;
    const remainder = padded.byteLength % 3;
    const endTrim = remainder === 0 ? 0 : remainder === 1 ? 3 : 2;
    const core = enc.slice(startChars, enc.length - endTrim);
    if (core.length >= 10) {
      out.push(core);
      const urlVariant = core.replace(/\+/g, "-").replace(/\//g, "_");
      if (urlVariant !== core) out.push(urlVariant);
    }
  }
  return out;
}

/**
 * Expands raw secret values into exact, URL-encoded, double-URL-encoded,
 * hex (lower/upper), Base64/Base64url (offsets 0/1/2), and JSON-escaped needles (H-5).
 */
function buildNeedles(secrets: SecretEntry[]): ScrubNeedle[] {
  const seen = new Set<string>();
  const needles: ScrubNeedle[] = [];

  const push = (needle: string, label: string) => {
    if (needle.length < 6) return;
    if (seen.has(needle)) return;
    seen.add(needle);
    needles.push({ needle, label });
  };

  for (const s of secrets) {
    const val = s.value;
    if (!val || val.length < 6) continue;
    push(val, s.name);

    const urlEnc = encodeURIComponent(val);
    if (urlEnc !== val) {
      push(urlEnc, s.name);
      const doubleUrlEnc = encodeURIComponent(urlEnc);
      if (doubleUrlEnc !== urlEnc) push(doubleUrlEnc, s.name);
    }

    const valBuf = Buffer.from(val, "utf8");
    const b64 = valBuf.toString("base64").replace(/=+$/, "");
    if (b64.length >= 10) push(b64, s.name);
    const b64Url = valBuf.toString("base64url");
    if (b64Url.length >= 10) push(b64Url, s.name);

    for (const offsetCore of buildOffsetBase64Needles(valBuf)) {
      if (offsetCore.length >= 12) push(offsetCore, s.name);
    }

    const hexLower = valBuf.toString("hex");
    if (hexLower.length >= 12) {
      push(hexLower, s.name);
      const hexUpper = hexLower.toUpperCase();
      if (hexUpper !== hexLower) push(hexUpper, s.name);
    }

    const jsonEsc = JSON.stringify(val).slice(1, -1);
    if (jsonEsc !== val) push(jsonEsc, s.name);
  }

  // Longest needles first to avoid partial prefix masking artifacts.
  needles.sort((a, b) => b.needle.length - a.needle.length);
  return needles;
}

const ESCAPE_SEQ_RE = /\\(?:u\{[0-9a-fA-F]{1,6}\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2})/;

/**
 * Decodes `\uXXXX`, ES6 `\u{X...}`, and `\xXX` escape sequences solely to inspect
 * for obfuscated secrets (H-5, N-M5), using compact `Int32Array` span maps to avoid
 * per-character JS object/array spikes on large buffers (FA-M7).
 */
function scrubEscapedSequences(
  text: string,
  needles: ScrubNeedle[]
): { text: string; count: number } {
  if (!text.includes("\\u") && !text.includes("\\x")) return { text, count: 0 };

  const origStarts = new Int32Array(text.length);
  const origEnds = new Int32Array(text.length);
  const decodedParts: string[] = [];
  let decLen = 0;
  let i = 0;
  while (i < text.length) {
    if (text[i] === "\\" && text[i + 1] === "u") {
      if (text[i + 2] === "{") {
        const close = text.indexOf("}", i + 3);
        const hex = close !== -1 && close - (i + 3) <= 6 ? text.slice(i + 3, close) : "";
        if (hex.length >= 1 && /^[0-9a-fA-F]+$/.test(hex)) {
          const cp = Number.parseInt(hex, 16);
          if (cp <= 0x10ffff) {
            const ch = String.fromCodePoint(cp);
            decodedParts.push(ch);
            for (let u = 0; u < ch.length; u++) {
              origStarts[decLen] = i;
              origEnds[decLen] = close + 1;
              decLen++;
            }
            i = close + 1;
            continue;
          }
        }
      } else if (/^[0-9a-fA-F]{4}$/.test(text.slice(i + 2, i + 6))) {
        const codeUnit = Number.parseInt(text.slice(i + 2, i + 6), 16);
        decodedParts.push(String.fromCharCode(codeUnit));
        origStarts[decLen] = i;
        origEnds[decLen] = i + 6;
        decLen++;
        i += 6;
        continue;
      }
    } else if (
      text[i] === "\\" &&
      text[i + 1] === "x" &&
      /^[0-9a-fA-F]{2}$/.test(text.slice(i + 2, i + 4))
    ) {
      const byteVal = Number.parseInt(text.slice(i + 2, i + 4), 16);
      decodedParts.push(String.fromCharCode(byteVal));
      origStarts[decLen] = i;
      origEnds[decLen] = i + 4;
      decLen++;
      i += 4;
      continue;
    }
    decodedParts.push(text[i]!);
    origStarts[decLen] = i;
    origEnds[decLen] = i + 1;
    decLen++;
    i += 1;
  }

  return replaceDecodedMatches(text, decodedParts.join(""), origStarts, origEnds, needles, true);
}

/**
 * Detects MIME / line-wrapped Base64 secrets (`\r`/`\n` inserted across Base64 lines — N-M5)
 * using compact `Int32Array` span maps and chunked slice copying to avoid memory spikes (FA-M7).
 */
function scrubWrappedBase64(
  text: string,
  needles: ScrubNeedle[]
): { text: string; count: number } {
  if (!text.includes("\n") && !text.includes("\r")) return { text, count: 0 };
  const b64Needles = needles.filter(
    (n) => n.needle.length >= 10 && /^[A-Za-z0-9+/=_-]+$/.test(n.needle)
  );
  if (b64Needles.length === 0) return { text, count: 0 };

  const origStarts = new Int32Array(text.length);
  const origEnds = new Int32Array(text.length);
  const parts: string[] = [];
  let compactLen = 0;
  let segStart = 0;

  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code === 10 || code === 13) {
      if (i > segStart) {
        parts.push(text.slice(segStart, i));
      }
      segStart = i + 1;
      continue;
    }
    origStarts[compactLen] = i;
    origEnds[compactLen] = i + 1;
    compactLen++;
  }
  if (segStart < text.length) {
    parts.push(text.slice(segStart));
  }
  if (compactLen === text.length) {
    return { text, count: 0 };
  }
  return replaceDecodedMatches(text, parts.join(""), origStarts, origEnds, b64Needles, true);
}

function replaceDecodedMatches(
  origText: string,
  decoded: string,
  origStarts: Int32Array,
  origEnds: Int32Array,
  needles: ScrubNeedle[],
  requireExpanded: boolean
): { text: string; count: number } {
  const replacements: Array<{ start: number; end: number; label: string }> = [];
  for (const { needle, label } of needles) {
    if (needle.length < 6) continue;
    let from = 0;
    while (from < decoded.length) {
      const idx = decoded.indexOf(needle, from);
      if (idx === -1) break;
      const start = origStarts[idx]!;
      const end = origEnds[idx + needle.length - 1]!;
      if (!requireExpanded || end - start > needle.length) {
        replacements.push({ start, end, label });
      }
      from = idx + needle.length;
    }
  }

  if (replacements.length === 0) return { text: origText, count: 0 };
  replacements.sort((a, b) => a.start - b.start || b.end - a.end);
  const outParts: string[] = [];
  let cursor = 0;
  let count = 0;
  for (const rep of replacements) {
    if (rep.start < cursor) continue;
    outParts.push(origText.slice(cursor, rep.start), `[REDACTED:keyweir:${rep.label}]`);
    cursor = rep.end;
    count++;
  }
  outParts.push(origText.slice(cursor));
  return { text: outParts.join(""), count };
}

type InternalScrubResult = ScrubResult & {
  /** Earliest start offset of any regex match touching the chunk end during streaming push(). */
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

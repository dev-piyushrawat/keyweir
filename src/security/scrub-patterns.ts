import type { SecretEntry } from "../types.js";

export type ScrubResult = {
  text: string;
  redactionCount: number;
};

export type ScrubNeedle = {
  needle: string;
  label: string;
};

export type OversizedNeedle = {
  prefix: string;
  head64: string;
  fulls: string[];
  label: string;
  isB64: boolean;
};

export type BinaryNeedle = {
  bytes: Buffer;
  label: string;
};

export const KNOWN_KEY_REGEXES: Array<{ label: string; regex: RegExp }> = [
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

// Minimum streaming holdback for known-prefix provider key regexes (H-5).
export const KNOWN_KEY_TAIL_FLOOR = 512;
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
export function buildNeedles(secrets: SecretEntry[]): ScrubNeedle[] {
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

export const ESCAPE_SEQ_RE = /\\(?:u\{[0-9a-fA-F]{1,6}\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2})/;

/**
 * Decodes `\uXXXX`, ES6 `\u{X...}`, and `\xXX` escape sequences solely to inspect
 * for obfuscated secrets (H-5, N-M5), using compact `Int32Array` span maps to avoid
 * per-character JS object/array spikes on large buffers (FA-M7).
 */
export function scrubEscapedSequences(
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
export function scrubWrappedBase64(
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

export function replaceDecodedMatches(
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

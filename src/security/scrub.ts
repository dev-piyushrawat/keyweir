import type { SecretEntry } from "../types.js";

export type ScrubResult = {
  text: string;
  redactionCount: number;
};

type ScrubNeedle = {
  needle: string;
  label: string;
};

const KNOWN_KEY_REGEXES: Array<{ label: string; regex: RegExp }> = [
  { label: "openai_key", regex: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{24,}\b/g },
  { label: "anthropic_key", regex: /\bsk-ant-[A-Za-z0-9_-]{24,}\b/g },
  { label: "openrouter_key", regex: /\bsk-or-v1-[a-f0-9]{32,}\b/g },
  { label: "google_key", regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { label: "github_pat", regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b/g },
  { label: "github_fg_pat", regex: /\bgithub_pat_[A-Za-z0-9_]{30,}\b/g },
  { label: "aws_access_key", regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { label: "groq_key", regex: /\bgsk_[A-Za-z0-9]{30,}\b/g },
  { label: "xai_key", regex: /\bxai-[A-Za-z0-9]{30,}\b/g },
  { label: "hf_token", regex: /\bhf_[A-Za-z0-9]{30,}\b/g },
  { label: "stripe_key", regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{24,}\b/g },
  { label: "slack_token", regex: /\bxox[baprs]-[0-9A-Za-z-]{20,}\b/g },
  { label: "replicate_token", regex: /\br8_[A-Za-z0-9]{30,}\b/g },
];

/**
 * Expands raw secret values into exact, URL-encoded, Base64, and JSON-escaped needles.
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
    if (urlEnc !== val) push(urlEnc, s.name);
    const b64 = Buffer.from(val, "utf8").toString("base64").replace(/=+$/, "");
    if (b64.length >= 10) push(b64, s.name);
    const jsonEsc = JSON.stringify(val).slice(1, -1);
    if (jsonEsc !== val) push(jsonEsc, s.name);
  }

  // Longest needles first to avoid partial prefix masking artifacts.
  needles.sort((a, b) => b.needle.length - a.needle.length);
  return needles;
}

export class SecretScrubber {
  private readonly needles: ScrubNeedle[];
  readonly maxNeedleLength: number;
  private totalRedactions = 0;

  constructor(secrets: SecretEntry[]) {
    this.needles = buildNeedles(secrets);
    this.maxNeedleLength = this.needles.reduce(
      (max, n) => Math.max(max, n.needle.length),
      96 // cover known provider regex tokens split across chunks
    );
  }

  getTotalRedactions(): number {
    return this.totalRedactions;
  }

  scrub(input: string): ScrubResult {
    if (!input) return { text: input, redactionCount: 0 };
    let text = input;
    let count = 0;

    for (const { needle, label } of this.needles) {
      if (text.includes(needle)) {
        const parts = text.split(needle);
        count += parts.length - 1;
        text = parts.join(`[REDACTED:keyweir:${label}]`);
      }
    }

    for (const { label, regex } of KNOWN_KEY_REGEXES) {
      regex.lastIndex = 0;
      text = text.replace(regex, (match) => {
        if (match.includes("REDACTED:keyweir:")) return match;
        count += 1;
        return `[REDACTED:keyweir:${label}]`;
      });
    }

    this.totalRedactions += count;
    return { text, redactionCount: count };
  }
}

/**
 * Streaming-safe scrubber that retains a sliding tail buffer so secrets
 * split across arbitrary TCP / stdout chunks can never leak through.
 */
export class StreamingScrubber {
  private readonly scrubber: SecretScrubber;
  private readonly tailSize: number;
  private carry = "";

  constructor(secrets: SecretEntry[]) {
    this.scrubber = new SecretScrubber(secrets);
    this.tailSize = Math.min(Math.max(this.scrubber.maxNeedleLength, 96), 4096);
  }

  push(chunk: string): string {
    const combined = this.carry + chunk;
    if (combined.length <= this.tailSize) {
      // Hold until enough data accumulates or flush() is called.
      // Still eagerly scrub any complete needle already present inside the buffer.
      const scrubbed = this.scrubber.scrub(combined);
      this.carry = scrubbed.text;
      return "";
    }
    const scrubbed = this.scrubber.scrub(combined);
    const emitEnd = scrubbed.text.length - this.tailSize;
    const emit = scrubbed.text.slice(0, emitEnd);
    this.carry = scrubbed.text.slice(emitEnd);
    return emit;
  }

  flush(): string {
    if (!this.carry) return "";
    const out = this.scrubber.scrub(this.carry).text;
    this.carry = "";
    return out;
  }

  getTotalRedactions(): number {
    return this.scrubber.getTotalRedactions();
  }
}

import type { LeakSeverity } from "../types.js";

export type DetectionRule = {
  id: string;
  provider: string;
  severity: LeakSeverity;
  regex: RegExp;
  minEntropy?: number;
  group?: number;
};

export const DETECTION_RULES: DetectionRule[] = [
  { id: "anthropic-key", provider: "anthropic", severity: "critical", regex: /\bsk-ant-(?:api\d+-)?[A-Za-z0-9_-]{24,}\b/g },
  { id: "openrouter-key", provider: "openrouter", severity: "critical", regex: /\bsk-or-v1-[a-f0-9]{40,}\b/g },
  { id: "openai-proj-key", provider: "openai", severity: "critical", regex: /\bsk-(?:proj|svcacct)-[A-Za-z0-9_-]{24,}\b/g },
  { id: "openai-legacy-key", provider: "openai", severity: "critical", regex: /\bsk-[A-Za-z0-9]{40,}\b/g },
  { id: "google-api-key", provider: "gemini", severity: "high", regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: "github-pat", provider: "github", severity: "critical", regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b/g },
  { id: "github-fg-pat", provider: "github", severity: "critical", regex: /\bgithub_pat_[A-Za-z0-9_]{30,}\b/g },
  { id: "aws-access-key", provider: "aws", severity: "critical", regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: "stripe-live-key", provider: "stripe", severity: "critical", regex: /\b(?:sk|rk)_live_[A-Za-z0-9]{24,}\b/g },
  { id: "stripe-test-key", provider: "stripe", severity: "medium", regex: /\b(?:sk|rk)_test_[A-Za-z0-9]{24,}\b/g },
  { id: "groq-key", provider: "groq", severity: "high", regex: /\bgsk_[A-Za-z0-9]{32,}\b/g },
  { id: "xai-key", provider: "xai", severity: "high", regex: /\bxai-[A-Za-z0-9]{32,}\b/g },
  { id: "hf-token", provider: "huggingface", severity: "high", regex: /\bhf_[A-Za-z0-9]{30,}\b/g },
  { id: "replicate-token", provider: "replicate", severity: "high", regex: /\br8_[A-Za-z0-9]{30,}\b/g },
  { id: "slack-token", provider: "slack", severity: "critical", regex: /\bxox[baprs]-[0-9A-Za-z-]{20,}\b/g },
  { id: "slack-webhook", provider: "slack", severity: "high", regex: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/g },
  { id: "discord-webhook", provider: "discord", severity: "high", regex: /https:\/\/discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]{30,}/g },
  { id: "meshy-key", provider: "meshy", severity: "high", regex: /\bmsy_[A-Za-z0-9]{24,}\b/g },
  { id: "deepseek-generic", provider: "deepseek", severity: "high", regex: /\bDEEPSEEK_API_KEY\s*[:=]\s*["']?([A-Za-z0-9_-]{24,})["']?/g, group: 1 },
  { id: "private-key-pem", provider: "pem", severity: "critical", regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g },
  { id: "keyweir-grant-token", provider: "keyweir", severity: "critical", regex: /\bkw_ag_[A-Za-z0-9_-]{16,}\b/g },
];

const GENERIC_KEY_SUFFIXES = [
  "API_KEY",
  "SECRET_KEY",
  "ACCESS_TOKEN",
  "AUTH_TOKEN",
  "BOT_TOKEN",
  "CLIENT_SECRET",
  "PRIVATE_KEY",
];
const GENERIC_KEY_EXACTS = new Set([
  "OPENAI_API_KEY",
  "ANTHROPIC_API_KEY",
  "GEMINI_API_KEY",
  "GOOGLE_API_KEY",
  "GITHUB_TOKEN",
  "HF_TOKEN",
  "MESHY_API_KEY",
  "TRIPO_API_KEY",
  "ELEVENLABS_API_KEY",
]);
const DOTENV_KEY_SUBSTRINGS = [...GENERIC_KEY_SUFFIXES, "API_TOKEN"];
const MAX_KEY_LOOKBACK = 128;
const MAX_ASSIGNMENT_VALUE_LEN = 4096;

function isIdentChar(code: number): boolean {
  return (
    (code >= 48 && code <= 57) || // 0-9
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    code === 95 // _
  );
}

function isQuotedSecretValueChar(code: number): boolean {
  return (
    isIdentChar(code) ||
    code === 46 || // .
    code === 47 || // /
    code === 43 || // +
    code === 58 || // :
    code === 45 // -
  );
}

function isGenericSecretKeyName(upperKey: string): boolean {
  if (GENERIC_KEY_EXACTS.has(upperKey)) return true;
  for (const sfx of GENERIC_KEY_SUFFIXES) {
    if (upperKey.endsWith(sfx)) return true;
  }
  return false;
}

function isDotenvSecretKeyName(upperKey: string): boolean {
  for (const sub of DOTENV_KEY_SUBSTRINGS) {
    if (upperKey.includes(sub)) return true;
  }
  return false;
}

/**
 * Strictly linear-time O(n) assignment scanner replacing backtracking regexes for
 * `generic-secret-assignment` and `dotenv-secret-assignment` (N-H5).
 * Safely handles arbitrarily long single-line minified JS/JSON/env inputs without
 * event-loop blocking while still discovering legitimate secrets appearing later on
 * the same line.
 */
export function scanAssignmentsLinear(
  content: string,
  filePath: string,
  source: "workspace" | "ai-config",
  onHit: (
    ruleId: "generic-secret-assignment" | "dotenv-secret-assignment",
    line: number,
    column: number,
    variableName: string,
    rawValue: string
  ) => void
): void {
  const len = content.length;
  let lineStart = 0;
  let lineNum = 1;

  while (lineStart <= len) {
    const nl = content.indexOf("\n", lineStart);
    const lineEnd = nl === -1 ? len : nl;
    let effectiveEnd = lineEnd;
    if (effectiveEnd > lineStart && content.charCodeAt(effectiveEnd - 1) === 13) {
      effectiveEnd -= 1;
    }

    let pos = lineStart;
    while (pos < effectiveEnd) {
      const ch = content.charCodeAt(pos);
      if (ch !== 58 && ch !== 61) {
        pos += 1;
        continue;
      }

      const delimIsEquals = ch === 61;

      // Walk backward at most MAX_KEY_LOOKBACK chars to extract candidate identifier.
      let kEnd = pos - 1;
      while (kEnd >= lineStart && (content.charCodeAt(kEnd) === 32 || content.charCodeAt(kEnd) === 9)) {
        kEnd -= 1;
      }
      let closingKeyQuote = 0;
      if (kEnd >= lineStart) {
        const q = content.charCodeAt(kEnd);
        if (q === 34 || q === 39) {
          closingKeyQuote = q;
          kEnd -= 1;
        }
      }
      let kStart = kEnd;
      const minKStart = Math.max(lineStart, kEnd - MAX_KEY_LOOKBACK + 1);
      while (kStart >= minKStart && isIdentChar(content.charCodeAt(kStart))) {
        kStart -= 1;
      }
      kStart += 1;

      const keyLen = kEnd - kStart + 1;
      if (keyLen < 6 || keyLen > MAX_KEY_LOOKBACK) {
        pos += 1;
        continue;
      }

      // If key had a closing quote, confirm opening quote matches right before it.
      if (closingKeyQuote !== 0) {
        if (kStart - 1 < lineStart || content.charCodeAt(kStart - 1) !== closingKeyQuote) {
          pos += 1;
          continue;
        }
      }

      const keyName = content.slice(kStart, kEnd + 1);
      const upperKey = keyName.toUpperCase();
      const genericKeyMatch = isGenericSecretKeyName(upperKey);
      let dotenvLinePrefixOk = false;
      if (delimIsEquals) {
        const prefix = content.slice(lineStart, kStart);
        dotenvLinePrefixOk = /^\s*(?:export\s+)?$/.test(prefix);
      }
      const dotenvKeyMatch = delimIsEquals && dotenvLinePrefixOk && isDotenvSecretKeyName(upperKey);

      if (!genericKeyMatch && !dotenvKeyMatch) {
        pos += 1;
        continue;
      }

      // Scan forward across optional horizontal whitespace.
      let v = pos + 1;
      while (v < effectiveEnd && (content.charCodeAt(v) === 32 || content.charCodeAt(v) === 9)) {
        v += 1;
      }
      if (v >= effectiveEnd) break;

      const vFirst = content.charCodeAt(v);
      if (genericKeyMatch && (vFirst === 34 || vFirst === 39)) {
        const quote = vFirst;
        const valStart = v + 1;
        let cur = valStart;
        const maxCur = Math.min(effectiveEnd, valStart + MAX_ASSIGNMENT_VALUE_LEN);
        while (cur < maxCur && isQuotedSecretValueChar(content.charCodeAt(cur))) {
          cur += 1;
        }
        const valLen = cur - valStart;
        if (cur < effectiveEnd && content.charCodeAt(cur) === quote && valLen >= 20) {
          const rawValue = content.slice(valStart, cur);
          onHit("generic-secret-assignment", lineNum, kStart - lineStart + 1, keyName, rawValue);
          pos = cur + 1;
          continue;
        }
        // Advance directly past the scanned span so adversarial near-matches are never rescanned.
        pos = Math.max(pos + 1, cur);
        continue;
      }

      if (dotenvKeyMatch && vFirst !== 34 && vFirst !== 39 && vFirst !== 35) {
        const valStart = v;
        let cur = valStart;
        const maxCur = Math.min(effectiveEnd, valStart + MAX_ASSIGNMENT_VALUE_LEN);
        while (cur < maxCur) {
          const vc = content.charCodeAt(cur);
          if (vc === 32 || vc === 9 || vc === 35 || vc === 34 || vc === 39) break;
          cur += 1;
        }
        if (cur - valStart >= 16) {
          const rawValue = content.slice(valStart, cur);
          onHit("dotenv-secret-assignment", lineNum, 1, keyName, rawValue);
        }
        pos = Math.max(pos + 1, cur);
        continue;
      }

      pos += 1;
    }

    if (nl === -1) break;
    lineStart = nl + 1;
    lineNum += 1;
  }
  void filePath;
  void source;
}


// Definite non-secret template/redaction markers that never belong in real credentials.
const DEFINITE_PLACEHOLDER_RE =
  /(?:\$\{|kwref:\/\/|\[REDACTED|REDACTED:keyweir|process\.env|<[A-Z0-9_]+>|\.\.\.)/i;
// Explicit placeholder phrases/runs (avoid matching bare "sample"/"example"/"123456789"
// embedded inside high-entropy real tokens — B-L9).
const EXPLICIT_PLACEHOLDER_WORD_RE =
  /(?:your[_-](?:api[_-]?key|key|token|secret|password|scoped[_-]?grant|grant|value|here)|placeholder|changeme|replace[_-](?:me|with)|dummy[_-]?(?:key|token|secret)|fake[_-](?:key|token|secret)|x{8,}|0{8,})/i;
const DELIMITED_PLACEHOLDER_RE =
  /(?:^|[_-])(?:example|sample|dummy|fake|your|replace)(?:[_-]|$)/i;
const SEQUENTIAL_LOW_VALUE_RE = /^(?:0123456789|1234567890|abcdef)+$/i;

export function shannonEntropy(str: string): number {
  if (!str) return 0;
  const freq = new Map<string, number>();
  for (const ch of str) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(2));
}

export function isLikelyPlaceholder(value: string, isProviderRule = false): boolean {
  if (value.length < 16) return true;
  if (DEFINITE_PLACEHOLDER_RE.test(value)) return true;
  // Repeated low-diversity strings (e.g. "0000...", "xxxx...").
  if (new Set(value).size <= 3) return true;
  if (EXPLICIT_PLACEHOLDER_WORD_RE.test(value)) return true;

  const entropy = shannonEntropy(value);
  if (isProviderRule) {
    // High-confidence provider-prefixed tokens are skipped only for sequential filler or
    // very low entropy — never solely because they contain "sample"/"example"/"0123456" (B-L9).
    return SEQUENTIAL_LOW_VALUE_RE.test(value) || entropy < 3.0;
  }

  if (SEQUENTIAL_LOW_VALUE_RE.test(value)) return true;
  if (entropy < 3.2) return true;
  if (DELIMITED_PLACEHOLDER_RE.test(value) && entropy < 4.2) return true;
  if (/^(?:example|sample|test|mock|demo)/i.test(value) && entropy < 4.0) return true;
  return false;
}

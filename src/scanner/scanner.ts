import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import type { LeakFinding, LeakSeverity } from "../types.js";
import { maskSecret, secretFingerprint } from "../vault/crypto.js";

type DetectionRule = {
  id: string;
  provider: string;
  severity: LeakSeverity;
  regex: RegExp;
  minEntropy?: number;
  group?: number;
};

const DETECTION_RULES: DetectionRule[] = [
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
function scanAssignmentsLinear(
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

const IGNORE_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  "out",
  ".next",
  ".nuxt",
  ".svelte-kit",
  "__pycache__",
  ".venv",
  "venv",
  "target",
  ".keyweir",
  ".cache",
  "coverage",
]);

const IGNORE_EXTENSIONS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".ico",
  ".svg",
  ".pdf",
  ".zip",
  ".tar",
  ".gz",
  ".7z",
  ".glb",
  ".gltf",
  ".fbx",
  ".obj",
  ".blend",
  ".woff",
  ".woff2",
  ".ttf",
  ".eot",
  ".mp3",
  ".mp4",
  ".wav",
  ".ogg",
  ".exe",
  ".dll",
  ".so",
  ".dylib",
  ".wasm",
  ".sqlite",
  ".db",
  ".lock",
  ".map",
]);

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

function isLikelyPlaceholder(value: string, isProviderRule = false): boolean {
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

function extractVariableName(lineWindow: string): string | undefined {
  const m = lineWindow.match(/["']?([A-Za-z_][A-Za-z0-9_-]{2,64})["']?\s*[:=]/);
  return m?.[1];
}

function suggestHandle(provider: string, variableName?: string): string {
  if (provider !== "custom" && provider !== "pem") return provider;
  if (variableName) {
    return variableName
      .toLowerCase()
      .replace(/_?(api_key|key|token|secret)$/i, "")
      .replace(/[^a-z0-9_-]+/g, "_")
      .replace(/^_+|_+$/g, "") || "custom_secret";
  }
  return "custom_secret";
}

function computeLineStarts(content: string): number[] {
  const starts = [0];
  for (let i = 0; i < content.length; i++) {
    if (content.charCodeAt(i) === 10) {
      starts.push(i + 1);
    }
  }
  return starts;
}

function lineAndColumnIndexed(
  content: string,
  lineStarts: number[],
  index: number
): { line: number; column: number; lineText: string } {
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (lineStarts[mid]! <= index) lo = mid;
    else hi = mid - 1;
  }
  const lineStart = lineStarts[lo]!;
  const nextLineStart = lo + 1 < lineStarts.length ? lineStarts[lo + 1]! - 1 : content.length;
  return {
    line: lo + 1,
    column: index - lineStart + 1,
    lineText: content.slice(lineStart, nextLineStart),
  };
}

export type ScanHitInternal = LeakFinding & {
  /** Never serialized in CLI/UI JSON output; only used for optional in-memory --migrate. */
  rawValue: string;
};

export function scanText(
  content: string,
  filePath: string,
  source: "workspace" | "ai-config"
): ScanHitInternal[] {
  const findings: ScanHitInternal[] = [];
  const seenKeys = new Set<string>();

  const recordFinding = (params: {
    ruleId: string;
    baseProvider: string;
    severity: LeakSeverity;
    minEntropy?: number;
    line: number;
    column: number;
    variableName?: string;
    rawValue: string;
  }) => {
    const { ruleId, baseProvider, severity, minEntropy, line, column, variableName, rawValue } = params;
    if (!rawValue) return;
    const isProviderRule =
      ruleId !== "generic-secret-assignment" &&
      ruleId !== "dotenv-secret-assignment" &&
      ruleId !== "deepseek-generic" &&
      ruleId !== "private-key-pem";
    if (ruleId !== "private-key-pem" && isLikelyPlaceholder(rawValue, isProviderRule)) return;

    const entropy = shannonEntropy(rawValue);
    if (minEntropy && entropy < minEntropy) return;

    const fingerprint = secretFingerprint(rawValue);
    const dedupeKey = `${filePath}:${line}:${fingerprint}`;
    if (seenKeys.has(dedupeKey)) return;
    seenKeys.add(dedupeKey);

    const inferredProvider =
      baseProvider === "custom" && variableName
        ? inferProviderFromVar(variableName)
        : baseProvider;

    findings.push({
      id: `lk_${crypto.createHash("sha256").update(dedupeKey).digest("hex").slice(0, 10)}`,
      file: filePath,
      line,
      column,
      provider: inferredProvider,
      ruleId,
      severity,
      variableName,
      maskedMatch: ruleId === "private-key-pem" ? "[PEM PRIVATE KEY HEADER]" : maskSecret(rawValue),
      fingerprint,
      entropy,
      source,
      suggestedHandle: suggestHandle(inferredProvider, variableName),
      rawValue,
    });
  };

  const lineStarts = computeLineStarts(content);
  for (const rule of DETECTION_RULES) {
    rule.regex.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = rule.regex.exec(content)) !== null) {
      const rawValue = rule.group ? (match[rule.group] ?? "") : match[0];
      if (!rawValue) continue;
      const pos = lineAndColumnIndexed(content, lineStarts, match.index);
      const boundedWindow = pos.lineText.slice(Math.max(0, pos.column - 160), pos.column + 64);
      recordFinding({
        ruleId: rule.id,
        baseProvider: rule.provider,
        severity: rule.severity,
        minEntropy: rule.minEntropy,
        line: pos.line,
        column: pos.column,
        variableName: extractVariableName(boundedWindow),
        rawValue,
      });
    }
  }

  scanAssignmentsLinear(content, filePath, source, (ruleId, line, column, variableName, rawValue) => {
    recordFinding({
      ruleId,
      baseProvider: "custom",
      severity: "medium",
      minEntropy: ruleId === "generic-secret-assignment" ? 3.3 : 3.2,
      line,
      column,
      variableName,
      rawValue,
    });
  });

  return findings;
}

function inferProviderFromVar(varName: string): string {
  const u = varName.toUpperCase();
  if (u.includes("OPENAI")) return "openai";
  if (u.includes("ANTHROPIC")) return "anthropic";
  if (u.includes("GEMINI") || u.includes("GOOGLE")) return "gemini";
  if (u.includes("OPENROUTER")) return "openrouter";
  if (u.includes("GROQ")) return "groq";
  if (u.includes("XAI")) return "xai";
  if (u.includes("DEEPSEEK")) return "deepseek";
  if (u.includes("MISTRAL")) return "mistral";
  if (u.includes("GITHUB") || u.startsWith("GH_")) return "github";
  if (u.includes("HF_") || u.includes("HUGGINGFACE")) return "huggingface";
  if (u.includes("MESHY")) return "meshy";
  if (u.includes("TRIPO")) return "tripo";
  if (u.includes("ELEVENLABS")) return "elevenlabs";
  if (u.includes("REPLICATE")) return "replicate";
  if (u.includes("STRIPE")) return "stripe";
  if (u.includes("SLACK")) return "slack";
  if (u.includes("DISCORD")) return "discord";
  return "custom";
}

/**
 * Returns known AI editor/CLI configuration file paths across Windows, macOS, and Linux.
 */
export function getKnownAiConfigPaths(): Array<{ client: string; filePath: string }> {
  const home = os.homedir();
  const appData = process.env.APPDATA ?? path.join(home, "AppData", "Roaming");
  const candidates: Array<{ client: string; filePath: string }> = [
    { client: "claude-code", filePath: path.join(home, ".claude.json") },
    { client: "claude-code-settings", filePath: path.join(home, ".claude", "settings.json") },
    { client: "claude-desktop-mac", filePath: path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json") },
    { client: "claude-desktop-win", filePath: path.join(appData, "Claude", "claude_desktop_config.json") },
    { client: "claude-desktop-linux", filePath: path.join(home, ".config", "Claude", "claude_desktop_config.json") },
    { client: "cursor", filePath: path.join(home, ".cursor", "mcp.json") },
    { client: "gemini-cli", filePath: path.join(home, ".gemini", "settings.json") },
    { client: "codex-cli", filePath: path.join(home, ".codex", "config.toml") },
    { client: "windsurf", filePath: path.join(home, ".codeium", "windsurf", "mcp_config.json") },
    { client: "vscode-win", filePath: path.join(appData, "Code", "User", "mcp.json") },
    { client: "vscode-mac", filePath: path.join(home, "Library", "Application Support", "Code", "User", "mcp.json") },
    { client: "vscode-linux", filePath: path.join(home, ".config", "Code", "User", "mcp.json") },
    { client: "opencode", filePath: path.join(home, ".config", "opencode", "opencode.json") },
  ];
  return candidates.filter((c) => fs.existsSync(c.filePath));
}

function shouldSkipFile(filePath: string): boolean {
  const ext = path.extname(filePath).toLowerCase();
  if (IGNORE_EXTENSIONS.has(ext)) return true;
  const base = path.basename(filePath);
  if (base.endsWith(".enc.json") || base === "package-lock.json" || base === "pnpm-lock.yaml") {
    return true;
  }
  return false;
}

/**
 * Resolves realpaths (defeating symlinks and Windows junctions) and checks whether
 * `targetPath` resides strictly inside at least one directory in `allowedRoots` (N-M2).
 */
export function isPathInsideRoots(targetPath: string, allowedRoots: string[]): boolean {
  if (!allowedRoots || allowedRoots.length === 0) return false;
  let realTarget: string;
  try {
    realTarget = fs.realpathSync(path.resolve(targetPath));
  } catch {
    return false;
  }
  for (const root of allowedRoots) {
    let realRoot: string;
    try {
      realRoot = fs.realpathSync(path.resolve(root));
    } catch {
      continue;
    }
    const a = process.platform === "win32" ? realRoot.toLowerCase() : realRoot;
    const b = process.platform === "win32" ? realTarget.toLowerCase() : realTarget;
    const rel = path.relative(a, b);
    if (!rel.startsWith("..") && !path.isAbsolute(rel)) {
      return true;
    }
  }
  return false;
}

function walkFiles(
  rootDir: string,
  maxFiles = 4000,
  maxBytes = 2 * 1024 * 1024,
  allowedRoots?: string[],
  onOversized?: () => void
): string[] {
  const results: string[] = [];
  const startReal = (() => {
    try {
      return fs.realpathSync(path.resolve(rootDir));
    } catch {
      return path.resolve(rootDir);
    }
  })();
  const stack = [startReal];
  const visitedDirs = new Set<string>();

  while (stack.length > 0 && results.length < maxFiles) {
    const current = stack.pop()!;
    const dirKey = process.platform === "win32" ? current.toLowerCase() : current;
    if (visitedDirs.has(dirKey)) continue;
    visitedDirs.add(dirKey);

    if (allowedRoots && !isPathInsideRoots(current, allowedRoots)) {
      continue;
    }

    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (results.length >= maxFiles) break;
      const fullPath = path.join(current, entry.name);
      if (entry.isSymbolicLink()) {
        // Resolve symlinks/junctions strictly against allowedRoots (N-M2).
        if (!allowedRoots || !isPathInsideRoots(fullPath, allowedRoots)) continue;
      }
      if (entry.isDirectory()) {
        if (!IGNORE_DIRS.has(entry.name)) {
          if (!allowedRoots || isPathInsideRoots(fullPath, allowedRoots)) {
            stack.push(fullPath);
          }
        }
      } else if (entry.isFile()) {
        if (shouldSkipFile(fullPath)) continue;
        if (allowedRoots && !isPathInsideRoots(fullPath, allowedRoots)) continue;
        try {
          const stat = fs.statSync(fullPath);
          if (stat.size > maxBytes) {
            onOversized?.();
          } else if (stat.size > 0) {
            results.push(fullPath);
          }
        } catch {
          // skip unreadable files
        }
      }
    }
  }
  return results;
}

export const DEFAULT_SCAN_MAX_BYTES = 2 * 1024 * 1024;
const HARD_SCAN_MAX_BYTES = 10 * 1024 * 1024;

function normalizeMaxBytes(raw: number | undefined): number {
  if (raw === undefined) return DEFAULT_SCAN_MAX_BYTES;
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw <= 0) {
    throw new Error(`Invalid scan maxBytes (${String(raw)}): expected a positive safe integer.`);
  }
  return Math.min(raw, HARD_SCAN_MAX_BYTES);
}

/**
 * Reads a file strictly up to `maxBytes` using `fstatSync` on the opened descriptor
 * before allocating any buffer, preventing memory spikes and grow-during-read races (FA-M7).
 */
function readFileBounded(
  filePath: string,
  maxBytes: number
): { kind: "ok"; buf: Buffer } | { kind: "oversized" } | { kind: "skip" } {
  let fd: number;
  try {
    fd = fs.openSync(filePath, "r");
  } catch {
    return { kind: "skip" };
  }
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size === 0) return { kind: "skip" };
    if (stat.size > maxBytes) return { kind: "oversized" };
    const buf = Buffer.allocUnsafe(stat.size);
    let offset = 0;
    while (offset < stat.size) {
      const n = fs.readSync(fd, buf, offset, stat.size - offset, offset);
      if (n === 0) break;
      offset += n;
    }
    // Check for concurrent growth past maxBytes.
    const probe = Buffer.allocUnsafe(1);
    const extra = fs.readSync(fd, probe, 0, 1, offset);
    if (extra > 0 && offset >= maxBytes) {
      return { kind: "oversized" };
    }
    return { kind: "ok", buf: offset === buf.byteLength ? buf : buf.subarray(0, offset) };
  } catch {
    return { kind: "skip" };
  } finally {
    try {
      fs.closeSync(fd);
    } catch {
      // ignore
    }
  }
}

/**
 * Decodes scannable text buffers safely (FA-M7):
 * - UTF-16LE/BE BOM files decoded with fatal `TextDecoder`.
 * - BOM-less UTF-16LE ASCII `.env`/config files detected and decoded cleanly.
 * - UTF-32 BOM files and arbitrary binary buffers skipped (never misdecoded).
 */
function decodeScannableBuffer(buf: Buffer): string | null {
  if (buf.byteLength === 0) return "";
  if (buf.byteLength >= 4) {
    if (buf[0] === 0x00 && buf[1] === 0x00 && buf[2] === 0xfe && buf[3] === 0xff) return null;
    if (buf[0] === 0xff && buf[1] === 0xfe && buf[2] === 0x00 && buf[3] === 0x00) return null;
  }
  if (buf.byteLength >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    try {
      return new TextDecoder("utf-16le", { fatal: true, ignoreBOM: true }).decode(buf.subarray(2));
    } catch {
      return null;
    }
  }
  if (buf.byteLength >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    try {
      return new TextDecoder("utf-16be", { fatal: true, ignoreBOM: true }).decode(buf.subarray(2));
    } catch {
      return null;
    }
  }
  const sample = buf.subarray(0, Math.min(buf.byteLength, 1024));
  if (sample.includes(0)) {
    // Heuristic for BOM-less UTF-16LE ASCII files (common on Windows PowerShell exports).
    if (buf.byteLength >= 4 && buf.byteLength % 2 === 0) {
      const checkLen = Math.min(buf.byteLength, 512);
      const pairs = checkLen / 2;
      let oddZero = 0;
      let evenZero = 0;
      for (let i = 0; i < checkLen; i += 2) {
        if (buf[i] === 0) evenZero++;
        if (buf[i + 1] === 0) oddZero++;
      }
      if (oddZero / pairs >= 0.75 && evenZero / pairs <= 0.1) {
        try {
          return new TextDecoder("utf-16le", { fatal: true }).decode(buf);
        } catch {
          return null;
        }
      }
    }
    return null;
  }
  return buf.toString("utf8");
}

export type ScanOptions = {
  targetDir?: string;
  includeAiConfigs?: boolean;
  maxFiles?: number;
  /** Maximum bytes per file across workspace walks, direct single-file targets, and AI configs (default 2 MB — FA-M7). */
  maxBytes?: number;
  /** When supplied, strictly confines targetDir, recursive traversal, AND AI config paths (N-M2). */
  allowedRoots?: string[];
};

export type ScanReport = {
  scannedAt: string;
  filesScanned: number;
  aiConfigsScanned: number;
  skippedOversized?: number;
  findings: LeakFinding[];
  summary: Record<LeakSeverity, number>;
};

export function runScanInternal(options: ScanOptions = {}): {
  report: ScanReport;
  internalHits: ScanHitInternal[];
} {
  const internalHits: ScanHitInternal[] = [];
  let filesScanned = 0;
  let aiConfigsScanned = 0;
  let skippedOversized = 0;
  const scannedSet = new Set<string>();
  const allowedRoots = options.allowedRoots;
  const maxBytes = normalizeMaxBytes(options.maxBytes);

  if (options.targetDir) {
    const absTarget = path.resolve(options.targetDir);
    if (allowedRoots && !isPathInsideRoots(absTarget, allowedRoots)) {
      throw new Error(`Scan path "${options.targetDir}" is outside allowed scan roots.`);
    }
    if (fs.existsSync(absTarget)) {
      const stat = fs.statSync(absTarget);
      const files = stat.isFile()
        ? allowedRoots && !isPathInsideRoots(absTarget, allowedRoots)
          ? []
          : [absTarget]
        : walkFiles(absTarget, options.maxFiles ?? 4000, maxBytes, allowedRoots, () => {
            skippedOversized += 1;
          });
      for (const file of files) {
        scannedSet.add(path.resolve(file));
        const read = readFileBounded(file, maxBytes);
        if (read.kind === "oversized") {
          skippedOversized += 1;
          continue;
        }
        if (read.kind !== "ok") continue;
        const text = decodeScannableBuffer(read.buf);
        if (text === null) continue;
        filesScanned += 1;
        internalHits.push(...scanText(text, file, "workspace"));
      }
    }
  }

  if (options.includeAiConfigs) {
    for (const cfg of getKnownAiConfigPaths()) {
      const resolved = path.resolve(cfg.filePath);
      if (allowedRoots && !isPathInsideRoots(resolved, allowedRoots)) {
        continue;
      }
      if (scannedSet.has(resolved)) continue;
      scannedSet.add(resolved);
      const read = readFileBounded(resolved, maxBytes);
      if (read.kind === "oversized") {
        skippedOversized += 1;
        continue;
      }
      if (read.kind !== "ok") continue;
      const text = decodeScannableBuffer(read.buf);
      if (text === null) continue;
      aiConfigsScanned += 1;
      internalHits.push(...scanText(text, resolved, "ai-config"));
    }
  }

  const severityOrder: Record<LeakSeverity, number> = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
  };
  internalHits.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity]);

  const summary: Record<LeakSeverity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  const publicFindings: LeakFinding[] = internalHits.map((hit) => {
    summary[hit.severity] += 1;
    const { rawValue: _omitted, ...pub } = hit;
    return pub;
  });

  return {
    report: {
      scannedAt: new Date().toISOString(),
      filesScanned,
      aiConfigsScanned,
      ...(skippedOversized > 0 ? { skippedOversized } : {}),
      findings: publicFindings,
      summary,
    },
    internalHits,
  };
}

export function runScan(options: ScanOptions = {}): ScanReport {
  return runScanInternal(options).report;
}

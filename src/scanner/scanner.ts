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
  {
    id: "generic-secret-assignment",
    provider: "custom",
    severity: "medium",
    minEntropy: 3.3,
    group: 2,
    regex: /(["']?(?:[A-Z0-9_]*(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|BOT_TOKEN|CLIENT_SECRET|PRIVATE_KEY)|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|GOOGLE_API_KEY|GITHUB_TOKEN|HF_TOKEN|MESHY_API_KEY|TRIPO_API_KEY|ELEVENLABS_API_KEY)["']?\s*[:=]\s*["'])([A-Za-z0-9_./+:-]{20,})["']/gi,
  },
  {
    id: "dotenv-secret-assignment",
    provider: "custom",
    severity: "medium",
    minEntropy: 3.2,
    group: 2,
    regex: /^([A-Z0-9_]*(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|BOT_TOKEN|CLIENT_SECRET|PRIVATE_KEY|API_TOKEN)[A-Z0-9_]*)\s*=\s*([^\s#"']{16,})/gm,
  },
];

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

const PLACEHOLDER_RE =
  /(?:your[_-]|example|placeholder|changeme|replace[_-]|dummy|fake[_-]|sample|xxxx|000000|123456789|abcdefg|0123456|\$\{|kwref:\/\/|REDACTED|process\.env|<[A-Z0-9_]+>|\.\.\.)/i;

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

function isLikelyPlaceholder(value: string): boolean {
  if (value.length < 16) return true;
  if (PLACEHOLDER_RE.test(value)) return true;
  // Repeated single character strings
  if (new Set(value).size <= 3) return true;
  return false;
}

function extractVariableName(line: string): string | undefined {
  const m = line.match(/["']?([A-Za-z_][A-Za-z0-9_-]{2,})["']?\s*[:=]/);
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

function lineAndColumn(content: string, index: number): { line: number; column: number; lineText: string } {
  const before = content.slice(0, index);
  const line = before.split("\n").length;
  const lastNewline = before.lastIndexOf("\n");
  const column = index - lastNewline;
  const nextNewline = content.indexOf("\n", index);
  const lineText = content.slice(lastNewline + 1, nextNewline === -1 ? content.length : nextNewline);
  return { line, column, lineText };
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

  for (const rule of DETECTION_RULES) {
    rule.regex.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = rule.regex.exec(content)) !== null) {
      const rawValue = rule.group ? (match[rule.group] ?? "") : match[0];
      if (!rawValue) continue;
      if (rule.id !== "private-key-pem" && isLikelyPlaceholder(rawValue)) continue;

      const entropy = shannonEntropy(rawValue);
      if (rule.minEntropy && entropy < rule.minEntropy) continue;

      const pos = lineAndColumn(content, match.index);
      const fingerprint = secretFingerprint(rawValue);
      const dedupeKey = `${filePath}:${pos.line}:${fingerprint}`;
      if (seenKeys.has(dedupeKey)) continue;
      seenKeys.add(dedupeKey);

      const variableName = extractVariableName(pos.lineText);
      const inferredProvider =
        rule.provider === "custom" && variableName
          ? inferProviderFromVar(variableName)
          : rule.provider;

      findings.push({
        id: `lk_${crypto.createHash("sha256").update(dedupeKey).digest("hex").slice(0, 10)}`,
        file: filePath,
        line: pos.line,
        column: pos.column,
        provider: inferredProvider,
        ruleId: rule.id,
        severity: rule.severity,
        variableName,
        maskedMatch: rule.id === "private-key-pem" ? "[PEM PRIVATE KEY HEADER]" : maskSecret(rawValue),
        fingerprint,
        entropy,
        source,
        suggestedHandle: suggestHandle(inferredProvider, variableName),
        rawValue,
      });
    }
  }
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

function walkFiles(rootDir: string, maxFiles = 4000, maxBytes = 2 * 1024 * 1024): string[] {
  const results: string[] = [];
  const stack = [path.resolve(rootDir)];

  while (stack.length > 0 && results.length < maxFiles) {
    const current = stack.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (results.length >= maxFiles) break;
      const fullPath = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (!IGNORE_DIRS.has(entry.name)) {
          stack.push(fullPath);
        }
      } else if (entry.isFile()) {
        if (shouldSkipFile(fullPath)) continue;
        try {
          const stat = fs.statSync(fullPath);
          if (stat.size > 0 && stat.size <= maxBytes) {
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

export type ScanOptions = {
  targetDir?: string;
  includeAiConfigs?: boolean;
  maxFiles?: number;
};

export type ScanReport = {
  scannedAt: string;
  filesScanned: number;
  aiConfigsScanned: number;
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
  const scannedSet = new Set<string>();

  if (options.targetDir) {
    const absTarget = path.resolve(options.targetDir);
    if (fs.existsSync(absTarget)) {
      const stat = fs.statSync(absTarget);
      const files = stat.isFile()
        ? [absTarget]
        : walkFiles(absTarget, options.maxFiles ?? 4000);
      for (const file of files) {
        scannedSet.add(path.resolve(file));
        try {
          const buf = fs.readFileSync(file);
          // Skip likely binary buffers containing NUL bytes
          if (buf.subarray(0, 1024).includes(0)) continue;
          filesScanned += 1;
          internalHits.push(...scanText(buf.toString("utf8"), file, "workspace"));
        } catch {
          // skip unreadable files
        }
      }
    }
  }

  if (options.includeAiConfigs) {
    for (const cfg of getKnownAiConfigPaths()) {
      const resolved = path.resolve(cfg.filePath);
      if (scannedSet.has(resolved)) continue;
      scannedSet.add(resolved);
      try {
        const content = fs.readFileSync(resolved, "utf8");
        aiConfigsScanned += 1;
        internalHits.push(...scanText(content, resolved, "ai-config"));
      } catch {
        // skip unreadable config
      }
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
      findings: publicFindings,
      summary,
    },
    internalHits,
  };
}

export function runScan(options: ScanOptions = {}): ScanReport {
  return runScanInternal(options).report;
}

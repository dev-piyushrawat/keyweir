import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import type { LeakFinding, LeakSeverity } from "../types.js";
import { maskSecret, secretFingerprint } from "../vault/crypto.js";
import {
  DETECTION_RULES,
  isLikelyPlaceholder,
  scanAssignmentsLinear,
  shannonEntropy,
} from "./rules.js";
import {
  DEFAULT_SCAN_MAX_BYTES,
  decodeScannableBuffer,
  getKnownAiConfigPaths,
  isPathInsideRoots,
  normalizeMaxBytes,
  readFileBounded,
  shouldSkipFile,
  walkFiles,
} from "./filesystem.js";

export {
  shannonEntropy,
  getKnownAiConfigPaths,
  isPathInsideRoots,
  DEFAULT_SCAN_MAX_BYTES,
};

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


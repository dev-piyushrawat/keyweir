import fs from "node:fs";
import os from "node:os";
import path from "node:path";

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

export function shouldSkipFile(filePath: string): boolean {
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

export function walkFiles(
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

export function normalizeMaxBytes(raw: number | undefined): number {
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
export function readFileBounded(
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
export function decodeScannableBuffer(buf: Buffer): string | null {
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

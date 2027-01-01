import { execFile, type ChildProcess } from "node:child_process";
import path from "node:path";

export function killProcessTree(child: ChildProcess, onDone: () => void): void {
  const pid = child.pid;
  if (!pid) {
    try {
      child.kill("SIGKILL");
    } catch {
      // ignore
    }
    onDone();
    return;
  }
  if (process.platform === "win32") {
    const sysRoot = process.env.SystemRoot || process.env.WINDIR || "C:\\Windows";
    const taskkillPath = path.join(sysRoot, "System32", "taskkill.exe");
    execFile(
      taskkillPath,
      ["/PID", String(pid), "/T", "/F"],
      { windowsHide: true, timeout: 5000 },
      () => {
        try {
          child.kill("SIGKILL");
        } catch {
          // ignore if process already exited
        }
        onDone();
      }
    );
    return;
  }
  try {
    process.kill(-pid, "SIGKILL");
  } catch {
    try {
      child.kill("SIGKILL");
    } catch {
      // ignore if process already exited
    }
  }
  onDone();
}

/** Default per-stream (stdout / stderr) in-memory capture ceiling for `runWithVault()` (1 MiB). */
export const DEFAULT_MAX_OUTPUT_BYTES = 1 * 1024 * 1024;

export const PROVIDER_BASE_URL_ENV: Record<string, { envVar: string; suffix: string }> = {
  openai: { envVar: "OPENAI_BASE_URL", suffix: "/v1" },
  anthropic: { envVar: "ANTHROPIC_BASE_URL", suffix: "" },
  gemini: { envVar: "GEMINI_BASE_URL", suffix: "" },
  openrouter: { envVar: "OPENROUTER_BASE_URL", suffix: "/api/v1" },
  groq: { envVar: "GROQ_BASE_URL", suffix: "/openai/v1" },
  xai: { envVar: "XAI_BASE_URL", suffix: "/v1" },
  deepseek: { envVar: "DEEPSEEK_BASE_URL", suffix: "/v1" },
  mistral: { envVar: "MISTRAL_BASE_URL", suffix: "/v1" },
};

export function getProviderBaseUrlEnv(
  provider: string
): { envVar: string; suffix: string } | undefined {
  return Object.hasOwn(PROVIDER_BASE_URL_ENV, provider)
    ? PROVIDER_BASE_URL_ENV[provider]
    : undefined;
}

export function canRedirectProviderBaseUrl(provider: string): boolean {
  return getProviderBaseUrlEnv(provider) !== undefined;
}

export function proxyUrlForHandle(proxyUrl: string, handle: string, provider: string): string {
  const entry = getProviderBaseUrlEnv(provider);
  return `${proxyUrl}/v1/proxy/${encodeURIComponent(handle)}${entry?.suffix ?? ""}`;
}

export type ExecWithVaultResult = {
  exitCode: number;
  redactionCount: number;
  stdoutText: string;
  stderrText: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  durationMs: number;
};

export function sliceUtf8Bytes(input: string, maxBytes: number): string {
  if (maxBytes <= 0 || !input) return "";
  const buf = Buffer.from(input, "utf8");
  if (buf.byteLength <= maxBytes) return input;
  let end = maxBytes;
  let leadIdx = end - 1;
  while (leadIdx >= 0 && (buf[leadIdx]! & 0xc0) === 0x80) {
    leadIdx--;
  }
  if (leadIdx >= 0) {
    const lead = buf[leadIdx]!;
    const seqLen =
      (lead & 0x80) === 0 ? 1 :
      (lead & 0xe0) === 0xc0 ? 2 :
      (lead & 0xf0) === 0xe0 ? 3 :
      (lead & 0xf8) === 0xf0 ? 4 : 1;
    if (leadIdx + seqLen > maxBytes) {
      end = leadIdx;
    }
  }
  return buf.subarray(0, end).toString("utf8");
}

export function createBoundedCapture(label: "stdout" | "stderr", maxBytes: number) {
  const parts: string[] = [];
  let capturedBytes = 0;
  let truncated = false;
  return {
    append(scrubbedChunk: string): void {
      if (!scrubbedChunk || truncated) return;
      const chunkBytes = Buffer.byteLength(scrubbedChunk, "utf8");
      const remaining = maxBytes - capturedBytes;
      if (chunkBytes <= remaining) {
        parts.push(scrubbedChunk);
        capturedBytes += chunkBytes;
        return;
      }
      if (remaining > 0) {
        const prefix = sliceUtf8Bytes(scrubbedChunk, remaining);
        if (prefix) {
          parts.push(prefix);
          capturedBytes += Buffer.byteLength(prefix, "utf8");
        }
      }
      truncated = true;
    },
    finalize(): { text: string; truncated: boolean } {
      if (truncated) {
        parts.push(`\n[keyweir: ${label} truncated at ${maxBytes} bytes]\n`);
      }
      return { text: parts.join(""), truncated };
    },
  };
}

const SAFE_ENV_ALLOWLIST = new Set([
  "PATH",
  "PATHEXT",
  "HOME",
  "HOMEDRIVE",
  "HOMEPATH",
  "USERPROFILE",
  "APPDATA",
  "LOCALAPPDATA",
  "PROGRAMDATA",
  "PROGRAMFILES",
  "PROGRAMFILES(X86)",
  "COMMONPROGRAMFILES",
  "COMMONPROGRAMFILES(X86)",
  "SYSTEMROOT",
  "SYSTEMDRIVE",
  "WINDIR",
  "COMSPEC",
  "OS",
  "NUMBER_OF_PROCESSORS",
  "PROCESSOR_ARCHITECTURE",
  "TEMP",
  "TMP",
  "TMPDIR",
  "USER",
  "USERNAME",
  "LOGNAME",
  "SHELL",
  "TERM",
  "COLORTERM",
  "LANG",
  "TZ",
  "NODE_ENV",
  "USERDOMAIN",
  "USERDOMAIN_ROAMINGPROFILE",
  "XDG_CACHE_HOME",
  "XDG_CONFIG_HOME",
  "XDG_DATA_HOME",
  "XDG_RUNTIME_DIR",
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
]);

export const FORBIDDEN_PARENT_ENV_KEYS = new Set([
  "KEYWEIR_MASTER_KEY",
  "KEYWEIR_HOME",
]);

/**
 * Builds a minimal, sanitized child environment so parent credentials such as
 * `KEYWEIR_MASTER_KEY`, `KEYWEIR_HOME`, and unrelated API keys never leak into
 * spawned subprocesses (C-1).
 */
export function buildSanitizedChildEnv(
  parentEnv: NodeJS.ProcessEnv,
  extraEnv?: Record<string, string>
): NodeJS.ProcessEnv {
  const clean: NodeJS.ProcessEnv = {};
  for (const [key, val] of Object.entries(parentEnv)) {
    if (val === undefined) continue;
    const upper = key.toUpperCase();
    if (FORBIDDEN_PARENT_ENV_KEYS.has(upper)) continue;
    if (
      SAFE_ENV_ALLOWLIST.has(upper) ||
      upper.startsWith("LC_")
    ) {
      clean[key] = val;
    }
  }
  if (extraEnv) {
    for (const [key, val] of Object.entries(extraEnv)) {
      if (FORBIDDEN_PARENT_ENV_KEYS.has(key.toUpperCase())) continue;
      clean[key] = val;
    }
  }
  return clean;
}

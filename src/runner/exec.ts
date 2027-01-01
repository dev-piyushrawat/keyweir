import { execFile, spawn, type ChildProcess } from "node:child_process";
import path from "node:path";
import { HANDLE_PREFIX } from "../paths.js";
import type { KeyweirVault } from "../vault/store.js";
import type { AuditLogger } from "../vault/audit.js";
import {
  DEFAULT_RESERVATION_LEASE_MS,
  QuotaLedger,
  RateLimiter,
  type QuotaReservationHandle,
} from "../proxy/policy.js";
import { StreamingScrubber, matchesKnownSecretPattern } from "../security/scrub.js";
import type { SecretEntry } from "../types.js";

function killProcessTree(child: ChildProcess, onDone: () => void): void {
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

export type ExecWithVaultOptions = {
  vault: KeyweirVault;
  audit: AuditLogger;
  command: string;
  args: string[];
  cwd?: string;
  envBindings?: Record<string, string>; // VAR_NAME -> secret handle name
  grantNameOrId?: string;
  /**
   * Optional pre-acquired `QuotaLedger` reservation owned by the caller (e.g. `BridgeRunner`).
   * When omitted and `grantNameOrId` is set, `runWithVault()` acquires, durably marks
   * dispatched, and settles a cross-process reservation itself (B-H1).
   */
  quotaReservation?: QuotaReservationHandle;
  /**
   * Maximum scrubbed UTF-8 bytes captured in `stdoutText` and in `stderrText` (independently).
   * Defaults to `DEFAULT_MAX_OUTPUT_BYTES` (1 MiB). Excess data is still scrubbed and
   * streamed to `opts.stdout`/`opts.stderr`, never buffered in full (B-L6).
   */
  maxOutputBytes?: number;
  extraEnv?: Record<string, string>;
  timeoutMs?: number;
  stdout?: NodeJS.WritableStream;
  stderr?: NodeJS.WritableStream;
};

export type ExecWithVaultResult = {
  exitCode: number;
  redactionCount: number;
  stdoutText: string;
  stderrText: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  durationMs: number;
};

function sliceUtf8Bytes(input: string, maxBytes: number): string {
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

function createBoundedCapture(label: "stdout" | "stderr", maxBytes: number) {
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

const FORBIDDEN_PARENT_ENV_KEYS = new Set([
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

/**
 * Spawns a subprocess with vault secrets injected strictly into child RAM (`shell: false`),
 * resolving `kwref://<handle>` env values and live-scrubbing stdout and stderr.
 */
export async function runWithVault(opts: ExecWithVaultOptions): Promise<ExecWithVaultResult> {
  const startMs = Date.now();
  const maxOutputBytes = opts.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES;
  if (
    typeof maxOutputBytes !== "number" ||
    !Number.isFinite(maxOutputBytes) ||
    !Number.isInteger(maxOutputBytes) ||
    maxOutputBytes < 0
  ) {
    throw new Error("Invalid maxOutputBytes: must be a non-negative finite integer.");
  }

  opts.vault.reloadIfChanged();
  const settings = opts.vault.getSettings();
  if (settings.killSwitch) {
    const reason = `Global emergency kill switch is active${settings.killSwitchReason ? `: ${settings.killSwitchReason}` : "."}`;
    opts.audit.log({
      kind: "exec_blocked",
      detail: opts.command,
      blockedReason: reason,
    });
    throw new Error(reason);
  }

  let allowedSet: Set<string> | null = null;
  let grantId: string | undefined;
  let grantName: string | undefined;
  if (opts.grantNameOrId) {
    const grant = opts.vault.getGrant(opts.grantNameOrId);
    if (!grant) throw new Error(`Grant "${opts.grantNameOrId}" not found.`);
    if (grant.revoked) throw new Error(`Grant "${grant.name}" is revoked.`);
    if (grant.expiresAt && new Date(grant.expiresAt).getTime() <= Date.now()) {
      throw new Error(`Grant "${grant.name}" has expired.`);
    }
    allowedSet = new Set(grant.allowedSecrets);
    grantId = grant.id;
    grantName = grant.name;
  }

  // Never inherit KEYWEIR_MASTER_KEY, KEYWEIR_HOME, or arbitrary parent secrets (C-1).
  const childEnv: NodeJS.ProcessEnv = buildSanitizedChildEnv(process.env, opts.extraEnv);
  const injectedHandles: string[] = [];

  // Resolve any `kwref://<handle>` references found in parent env (only for the
  // referenced key itself — never copy unrelated parent env vars!) or extraEnv.
  const refSources: Array<[string, string | undefined]> = [
    ...Object.entries(process.env).filter(
      ([k, v]) =>
        !FORBIDDEN_PARENT_ENV_KEYS.has(k.toUpperCase()) &&
        typeof v === "string" &&
        v.startsWith(HANDLE_PREFIX)
    ),
    ...Object.entries(childEnv).filter(
      ([, v]) => typeof v === "string" && v.startsWith(HANDLE_PREFIX)
    ),
  ];

  for (const [envKey, envVal] of refSources) {
    if (typeof envVal === "string" && envVal.startsWith(HANDLE_PREFIX)) {
      const rawHandle = envVal.slice(HANDLE_PREFIX.length).trim();
      if (matchesKnownSecretPattern(rawHandle)) {
        throw new Error(
          `Refusing to resolve a secret-shaped value as a handle name for ${envKey} (value redacted).`
        );
      }
      const handle = rawHandle.toLowerCase();
      if (allowedSet && !allowedSet.has(handle)) {
        opts.audit.log({
          kind: "exec_blocked",
          grantId,
          grantName,
          secretName: handle,
          detail: opts.command,
          blockedReason: `Grant "${grantName}" cannot access "${handle}".`,
        });
        throw new Error(`Grant "${grantName}" is not authorized to use "${handle}".`);
      }
      const secret = opts.vault.getSecret(handle);
      if (!secret) {
        throw new Error(`Referenced secret handle "${handle}" (from ${envKey}) not found.`);
      }
      childEnv[envKey] = secret.value;
      injectedHandles.push(handle);
    }
  }

  // Apply explicit `--env VAR=handle` bindings.
  for (const [envKey, handleRaw] of Object.entries(opts.envBindings ?? {})) {
    if (FORBIDDEN_PARENT_ENV_KEYS.has(envKey.toUpperCase())) {
      throw new Error(`Refusing to bind secret into reserved Keyweir variable "${envKey}".`);
    }
    const rawHandle = handleRaw.replace(/^kwref:\/\//i, "").trim();
    if (matchesKnownSecretPattern(rawHandle)) {
      throw new Error(
        `Refusing to resolve a secret-shaped value as a handle name for ${envKey} (value redacted; pass a handle name, not a raw secret).`
      );
    }
    const handle = rawHandle.toLowerCase();
    if (allowedSet && !allowedSet.has(handle)) {
      opts.audit.log({
        kind: "exec_blocked",
        grantId,
        grantName,
        secretName: handle,
        detail: opts.command,
        blockedReason: `Grant "${grantName}" cannot access "${handle}".`,
      });
      throw new Error(`Grant "${grantName}" is not authorized to use "${handle}".`);
    }
    const secret = opts.vault.getSecret(handle);
    if (!secret) {
      throw new Error(`Secret handle "${handle}" not found in vault.`);
    }
    childEnv[envKey] = secret.value;
    injectedHandles.push(handle);
  }

  // Enforce persistent cross-process request/RPM/budget/expiry/kill-switch quotas for
  // direct grant-bound `runWithVault()` / `keyweir run --grant` calls (B-H1), reusing
  // `QuotaLedger` + `RateLimiter` semantics from `BridgeRunner` (FA-M1, FA-M5).
  // Skip acquiring a second lease when caller (e.g. `BridgeRunner`) passes its active handle.
  let cmdQuota: QuotaReservationHandle | null = null;
  let cmdCommitted = false;
  let cmdCommitAttempted = false;
  if (grantId && !opts.quotaReservation) {
    const persistentLimiter = new RateLimiter(path.join(opts.vault.home, "ratelimit.json"));
    const quotaLedger = new QuotaLedger(path.join(opts.vault.home, "quotas.json"));
    const firstBound = [...new Set(injectedHandles)][0];
    const hasBoundSecret = Boolean(firstBound);
    const timeoutBudgetMs = opts.timeoutMs && opts.timeoutMs > 0 ? opts.timeoutMs : 60_000;
    // Pass `method: "POST"` intentionally (matching `BridgeRunner`, FA-M5): local
    // subprocesses can perform arbitrary mutating actions, so grants restricted to
    // read-only HTTP methods (e.g. `allowedMethods: ["GET"]`) fail closed here.
    const acquired = quotaLedger.tryAcquire({
      vault: opts.vault,
      grantId,
      secretName: hasBoundSecret ? firstBound! : "command",
      targetHost: "command",
      method: "POST",
      rateLimiter: persistentLimiter,
      preflightUsd: 0,
      skipHostCheck: true,
      skipSecretCheck: !hasBoundSecret,
      leaseMs: Math.max(DEFAULT_RESERVATION_LEASE_MS, timeoutBudgetMs + 60_000),
    });
    if (!acquired.allowed) {
      opts.audit.log({
        kind: "exec_blocked",
        grantId,
        grantName,
        secretName: hasBoundSecret ? firstBound : undefined,
        detail: opts.command,
        blockedReason: acquired.reason,
      });
      throw new Error(acquired.reason);
    }
    cmdQuota = acquired.reservation;
  }

  // Also include KEYWEIR_MASTER_KEY in the scrubber if present in parent memory as defense-in-depth.
  const allSecrets: SecretEntry[] = [...opts.vault.getAllSecretsInternal()];
  const parentMasterKey = process.env.KEYWEIR_MASTER_KEY?.trim();
  if (parentMasterKey && parentMasterKey.length >= 6) {
    allSecrets.push({
      name: "master_key",
      value: parentMasterKey,
      provider: "keyweir",
      allowedHosts: [],
      inject: { kind: "bearer" },
      createdAt: "",
      updatedAt: "",
    });
  }
  const stdoutScrubber = new StreamingScrubber(allSecrets);
  const stderrScrubber = new StreamingScrubber(allSecrets);
  const stdoutCapture = createBoundedCapture("stdout", maxOutputBytes);
  const stderrCapture = createBoundedCapture("stderr", maxOutputBytes);

  let exitCode: number;
  try {
    // Persist durable `"dispatched"` state BEFORE spawning subprocess (FA-M1, B-H1).
    if (cmdQuota) {
      try {
        cmdQuota.markDispatched();
      } catch (err) {
        try {
          cmdQuota.release();
        } catch {
          // ignore
        }
        cmdCommitted = true;
        throw err;
      }
    }

    exitCode = await new Promise<number>((resolve, reject) => {
      const child = spawn(opts.command, opts.args, {
        cwd: opts.cwd ?? process.cwd(),
        env: childEnv,
        shell: false,
        detached: process.platform !== "win32",
        stdio: ["ignore", "pipe", "pipe"],
        windowsHide: true,
      });

      let finished = false;
      let timedOut = false;
      let timer: NodeJS.Timeout | undefined;
      const settleReject = (err: Error) => {
        if (finished) return;
        finished = true;
        if (timer) clearTimeout(timer);
        reject(err);
      };
      const settleResolve = (code: number) => {
        if (finished) return;
        finished = true;
        if (timer) clearTimeout(timer);
        resolve(code);
      };

      if (opts.timeoutMs && opts.timeoutMs > 0) {
        timer = setTimeout(() => {
          timedOut = true;
          // Terminate full process tree (Windows taskkill /T /F; POSIX process group kill — EXT-1d).
          killProcessTree(child, () => {
            settleReject(new Error(`Command timed out after ${opts.timeoutMs}ms.`));
          });
        }, opts.timeoutMs);
      }

      child.stdout.setEncoding("utf8");
      child.stdout.on("data", (chunk: string) => {
        const clean = stdoutScrubber.push(chunk);
        if (clean) {
          stdoutCapture.append(clean);
          opts.stdout?.write(clean);
        }
      });

      child.stderr.setEncoding("utf8");
      child.stderr.on("data", (chunk: string) => {
        const clean = stderrScrubber.push(chunk);
        if (clean) {
          stderrCapture.append(clean);
          opts.stderr?.write(clean);
        }
      });

      child.once("error", (err) => {
        settleReject(err);
      });

      child.once("close", (code) => {
        const tailOut = stdoutScrubber.flush();
        if (tailOut) {
          stdoutCapture.append(tailOut);
          opts.stdout?.write(tailOut);
        }
        const tailErr = stderrScrubber.flush();
        if (tailErr) {
          stderrCapture.append(tailErr);
          opts.stderr?.write(tailErr);
        }
        if (!timedOut) {
          settleResolve(code ?? 1);
        }
      });
    });

    if (cmdQuota) {
      cmdCommitAttempted = true;
      cmdQuota.commit(1, 0);
      cmdCommitted = true;
    }
  } finally {
    if (cmdQuota) {
      if (!cmdCommitted && !cmdCommitAttempted) {
        cmdCommitAttempted = true;
        try {
          cmdQuota.commit(1, 0);
          cmdCommitted = true;
        } catch {
          // Preserve durable dispatched/pending_commit lease in quotas.json (FA-M1).
        }
      } else if (cmdCommitted) {
        cmdQuota.release();
      }
    }
  }

  const outCap = stdoutCapture.finalize();
  const errCap = stderrCapture.finalize();
  const redactionCount = stdoutScrubber.getTotalRedactions() + stderrScrubber.getTotalRedactions();
  const durationMs = Date.now() - startMs;

  opts.audit.log({
    kind: "exec_run",
    grantId,
    grantName,
    secretName: [...new Set(injectedHandles)].join(",") || undefined,
    statusCode: exitCode,
    latencyMs: durationMs,
    redactionCount: redactionCount || undefined,
    detail: opts.command,
  });

  return {
    exitCode,
    redactionCount,
    stdoutText: outCap.text,
    stderrText: errCap.text,
    stdoutTruncated: outCap.truncated,
    stderrTruncated: errCap.truncated,
    durationMs,
  };
}

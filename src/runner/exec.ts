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
import { KeyweirProxyServer } from "../proxy/server.js";
import { PROVIDERS } from "../vault/providers.js";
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
   * Explicitly opt in to injecting real plaintext secrets into the child process env.
   * Disabled by default (default mode passes only an ephemeral `kw_ag_...` token +
   * local loopback proxy URL and revokes the token when the child exits).
   * Requires `adminPassphrase` verified directly against the vault envelope.
   */
  injectRaw?: boolean;
  /**
   * Explicit vault passphrase required when `injectRaw` is true.
   * Never falls back to `KEYWEIR_MASTER_KEY` or `.device.key`.
   */
  adminPassphrase?: string;
  /**
   * Explicitly allow injecting secrets shorter than 6 characters in `injectRaw` mode
   * (short values cannot be reliably scrubbed from child output).
   */
  allowUnscrubbableShortSecret?: boolean;
  /** Lifetime ceiling in seconds for the ephemeral run grant token (default 3600s). */
  ephemeralTtlSeconds?: number;
  /**
   * Optional pre-acquired `QuotaLedger` reservation owned by the caller (e.g. `BridgeRunner`).
   * When omitted in `injectRaw` mode with `grantNameOrId`, `runWithVault()` acquires,
   * durably marks dispatched, and settles a cross-process reservation itself (B-H1).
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

const PROVIDER_BASE_URL_ENV: Record<string, { envVar: string; suffix: string }> = {
  openai: { envVar: "OPENAI_BASE_URL", suffix: "/v1" },
  anthropic: { envVar: "ANTHROPIC_BASE_URL", suffix: "" },
  gemini: { envVar: "GEMINI_BASE_URL", suffix: "" },
  openrouter: { envVar: "OPENROUTER_BASE_URL", suffix: "/api/v1" },
  groq: { envVar: "GROQ_BASE_URL", suffix: "/openai/v1" },
  xai: { envVar: "XAI_BASE_URL", suffix: "/v1" },
  deepseek: { envVar: "DEEPSEEK_BASE_URL", suffix: "/v1" },
  mistral: { envVar: "MISTRAL_BASE_URL", suffix: "/v1" },
};

function proxyUrlForHandle(proxyUrl: string, handle: string, provider: string): string {
  const entry = Object.hasOwn(PROVIDER_BASE_URL_ENV, provider)
    ? PROVIDER_BASE_URL_ENV[provider]
    : undefined;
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
 * Runs a local subprocess with zero secrets injected (sanitized env, `shell: false`,
 * process-tree kill on timeout, bounded scrubbed stdout/stderr). Used by `BridgeRunner`
 * for command tools that declare no `secretEnv` bindings so `runWithVault()` can keep
 * requiring `--grant` unconditionally.
 */
export async function runScrubbedCommand(opts: {
  vault: KeyweirVault;
  audit: AuditLogger;
  command: string;
  args: string[];
  cwd?: string;
  extraEnv?: Record<string, string>;
  grantId?: string;
  grantName?: string;
  maxOutputBytes?: number;
  timeoutMs?: number;
  stdout?: NodeJS.WritableStream;
  stderr?: NodeJS.WritableStream;
}): Promise<ExecWithVaultResult> {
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
  const childEnv: NodeJS.ProcessEnv = buildSanitizedChildEnv(process.env, opts.extraEnv);
  for (const [k, v] of Object.entries(childEnv)) {
    if (typeof v === "string" && v.startsWith(HANDLE_PREFIX)) delete childEnv[k];
  }
  const allSecrets: SecretEntry[] = [...opts.vault.getAllSecretsInternal()];
  const stdoutScrubber = new StreamingScrubber(allSecrets);
  const stderrScrubber = new StreamingScrubber(allSecrets);
  const stdoutCapture = createBoundedCapture("stdout", maxOutputBytes);
  const stderrCapture = createBoundedCapture("stderr", maxOutputBytes);

  const exitCode = await new Promise<number>((resolve, reject) => {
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
    child.once("error", settleReject);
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
      if (!timedOut) settleResolve(code ?? 1);
    });
  });

  const outCap = stdoutCapture.finalize();
  const errCap = stderrCapture.finalize();
  const redactionCount = stdoutScrubber.getTotalRedactions() + stderrScrubber.getTotalRedactions();
  const durationMs = Date.now() - startMs;
  opts.audit.log({
    kind: "exec_run",
    grantId: opts.grantId,
    grantName: opts.grantName,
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

/**
 * Spawns a subprocess via `shell: false`.
 * - Default mode (proxy token): requires `grantNameOrId`, mints a short-lived ephemeral
 *   `kw_ag_...` grant token tied to that parent grant, starts a loopback proxy for the
 *   duration of the child process, passes only the ephemeral token + proxy URL (never
 *   real secrets), and revokes the token + stops the proxy on exit.
 * - Explicit raw mode (`injectRaw: true`): requires `adminPassphrase` verified directly
 *   against the vault envelope (never `KEYWEIR_MASTER_KEY` or `.device.key`), injects
 *   bound secrets strictly into child RAM, and scrubs stdout/stderr for accidental leaks.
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

  const bindingEntries = Object.entries(opts.envBindings ?? {});
  const isZeroSecretBridgeCall =
    !opts.injectRaw &&
    Boolean(opts.quotaReservation) &&
    bindingEntries.length === 0;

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

  if (opts.injectRaw) {
    opts.vault.assertAdminPassphrase(opts.adminPassphrase, "raw secret injection");
  } else if (!isZeroSecretBridgeCall && !opts.grantNameOrId?.trim()) {
    throw new Error(
      "A grant is required for `runWithVault()` / `keyweir run` (`--grant <name>`). Create a scoped grant with `keyweir grant create` first."
    );
  }

  let allowedSet: Set<string> | null = null;
  let grantId: string | undefined;
  let grantName: string | undefined;
  let parentGrantRecord: ReturnType<KeyweirVault["getGrant"]> | undefined;
  if (opts.grantNameOrId) {
    const grant = opts.vault.getGrant(opts.grantNameOrId);
    if (!grant) throw new Error(`Grant "${opts.grantNameOrId}" not found.`);
    if (grant.revoked) throw new Error(`Grant "${grant.name}" is revoked.`);
    if (grant.expiresAt && new Date(grant.expiresAt).getTime() <= Date.now()) {
      throw new Error(`Grant "${grant.name}" has expired.`);
    }
    if (!opts.injectRaw && !isZeroSecretBridgeCall) {
      if (grant.ephemeral || grant.parentGrantId) {
        throw new Error("Cannot run a child process using an ephemeral run grant token.");
      }
      if (!grant.unlimitedRequests && grant.requestsUsed >= grant.maxRequestsTotal) {
        throw new Error(`Grant "${grant.name}" reached its total request cap (${grant.maxRequestsTotal}).`);
      }
      if (!grant.unlimitedBudget && grant.maxBudgetUsd === 0) {
        throw new Error(`Grant "${grant.name}" has a zero spend cap ($0.0000).`);
      }
      if (!grant.unlimitedBudget && grant.spendUsd >= grant.maxBudgetUsd) {
        throw new Error(`Grant "${grant.name}" reached its spend cap ($${grant.maxBudgetUsd.toFixed(4)}).`);
      }
    }
    allowedSet = new Set(grant.allowedSecrets);
    grantId = grant.id;
    grantName = grant.name;
    parentGrantRecord = grant;
  }

  // Never inherit KEYWEIR_MASTER_KEY, KEYWEIR_HOME, or arbitrary parent secrets (C-1).
  const childEnv: NodeJS.ProcessEnv = buildSanitizedChildEnv(process.env, opts.extraEnv);
  const injectedHandles: string[] = [];
  let ephemeralGrantId: string | null = null;
  let ephemeralToken: string | null = null;
  let localProxy: KeyweirProxyServer | null = null;

  // Validate explicit `--env VAR=handle` bindings first (fail closed before minting tokens or starting proxy).
  const validatedBindings: Array<{ envKey: string; handle: string; secret: SecretEntry }> = [];
  for (const [envKey, handleRaw] of bindingEntries) {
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
    if (opts.injectRaw && secret.value.length < 6 && !opts.allowUnscrubbableShortSecret) {
      throw new Error(
        `Refusing to inject secret "${handle}" (< 6 chars cannot be reliably scrubbed). Pass --allow-unscrubbable-short-secret to override.`
      );
    }
    validatedBindings.push({ envKey, handle, secret });
  }

  if (opts.injectRaw) {
    // Only in explicit `--inject-raw` mode: resolve `kwref://` references and inject plaintext into child RAM.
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
        if (secret.value.length < 6 && !opts.allowUnscrubbableShortSecret) {
          throw new Error(
            `Refusing to inject secret "${handle}" (< 6 chars cannot be reliably scrubbed). Pass --allow-unscrubbable-short-secret to override.`
          );
        }
        childEnv[envKey] = secret.value;
        injectedHandles.push(handle);
      }
    }

    for (const { envKey, handle, secret } of validatedBindings) {
      childEnv[envKey] = secret.value;
      injectedHandles.push(handle);
    }
  } else if (!isZeroSecretBridgeCall && parentGrantRecord) {
    // Never pass inherited `kwref://` references as plaintext in proxy mode.
    for (const [envKey, envVal] of Object.entries(childEnv)) {
      if (typeof envVal === "string" && envVal.startsWith(HANDLE_PREFIX)) {
        delete childEnv[envKey];
      }
    }
  }

  // Enforce persistent cross-process request/RPM/budget/expiry/kill-switch quotas for
  // direct grant-bound raw `runWithVault()` calls (B-H1). In proxy-token mode, every
  // HTTP request made by the child consumes quota atomically through the local proxy
  // against `parentGrantId` so single-request grants are not prematurely exhausted.
  let cmdQuota: QuotaReservationHandle | null = null;
  let cmdCommitted = false;
  let cmdCommitAttempted = false;
  if (opts.injectRaw && grantId && !opts.quotaReservation) {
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

  let exitCode: number;
  let redactionCount = 0;
  let outCap = { text: "", truncated: false };
  let errCap = { text: "", truncated: false };
  let activeChild: ChildProcess | null = null;
  let signalReceived = false;
  const onSignal = () => {
    if (signalReceived) return;
    signalReceived = true;
    if (activeChild) {
      killProcessTree(activeChild, () => {
        // finally block revokes ephemeral token and stops local proxy
      });
    }
  };

  try {
    // In default proxy-token mode, mint ephemeral token + launch loopback proxy BEFORE spawning child.
    if (!opts.injectRaw && !isZeroSecretBridgeCall && parentGrantRecord) {
      const minted = opts.vault.createEphemeralRunGrant(
        parentGrantRecord.id,
        opts.ephemeralTtlSeconds ?? 3600
      );
      ephemeralGrantId = minted.grant.id;
      ephemeralToken = minted.rawToken;
      localProxy = new KeyweirProxyServer({
        vault: opts.vault,
        audit: opts.audit,
        host: "127.0.0.1",
        port: 0,
      });
      const started = await localProxy.start();
      const proxyUrl = started.url;

      childEnv.KEYWEIR_PROXY_URL = proxyUrl;
      childEnv.KEYWEIR_GRANT_TOKEN = ephemeralToken;

      for (const handle of parentGrantRecord.allowedSecrets) {
        const sec = opts.vault.getSecret(handle);
        if (!sec) continue;
        const baseCfg = Object.hasOwn(PROVIDER_BASE_URL_ENV, sec.provider)
          ? PROVIDER_BASE_URL_ENV[sec.provider]
          : undefined;
        if (baseCfg && childEnv[baseCfg.envVar] === undefined) {
          childEnv[baseCfg.envVar] = proxyUrlForHandle(proxyUrl, handle, sec.provider);
        }
        const spec = Object.hasOwn(PROVIDERS, sec.provider) ? PROVIDERS[sec.provider] : undefined;
        const defaultEnvVar = spec?.envVars[0];
        if (defaultEnvVar && childEnv[defaultEnvVar] === undefined && validatedBindings.length === 0) {
          childEnv[defaultEnvVar] = ephemeralToken;
          injectedHandles.push(handle);
        }
      }

      for (const { envKey, handle, secret } of validatedBindings) {
        childEnv[envKey] = ephemeralToken;
        const baseCfg = Object.hasOwn(PROVIDER_BASE_URL_ENV, secret.provider)
          ? PROVIDER_BASE_URL_ENV[secret.provider]
          : undefined;
        if (baseCfg) {
          childEnv[baseCfg.envVar] = proxyUrlForHandle(proxyUrl, handle, secret.provider);
        }
        injectedHandles.push(handle);
      }
    }

    // Also include KEYWEIR_MASTER_KEY and ephemeralToken in the scrubber as defense-in-depth.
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

    if (ephemeralGrantId) {
      process.once("SIGINT", onSignal);
      process.once("SIGTERM", onSignal);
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
      activeChild = child;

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

    outCap = stdoutCapture.finalize();
    errCap = stderrCapture.finalize();
    redactionCount = stdoutScrubber.getTotalRedactions() + stderrScrubber.getTotalRedactions();

    if (cmdQuota) {
      cmdCommitAttempted = true;
      cmdQuota.commit(1, 0);
      cmdCommitted = true;
    }
  } finally {
    process.off("SIGINT", onSignal);
    process.off("SIGTERM", onSignal);
    if (ephemeralGrantId) {
      try {
        opts.vault.revokeGrant(ephemeralGrantId);
      } catch {
        // Best-effort revocation; short TTL also bounds lifetime.
      }
    }
    if (localProxy) {
      try {
        await localProxy.stop();
      } catch {
        // ignore stop error during teardown
      }
    }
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

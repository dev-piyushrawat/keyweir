import { spawn } from "node:child_process";
import { HANDLE_PREFIX } from "../paths.js";
import type { KeyweirVault } from "../vault/store.js";
import type { AuditLogger } from "../vault/audit.js";
import { StreamingScrubber } from "../security/scrub.js";
import type { SecretEntry } from "../types.js";

export type ExecWithVaultOptions = {
  vault: KeyweirVault;
  audit: AuditLogger;
  command: string;
  args: string[];
  cwd?: string;
  envBindings?: Record<string, string>; // VAR_NAME -> secret handle name
  grantNameOrId?: string;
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
  durationMs: number;
};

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
      const handle = envVal.slice(HANDLE_PREFIX.length).trim().toLowerCase();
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
    const handle = handleRaw.replace(/^kwref:\/\//i, "").trim().toLowerCase();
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
  let stdoutText = "";
  let stderrText = "";

  const exitCode = await new Promise<number>((resolve, reject) => {
    const child = spawn(opts.command, opts.args, {
      cwd: opts.cwd ?? process.cwd(),
      env: childEnv,
      shell: false,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });

    let timer: NodeJS.Timeout | undefined;
    if (opts.timeoutMs && opts.timeoutMs > 0) {
      timer = setTimeout(() => {
        child.kill("SIGKILL");
        reject(new Error(`Command timed out after ${opts.timeoutMs}ms.`));
      }, opts.timeoutMs);
    }

    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      const clean = stdoutScrubber.push(chunk);
      if (clean) {
        stdoutText += clean;
        opts.stdout?.write(clean);
      }
    });

    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk: string) => {
      const clean = stderrScrubber.push(chunk);
      if (clean) {
        stderrText += clean;
        opts.stderr?.write(clean);
      }
    });

    child.once("error", (err) => {
      if (timer) clearTimeout(timer);
      reject(err);
    });

    child.once("close", (code) => {
      if (timer) clearTimeout(timer);
      const tailOut = stdoutScrubber.flush();
      if (tailOut) {
        stdoutText += tailOut;
        opts.stdout?.write(tailOut);
      }
      const tailErr = stderrScrubber.flush();
      if (tailErr) {
        stderrText += tailErr;
        opts.stderr?.write(tailErr);
      }
      resolve(code ?? 1);
    });
  });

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

  return { exitCode, redactionCount, stdoutText, stderrText, durationMs };
}

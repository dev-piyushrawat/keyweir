import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { KeyweirVault } from "../vault/store.js";
import type { AuditLogger } from "../vault/audit.js";
import { runScrubbedCommand, runWithVault } from "../runner/exec.js";
import {
  MAX_APPROVED_SCRIPT_BYTES,
  MAX_BRIDGE_MANIFEST_BYTES,
  readAndHashFileBounded,
  verifyApprovedFile,
} from "./approvals.js";
import {
  DEFAULT_RESERVATION_LEASE_MS,
  QuotaLedger,
  RateLimiter,
  computeConservativePreflightUsd,
  computeFallbackCostUsd,
  computePotentialBillingFallbackUsd,
  evaluateGrantPolicy,
  type QuotaReservationHandle,
} from "../proxy/policy.js";
import { estimateRequestCostUsd } from "../vault/providers.js";
import { GRANT_TOKEN_PREFIX } from "../paths.js";
import {
  assertSafeUpstreamUrl,
  isHostAllowed,
  type ResolvedDnsRecord,
} from "../security/netguard.js";
import { pinnedHttpRequest } from "../security/pinned-http.js";
import { readAndInspectPinnedResponse } from "../security/http-response.js";
import {
  applyValidatedSecretInjection,
  sanitizeOutboundHeaders,
} from "../security/http-headers.js";
import { SecretScrubber } from "../security/scrub.js";
import { timingSafeEqualStr } from "../vault/crypto.js";
import {
  assertSafeExecutableString,
  isNodeExecutable,
  normalizeExecutableName,
  resolveBareExecutableFromPath,
  validateBridgeManifest,
  type BridgeManifest,
  type BridgeToolSpec,
  type ValidateManifestOptions,
} from "./manifest.js";

export type BridgeExecutionResult = {
  ok: boolean;
  needsConfirmation?: boolean;
  confirmToken?: string;
  preview?: Record<string, unknown>;
  output?: unknown;
  error?: string;
  redactionCount?: number;
};

function interpolate(
  template: string,
  values: Record<string, unknown>,
  urlEncode = false
): string {
  return template.replace(/\{\{([a-zA-Z0-9_.-]+)\}\}/g, (_match, key: string) => {
    const val = values[key];
    if (val === undefined || val === null) return "";
    const str = String(val);
    return urlEncode ? encodeURIComponent(str) : str;
  });
}

function interpolateDeep(
  node: unknown,
  values: Record<string, unknown>
): unknown {
  if (typeof node === "string") {
    return interpolate(node, values, false);
  }
  if (Array.isArray(node)) {
    return node.map((item) => interpolateDeep(item, values));
  }
  if (node && typeof node === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      out[k] = interpolateDeep(v, values);
    }
    return out;
  }
  return node;
}

/**
 * Resolves a path strictly inside `rootDir` using canonical realpaths so symlinks
 * and Windows junctions cannot escape the workspace sandbox (H-8).
 */
function resolveRealPathWithMissingTail(targetPath: string): string {
  const abs = path.resolve(targetPath);
  const missingSegments: string[] = [];
  let cursor = abs;
  while (true) {
    try {
      const real = fs.realpathSync(cursor);
      return missingSegments.length > 0
        ? path.join(real, ...missingSegments.reverse())
        : real;
    } catch {
      const parent = path.dirname(cursor);
      if (parent === cursor) return abs;
      missingSegments.push(path.basename(cursor));
      cursor = parent;
    }
  }
}

function isInsideRoot(realRoot: string, realTarget: string): boolean {
  const a = process.platform === "win32" ? realRoot.toLowerCase() : realRoot;
  const b = process.platform === "win32" ? realTarget.toLowerCase() : realTarget;
  const rel = path.relative(a, b);
  return !rel.startsWith("..") && !path.isAbsolute(rel);
}

function resolveContainedPath(rawPath: string, rootDir: string): string {
  const absRoot = path.resolve(rootDir);
  const realRoot = resolveRealPathWithMissingTail(absRoot);
  const resolved = path.resolve(realRoot, rawPath);
  // First lexical containment check.
  if (!isInsideRoot(realRoot, resolved)) {
    throw new Error(`Path "${rawPath}" escapes workspace sandbox "${absRoot}".`);
  }
  // Then realpath containment check (defeats symlinks and Windows junctions — H-8).
  const realResolved = resolveRealPathWithMissingTail(resolved);
  if (!isInsideRoot(realRoot, realResolved)) {
    throw new Error(`Path "${rawPath}" escapes workspace sandbox via symlink/junction.`);
  }
  return realResolved;
}

type PendingConfirmation = {
  token: string;
  toolName: string;
  argsDigest: string;
  expiresAt: number;
};

const CONFIRM_TTL_MS = 2 * 60 * 1000;
const MAX_PENDING_CONFIRMATIONS = 100;

function isBlenderExecutable(exePath: string): boolean {
  const base = path.basename(exePath).toLowerCase().replace(/\.(?:exe|cmd|bat|com)$/i, "");
  return /^blender(?:[-_.]?\d+(?:\.\d+)*)?$/.test(base);
}

function enforceBlenderSafety(
  resolvedArgs: string[],
  workspaceRoot: string,
  vaultHome: string
): void {
  let firstBlendIdx = -1;
  let factoryIdx = -1;
  let disableAutoexecIdx = -1;
  const pythonScripts: string[] = [];

  for (let i = 0; i < resolvedArgs.length; i++) {
    const arg = resolvedArgs[i]!;
    const lower = arg.toLowerCase();
    if (arg === "--factory-startup" && factoryIdx === -1) factoryIdx = i;
    if ((arg === "--disable-autoexec" || arg === "-Y") && disableAutoexecIdx === -1) {
      disableAutoexecIdx = i;
    }
    if (firstBlendIdx === -1 && lower.endsWith(".blend")) {
      firstBlendIdx = i;
    }
    if (arg === "--python-expr" || arg.startsWith("--python-expr=")) {
      throw new Error("Inline Blender `--python-expr` is blocked; use an approved .py script file with `keyweir bridge approve --kind script`.");
    }
    if (arg === "--python" || arg === "-P") {
      const script = resolvedArgs[i + 1];
      if (!script) throw new Error(`Blender flag "${arg}" requires a script path.`);
      pythonScripts.push(script);
    } else if (arg.startsWith("--python=")) {
      pythonScripts.push(arg.slice("--python=".length));
    }
  }

  if (firstBlendIdx !== -1) {
    if (factoryIdx === -1 || factoryIdx > firstBlendIdx) {
      throw new Error("Blender invocations opening a .blend file must pass `--factory-startup` before the .blend argument.");
    }
    if (disableAutoexecIdx === -1 || disableAutoexecIdx > firstBlendIdx) {
      throw new Error("Blender invocations opening a .blend file must pass `--disable-autoexec` before the .blend argument.");
    }
  }

  for (const scriptArg of pythonScripts) {
    const resolvedScript = resolveContainedPath(scriptArg, workspaceRoot);
    verifyApprovedFile(resolvedScript, "script", MAX_APPROVED_SCRIPT_BYTES, vaultHome);
  }
}

export class BridgeRunner {
  private readonly manifest: BridgeManifest;
  private readonly manifestDir: string;
  private readonly allowedExecutables?: string[];
  private readonly allowShellExecutable: boolean;
  private readonly rateLimiter = new RateLimiter();
  private readonly pendingConfirmations = new Map<string, PendingConfirmation>();

  constructor(
    manifest: BridgeManifest,
    manifestDir = process.cwd(),
    validateOptions?: ValidateManifestOptions
  ) {
    // Always validate manifests even when constructed programmatically (N-M3, FA-H2).
    this.manifest = validateBridgeManifest(manifest, validateOptions);
    this.manifestDir = path.resolve(manifestDir);
    this.allowedExecutables = validateOptions?.allowedExecutables
      ? [...validateOptions.allowedExecutables]
      : undefined;
    this.allowShellExecutable = Boolean(validateOptions?.allowShellExecutable);
  }

  getManifest(): BridgeManifest {
    return this.manifest;
  }

  findTool(name: string): BridgeToolSpec | undefined {
    return this.manifest.tools.find((t) => t.name === name);
  }

  private getWorkspaceRoot(): string {
    return path.resolve(this.manifestDir, this.manifest.workspaceRoot ?? ".");
  }

  private argsDigest(toolName: string, args: Record<string, unknown>): string {
    return crypto
      .createHash("sha256")
      .update(JSON.stringify({ toolName, args }))
      .digest("hex");
  }

  private pruneExpiredConfirmations(nowMs = Date.now()): void {
    for (const [k, v] of this.pendingConfirmations.entries()) {
      if (v.expiresAt <= nowMs) {
        this.pendingConfirmations.delete(k);
      }
    }
  }

  /**
   * Mints a random, single-use, short-TTL confirmation token bound to exact
   * `(toolName, validatedArgs)` — eliminating replayable deterministic HMACs (M-3).
   */
  private issueConfirmToken(toolName: string, args: Record<string, unknown>): string {
    this.pruneExpiredConfirmations();
    // Bound in-memory pending confirmation tokens to prevent memory exhaustion (N-L5).
    while (this.pendingConfirmations.size >= MAX_PENDING_CONFIRMATIONS) {
      const oldestKey = this.pendingConfirmations.keys().next().value;
      if (oldestKey === undefined) break;
      this.pendingConfirmations.delete(oldestKey);
    }
    const digest = this.argsDigest(toolName, args);
    const token = crypto.randomBytes(18).toString("base64url");
    this.pendingConfirmations.set(digest, {
      token,
      toolName,
      argsDigest: digest,
      expiresAt: Date.now() + CONFIRM_TTL_MS,
    });
    return token;
  }

  private consumeConfirmToken(
    toolName: string,
    args: Record<string, unknown>,
    providedToken: string
  ): boolean {
    if (!providedToken) return false;
    this.pruneExpiredConfirmations();
    const digest = this.argsDigest(toolName, args);
    const entry = this.pendingConfirmations.get(digest);
    if (!entry || entry.toolName !== toolName) return false;
    if (!timingSafeEqualStr(entry.token, providedToken)) return false;
    // Strictly single-use: delete immediately on match (M-3).
    this.pendingConfirmations.delete(digest);
    return true;
  }

  private validateAndCoerceArgs(
    tool: BridgeToolSpec,
    rawArgs: Record<string, unknown>
  ): Record<string, unknown> {
    const clean: Record<string, unknown> = {};
    const workspaceRoot = this.getWorkspaceRoot();

    for (const [name, spec] of Object.entries(tool.params)) {
      let val = rawArgs[name];
      if (val === undefined || val === null) {
        if (spec.default !== undefined) {
          val = spec.default;
        } else if (spec.required) {
          throw new Error(`Missing required parameter "${name}".`);
        } else {
          continue;
        }
      }

      if (spec.type === "string" || spec.type === "path") {
        if (typeof val !== "string") {
          throw new Error(`Parameter "${name}" must be a string.`);
        }
        if (val.includes("\0")) {
          throw new Error(`Parameter "${name}" must not contain null bytes.`);
        }
        if (spec.pattern) {
          if (val.length > 4096) {
            throw new Error(`Parameter "${name}" exceeds maximum length allowed for pattern validation (4096 chars).`);
          }
          if (!new RegExp(spec.pattern).test(val)) {
            throw new Error(`Parameter "${name}" failed validation pattern ${spec.pattern}.`);
          }
        }
        if (spec.enum && !spec.enum.includes(val)) {
          throw new Error(`Parameter "${name}" must be one of: ${spec.enum.join(", ")}.`);
        }
        if (spec.type === "path" && spec.mustStayInside !== false) {
          val = resolveContainedPath(val, workspaceRoot);
        }
      } else if (spec.type === "number" || spec.type === "integer") {
        if (typeof val !== "number" || Number.isNaN(val)) {
          throw new Error(`Parameter "${name}" must be a number.`);
        }
        if (spec.type === "integer" && !Number.isInteger(val)) {
          throw new Error(`Parameter "${name}" must be an integer.`);
        }
        if (spec.min !== undefined && val < spec.min) {
          throw new Error(`Parameter "${name}" must be >= ${spec.min}.`);
        }
        if (spec.max !== undefined && val > spec.max) {
          throw new Error(`Parameter "${name}" must be <= ${spec.max}.`);
        }
        if (spec.enum && !spec.enum.includes(val)) {
          throw new Error(`Parameter "${name}" must be one of: ${spec.enum.join(", ")}.`);
        }
      } else if (spec.type === "boolean") {
        if (typeof val !== "boolean") {
          throw new Error(`Parameter "${name}" must be a boolean.`);
        }
      }

      clean[name] = val;
    }

    // Reject unknown and prototype-inherited parameters using Object.hasOwn (M-4).
    for (const key of Object.keys(rawArgs)) {
      if (key === "__confirmToken") continue;
      if (
        key === "__proto__" ||
        key === "constructor" ||
        key === "prototype" ||
        !Object.hasOwn(tool.params, key)
      ) {
        throw new Error(`Unknown parameter "${key}" for tool "${tool.name}".`);
      }
    }

    return clean;
  }

  async execute(params: {
    toolName: string;
    args: Record<string, unknown>;
    vault: KeyweirVault;
    audit: AuditLogger;
    grantNameOrId?: string;
    allowPrivateForTests?: boolean;
    allowHttpForTests?: boolean;
    /** Defaults to false (out-of-band stderr). Pass true ONLY when a trusted caller explicitly wants inline tokens (N-L5). */
    returnConfirmToken?: boolean;
    strictBudget?: boolean;
    lookupForTests?: (hostname: string) => Promise<ResolvedDnsRecord[]>;
  }): Promise<BridgeExecutionResult> {
    const tool = this.findTool(params.toolName);
    if (!tool) {
      return { ok: false, error: `Unknown bridge tool "${params.toolName}".` };
    }

    params.vault.reloadIfChanged();
    if (params.vault.getSettings().killSwitch) {
      return { ok: false, error: "Global emergency kill switch is active." };
    }

    const grant = params.grantNameOrId
      ? params.vault.getGrant(params.grantNameOrId) ?? null
      : null;

    if (params.grantNameOrId) {
      if (!grant || grant.revoked) {
        return { ok: false, error: "Grant is invalid or revoked." };
      }
      if (grant.expiresAt && new Date(grant.expiresAt).getTime() <= Date.now()) {
        return { ok: false, error: `Grant "${grant.name}" has expired.` };
      }
      if (
        grant.allowedBridgeTools &&
        grant.allowedBridgeTools.length > 0 &&
        !grant.allowedBridgeTools.includes(tool.name)
      ) {
        return {
          ok: false,
          error: `Grant "${grant.name}" is not authorized to invoke bridge tool "${tool.name}".`,
        };
      }
    }

    let validatedArgs: Record<string, unknown>;
    try {
      validatedArgs = this.validateAndCoerceArgs(tool, params.args);
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : "Invalid arguments." };
    }

    // Run policy, secret, and host authorization checks BEFORE minting or printing
    // any confirmation token so unauthorized requests never trigger approval prompts (N-L5).
    if (tool.action.kind === "http") {
      const preSecretName = tool.action.secret.trim().toLowerCase();
      const preSecret = params.vault.getSecret(preSecretName);
      if (!preSecret) {
        return {
          ok: false,
          error: `Vault secret handle "${tool.action.secret}" not found.`,
        };
      }
      let preUrl: URL;
      try {
        preUrl = new URL(interpolate(tool.action.url, validatedArgs, true));
      } catch {
        return { ok: false, error: "Invalid interpolated bridge HTTP URL." };
      }
      if (grant) {
        const preCheck = evaluateGrantPolicy({
          settings: params.vault.getSettings(),
          grant,
          secret: preSecret,
          secretName: preSecretName,
          targetHost: preUrl.hostname.toLowerCase(),
          method: tool.action.method,
          rateLimiter: new RateLimiter(path.join(params.vault.home, "ratelimit.json")),
          skipRateLimit: true,
          skipQuotaChecks: true,
        });
        if (!preCheck.allowed) {
          return { ok: false, error: preCheck.reason };
        }
      } else if (
        preSecret.allowedHosts.length === 0 ||
        !isHostAllowed(preUrl.hostname, preSecret.allowedHosts)
      ) {
        return {
          ok: false,
          error: `Host "${preUrl.hostname}" is not allowed for secret handle "${preSecret.name}".`,
        };
      }
    } else if (grant && tool.action.secretEnv) {
      for (const rawHandle of Object.values(tool.action.secretEnv)) {
        const handle = rawHandle.replace(/^kwref:\/\//i, "").trim().toLowerCase();
        if (!grant.allowedSecrets.includes(handle)) {
          return {
            ok: false,
            error: `Grant "${grant.name}" is not authorized to use handle "${handle}".`,
          };
        }
      }
    }

    if (tool.requireConfirm) {
      const providedToken =
        typeof params.args.__confirmToken === "string" ? params.args.__confirmToken : "";
      if (!this.consumeConfirmToken(tool.name, validatedArgs, providedToken)) {
        const token = this.issueConfirmToken(tool.name, validatedArgs);
        // Secure default: never return confirmation tokens inline unless caller explicitly sets true (N-L5).
        const returnInline = params.returnConfirmToken === true;
        if (!returnInline) {
          process.stderr.write(
            `[keyweir] Approval required for bridge tool "${tool.name}" (expires in 120s).\n` +
              `[keyweir] Args: ${JSON.stringify(validatedArgs)}\n` +
              `[keyweir] One-time confirm token: ${token}\n`
          );
        }
        return {
          ok: false,
          needsConfirmation: true,
          confirmToken: returnInline ? token : undefined,
          preview: {
            tool: tool.name,
            actionKind: tool.action.kind,
            validatedArgs,
            message: returnInline
              ? "This tool requires confirmation. Re-invoke with single-use `__confirmToken` within 120s."
              : "Out-of-band confirmation required. Provide the single-use token printed to operator stderr within 120s.",
          },
        };
      }
    }

    if (
      tool.maxPerMinute &&
      !this.rateLimiter.checkAndConsume(`bridge:${tool.name}`, tool.maxPerMinute)
    ) {
      return {
        ok: false,
        error: `Rate limit exceeded for bridge tool "${tool.name}" (${tool.maxPerMinute}/min).`,
      };
    }

    if (tool.action.kind === "command") {
      // Prevent CLI option/flag injection via standalone AND embedded `{{param}}` values (M-4, N-M3).
      for (const argTpl of tool.action.args) {
        const embeddedRe = /\{\{([a-zA-Z0-9_.-]+)\}\}/g;
        let m: RegExpExecArray | null;
        while ((m = embeddedRe.exec(argTpl)) !== null) {
          const pName = m[1]!;
          const pSpec = tool.params[pName];
          const pVal = validatedArgs[pName];
          if (typeof pVal === "string") {
            if (/[\r\n\0]/.test(pVal)) {
              return {
                ok: false,
                error: `Parameter "${pName}" contains forbidden control characters.`,
              };
            }
            if (!pSpec?.allowLeadingDash && pVal.startsWith("-")) {
              return {
                ok: false,
                error: `Parameter "${pName}" must not start with "-" (CLI flag injection guard).`,
              };
            }
            if (
              !pSpec?.allowLeadingDash &&
              argTpl.startsWith("--") &&
              argTpl.includes(`=${m[0]}`) &&
              /\s/.test(pVal)
            ) {
              return {
                ok: false,
                error: `Parameter "${pName}" inside option "${argTpl}" must not contain whitespace.`,
              };
            }
          }
        }
      }
      const resolvedArgs = tool.action.args.map((a) => interpolate(a, validatedArgs, false));
      const workspaceRoot = this.getWorkspaceRoot();
      const cwd = tool.action.cwd
        ? resolveContainedPath(tool.action.cwd, workspaceRoot)
        : workspaceRoot;

      // Re-verify executable safety and Node script workspace containment at execution time (FA-H2).
      let executableToRun = tool.action.executable;
      try {
        assertSafeExecutableString(executableToRun);
        const exeNorm = normalizeExecutableName(executableToRun);
        if (!this.allowShellExecutable && isNodeExecutable(exeNorm)) {
          const scriptArg = resolvedArgs[0];
          if (!scriptArg) {
            throw new Error(`Node bridge tool "${tool.name}" is missing a script path argument.`);
          }
          resolvedArgs[0] = resolveContainedPath(scriptArg, workspaceRoot);
        }
        if (isBlenderExecutable(executableToRun)) {
          enforceBlenderSafety(resolvedArgs, workspaceRoot, params.vault.home);
        }
        const exeHasSep = executableToRun.includes("/") || executableToRun.includes("\\");
        if (exeHasSep) {
          if (this.allowedExecutables && this.allowedExecutables.length > 0) {
            const realExe = fs.realpathSync(path.resolve(executableToRun));
            const normRealExe = process.platform === "win32" ? realExe.toLowerCase() : realExe;
            let matched = false;
            for (const entry of this.allowedExecutables) {
              if (!entry.includes("/") && !entry.includes("\\")) continue;
              try {
                const realEntry = fs.realpathSync(path.resolve(entry));
                const normRealEntry = process.platform === "win32" ? realEntry.toLowerCase() : realEntry;
                if (normRealEntry === normRealExe) {
                  executableToRun = realExe;
                  matched = true;
                  break;
                }
              } catch {
                // ignore missing allowlist entry
              }
            }
            if (!matched) {
              throw new Error(
                `Executable "${tool.action.executable}" failed canonical allowedExecutables verification.`
              );
            }
          }
        } else {
          // ALWAYS resolve bare executables strictly from non-cwd, absolute PATH entries —
          // even when allowedExecutables is unset (e.g. CLI `mcp --bridge`) — to defeat
          // Windows CreateProcessW cwd binary hijacking (FA-H2, EXT-6).
          const resolvedFromPath = resolveBareExecutableFromPath(executableToRun, cwd);
          if (!resolvedFromPath) {
            throw new Error(
              `Bare executable "${executableToRun}" could not be safely resolved from non-cwd PATH.`
            );
          }
          executableToRun = resolvedFromPath;
        }
      } catch (err) {
        return {
          ok: false,
          error: err instanceof Error ? err.message : "Executable authorization failed.",
        };
      }

      const persistentLimiter = new RateLimiter(path.join(params.vault.home, "ratelimit.json"));
      const quotaLedger = new QuotaLedger(path.join(params.vault.home, "quotas.json"));
      let cmdQuota: QuotaReservationHandle | null = null;
      if (grant) {
        // Enforce request, RPM, expiry, and spend quotas for EVERY grant-bound command,
        // even when allowedSecrets is empty and secretEnv is unset (FA-M5).
        const boundHandles = Object.values(tool.action.secretEnv ?? {});
        const firstBound = boundHandles[0]?.replace(/^kwref:\/\//i, "").trim().toLowerCase();
        const hasBoundSecret = Boolean(firstBound);
        const refSecretName = hasBoundSecret ? firstBound! : "command";
        let acquired;
        try {
          acquired = quotaLedger.tryAcquire({
            vault: params.vault,
            grantId: grant.id,
            secretName: refSecretName,
            targetHost: "command",
            method: "POST",
            rateLimiter: persistentLimiter,
            preflightUsd: 0,
            skipHostCheck: true,
            skipSecretCheck: !hasBoundSecret,
            // Ensure active lease outlives the command's configured timeoutMs (FA-M5).
            leaseMs: Math.max(DEFAULT_RESERVATION_LEASE_MS, (tool.action.timeoutMs ?? 60_000) + 60_000),
          });
        } catch (err) {
          return {
            ok: false,
            error: err instanceof Error ? err.message : "Quota state unavailable; failing closed.",
          };
        }
        if (!acquired.allowed) {
          return { ok: false, error: acquired.reason };
        }
        cmdQuota = acquired.reservation;
      }

      let cmdCommitted = false;
      let cmdCommitAttempted = false;
      try {
        // Persist durable `"dispatched"` state BEFORE spawning subprocess (FA-M1).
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
            return {
              ok: false,
              error:
                err instanceof Error
                  ? err.message
                  : "Failed to persist dispatched quota state; blocking command.",
            };
          }
        }
        const hasSecretEnv = Boolean(tool.action.secretEnv && Object.keys(tool.action.secretEnv).length > 0);
        const res = hasSecretEnv
          ? await runWithVault({
              vault: params.vault,
              audit: params.audit,
              command: executableToRun,
              args: resolvedArgs,
              cwd,
              envBindings: tool.action.secretEnv,
              grantNameOrId: params.grantNameOrId,
              quotaReservation: cmdQuota ?? undefined,
              timeoutMs: tool.action.timeoutMs ?? 60_000,
            })
          : await runScrubbedCommand({
              vault: params.vault,
              audit: params.audit,
              command: executableToRun,
              args: resolvedArgs,
              cwd,
              grantId: grant?.id,
              grantName: grant?.name,
              timeoutMs: tool.action.timeoutMs ?? 60_000,
            });
        cmdCommitAttempted = true;
        cmdQuota?.commit(1, 0);
        cmdCommitted = true;
        params.audit.log({
          kind: "bridge_call",
          grantId: grant?.id,
          grantName: grant?.name,
          secretName: Object.values(tool.action.secretEnv ?? {}).join(",") || undefined,
          statusCode: res.exitCode,
          latencyMs: res.durationMs,
          redactionCount: res.redactionCount || undefined,
          detail: `${this.manifest.name}:${tool.name}`,
        });
        return {
          ok: res.exitCode === 0,
          redactionCount: res.redactionCount,
          output: {
            exitCode: res.exitCode,
            stdout: res.stdoutText,
            stderr: res.stderrText,
            durationMs: res.durationMs,
          },
        };
      } catch (err) {
        return {
          ok: false,
          error: err instanceof Error ? err.message : "Bridge command failed.",
        };
      } finally {
        if (!cmdCommitted && !cmdCommitAttempted) {
          cmdCommitAttempted = true;
          try {
            cmdQuota?.commit(1, 0);
            cmdCommitted = true;
          } catch {
            // Preserve durable pending_commit lease in quotas.json (FA-M1).
          }
        } else if (cmdCommitted) {
          cmdQuota?.release();
        }
      }
    }

    // HTTP action with full grant policy parity, fail-closed hosts, pinned socket & usage accounting (H-2, H-6, H-7).
    const secretName = tool.action.secret.trim().toLowerCase();
    const secret = params.vault.getSecret(secretName);
    if (!secret) {
      return {
        ok: false,
        error: `Vault secret handle "${tool.action.secret}" not found.`,
      };
    }

    // Reject path traversal segments inside URL path placeholders before interpolation (M-4).
    const tplPathOnly = tool.action.url.split("?")[0] ?? "";
    const pathPlaceholderRe = /\{\{([a-zA-Z0-9_.-]+)\}\}/g;
    let phMatch: RegExpExecArray | null;
    while ((phMatch = pathPlaceholderRe.exec(tplPathOnly)) !== null) {
      const rawVal = validatedArgs[phMatch[1]!];
      if (typeof rawVal === "string") {
        const lower = rawVal.toLowerCase();
        if (
          rawVal === ".." ||
          rawVal === "." ||
          rawVal.includes("/") ||
          rawVal.includes("\\") ||
          lower.includes("%2f") ||
          lower.includes("%5c") ||
          lower.includes("%2e%2e")
        ) {
          return {
            ok: false,
            error: `URL path parameter "${phMatch[1]}" contains disallowed traversal characters.`,
          };
        }
      }
    }

    let targetUrl: URL;
    try {
      targetUrl = new URL(interpolate(tool.action.url, validatedArgs, true));
    } catch {
      return { ok: false, error: "Invalid interpolated bridge HTTP URL." };
    }

    const persistentLimiter = new RateLimiter(path.join(params.vault.home, "ratelimit.json"));
    const quotaLedger = new QuotaLedger(path.join(params.vault.home, "quotas.json"));
    if (grant) {
      const decision = evaluateGrantPolicy({
        settings: params.vault.getSettings(),
        grant,
        secret,
        secretName,
        targetHost: targetUrl.hostname.toLowerCase(),
        method: tool.action.method,
        rateLimiter: persistentLimiter,
        skipRateLimit: true,
        skipQuotaChecks: true,
      });
      if (!decision.allowed) {
        return { ok: false, error: decision.reason };
      }
    } else if (
      secret.allowedHosts.length === 0 ||
      !isHostAllowed(targetUrl.hostname, secret.allowedHosts)
    ) {
      // Fail closed even without a grant when allowedHosts is empty or mismatched (H-6).
      return {
        ok: false,
        error: `Host "${targetUrl.hostname}" is not allowed for secret handle "${secret.name}".`,
      };
    }

    let validatedTarget;
    try {
      validatedTarget = await assertSafeUpstreamUrl(targetUrl, {
        allowPrivateForTests: params.allowPrivateForTests,
        allowHttpForTests: params.allowHttpForTests,
        allowNonStandardPort: Boolean(params.allowPrivateForTests && params.allowHttpForTests),
        lookupForTests: params.lookupForTests,
      });
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : "Blocked by SSRF guard.",
      };
    }

    // Validate headers and secret injection via shared validator BEFORE consuming a quota slot (FA-M4, FA-M8).
    // Interpolate `{{param}}` values first (e.g. OpenAPI `in: "header"` params, B-M2) so CRLF/control-char,
    // forbidden-header, and grant-token checks enforce the final resolved header values.
    let headers: Record<string, string>;
    try {
      const interpolatedHeaders: Record<string, unknown> = {};
      for (const [hName, hVal] of Object.entries(tool.action.headers ?? {})) {
        interpolatedHeaders[hName] =
          typeof hVal === "string" ? interpolate(hVal, validatedArgs, false) : hVal;
      }
      const sanitized = sanitizeOutboundHeaders(interpolatedHeaders, {
        activeGrantToken: params.grantNameOrId?.startsWith(GRANT_TOKEN_PREFIX)
          ? params.grantNameOrId
          : undefined,
        rejectForbidden: true,
        rejectCaseDuplicates: true,
        rejectNonString: true,
        label: "bridge action header",
      });
      headers = {
        accept: "application/json, text/plain;q=0.9, */*;q=0.8",
        ...sanitized,
      };
      applyValidatedSecretInjection(headers, targetUrl, secret);
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : "Invalid bridge HTTP headers.",
      };
    }

    let bodyBuf = Buffer.alloc(0);
    if (tool.action.bodyTemplate !== undefined && tool.action.method !== "GET") {
      let bodyStr: string | undefined;
      if (typeof tool.action.bodyTemplate === "string") {
        const trimmedTpl = tool.action.bodyTemplate.trim();
        if (/^\{\{[a-zA-Z0-9_.-]+\}\}$/.test(trimmedTpl)) {
          const rendered = interpolate(trimmedTpl, validatedArgs, false).trim();
          if (rendered) {
            try {
              JSON.parse(rendered);
            } catch {
              return { ok: false, error: "Bridge body payload must be valid JSON." };
            }
            bodyStr = rendered;
          }
        } else {
          const escapedValues: Record<string, unknown> = {};
          for (const [k, v] of Object.entries(validatedArgs)) {
            escapedValues[k] = typeof v === "string" ? JSON.stringify(v).slice(1, -1) : v;
          }
          const rendered = interpolate(tool.action.bodyTemplate, escapedValues, false).trim();
          if (rendered) bodyStr = rendered;
        }
      } else {
        bodyStr = JSON.stringify(interpolateDeep(tool.action.bodyTemplate, validatedArgs));
      }
      if (bodyStr) {
        bodyBuf = Buffer.from(bodyStr, "utf8");
        if (!headers["content-type"]) {
          headers["content-type"] = "application/json";
        }
      }
    }

    let quotaHandle: QuotaReservationHandle | null = null;
    if (grant) {
      const preflightUsd = !grant.unlimitedBudget
        ? computeConservativePreflightUsd({
            provider: secret.provider,
            customPricing: secret.pricing,
            requestBody: bodyBuf,
          })
        : 0;
      let acquired;
      try {
        acquired = quotaLedger.tryAcquire({
          vault: params.vault,
          grantId: grant.id,
          secretName,
          targetHost: targetUrl.hostname.toLowerCase(),
          method: tool.action.method,
          rateLimiter: persistentLimiter,
          preflightUsd,
          strictBudget: params.strictBudget,
        });
      } catch (err) {
        return {
          ok: false,
          error: err instanceof Error ? err.message : "Quota state unavailable; failing closed.",
        };
      }
      if (!acquired.allowed) {
        return { ok: false, error: acquired.reason };
      }
      quotaHandle = acquired.reservation;
    }

    const startMs = Date.now();
    const hasCap = Boolean(grant && !grant.unlimitedBudget);
    const allSecrets = params.vault.getAllSecretsInternal();
    const scrubber = new SecretScrubber(allSecrets);
    let usageCommitted = false;
    let commitAttempted = false;
    let requestDispatched = false;
    let responseReceived = false;
    let upstreamStatusCode: number | undefined;
    let lastUpstreamError: unknown;

    try {
      // Persist durable `"dispatched"` state BEFORE network dispatch; block if it fails (FA-M1).
      if (quotaHandle) {
        try {
          quotaHandle.markDispatched();
        } catch (err) {
          try {
            quotaHandle.release();
          } catch {
            // ignore
          }
          usageCommitted = true;
          return {
            ok: false,
            error:
              err instanceof Error
                ? err.message
                : "Failed to persist dispatched quota state; blocking upstream request.",
          };
        }
      }
      requestDispatched = true;
      const resp = await pinnedHttpRequest({
        targetUrl,
        validated: validatedTarget,
        method: tool.action.method,
        headers,
        body: bodyBuf,
      });
      responseReceived = true;
      upstreamStatusCode = resp.statusCode ?? 502;
      const inspected = await readAndInspectPinnedResponse({
        res: resp,
        secrets: allSecrets,
      });
      if (inspected.blocked) {
        const fallbackCost = computePotentialBillingFallbackUsd({
          provider: secret.provider,
          method: tool.action.method,
          statusCode: inspected.statusCode,
          hasBudgetCap: hasCap,
          reservedUsd: quotaHandle?.reservedUsd ?? 0,
          responseReceived: true,
        });
        commitAttempted = true;
        quotaHandle?.commit(1, fallbackCost);
        usageCommitted = true;
        params.audit.log({
          kind: "bridge_call",
          grantId: grant?.id,
          grantName: grant?.name,
          secretName: secret.name,
          method: tool.action.method,
          host: targetUrl.hostname,
          path: targetUrl.pathname,
          statusCode: inspected.statusCode,
          latencyMs: Date.now() - startMs,
          estimatedCostUsd: fallbackCost || undefined,
          costSource: fallbackCost > 0 ? "fallback" : undefined,
          redactionCount: inspected.redactionCount || undefined,
          blockedReason: inspected.reason,
          detail: `${this.manifest.name}:${tool.name}`,
        });
        return {
          ok: false,
          error: inspected.reason,
          redactionCount: inspected.redactionCount,
        };
      }

      const zeroUsageSuspicious =
        !inspected.usage.invalid &&
        inspected.usage.found &&
        inspected.statusCode >= 200 &&
        inspected.statusCode < 300 &&
        inspected.usage.inputTokens === 0 &&
        inspected.usage.outputTokens === 0;
      const rawCostUsd = inspected.usage.invalid
        ? Math.max(
            quotaHandle?.reservedUsd ?? 0,
            computeFallbackCostUsd(secret.provider, inspected.statusCode, hasCap)
          )
        : inspected.usage.found
          ? estimateRequestCostUsd(
              secret.provider,
              inspected.usage.inputTokens,
              inspected.usage.outputTokens,
              secret.pricing
            )
          : computeFallbackCostUsd(secret.provider, inspected.statusCode, hasCap);
      const costUsd =
        zeroUsageSuspicious && rawCostUsd === 0
          ? computeFallbackCostUsd(secret.provider, inspected.statusCode, hasCap)
          : rawCostUsd;
      const costSource = inspected.usage.invalid || (zeroUsageSuspicious && rawCostUsd === 0 && costUsd > 0)
        ? "fallback"
        : inspected.usage.found && !(zeroUsageSuspicious && rawCostUsd === 0)
          ? "confirmed"
          : costUsd > 0
            ? "estimated"
            : undefined;

      commitAttempted = true;
      quotaHandle?.commit(1, costUsd);
      usageCommitted = true;

      let parsedBody: unknown = inspected.isText
        ? inspected.text
        : { encoding: "base64", data: inspected.buffer.toString("base64") };
      if (inspected.isText) {
        try {
          parsedBody = JSON.parse(inspected.text);
        } catch {
          // leave as scrubbed text
        }
      }
      params.audit.log({
        kind: "bridge_call",
        grantId: grant?.id,
        grantName: grant?.name,
        secretName: secret.name,
        method: tool.action.method,
        host: targetUrl.hostname,
        path: targetUrl.pathname,
        statusCode: inspected.statusCode,
        latencyMs: Date.now() - startMs,
        estimatedCostUsd: costUsd || undefined,
        costSource,
        redactionCount: inspected.redactionCount || undefined,
        detail: `${this.manifest.name}:${tool.name}`,
        blockedReason: inspected.usage.invalid ? inspected.usage.invalidReason : undefined,
      });
      return {
        ok: inspected.statusCode >= 200 && inspected.statusCode < 300,
        redactionCount: inspected.redactionCount,
        output: {
          status: inspected.statusCode,
          body: parsedBody,
        },
      };
    } catch (err) {
      lastUpstreamError = err;
      const cleanErr = scrubber.scrub(err instanceof Error ? err.message : "HTTP call failed.");
      return { ok: false, error: cleanErr.text, redactionCount: cleanErr.redactionCount };
    } finally {
      if (!usageCommitted && !commitAttempted) {
        const fallbackCost = requestDispatched
          ? computePotentialBillingFallbackUsd({
              provider: secret.provider,
              method: tool.action.method,
              statusCode: upstreamStatusCode,
              hasBudgetCap: hasCap,
              reservedUsd: quotaHandle?.reservedUsd ?? 0,
              responseReceived,
              error: lastUpstreamError,
            })
          : 0;
        commitAttempted = true;
        try {
          quotaHandle?.commit(1, fallbackCost);
          usageCommitted = true;
        } catch {
          // Preserve durable pending_commit lease in quotas.json (FA-M1).
        }
      } else if (usageCommitted) {
        quotaHandle?.release();
      }
    }
  }
}

export function loadBridgeManifest(
  manifestPath: string,
  options?: { home?: string; requireApproval?: boolean }
): {
  manifest: BridgeManifest;
  manifestDir: string;
} {
  const requireApproval = options?.requireApproval !== false;
  const info = requireApproval
    ? verifyApprovedFile(manifestPath, "manifest", MAX_BRIDGE_MANIFEST_BYTES, options?.home)
    : readAndHashFileBounded(manifestPath, MAX_BRIDGE_MANIFEST_BYTES, "Bridge manifest");
  const raw = JSON.parse(info.buf.toString("utf8")) as unknown;
  const manifest = validateBridgeManifest(raw);
  return { manifest, manifestDir: path.dirname(info.realPath) };
}

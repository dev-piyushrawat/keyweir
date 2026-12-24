import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { KeyweirVault } from "../vault/store.js";
import type { AuditLogger } from "../vault/audit.js";
import { runWithVault } from "../runner/exec.js";
import { RateLimiter } from "../proxy/policy.js";
import { assertSafeUpstreamUrl, isHostAllowed } from "../security/netguard.js";
import { SecretScrubber } from "../security/scrub.js";
import {
  validateBridgeManifest,
  type BridgeManifest,
  type BridgeToolSpec,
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

function resolveContainedPath(rawPath: string, rootDir: string): string {
  const absRoot = path.resolve(rootDir);
  const resolved = path.resolve(absRoot, rawPath);
  const rel = path.relative(absRoot, resolved);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(`Path "${rawPath}" escapes workspace sandbox "${absRoot}".`);
  }
  return resolved;
}

export class BridgeRunner {
  private readonly manifest: BridgeManifest;
  private readonly manifestDir: string;
  private readonly rateLimiter = new RateLimiter();
  private readonly confirmKey = crypto.randomBytes(32);

  constructor(manifest: BridgeManifest, manifestDir = process.cwd()) {
    this.manifest = manifest;
    this.manifestDir = path.resolve(manifestDir);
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

  private signConfirmToken(toolName: string, args: Record<string, unknown>): string {
    const payload = JSON.stringify({ toolName, args });
    return crypto
      .createHmac("sha256", this.confirmKey)
      .update(payload)
      .digest("hex")
      .slice(0, 24);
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
        if (spec.pattern && !new RegExp(spec.pattern).test(val)) {
          throw new Error(`Parameter "${name}" failed validation pattern ${spec.pattern}.`);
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

    // Reject unknown parameters (prevents unexpected argument injection).
    for (const key of Object.keys(rawArgs)) {
      if (key === "__confirmToken") continue;
      if (!(key in tool.params)) {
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
  }): Promise<BridgeExecutionResult> {
    const tool = this.findTool(params.toolName);
    if (!tool) {
      return { ok: false, error: `Unknown bridge tool "${params.toolName}".` };
    }

    if (params.vault.getSettings().killSwitch) {
      return { ok: false, error: "Global emergency kill switch is active." };
    }

    if (params.grantNameOrId) {
      const grant = params.vault.getGrant(params.grantNameOrId);
      if (!grant || grant.revoked) {
        return { ok: false, error: "Grant is invalid or revoked." };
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

    if (tool.requireConfirm) {
      const providedToken =
        typeof params.args.__confirmToken === "string" ? params.args.__confirmToken : "";
      const expected = this.signConfirmToken(tool.name, validatedArgs);
      if (providedToken !== expected) {
        return {
          ok: false,
          needsConfirmation: true,
          confirmToken: expected,
          preview: {
            tool: tool.name,
            actionKind: tool.action.kind,
            validatedArgs,
            message:
              "This tool requires confirmation. Re-invoke with `__confirmToken` to execute.",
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
      const resolvedArgs = tool.action.args.map((a) => interpolate(a, validatedArgs, false));
      const cwd = tool.action.cwd
        ? resolveContainedPath(tool.action.cwd, this.getWorkspaceRoot())
        : this.getWorkspaceRoot();
      try {
        const res = await runWithVault({
          vault: params.vault,
          audit: params.audit,
          command: tool.action.executable,
          args: resolvedArgs,
          cwd,
          envBindings: tool.action.secretEnv,
          grantNameOrId: params.grantNameOrId,
          timeoutMs: tool.action.timeoutMs ?? 60_000,
        });
        params.audit.log({
          kind: "bridge_call",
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
      }
    }

    // HTTP action with vault handle injection + SSRF guard + scrubbing
    const secret = params.vault.getSecret(tool.action.secret);
    if (!secret) {
      return {
        ok: false,
        error: `Vault secret handle "${tool.action.secret}" not found.`,
      };
    }

    let targetUrl: URL;
    try {
      targetUrl = new URL(interpolate(tool.action.url, validatedArgs, true));
    } catch {
      return { ok: false, error: "Invalid interpolated bridge HTTP URL." };
    }

    if (
      secret.allowedHosts.length > 0 &&
      !isHostAllowed(targetUrl.hostname, secret.allowedHosts)
    ) {
      return {
        ok: false,
        error: `Host "${targetUrl.hostname}" is not allowed for secret handle "${secret.name}".`,
      };
    }

    try {
      await assertSafeUpstreamUrl(targetUrl, {
        allowPrivateForTests: params.allowPrivateForTests,
        allowHttpForTests: params.allowHttpForTests,
      });
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : "Blocked by SSRF guard.",
      };
    }

    const headers: Record<string, string> = {
      accept: "application/json, text/plain;q=0.9, */*;q=0.8",
      ...tool.action.headers,
    };
    switch (secret.inject.kind) {
      case "bearer":
        headers.authorization = `Bearer ${secret.value}`;
        break;
      case "header":
        headers[secret.inject.header.toLowerCase()] = `${secret.inject.prefix ?? ""}${secret.value}`;
        break;
      case "query":
        targetUrl.searchParams.set(secret.inject.param, secret.value);
        break;
      case "basic":
        headers.authorization = `Basic ${Buffer.from(`${secret.inject.username}:${secret.value}`).toString("base64")}`;
        break;
    }

    let bodyStr: string | undefined;
    if (tool.action.bodyTemplate !== undefined && tool.action.method !== "GET") {
      if (typeof tool.action.bodyTemplate === "string") {
        const rendered = interpolate(tool.action.bodyTemplate, validatedArgs, false).trim();
        if (rendered) bodyStr = rendered;
      } else {
        bodyStr = JSON.stringify(interpolateDeep(tool.action.bodyTemplate, validatedArgs));
      }
      if (bodyStr && !headers["content-type"]) {
        headers["content-type"] = "application/json";
      }
    }

    const startMs = Date.now();
    const scrubber = new SecretScrubber(params.vault.getAllSecretsInternal());
    try {
      const resp = await fetch(targetUrl, {
        method: tool.action.method,
        headers,
        body: bodyStr,
        redirect: "manual",
      });
      const rawText = await resp.text();
      const clean = scrubber.scrub(rawText);
      let parsedBody: unknown = clean.text;
      try {
        parsedBody = JSON.parse(clean.text);
      } catch {
        // leave as scrubbed text
      }
      params.audit.log({
        kind: "bridge_call",
        secretName: secret.name,
        method: tool.action.method,
        host: targetUrl.hostname,
        path: targetUrl.pathname,
        statusCode: resp.status,
        latencyMs: Date.now() - startMs,
        redactionCount: clean.redactionCount || undefined,
        detail: `${this.manifest.name}:${tool.name}`,
      });
      return {
        ok: resp.ok,
        redactionCount: clean.redactionCount,
        output: {
          status: resp.status,
          body: parsedBody,
        },
      };
    } catch (err) {
      const cleanErr = scrubber.scrub(err instanceof Error ? err.message : "HTTP call failed.");
      return { ok: false, error: cleanErr.text, redactionCount: cleanErr.redactionCount };
    }
  }
}

export function loadBridgeManifest(manifestPath: string): {
  manifest: BridgeManifest;
  manifestDir: string;
} {
  const abs = path.resolve(manifestPath);
  const raw = JSON.parse(fs.readFileSync(abs, "utf8")) as unknown;
  const manifest = validateBridgeManifest(raw);
  return { manifest, manifestDir: path.dirname(abs) };
}

import fs from "node:fs";
import readline from "node:readline";
import path from "node:path";
import type { KeyweirVault } from "../vault/store.js";
import type { AuditLogger } from "../vault/audit.js";
import { GRANT_TOKEN_PREFIX, KEYWEIR_VERSION } from "../paths.js";
import { isPathInsideRoots, runScan } from "../scanner/scanner.js";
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
import {
  QuotaLedger,
  RateLimiter,
  computeConservativePreflightUsd,
  computeFallbackCostUsd,
  computePotentialBillingFallbackUsd,
  evaluateGrantPolicy,
  type QuotaReservationHandle,
} from "../proxy/policy.js";
import { estimateRequestCostUsd } from "../vault/providers.js";
import { bridgeToolToMcpSchema } from "../bridge/manifest.js";
import type { BridgeRunner } from "../bridge/runner.js";

type JsonRpcRequest = {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
};

export type KeyweirMcpOptions = {
  vault: KeyweirVault;
  audit: AuditLogger;
  grantNameOrId?: string;
  bridges?: BridgeRunner[];
  /** Explicit allowlist of directories `keyweir_scan_path` may inspect (defaults to `[process.cwd()]` — L-5). */
  allowedScanRoots?: string[];
  /** Streaming byte ceiling for `keyweir_http_request` responses (default 15 MB — L-5). */
  maxResponseBytes?: number;
  /** If true, reject requests whose conservative preflight reserve exceeds remaining budget (N-H2). */
  strictBudget?: boolean;
  allowPrivateForTests?: boolean;
  allowHttpForTests?: boolean;
  lookupForTests?: (hostname: string) => Promise<ResolvedDnsRecord[]>;
};

function isPathInsideScanRoots(targetPath: string, allowedRoots: string[]): boolean {
  return isPathInsideRoots(targetPath, allowedRoots);
}

const CORE_TOOLS = [
  {
    name: "keyweir_list_handles",
    description:
      "Lists Keyweir vault secret handle names, providers, masked fingerprints, and allowed hosts. NEVER returns raw secret values.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "keyweir_usage_status",
    description:
      "Shows global emergency kill-switch state and (if scoped to a grant) remaining request/budget quotas.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "keyweir_http_request",
    description:
      "Performs a zero-leak HTTP request using a Keyweir vault handle (`secret`). Real credentials are injected strictly in memory and scrubbed from all responses.",
    inputSchema: {
      type: "object",
      required: ["secret", "url"],
      properties: {
        secret: { type: "string", description: "Vault secret handle name, e.g. openai, github, meshy." },
        method: { type: "string", enum: ["GET", "POST", "PUT", "PATCH", "DELETE"], default: "GET" },
        url: { type: "string", description: "Target HTTPS URL allowed by the secret/grant allowlist." },
        headers: { type: "object", description: "Optional non-auth request headers." },
        body: { type: "string", description: "Optional request body string." },
      },
      additionalProperties: false,
    },
  },
  {
    name: "keyweir_scan_path",
    description:
      "Scans a local folder or file for accidentally exposed API keys/tokens. Returns ONLY masked fingerprints — never raw secret values.",
    inputSchema: {
      type: "object",
      required: ["targetPath"],
      properties: {
        targetPath: { type: "string", description: "Directory or file path to scan." },
        includeAiConfigs: {
          type: "boolean",
          description: "Also check known AI editor config files (Claude, Cursor, Gemini, etc.).",
          default: false,
        },
      },
      additionalProperties: false,
    },
  },
];

export class KeyweirMcpServer {
  private readonly opts: KeyweirMcpOptions;
  private readonly rateLimiter: RateLimiter;
  private readonly quotaLedger: QuotaLedger;
  private readonly bridgeToolMap = new Map<string, BridgeRunner>();
  private readonly allowedScanRoots: string[];
  private readonly maxResponseBytes: number;

  constructor(opts: KeyweirMcpOptions) {
    this.opts = opts;
    this.rateLimiter = new RateLimiter(path.join(opts.vault.home, "ratelimit.json"));
    this.quotaLedger = new QuotaLedger(path.join(opts.vault.home, "quotas.json"));
    this.allowedScanRoots = opts.allowedScanRoots ?? [process.cwd()];
    this.maxResponseBytes = opts.maxResponseBytes ?? 15 * 1024 * 1024;
    for (const runner of opts.bridges ?? []) {
      for (const tool of runner.getManifest().tools) {
        this.bridgeToolMap.set(tool.name, runner);
      }
    }
  }

  private getAllowedTools(): Array<{
    name: string;
    description: string;
    inputSchema: Record<string, unknown>;
  }> {
    const tools: Array<{
      name: string;
      description: string;
      inputSchema: Record<string, unknown>;
    }> = [...CORE_TOOLS];
    for (const runner of this.opts.bridges ?? []) {
      for (const tool of runner.getManifest().tools) {
        tools.push(bridgeToolToMcpSchema(tool));
      }
    }
    return tools;
  }

  async handleMessage(req: JsonRpcRequest): Promise<Record<string, unknown> | null> {
    const id = req.id ?? null;
    const method = req.method;

    // Notifications have no id and expect no reply.
    if (method?.startsWith("notifications/")) {
      return null;
    }

    if (method === "initialize") {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2024-11-05",
          capabilities: {
            tools: {},
          },
          serverInfo: {
            name: "keyweir",
            version: KEYWEIR_VERSION,
          },
        },
      };
    }

    if (method === "ping") {
      return { jsonrpc: "2.0", id, result: {} };
    }

    if (method === "tools/list") {
      return {
        jsonrpc: "2.0",
        id,
        result: { tools: this.getAllowedTools() },
      };
    }

    if (method === "tools/call") {
      const toolName = String(req.params?.name ?? "");
      const args = (req.params?.arguments ?? {}) as Record<string, unknown>;
      const result = await this.dispatchTool(toolName, args);
      return { jsonrpc: "2.0", id, result };
    }

    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${String(method)}` },
    };
  }

  private textResult(payload: unknown, isError = false) {
    return {
      isError,
      content: [
        {
          type: "text",
          text: typeof payload === "string" ? payload : JSON.stringify(payload, null, 2),
        },
      ],
    };
  }

  private async dispatchTool(name: string, args: Record<string, unknown>) {
    const grant = this.opts.grantNameOrId
      ? this.opts.vault.getGrant(this.opts.grantNameOrId) ?? null
      : null;

    if (name === "keyweir_list_handles") {
      const allowedSet = grant ? new Set(grant.allowedSecrets) : null;
      const list = this.opts.vault
        .listSecrets()
        .filter((s) => !allowedSet || allowedSet.has(s.name))
        .map((s) => ({
          handle: `kwref://${s.name}`,
          name: s.name,
          provider: s.provider,
          fingerprint: s.fingerprint,
          allowedHosts: s.allowedHosts,
          injectKind: s.inject.kind,
        }));
      this.opts.audit.log({
        kind: "mcp_call",
        grantId: grant?.id,
        grantName: grant?.name,
        detail: name,
      });
      return this.textResult({ handles: list });
    }

    if (name === "keyweir_usage_status") {
      const settings = this.opts.vault.getSettings();
      return this.textResult({
        killSwitch: settings.killSwitch,
        killSwitchReason: settings.killSwitchReason,
        grant: grant
          ? {
              name: grant.name,
              revoked: grant.revoked,
              expiresAt: grant.expiresAt,
              requestsUsed: grant.requestsUsed,
              maxRequestsTotal: grant.maxRequestsTotal,
              spendUsd: grant.spendUsd,
              maxBudgetUsd: grant.maxBudgetUsd,
              allowedSecrets: grant.allowedSecrets,
              allowedHosts: grant.allowedHosts,
            }
          : null,
      });
    }

    if (name === "keyweir_scan_path") {
      const targetPath = String(args.targetPath ?? ".");
      const resolvedTarget = path.resolve(targetPath);
      if (!isPathInsideScanRoots(resolvedTarget, this.allowedScanRoots)) {
        this.opts.audit.log({
          kind: "mcp_blocked",
          grantId: grant?.id,
          grantName: grant?.name,
          detail: `Scan blocked outside allowedScanRoots: ${targetPath}`,
        });
        return this.textResult(
          { error: `Scan path "${targetPath}" is outside allowed scan roots.` },
          true
        );
      }
      const report = runScan({
        targetDir: resolvedTarget,
        includeAiConfigs: Boolean(args.includeAiConfigs),
        allowedRoots: this.allowedScanRoots,
      });
      this.opts.audit.log({
        kind: "scan",
        grantId: grant?.id,
        grantName: grant?.name,
        detail: `${targetPath} (${report.findings.length} findings)`,
      });
      return this.textResult(report);
    }

    if (name === "keyweir_http_request") {
      const secretName = String(args.secret ?? "").trim().toLowerCase();
      const method = String(args.method ?? "GET").toUpperCase();
      let targetUrl: URL;
      try {
        targetUrl = new URL(String(args.url ?? ""));
      } catch {
        return this.textResult({ error: "Invalid target URL." }, true);
      }

      if (grant) {
        const decision = evaluateGrantPolicy({
          settings: this.opts.vault.getSettings(),
          grant,
          secret: this.opts.vault.getSecret(secretName),
          secretName,
          targetHost: targetUrl.hostname.toLowerCase(),
          method,
          rateLimiter: this.rateLimiter,
          skipRateLimit: true,
          skipQuotaChecks: true,
        });
        if (!decision.allowed) {
          this.opts.audit.log({
            kind: "mcp_blocked",
            grantId: grant.id,
            grantName: grant.name,
            secretName,
            method,
            host: targetUrl.hostname,
            path: targetUrl.pathname,
            blockedReason: decision.reason,
          });
          return this.textResult({ error: decision.reason }, true);
        }
      } else {
        if (this.opts.vault.getSettings().killSwitch) {
          return this.textResult({ error: "Global emergency kill switch is active." }, true);
        }
        const secret = this.opts.vault.getSecret(secretName);
        if (!secret) {
          return this.textResult({ error: `Secret handle "${secretName}" not found.` }, true);
        }
        if (
          secret.allowedHosts.length === 0 ||
          !isHostAllowed(targetUrl.hostname, secret.allowedHosts)
        ) {
          return this.textResult(
            { error: `Host "${targetUrl.hostname}" is not allowed for "${secretName}".` },
            true
          );
        }
      }

      const secret = this.opts.vault.getSecret(secretName)!;
      let validatedTarget;
      try {
        validatedTarget = await assertSafeUpstreamUrl(targetUrl, {
          allowPrivateForTests: this.opts.allowPrivateForTests,
          allowHttpForTests: this.opts.allowHttpForTests,
          allowNonStandardPort: Boolean(this.opts.allowPrivateForTests && this.opts.allowHttpForTests),
          lookupForTests: this.opts.lookupForTests,
        });
      } catch (err) {
        return this.textResult(
          { error: err instanceof Error ? err.message : "Blocked by SSRF guard." },
          true
        );
      }

      // Validate user-supplied headers and secret injection BEFORE consuming a quota slot (FA-M4, FA-M8).
      let headers: Record<string, string>;
      try {
        if (
          args.headers !== undefined &&
          (typeof args.headers !== "object" || args.headers === null || Array.isArray(args.headers))
        ) {
          throw new Error("MCP headers argument must be a plain object.");
        }
        headers = sanitizeOutboundHeaders((args.headers ?? {}) as Record<string, unknown>, {
          activeGrantToken: this.opts.grantNameOrId?.startsWith(GRANT_TOKEN_PREFIX)
            ? this.opts.grantNameOrId
            : undefined,
          rejectForbidden: true,
          rejectCaseDuplicates: true,
          rejectNonString: true,
          label: "MCP request header",
        });
        applyValidatedSecretInjection(headers, targetUrl, secret);
      } catch (err) {
        return this.textResult(
          { error: err instanceof Error ? err.message : "Invalid HTTP headers." },
          true
        );
      }

      const reqBody =
        method !== "GET" && method !== "HEAD" && typeof args.body === "string"
          ? Buffer.from(args.body, "utf8")
          : Buffer.alloc(0);

      let quotaHandle: QuotaReservationHandle | null = null;
      if (grant) {
        const preflightUsd = !grant.unlimitedBudget
          ? computeConservativePreflightUsd({
              provider: secret.provider,
              customPricing: secret.pricing,
              requestBody: reqBody,
            })
          : 0;
        let acquired;
        try {
          acquired = this.quotaLedger.tryAcquire({
            vault: this.opts.vault,
            grantId: grant.id,
            secretName,
            targetHost: targetUrl.hostname.toLowerCase(),
            method,
            rateLimiter: this.rateLimiter,
            preflightUsd,
            strictBudget: this.opts.strictBudget,
          });
        } catch (err) {
          return this.textResult(
            { error: err instanceof Error ? err.message : "Quota state unavailable; failing closed." },
            true
          );
        }
        if (!acquired.allowed) {
          this.opts.audit.log({
            kind: "mcp_blocked",
            grantId: grant.id,
            grantName: grant.name,
            secretName,
            method,
            host: targetUrl.hostname,
            path: targetUrl.pathname,
            blockedReason: acquired.reason,
          });
          return this.textResult({ error: acquired.reason }, true);
        }
        quotaHandle = acquired.reservation;
      }

      const startMs = Date.now();
      const hasCap = Boolean(grant && !grant.unlimitedBudget);
      const allSecrets = this.opts.vault.getAllSecretsInternal();
      const scrubber = new SecretScrubber(allSecrets);
      let usageCommitted = false;
      let commitAttempted = false;
      let requestDispatched = false;
      let responseReceived = false;
      let upstreamStatusCode: number | undefined;
      let lastUpstreamError: unknown;

      try {
        // Persist durable `"dispatched"` quota state BEFORE network dispatch; block if it fails (FA-M1).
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
            const msg =
              err instanceof Error
                ? err.message
                : "Failed to persist dispatched quota state; blocking upstream request.";
            this.opts.audit.log({
              kind: "mcp_blocked",
              grantId: grant?.id,
              grantName: grant?.name,
              secretName,
              method,
              host: targetUrl.hostname,
              path: targetUrl.pathname,
              statusCode: 503,
              latencyMs: Date.now() - startMs,
              blockedReason: msg,
            });
            return this.textResult({ error: msg }, true);
          }
        }
        requestDispatched = true;
        const res = await pinnedHttpRequest({
          targetUrl,
          validated: validatedTarget,
          method,
          headers,
          body: reqBody,
        });
        responseReceived = true;
        upstreamStatusCode = res.statusCode ?? 502;
        const inspected = await readAndInspectPinnedResponse({
          res,
          secrets: allSecrets,
          maxCompressedBytes: this.maxResponseBytes,
          maxDecompressedBytes: this.maxResponseBytes,
        });
        if (inspected.blocked) {
          const fallbackCost = computePotentialBillingFallbackUsd({
            provider: secret.provider,
            method,
            statusCode: inspected.statusCode,
            hasBudgetCap: hasCap,
            reservedUsd: quotaHandle?.reservedUsd ?? 0,
            responseReceived: true,
          });
          commitAttempted = true;
          quotaHandle?.commit(1, fallbackCost);
          usageCommitted = true;
          this.opts.audit.log({
            kind: "mcp_blocked",
            grantId: grant?.id,
            grantName: grant?.name,
            secretName,
            method,
            host: targetUrl.hostname,
            path: targetUrl.pathname,
            statusCode: inspected.statusCode,
            latencyMs: Date.now() - startMs,
            estimatedCostUsd: fallbackCost || undefined,
            costSource: fallbackCost > 0 ? "fallback" : undefined,
            redactionCount: inspected.redactionCount || undefined,
            blockedReason: inspected.reason,
          });
          return this.textResult({ error: inspected.reason }, true);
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
        this.opts.audit.log({
          kind: "mcp_call",
          grantId: grant?.id,
          grantName: grant?.name,
          secretName,
          method,
          host: targetUrl.hostname,
          path: targetUrl.pathname,
          statusCode: inspected.statusCode,
          latencyMs: Date.now() - startMs,
          inputTokens: inspected.usage.inputTokens || undefined,
          outputTokens: inspected.usage.outputTokens || undefined,
          estimatedCostUsd: costUsd || undefined,
          costSource,
          redactionCount: inspected.redactionCount || undefined,
          detail: name,
          blockedReason: inspected.usage.invalid ? inspected.usage.invalidReason : undefined,
        });
        return this.textResult(
          {
            status: inspected.statusCode,
            redactions: inspected.redactionCount,
            ...(inspected.isText
              ? { body: inspected.text }
              : { bodyBase64: inspected.buffer.toString("base64"), encoding: "base64" }),
          },
          !(inspected.statusCode >= 200 && inspected.statusCode < 300)
        );
      } catch (err) {
        lastUpstreamError = err;
        const cleanErr = scrubber.scrub(err instanceof Error ? err.message : "Request failed.");
        return this.textResult({ error: cleanErr.text }, true);
      } finally {
        if (!usageCommitted && !commitAttempted) {
          const fallbackCost = requestDispatched
            ? computePotentialBillingFallbackUsd({
                provider: secret.provider,
                method,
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

    const bridgeRunner = this.bridgeToolMap.get(name);
    if (bridgeRunner) {
      const res = await bridgeRunner.execute({
        toolName: name,
        args,
        vault: this.opts.vault,
        audit: this.opts.audit,
        grantNameOrId: this.opts.grantNameOrId,
        allowPrivateForTests: this.opts.allowPrivateForTests,
        allowHttpForTests: this.opts.allowHttpForTests,
        // Never return single-use confirmation tokens back to the calling AI agent (M-3).
        returnConfirmToken: false,
      });
      return this.textResult(res, !res.ok && !res.needsConfirmation);
    }

    return this.textResult({ error: `Unknown tool: ${name}` }, true);
  }

  /**
   * Starts reading newline-delimited JSON-RPC 2.0 messages from stdin and replying on stdout.
   */
  serveStdio(): void {
    const rl = readline.createInterface({
      input: process.stdin,
      crlfDelay: Infinity,
      terminal: false,
    });
    rl.on("line", (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      void (async () => {
        try {
          const parsed = JSON.parse(trimmed) as JsonRpcRequest;
          const reply = await this.handleMessage(parsed);
          if (reply) {
            process.stdout.write(`${JSON.stringify(reply)}\n`);
          }
        } catch (err) {
          process.stdout.write(
            `${JSON.stringify({
              jsonrpc: "2.0",
              id: null,
              error: {
                code: -32700,
                message: err instanceof Error ? err.message : "Invalid JSON-RPC message.",
              },
            })}\n`
          );
        }
      })();
    });
  }
}

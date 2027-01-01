import fs from "node:fs";
import path from "node:path";

/** Maximum accepted JSON-RPC line length on `serveStdio()` (1 MiB — B-L6). */
export const MAX_MCP_LINE_BYTES = 1 * 1024 * 1024;
/** Maximum concurrent in-flight JSON-RPC handlers in `serveStdio()` (B-L6). */
export const MAX_MCP_CONCURRENT_REQUESTS = 8;
/** Maximum queued pending JSON-RPC requests waiting for a concurrency slot (FR-L1). */
export const MAX_MCP_PENDING_REQUESTS = 32;

export type McpStdioOptions = {
  input?: NodeJS.ReadableStream;
  output?: NodeJS.WritableStream;
  maxLineBytes?: number;
  maxConcurrent?: number;
  maxPending?: number;
};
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
      "Performs a scoped HTTP request using a Keyweir vault handle (`secret`). Credentials are injected on the request path and responses are scrubbed to catch accidental leaks (not deliberate exfiltration).",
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
   * Starts reading newline-delimited JSON-RPC 2.0 messages from `input` (default `process.stdin`)
   * with bounded line size, bounded concurrency, bounded pending queue, secret-scrubbed
   * internal errors, stream backpressure, and error cleanup (B-L6, FR-M4, FR-L1).
   */
  serveStdio(io?: McpStdioOptions): { close: () => void } {
    const input = io?.input ?? process.stdin;
    const output = io?.output ?? process.stdout;
    const maxLineBytes = io?.maxLineBytes ?? MAX_MCP_LINE_BYTES;
    const maxConcurrent = io?.maxConcurrent ?? MAX_MCP_CONCURRENT_REQUESTS;
    const maxPending = io?.maxPending ?? MAX_MCP_PENDING_REQUESTS;
    if (!Number.isSafeInteger(maxLineBytes) || maxLineBytes <= 0) {
      throw new Error("Invalid maxLineBytes: must be a positive safe integer.");
    }
    if (!Number.isSafeInteger(maxConcurrent) || maxConcurrent <= 0) {
      throw new Error("Invalid maxConcurrent: must be a positive safe integer.");
    }
    if (!Number.isSafeInteger(maxPending) || maxPending < 0) {
      throw new Error("Invalid maxPending: must be a non-negative safe integer.");
    }

    let chunks: Buffer[] = [];
    let bufferedBytes = 0;
    let discardingOversized = false;
    let closed = false;
    let inputEnded = false;
    let outputBroken = false;
    let inFlight = 0;
    const pendingLines: string[] = [];

    const scrubErrorMessage = (raw: unknown): string => {
      try {
        const msg = raw instanceof Error ? raw.message : "Internal JSON-RPC handler error.";
        const secrets = this.opts.vault.getAllSecretsInternal();
        return new SecretScrubber(secrets).scrub(msg).text;
      } catch {
        // Never emit raw unsanitized exception text if vault or scrubber fails (FR-M4).
        return "Internal JSON-RPC handler error.";
      }
    };

    const writeReply = (payload: Record<string, unknown>) => {
      if (outputBroken || closed) return;
      try {
        output.write(`${JSON.stringify(payload)}\n`);
      } catch {
        outputBroken = true;
      }
    };

    const rejectOversizedLine = () => {
      writeReply({
        jsonrpc: "2.0",
        id: null,
        error: {
          code: -32600,
          message: `Invalid Request: JSON-RPC line exceeded maximum size (${maxLineBytes} bytes).`,
        },
      });
    };

    const rejectOverloadedLine = (trimmed: string) => {
      let reqId: string | number | null = null;
      try {
        const parsed = JSON.parse(trimmed) as unknown;
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          writeReply({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32600, message: "Invalid Request: expected a JSON-RPC object." },
          });
          return;
        }
        const candidate = (parsed as Record<string, unknown>).id;
        if (typeof candidate === "string" || typeof candidate === "number" || candidate === null) {
          reqId = candidate;
        }
      } catch {
        writeReply({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error: invalid JSON-RPC message." },
        });
        return;
      }
      writeReply({
        jsonrpc: "2.0",
        id: reqId,
        error: {
          code: -32000,
          message: `Server overloaded: pending request queue exceeded (${maxPending}).`,
        },
      });
    };

    const drainQueue = () => {
      while (!closed && inFlight < maxConcurrent && pendingLines.length > 0) {
        const line = pendingLines.shift()!;
        inFlight += 1;
        void processLine(line).finally(() => {
          inFlight -= 1;
          drainQueue();
          if (!closed && !inputEnded && inFlight < maxConcurrent && pendingLines.length === 0) {
            if (typeof input.resume === "function") {
              input.resume();
            }
          }
        });
      }
      if (!closed && !inputEnded && (inFlight >= maxConcurrent || pendingLines.length > 0)) {
        if (typeof input.pause === "function") {
          input.pause();
        }
      }
    };

    const processLine = async (trimmed: string): Promise<void> => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        // Never echo raw invalid input back into stdout (B-L6).
        writeReply({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error: invalid JSON-RPC message." },
        });
        return;
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        writeReply({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: "Invalid Request: expected a JSON-RPC object." },
        });
        return;
      }
      const req = parsed as JsonRpcRequest;
      try {
        const reply = await this.handleMessage(req);
        if (reply) {
          writeReply(reply);
        }
      } catch (err) {
        writeReply({
          jsonrpc: "2.0",
          id: req.id ?? null,
          error: { code: -32603, message: scrubErrorMessage(err) },
        });
      }
    };

    const enqueueLine = (rawLine: Buffer) => {
      if (closed) return;
      const trimmed = rawLine.toString("utf8").replace(/\r$/, "").trim();
      if (!trimmed) return;
      // Enforce strict queue cap even when a single chunk bursts thousands of lines (FR-L1).
      if (inFlight >= maxConcurrent && pendingLines.length >= maxPending) {
        rejectOverloadedLine(trimmed);
        return;
      }
      pendingLines.push(trimmed);
      drainQueue();
    };

    const onData = (rawChunk: Buffer | string) => {
      if (closed) return;
      const chunk = typeof rawChunk === "string" ? Buffer.from(rawChunk, "utf8") : rawChunk;
      let offset = 0;
      while (offset < chunk.byteLength) {
        const nlIdx = chunk.indexOf(0x0a, offset);
        const end = nlIdx === -1 ? chunk.byteLength : nlIdx;
        const segment = chunk.subarray(offset, end);

        if (discardingOversized) {
          if (nlIdx !== -1) {
            discardingOversized = false;
            chunks = [];
            bufferedBytes = 0;
            offset = nlIdx + 1;
            continue;
          }
          return;
        }

        if (bufferedBytes + segment.byteLength > maxLineBytes) {
          chunks = [];
          bufferedBytes = 0;
          discardingOversized = nlIdx === -1;
          rejectOversizedLine();
          if (nlIdx === -1) return;
          offset = nlIdx + 1;
          continue;
        }

        if (nlIdx !== -1) {
          const fullLine =
            bufferedBytes === 0
              ? segment
              : Buffer.concat([...chunks, segment], bufferedBytes + segment.byteLength);
          chunks = [];
          bufferedBytes = 0;
          enqueueLine(fullLine);
          offset = nlIdx + 1;
        } else {
          if (segment.byteLength > 0) {
            chunks.push(Buffer.from(segment));
            bufferedBytes += segment.byteLength;
          }
          offset = end;
        }
      }
    };

    const onEnd = () => {
      inputEnded = true;
      if (!closed && !discardingOversized && bufferedBytes > 0) {
        const fullLine = Buffer.concat(chunks, bufferedBytes);
        chunks = [];
        bufferedBytes = 0;
        enqueueLine(fullLine);
      } else {
        chunks = [];
        bufferedBytes = 0;
      }
    };

    const onInputError = () => {
      close();
    };

    const onOutputError = () => {
      outputBroken = true;
      close();
    };

    const close = () => {
      if (closed) return;
      closed = true;
      chunks = [];
      bufferedBytes = 0;
      pendingLines.length = 0;
      input.removeListener("data", onData);
      input.removeListener("end", onEnd);
      input.removeListener("error", onInputError);
      output.removeListener("error", onOutputError);
    };

    input.on("data", onData);
    input.once("end", onEnd);
    input.on("error", onInputError);
    output.on("error", onOutputError);

    return { close };
  }
}

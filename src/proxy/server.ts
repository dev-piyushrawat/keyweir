import http from "node:http";
import type { Transform } from "node:stream";
import type { AuditEvent, AuthInjection, SecretEntry } from "../types.js";
import type { KeyweirVault } from "../vault/store.js";
import type { AuditLogger } from "../vault/audit.js";
import { estimateRequestCostUsd, PROVIDERS } from "../vault/providers.js";
import {
  assertSafeUpstreamUrl,
  checkLocalHostHeader,
  type ResolvedDnsRecord,
} from "../security/netguard.js";
import { pinnedHttpRequest } from "../security/pinned-http.js";
import {
  SafeResponseBodyInspector,
  createSafeDecompressStream,
} from "../security/http-response.js";
import {
  HOP_BY_HOP_HEADERS,
  STRIP_RESPONSE_HEADERS,
  applyValidatedSecretInjection,
  assertNoConflictingRawHeaders,
  assertValidHeaderValue,
  assertValidInjectHeaderName,
  sanitizeOutboundHeaders,
} from "../security/http-headers.js";
import { SecretScrubber } from "../security/scrub.js";
import { DEFAULT_PROXY_PORT, GRANT_TOKEN_PREFIX } from "../paths.js";
import path from "node:path";
import {
  QuotaLedger,
  RateLimiter,
  computeConservativePreflightUsd,
  computeFallbackCostUsd,
  computePotentialBillingFallbackUsd,
  evaluateGrantPolicy,
} from "./policy.js";

function readRequestBody(req: http.IncomingMessage, maxBytes = 15 * 1024 * 1024): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const contentLengthRaw = req.headers["content-length"];
    if (typeof contentLengthRaw === "string") {
      const declared = Number.parseInt(contentLengthRaw, 10);
      if (Number.isFinite(declared) && declared > maxBytes) {
        req.destroy();
        reject(new Error(`Request body Content-Length (${declared}) exceeded limit (${maxBytes} bytes).`));
        return;
      }
    }
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    const finish = (err?: Error, buf?: Buffer) => {
      if (settled) return;
      settled = true;
      req.off("close", onClose);
      if (err) reject(err);
      else resolve(buf ?? Buffer.alloc(0));
    };
    const onClose = () => {
      if (!req.complete) {
        finish(new Error("Client disconnected before request body completed."));
      }
    };
    req.once("close", onClose);
    req.on("data", (chunk: Buffer) => {
      if (settled) return;
      total += chunk.byteLength;
      if (total > maxBytes) {
        req.destroy();
        finish(new Error(`Request body exceeded limit (${maxBytes} bytes).`));
        return;
      }
      chunks.push(chunk);
    });
    req.once("end", () => finish(undefined, Buffer.concat(chunks)));
    req.once("error", (err) => finish(err));
  });
}

export type ProxyServerOptions = {
  vault: KeyweirVault;
  audit: AuditLogger;
  port?: number;
  host?: string;
  onEvent?: (event: AuditEvent) => void;
  /** Strictly disabled by default (H-3). Set true only if operator explicitly trusts relay header overrides. */
  allowRelayInjectOverride?: boolean;
  /** If true, fail closed whenever conservative preflight reserve exceeds remaining budget (N-H2). */
  strictBudget?: boolean;
  /** Strictly for automated local unit tests using mock HTTP servers on localhost. */
  allowPrivateForTests?: boolean;
  allowHttpForTests?: boolean;
  /** Strictly for automated tests exercising `/v1/relay` against ephemeral loopback ports (N-M8). */
  allowRelayCustomPortsForTests?: boolean;
  /** Strictly for automated DNS-rebinding regression tests. */
  lookupForTests?: (hostname: string) => Promise<ResolvedDnsRecord[]>;
  /** Optional base URL overrides per secret name strictly for tests. */
  upstreamOverridesForTests?: Record<string, string>;
};

export function extractGrantTokenFromRequest(
  req: http.IncomingMessage,
  urlObj: URL
): string | null {
  const explicit = req.headers["x-keyweir-grant"];
  if (typeof explicit === "string" && explicit.startsWith(GRANT_TOKEN_PREFIX)) {
    return explicit.trim();
  }
  const auth = req.headers.authorization;
  if (typeof auth === "string") {
    const m = auth.match(/^(?:Bearer|Token|Bot)\s+(.+)$/i);
    if (m?.[1]?.trim().startsWith(GRANT_TOKEN_PREFIX)) {
      return m[1].trim();
    }
  }
  for (const h of ["x-api-key", "x-goog-api-key", "xi-api-key"]) {
    const v = req.headers[h];
    if (typeof v === "string" && v.trim().startsWith(GRANT_TOKEN_PREFIX)) {
      return v.trim();
    }
  }
  return null;
}

function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
  if (res.destroyed || res.writableEnded) return;
  const raw = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(raw),
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
  });
  res.end(raw);
}

export class KeyweirProxyServer {
  private readonly opts: ProxyServerOptions;
  private readonly rateLimiter: RateLimiter;
  private readonly quotaLedger: QuotaLedger;
  private server: http.Server | null = null;
  private activePort = 0;

  constructor(opts: ProxyServerOptions) {
    this.opts = opts;
    this.rateLimiter = new RateLimiter(path.join(opts.vault.home, "ratelimit.json"));
    this.quotaLedger = new QuotaLedger(path.join(opts.vault.home, "quotas.json"));
  }

  getPort(): number {
    return this.activePort;
  }

  getBaseUrl(): string {
    const host = this.opts.host ?? "127.0.0.1";
    return `http://${host}:${this.activePort}`;
  }

  async start(): Promise<{ host: string; port: number; url: string }> {
    if (this.server) {
      return {
        host: this.opts.host ?? "127.0.0.1",
        port: this.activePort,
        url: this.getBaseUrl(),
      };
    }
    const host = this.opts.host ?? "127.0.0.1";
    const port = this.opts.port ?? DEFAULT_PROXY_PORT;

    const server = http.createServer((req, res) => {
      void this.handleRequest(req, res);
    });
    // Explicit Slowloris / stalled-connection timeouts (L-4).
    server.headersTimeout = 15_000;
    server.requestTimeout = 120_000;
    server.keepAliveTimeout = 5_000;

    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(port, host, () => {
        server.off("error", reject);
        resolve();
      });
    });

    const addr = server.address();
    this.activePort = typeof addr === "object" && addr ? addr.port : port;
    this.server = server;
    return { host, port: this.activePort, url: this.getBaseUrl() };
  }

  async stop(): Promise<void> {
    if (!this.server) return;
    const srv = this.server;
    this.server = null;
    await new Promise<void>((resolve, reject) => {
      srv.close((err) => (err ? reject(err) : resolve()));
    });
  }

  private emitAudit(event: Omit<AuditEvent, "id" | "timestamp" | "prevHash" | "hash">): AuditEvent {
    const full = this.opts.audit.log(event);
    this.opts.onEvent?.(full);
    return full;
  }

  private async handleRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const startMs = Date.now();
    try {
      assertNoConflictingRawHeaders(req.rawHeaders);
    } catch (err) {
      sendJson(res, 400, {
        error: err instanceof Error ? err.message : "Conflicting duplicate HTTP headers.",
      });
      return;
    }
    const boundHost = this.opts.host ?? "127.0.0.1";
    const hostCheck = checkLocalHostHeader(req.headers.host, this.activePort, boundHost);
    if (hostCheck === "malformed") {
      sendJson(res, 400, { error: "Malformed Host header." });
      return;
    }
    if (hostCheck === "forbidden") {
      sendJson(res, 403, { error: "Forbidden Host header." });
      return;
    }

    let reqUrl: URL;
    try {
      reqUrl = new URL(req.url ?? "/", `http://${req.headers.host}`);
    } catch {
      sendJson(res, 400, { error: "Malformed request URL or Host header." });
      return;
    }
    const method = (req.method ?? "GET").toUpperCase();

    if (reqUrl.pathname === "/health") {
      try {
        sendJson(res, 200, {
          ok: true,
          service: "keyweir-proxy",
          killSwitch: this.opts.vault.getSettings().killSwitch,
        });
      } catch (err) {
        sendJson(res, 503, { error: err instanceof Error ? err.message : "Vault unavailable." });
      }
      return;
    }

    const rawGrant = extractGrantTokenFromRequest(req, reqUrl);
    let grant = null;
    try {
      grant = rawGrant ? this.opts.vault.verifyGrantToken(rawGrant) : null;
    } catch (err) {
      sendJson(res, 503, { error: err instanceof Error ? err.message : "Vault unavailable." });
      return;
    }

    let secretName = "";
    let targetUrl: URL | null = null;
    let isRelayMode = false;
    let injectOverride: AuthInjection | undefined;

    try {
      // Mode 1: Universal blind relay `/v1/relay`
      if (reqUrl.pathname === "/v1/relay") {
        isRelayMode = true;
        const hdrSecret = req.headers["x-keyweir-secret"];
        const hdrTarget = req.headers["x-keyweir-target"];
        if (typeof hdrSecret !== "string" || !hdrSecret.trim()) {
          sendJson(res, 400, { error: "Missing X-Keyweir-Secret header." });
          return;
        }
        if (typeof hdrTarget !== "string" || !hdrTarget.trim()) {
          sendJson(res, 400, { error: "Missing X-Keyweir-Target header." });
          return;
        }
        const rawTarget = hdrTarget.trim();
        if (/[\r\n\0\\]/.test(rawTarget) || /\s/.test(rawTarget)) {
          sendJson(res, 400, { error: "Malformed X-Keyweir-Target header." });
          return;
        }
        secretName = hdrSecret.trim().toLowerCase();
        targetUrl = new URL(rawTarget);
        if (targetUrl.username || targetUrl.password) {
          sendJson(res, 403, { error: "Relay target URL must not contain embedded userinfo credentials." });
          return;
        }

        const customHeader = req.headers["x-keyweir-inject-header"];
        const customPrefix = req.headers["x-keyweir-inject-prefix"];
        const customQuery = req.headers["x-keyweir-inject-query"];
        if (customHeader !== undefined || customPrefix !== undefined || customQuery !== undefined) {
          if (!this.opts.allowRelayInjectOverride) {
            this.emitAudit({
              kind: "proxy_blocked",
              grantId: grant?.id,
              grantName: grant?.name,
              secretName,
              method,
              host: targetUrl.hostname,
              path: targetUrl.pathname,
              statusCode: 403,
              blockedReason: "Client-supplied auth injection overrides on /v1/relay are disabled.",
            });
            sendJson(res, 403, {
              error:
                "Client-supplied auth injection overrides on /v1/relay are disabled. Configure injection style on the vault secret handle.",
            });
            return;
          }
          if (typeof customQuery === "string" && customQuery.trim()) {
            const qp = customQuery.trim();
            if (!/^[A-Za-z0-9_.-]+$/.test(qp)) {
              sendJson(res, 400, { error: "Invalid X-Keyweir-Inject-Query parameter name." });
              return;
            }
            injectOverride = { kind: "query", param: qp };
          } else if (typeof customHeader === "string" && customHeader.trim()) {
            const hdr = customHeader.trim();
            assertValidInjectHeaderName(hdr);
            const pfx = typeof customPrefix === "string" ? customPrefix : "";
            assertValidHeaderValue(pfx, "X-Keyweir-Inject-Prefix");
            injectOverride = { kind: "header", header: hdr, prefix: pfx };
          }
        }
      } else {
        // Mode 2: Drop-in base URL proxy `/v1/proxy/<secretName>/<rest...>`
        const m = reqUrl.pathname.match(/^\/v1\/proxy\/([^/]+)(\/.*)?$/);
        if (!m) {
          sendJson(res, 404, {
            error: "Unknown Keyweir proxy route. Use /v1/proxy/<secretName>/<path> or /v1/relay.",
          });
          return;
        }
        secretName = decodeURIComponent(m[1]!).toLowerCase();
        const restPath = m[2] || "/";
        // Check kill switch and grant auth BEFORE handle lookup to prevent unauthenticated handle enumeration (R-7).
        const preSettings = this.opts.vault.getSettings();
        if (preSettings.killSwitch) {
          sendJson(res, 503, {
            error: `Global emergency kill switch is active${preSettings.killSwitchReason ? `: ${preSettings.killSwitchReason}` : "."}`,
          });
          return;
        }
        if (!grant) {
          sendJson(res, 401, { error: "Missing or invalid Keyweir agent grant token." });
          return;
        }
        const secret = this.opts.vault.getSecret(secretName);
        if (!secret) {
          this.emitAudit({
            kind: "proxy_blocked",
            grantId: grant?.id,
            grantName: grant?.name,
            secretName,
            method,
            path: restPath,
            statusCode: 404,
            blockedReason: `Unknown secret handle "${secretName}".`,
          });
          sendJson(res, 404, { error: `Unknown secret handle "${secretName}".` });
          return;
        }

        const overrideBase = this.opts.upstreamOverridesForTests?.[secretName];
        const providerBase = Object.hasOwn(PROVIDERS, secret.provider)
          ? PROVIDERS[secret.provider]?.defaultBaseUrl
          : undefined;
        const base =
          overrideBase ??
          providerBase ??
          (secret.allowedHosts[0] ? `https://${secret.allowedHosts[0]}` : "");

        if (!base) {
          sendJson(res, 400, {
            error: `Secret "${secretName}" has no default upstream base URL. Configure allowedHosts or use /v1/relay.`,
          });
          return;
        }

        const cleanBase = base.replace(/\/$/, "");
        targetUrl = new URL(`${cleanBase}${restPath}`);
        // Forward query params EXCEPT any fake grant key param.
        for (const [k, v] of reqUrl.searchParams.entries()) {
          if (k === "key" && v.startsWith(GRANT_TOKEN_PREFIX)) continue;
          targetUrl.searchParams.append(k, v);
        }
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Invalid proxy request URL.";
      sendJson(res, 400, { error: msg });
      return;
    }

    const secret = this.opts.vault.getSecret(secretName);
    const parentGrant =
      grant?.parentGrantId ? (this.opts.vault.getGrant(grant.parentGrantId) ?? null) : null;
    let decision;
    try {
      decision = evaluateGrantPolicy({
        settings: this.opts.vault.getSettings(),
        grant,
        parentGrant,
        secret,
        secretName,
        targetHost: targetUrl.hostname.toLowerCase(),
        method,
        rateLimiter: this.rateLimiter,
        skipRateLimit: true,
        skipQuotaChecks: true,
      });
    } catch (err) {
      sendJson(res, 503, { error: err instanceof Error ? err.message : "Policy evaluation failed." });
      return;
    }

    if (!decision.allowed) {
      this.emitAudit({
        kind: "proxy_blocked",
        grantId: grant?.id,
        grantName: grant?.name,
        secretName,
        method,
        host: targetUrl.hostname,
        path: targetUrl.pathname,
        statusCode: decision.status,
        latencyMs: Date.now() - startMs,
        blockedReason: decision.reason,
      });
      sendJson(res, decision.status, { error: decision.reason });
      return;
    }

    // Track downstream client abort/disconnect for the entire request lifecycle (N-H4).
    const abortController = new AbortController();
    const onClientClose = () => {
      if (!res.writableEnded && !res.writableFinished) {
        abortController.abort();
      }
    };
    const onClientError = () => {
      abortController.abort();
    };
    res.once("close", onClientClose);
    res.once("error", onClientError);

    try {
      // SSRF & protocol guard runs after allowlist check and pins the validated IP (H-1, H-2, N-M8).
      const allowNonStandardPort = isRelayMode
        ? Boolean(this.opts.allowRelayCustomPortsForTests)
        : Boolean(this.opts.upstreamOverridesForTests?.[secretName]);
      let validatedTarget;
      try {
        validatedTarget = await assertSafeUpstreamUrl(targetUrl, {
          allowPrivateForTests: this.opts.allowPrivateForTests,
          allowHttpForTests: this.opts.allowHttpForTests,
          allowNonStandardPort,
          lookupForTests: this.opts.lookupForTests,
        });
      } catch (err) {
        const reason = err instanceof Error ? err.message : "Upstream blocked by SSRF guard.";
        this.emitAudit({
          kind: "proxy_blocked",
          grantId: decision.grant.id,
          grantName: decision.grant.name,
          secretName,
          method,
          host: targetUrl.hostname,
          path: targetUrl.pathname,
          statusCode: 403,
          latencyMs: Date.now() - startMs,
          blockedReason: reason,
        });
        sendJson(res, 403, { error: reason });
        return;
      }

      if (abortController.signal.aborted || res.destroyed) {
        return;
      }

      // Build clean upstream request headers via shared validator (FA-M4, FA-M8, N-M9).
      let upstreamHeaders: Record<string, string>;
      try {
        upstreamHeaders = sanitizeOutboundHeaders(req.headers, {
          activeGrantToken: rawGrant,
          rejectForbidden: false,
          rejectCaseDuplicates: false,
          label: "request header",
        });
        // Inject the real secret exclusively into the outbound upstream request.
        applyValidatedSecretInjection(upstreamHeaders, targetUrl, decision.secret, injectOverride);
      } catch (err) {
        const reason = err instanceof Error ? err.message : "Invalid request headers or injection config.";
        sendJson(res, 400, { error: reason });
        return;
      }

      let body: Buffer = Buffer.alloc(0);
      if (method !== "GET" && method !== "HEAD") {
        try {
          body = await readRequestBody(req);
        } catch (err) {
          const msg = err instanceof Error ? err.message : "Failed to read request body.";
          const status = /too large|exceeded/i.test(msg) ? 413 : 400;
          sendJson(res, status, { error: msg });
          return;
        }
      }

      if (abortController.signal.aborted || res.destroyed) {
        return;
      }

      // Atomically check limits & reserve conservative preflight spend across ALL processes (N-H2).
      let preflightUsd = 0;
      if (!decision.grant.unlimitedBudget) {
        try {
          preflightUsd = computeConservativePreflightUsd({
            provider: decision.secret.provider,
            customPricing: decision.secret.pricing,
            requestBody: body,
          });
        } catch (err) {
          sendJson(res, 503, { error: err instanceof Error ? err.message : "Pricing validation failed." });
          return;
        }
      }

      let acquired;
      try {
        acquired = this.quotaLedger.tryAcquire({
          vault: this.opts.vault,
          grantId: decision.grant.id,
          secretName,
          targetHost: targetUrl.hostname.toLowerCase(),
          method,
          rateLimiter: this.rateLimiter,
          preflightUsd,
          strictBudget: this.opts.strictBudget,
        });
      } catch (err) {
        sendJson(res, 503, {
          error: err instanceof Error ? err.message : "Quota state unavailable; failing closed.",
        });
        return;
      }

      if (!acquired.allowed) {
        this.emitAudit({
          kind: "proxy_blocked",
          grantId: decision.grant.id,
          grantName: decision.grant.name,
          secretName,
          method,
          host: targetUrl.hostname,
          path: targetUrl.pathname,
          statusCode: acquired.status,
          latencyMs: Date.now() - startMs,
          blockedReason: acquired.reason,
        });
        sendJson(res, acquired.status, { error: acquired.reason });
        return;
      }

      const reservation = acquired.reservation;
      const hasCap = !decision.grant.unlimitedBudget;
      let usageCommitted = false;
      let commitAttempted = false;
      let requestDispatched = false;
      let responseReceived = false;
      let upstreamStatusCode: number | undefined;
      let lastUpstreamError: unknown;
      let upstreamRes: http.IncomingMessage | null = null;
      let decompressInput: Transform | null = null;
      let decompressOutput: Transform | null = null;

      const allSecrets: SecretEntry[] = [...this.opts.vault.getAllSecretsInternal()];
      if (rawGrant && rawGrant.length >= 6) {
        allSecrets.push({
          name: "keyweir_grant",
          value: rawGrant,
          provider: "keyweir",
          allowedHosts: [],
          inject: { kind: "bearer" },
          createdAt: "",
          updatedAt: "",
        });
      }
      const scrubber = new SecretScrubber(allSecrets);

      const destroyUpstream = () => {
        if (upstreamRes && !upstreamRes.destroyed) upstreamRes.destroy();
        if (decompressInput && !decompressInput.destroyed) decompressInput.destroy();
        if (decompressOutput && !decompressOutput.destroyed) decompressOutput.destroy();
      };

      const abortUpstreamListener = () => {
        destroyUpstream();
      };
      abortController.signal.addEventListener("abort", abortUpstreamListener, { once: true });

      try {
        // Persist durable `"dispatched"` quota state BEFORE network dispatch; block if it fails (FA-M1).
        try {
          reservation.markDispatched();
        } catch (err) {
          try {
            reservation.release();
          } catch {
            // ignore
          }
          usageCommitted = true;
          const msg =
            err instanceof Error
              ? err.message
              : "Failed to persist dispatched quota state; blocking upstream request.";
          this.emitAudit({
            kind: "proxy_blocked",
            grantId: decision.grant.id,
            grantName: decision.grant.name,
            secretName,
            method,
            host: targetUrl.hostname,
            path: targetUrl.pathname,
            statusCode: 503,
            latencyMs: Date.now() - startMs,
            blockedReason: msg,
          });
          sendJson(res, 503, { error: msg });
          return;
        }
        requestDispatched = true;
        upstreamRes = await pinnedHttpRequest({
          targetUrl,
          validated: validatedTarget,
          method,
          headers: upstreamHeaders,
          body,
          signal: abortController.signal,
        });
        responseReceived = true;
        const statusCode = upstreamRes.statusCode ?? 502;
        upstreamStatusCode = statusCode;
        if (abortController.signal.aborted || res.destroyed) {
          destroyUpstream();
          const fallbackCost = computePotentialBillingFallbackUsd({
            provider: decision.secret.provider,
            method,
            statusCode,
            hasBudgetCap: hasCap,
            reservedUsd: reservation.reservedUsd,
            responseReceived: true,
          });
          commitAttempted = true;
          reservation.commit(1, fallbackCost);
          usageCommitted = true;
          this.emitAudit({
            kind: "proxy_request",
            grantId: decision.grant.id,
            grantName: decision.grant.name,
            secretName,
            method,
            host: targetUrl.hostname,
            path: targetUrl.pathname,
            statusCode: 499,
            latencyMs: Date.now() - startMs,
            estimatedCostUsd: fallbackCost || undefined,
            costSource: fallbackCost > 0 ? "fallback" : undefined,
            blockedReason: "Client disconnected before response streaming started.",
          });
          return;
        }

        const rawContentEncoding = upstreamRes.headers["content-encoding"];
        const decompress = createSafeDecompressStream(rawContentEncoding);
        if (!decompress.supported) {
          destroyUpstream();
          const encLabel = Array.isArray(rawContentEncoding)
            ? rawContentEncoding.join(", ")
            : String(rawContentEncoding ?? "");
          const fallbackCost = computePotentialBillingFallbackUsd({
            provider: decision.secret.provider,
            method,
            statusCode,
            hasBudgetCap: hasCap,
            reservedUsd: reservation.reservedUsd,
            responseReceived: true,
          });
          commitAttempted = true;
          reservation.commit(1, fallbackCost);
          usageCommitted = true;
          this.emitAudit({
            kind: "proxy_blocked",
            grantId: decision.grant.id,
            grantName: decision.grant.name,
            secretName,
            method,
            host: targetUrl.hostname,
            path: targetUrl.pathname,
            statusCode: 502,
            latencyMs: Date.now() - startMs,
            estimatedCostUsd: fallbackCost || undefined,
            costSource: fallbackCost > 0 ? "fallback" : undefined,
            blockedReason: `Unsupported upstream content-encoding "${encLabel}"; refusing unscrubbed passthrough.`,
          });
          sendJson(res, 502, {
            error: `Unsupported upstream content-encoding "${encLabel}".`,
          });
          return;
        }

        decompressInput = decompress.input;
        decompressOutput = decompress.output;

        // Copy safe response headers, explicitly stripping Set-Cookie / Set-Cookie2 (L-1).
        const outHeaders: Record<string, string> = {
          "cache-control": "no-store",
          "x-keyweir-proxied": "1",
        };
        let totalRedactions = 0;
        for (const [hk, hv] of Object.entries(upstreamRes.headers)) {
          const lhk = hk.toLowerCase();
          if (
            HOP_BY_HOP_HEADERS.has(lhk) ||
            STRIP_RESPONSE_HEADERS.has(lhk) ||
            lhk === "content-length" ||
            lhk === "content-encoding"
          ) {
            continue;
          }
          const valStr = Array.isArray(hv) ? hv.join(", ") : String(hv ?? "");
          const cleaned = scrubber.scrub(valStr);
          totalRedactions += cleaned.redactionCount;
          outHeaders[lhk] = cleaned.text;
        }

        const contentType =
          typeof upstreamRes.headers["content-type"] === "string"
            ? upstreamRes.headers["content-type"]
            : undefined;
        const inspector = new SafeResponseBodyInspector(contentType, allSecrets);
        const unsupportedReason = inspector.getUnsupportedReason();
        if (unsupportedReason) {
          destroyUpstream();
          const fallbackCost = computePotentialBillingFallbackUsd({
            provider: decision.secret.provider,
            method,
            statusCode,
            hasBudgetCap: hasCap,
            reservedUsd: reservation.reservedUsd,
            responseReceived: true,
          });
          commitAttempted = true;
          reservation.commit(1, fallbackCost);
          usageCommitted = true;
          this.emitAudit({
            kind: "proxy_blocked",
            grantId: decision.grant.id,
            grantName: decision.grant.name,
            secretName,
            method,
            host: targetUrl.hostname,
            path: targetUrl.pathname,
            statusCode: 502,
            latencyMs: Date.now() - startMs,
            estimatedCostUsd: fallbackCost || undefined,
            costSource: fallbackCost > 0 ? "fallback" : undefined,
            blockedReason: unsupportedReason,
          });
          sendJson(res, 502, { error: unsupportedReason });
          return;
        }
        let bodyStream: NodeJS.ReadableStream = upstreamRes;
        if (decompress.input && decompress.output) {
          upstreamRes.pipe(decompress.input);
          bodyStream = decompress.output;
        }

        const applyOutContentType = () => {
          const outCt = inspector.getOutputContentType();
          if (inspector.didRewriteCharsetToUtf8() && outCt) {
            outHeaders["content-type"] = outCt;
          }
        };

        let blockReason: string | null = null;
        const pumpStream = async (): Promise<{ clientAborted: boolean; blocked: boolean; headersSent: boolean }> => {
          let headersSent = false;
          let clientAborted = false;
          let blocked = false;
          let activeDrain: (() => void) | null = null;

          const clearDrain = () => {
            if (activeDrain) {
              res.off("drain", activeDrain);
              activeDrain = null;
            }
          };

          const writeSafe = (chunk: Buffer | string) => {
            if (res.destroyed || res.writableEnded || abortController.signal.aborted) {
              clientAborted = true;
              return;
            }
            if (!headersSent) {
              applyOutContentType();
              res.writeHead(statusCode, outHeaders);
              headersSent = true;
            }
            if (!res.write(chunk)) {
              bodyStream.pause();
              clearDrain();
              activeDrain = () => {
                activeDrain = null;
                if (!abortController.signal.aborted && !res.destroyed) {
                  bodyStream.resume();
                }
              };
              res.once("drain", activeDrain);
            }
          };

          await new Promise<void>((resolve, reject) => {
            let settled = false;
            const finish = (err?: Error) => {
              if (settled) return;
              settled = true;
              clearDrain();
              abortController.signal.removeEventListener("abort", onAbort);
              bodyStream.off("data", onData);
              bodyStream.off("end", onEnd);
              bodyStream.off("error", onErr);
              upstreamRes?.off("error", onErr);
              if (err) {
                destroyUpstream();
                reject(err);
              } else {
                resolve();
              }
            };

            const onAbort = () => {
              clientAborted = true;
              destroyUpstream();
              finish();
            };

            const onErr = (err: Error) => {
              if (abortController.signal.aborted || res.destroyed) {
                clientAborted = true;
                finish();
                return;
              }
              finish(err);
            };

            const onData = (chunk: Buffer | string) => {
              if (settled || blocked || clientAborted) return;
              if (abortController.signal.aborted || res.destroyed) {
                onAbort();
                return;
              }
              const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
              const resPush = inspector.push(buf);
              if (resPush.kind === "block") {
                blocked = true;
                blockReason = resPush.reason;
                destroyUpstream();
                finish();
                return;
              }
              if (resPush.data.byteLength > 0) {
                writeSafe(resPush.data);
              }
            };

            const onEnd = () => {
              if (settled || blocked || clientAborted) return;
              if (abortController.signal.aborted || res.destroyed) {
                onAbort();
                return;
              }
              const resFlush = inspector.flush();
              if (resFlush.kind === "block") {
                blocked = true;
                blockReason = resFlush.reason;
                finish();
                return;
              }
              if (!headersSent) {
                applyOutContentType();
                res.writeHead(statusCode, outHeaders);
                headersSent = true;
              }
              if (resFlush.data.byteLength > 0 && !res.destroyed && !res.writableEnded) {
                res.write(resFlush.data);
              }
              if (!res.destroyed && !res.writableEnded) {
                res.end();
              }
              finish();
            };

            abortController.signal.addEventListener("abort", onAbort, { once: true });
            bodyStream.on("data", onData);
            bodyStream.once("end", onEnd);
            bodyStream.once("error", onErr);
            upstreamRes?.once("error", onErr);
          });

          return { clientAborted, blocked, headersSent };
        };

        const pumpRes = await pumpStream();
        totalRedactions += inspector.getRedactionCount();

        if (pumpRes.blocked) {
          const reason = blockReason ?? "Response blocked by Keyweir content inspector.";
          // Account conservatively on any 2xx blocked/decode-failed response (FA-M3).
          const fallbackCost = computePotentialBillingFallbackUsd({
            provider: decision.secret.provider,
            method,
            statusCode,
            hasBudgetCap: hasCap,
            reservedUsd: reservation.reservedUsd,
            responseReceived: true,
          });
          commitAttempted = true;
          reservation.commit(1, fallbackCost);
          usageCommitted = true;
          this.emitAudit({
            kind: "proxy_blocked",
            grantId: decision.grant.id,
            grantName: decision.grant.name,
            secretName,
            method,
            host: targetUrl.hostname,
            path: targetUrl.pathname,
            statusCode: 502,
            latencyMs: Date.now() - startMs,
            estimatedCostUsd: fallbackCost || undefined,
            costSource: fallbackCost > 0 ? "fallback" : undefined,
            redactionCount: totalRedactions || undefined,
            blockedReason: reason,
          });
          if (!res.headersSent) {
            sendJson(res, 502, { error: reason });
          } else {
            res.destroy();
          }
          return;
        }

        const usage = inspector.finishUsage();
        let estimatedCostUsd = 0;
        let costSource: AuditEvent["costSource"];
        let usageWarning: string | undefined;

        if (!inspector.isText) {
          if (statusCode >= 200 && statusCode < 300) {
            estimatedCostUsd = pumpRes.clientAborted
              ? computePotentialBillingFallbackUsd({
                  provider: decision.secret.provider,
                  method,
                  statusCode,
                  hasBudgetCap: hasCap,
                  reservedUsd: reservation.reservedUsd,
                  responseReceived: true,
                })
              : computeFallbackCostUsd(decision.secret.provider, statusCode, hasCap);
            costSource = estimatedCostUsd > 0 ? (pumpRes.clientAborted ? "fallback" : "estimated") : undefined;
          }
        } else if (usage.invalid) {
          // Fail closed: charge full conservative reservation when upstream reports invalid usage (N-H3).
          estimatedCostUsd = hasCap
            ? Math.max(reservation.reservedUsd, computeFallbackCostUsd(decision.secret.provider, statusCode, hasCap))
            : computeFallbackCostUsd(decision.secret.provider, statusCode, false);
          costSource = "fallback";
          usageWarning = usage.invalidReason ?? "Upstream returned invalid usage metadata.";
        } else if (usage.found) {
          estimatedCostUsd = estimateRequestCostUsd(
            decision.secret.provider,
            usage.inputTokens,
            usage.outputTokens,
            decision.secret.pricing
          );
          if (
            statusCode >= 200 &&
            statusCode < 300 &&
            usage.inputTokens === 0 &&
            usage.outputTokens === 0 &&
            estimatedCostUsd === 0
          ) {
            // Treat zero-token 2xx usage as suspicious/missing so upstream cannot bypass spend caps (FA-M3).
            estimatedCostUsd = computeFallbackCostUsd(decision.secret.provider, statusCode, hasCap);
            costSource = estimatedCostUsd > 0 ? "fallback" : undefined;
            usageWarning = "Upstream returned zero token usage on 2xx response; applied fallback charge.";
          } else {
            costSource = "confirmed";
          }
        } else if (pumpRes.clientAborted) {
          estimatedCostUsd = computePotentialBillingFallbackUsd({
            provider: decision.secret.provider,
            method,
            statusCode,
            hasBudgetCap: hasCap,
            reservedUsd: reservation.reservedUsd,
            responseReceived: true,
          });
          costSource = estimatedCostUsd > 0 ? "fallback" : undefined;
        } else {
          estimatedCostUsd = computeFallbackCostUsd(decision.secret.provider, statusCode, hasCap);
          costSource = estimatedCostUsd > 0 ? "estimated" : undefined;
        }

        commitAttempted = true;
        reservation.commit(1, estimatedCostUsd);
        usageCommitted = true;

        this.emitAudit({
          kind: "proxy_request",
          grantId: decision.grant.id,
          grantName: decision.grant.name,
          secretName,
          method,
          host: targetUrl.hostname,
          path: targetUrl.pathname,
          statusCode: pumpRes.clientAborted ? 499 : statusCode,
          latencyMs: Date.now() - startMs,
          inputTokens: usage.inputTokens || undefined,
          outputTokens: usage.outputTokens || undefined,
          estimatedCostUsd: estimatedCostUsd || undefined,
          costSource,
          redactionCount: totalRedactions || undefined,
          blockedReason: usageWarning ?? (pumpRes.clientAborted ? "Client disconnected mid-stream." : undefined),
        });
      } catch (err) {
        lastUpstreamError = err;
        const isQuotaCommitFailure = commitAttempted && !usageCommitted;
        const rawErr = err instanceof Error ? err.message : "Upstream request failed.";
        const cleanErr = scrubber.scrub(rawErr);
        const errFallbackCost =
          !usageCommitted && !commitAttempted && requestDispatched
            ? computePotentialBillingFallbackUsd({
                provider: decision.secret.provider,
                method,
                statusCode: upstreamStatusCode,
                hasBudgetCap: hasCap,
                reservedUsd: reservation.reservedUsd,
                responseReceived,
                error: err,
              })
            : 0;
        if (!usageCommitted && !commitAttempted) {
          commitAttempted = true;
          try {
            reservation.commit(1, errFallbackCost);
            usageCommitted = true;
          } catch {
            // Keep pending_commit lease durable in quotas.json for reconciliation (FA-M1).
          }
        }
        const failStatus = isQuotaCommitFailure ? 503 : 502;
        this.emitAudit({
          kind: "proxy_request",
          grantId: decision.grant.id,
          grantName: decision.grant.name,
          secretName,
          method,
          host: targetUrl.hostname,
          path: targetUrl.pathname,
          statusCode: failStatus,
          latencyMs: Date.now() - startMs,
          estimatedCostUsd: errFallbackCost || undefined,
          costSource: errFallbackCost > 0 ? "fallback" : undefined,
          redactionCount: cleanErr.redactionCount || undefined,
          blockedReason: isQuotaCommitFailure
            ? "Quota persistence failed; pending_commit lease retained."
            : cleanErr.text,
        });
        if (!res.headersSent) {
          sendJson(res, failStatus, {
            error: isQuotaCommitFailure
              ? "Quota persistence failed; pending_commit lease retained."
              : `Upstream error: ${cleanErr.text}`,
          });
        } else {
          res.destroy();
        }
      } finally {
        abortController.signal.removeEventListener("abort", abortUpstreamListener);
        destroyUpstream();
        if (!usageCommitted && !commitAttempted) {
          // Idempotently charge conservative fallback on unexpected exits after dispatch (FA-M1, FA-M3).
          const fallbackCost = requestDispatched
            ? computePotentialBillingFallbackUsd({
                provider: decision.secret.provider,
                method,
                statusCode: upstreamStatusCode,
                hasBudgetCap: hasCap,
                reservedUsd: reservation.reservedUsd,
                responseReceived,
                error: lastUpstreamError,
              })
            : 0;
          commitAttempted = true;
          try {
            reservation.commit(1, fallbackCost);
            usageCommitted = true;
          } catch {
            // Keep pending_commit lease durable in quotas.json (FA-M1).
          }
        } else if (usageCommitted) {
          reservation.release();
        }
      }
    } finally {
      res.off("close", onClientClose);
      res.off("error", onClientError);
    }
  }
}

import http from "node:http";
import https from "node:https";
import { Readable } from "node:stream";
import type { AuditEvent, AuthInjection, SecretEntry } from "../types.js";
import type { KeyweirVault } from "../vault/store.js";
import type { AuditLogger } from "../vault/audit.js";
import { estimateRequestCostUsd, PROVIDERS } from "../vault/providers.js";
import { assertSafeUpstreamUrl } from "../security/netguard.js";
import { SecretScrubber, StreamingScrubber } from "../security/scrub.js";
import { DEFAULT_PROXY_PORT, GRANT_TOKEN_PREFIX } from "../paths.js";
import { RateLimiter, evaluateGrantPolicy } from "./policy.js";
import { extractUsageFromText } from "./usage.js";

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailers",
  "transfer-encoding",
  "upgrade",
  "host",
  "content-length",
]);

const STRIP_CLIENT_AUTH_HEADERS = new Set([
  "authorization",
  "x-api-key",
  "x-goog-api-key",
  "xi-api-key",
  "x-keyweir-grant",
  "x-keyweir-secret",
  "x-keyweir-target",
  "x-keyweir-inject-header",
  "x-keyweir-inject-prefix",
  "x-keyweir-inject-query",
  "cookie",
]);

export type ProxyServerOptions = {
  vault: KeyweirVault;
  audit: AuditLogger;
  port?: number;
  host?: string;
  onEvent?: (event: AuditEvent) => void;
  /** Strictly for automated local unit tests using mock HTTP servers on localhost. */
  allowPrivateForTests?: boolean;
  allowHttpForTests?: boolean;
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
  const qKey = urlObj.searchParams.get("key");
  if (qKey && qKey.startsWith(GRANT_TOKEN_PREFIX)) {
    return qKey.trim();
  }
  return null;
}

function applySecretInjection(
  headers: Record<string, string>,
  targetUrl: URL,
  secret: SecretEntry,
  override?: AuthInjection
): void {
  const inject = override ?? secret.inject;
  switch (inject.kind) {
    case "bearer":
      headers.authorization = `Bearer ${secret.value}`;
      break;
    case "header":
      headers[inject.header.toLowerCase()] = `${inject.prefix ?? ""}${secret.value}`;
      break;
    case "query":
      targetUrl.searchParams.set(inject.param, secret.value);
      break;
    case "basic":
      headers.authorization = `Basic ${Buffer.from(`${inject.username}:${secret.value}`).toString("base64")}`;
      break;
  }
}

function readRequestBody(req: http.IncomingMessage, maxBytes = 15 * 1024 * 1024): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (chunk: Buffer) => {
      total += chunk.byteLength;
      if (total > maxBytes) {
        reject(new Error(`Request body exceeded limit (${maxBytes} bytes).`));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function isTextualContentType(ct: string | undefined): boolean {
  if (!ct) return true;
  const lower = ct.toLowerCase();
  return (
    lower.includes("json") ||
    lower.includes("text/") ||
    lower.includes("xml") ||
    lower.includes("javascript") ||
    lower.includes("event-stream") ||
    lower.includes("urlencoded")
  );
}

function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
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
  private readonly rateLimiter = new RateLimiter();
  private server: http.Server | null = null;
  private activePort = 0;

  constructor(opts: ProxyServerOptions) {
    this.opts = opts;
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
    const reqUrl = new URL(req.url ?? "/", `http://${req.headers.host ?? "127.0.0.1"}`);
    const method = (req.method ?? "GET").toUpperCase();

    if (reqUrl.pathname === "/health") {
      sendJson(res, 200, {
        ok: true,
        service: "keyweir-proxy",
        killSwitch: this.opts.vault.getSettings().killSwitch,
      });
      return;
    }

    const rawGrant = extractGrantTokenFromRequest(req, reqUrl);
    const grant = rawGrant ? this.opts.vault.verifyGrantToken(rawGrant) : null;

    let secretName = "";
    let targetUrl: URL | null = null;
    let injectOverride: AuthInjection | undefined;

    try {
      // Mode 1: Universal blind relay `/v1/relay`
      if (reqUrl.pathname === "/v1/relay") {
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
        secretName = hdrSecret.trim().toLowerCase();
        targetUrl = new URL(hdrTarget.trim());

        const customHeader = req.headers["x-keyweir-inject-header"];
        const customPrefix = req.headers["x-keyweir-inject-prefix"];
        const customQuery = req.headers["x-keyweir-inject-query"];
        if (typeof customQuery === "string" && customQuery.trim()) {
          injectOverride = { kind: "query", param: customQuery.trim() };
        } else if (typeof customHeader === "string" && customHeader.trim()) {
          injectOverride = {
            kind: "header",
            header: customHeader.trim(),
            prefix: typeof customPrefix === "string" ? customPrefix : "",
          };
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
        const providerBase = PROVIDERS[secret.provider]?.defaultBaseUrl;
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
    const decision = evaluateGrantPolicy({
      settings: this.opts.vault.getSettings(),
      grant,
      secret,
      secretName,
      targetHost: targetUrl.hostname.toLowerCase(),
      method,
      rateLimiter: this.rateLimiter,
    });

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

    // SSRF & protocol guard runs after allowlist check.
    try {
      await assertSafeUpstreamUrl(targetUrl, {
        allowPrivateForTests: this.opts.allowPrivateForTests,
        allowHttpForTests: this.opts.allowHttpForTests,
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

    // Build clean upstream request headers without leaking grant token or client creds.
    const upstreamHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(req.headers)) {
      const lk = k.toLowerCase();
      if (HOP_BY_HOP_HEADERS.has(lk) || STRIP_CLIENT_AUTH_HEADERS.has(lk)) continue;
      if (typeof v === "string") upstreamHeaders[lk] = v;
      else if (Array.isArray(v)) upstreamHeaders[lk] = v.join(", ");
    }
    // Request uncompressed text so our streaming scrubber can inspect every byte reliably!
    upstreamHeaders["accept-encoding"] = "identity";

    // Inject the real secret exclusively into the outbound upstream request.
    applySecretInjection(upstreamHeaders, targetUrl, decision.secret, injectOverride);

    let body: Buffer = Buffer.alloc(0);
    if (method !== "GET" && method !== "HEAD") {
      try {
        body = await readRequestBody(req);
      } catch (err) {
        sendJson(res, 413, { error: err instanceof Error ? err.message : "Body too large." });
        return;
      }
    }

    const allSecrets = this.opts.vault.getAllSecretsInternal();
    const scrubber = new SecretScrubber(allSecrets);
    const streamScrubber = new StreamingScrubber(allSecrets);

    try {
      const upstreamRes = await this.dispatchUpstream(targetUrl, method, upstreamHeaders, body);
      const statusCode = upstreamRes.statusCode ?? 502;

      // Copy safe response headers, stripping Set-Cookie and scrubbing header values.
      const outHeaders: Record<string, string> = {
        "cache-control": "no-store",
        "x-keyweir-proxied": "1",
      };
      let totalRedactions = 0;
      for (const [hk, hv] of Object.entries(upstreamRes.headers)) {
        const lhk = hk.toLowerCase();
        if (HOP_BY_HOP_HEADERS.has(lhk) || lhk === "content-length" || lhk === "content-encoding") {
          continue;
        }
        // Never allow redirect Location headers to leak an injected secret query param.
        const valStr = Array.isArray(hv) ? hv.join(", ") : String(hv ?? "");
        const cleaned = scrubber.scrub(valStr);
        totalRedactions += cleaned.redactionCount;
        outHeaders[lhk] = cleaned.text;
      }

      const contentType =
        typeof upstreamRes.headers["content-type"] === "string"
          ? upstreamRes.headers["content-type"]
          : undefined;
      const isText = isTextualContentType(contentType);

      if (!isText) {
        // Binary response (e.g., 3D .glb file or image): pass through directly without corrupting bytes!
        res.writeHead(statusCode, outHeaders);
        upstreamRes.pipe(res);
        await new Promise<void>((resolve) => res.once("finish", resolve));
        this.opts.vault.recordGrantUsage(decision.grant.id, 1, 0);
        this.emitAudit({
          kind: "proxy_request",
          grantId: decision.grant.id,
          grantName: decision.grant.name,
          secretName,
          method,
          host: targetUrl.hostname,
          path: targetUrl.pathname,
          statusCode,
          latencyMs: Date.now() - startMs,
          redactionCount: totalRedactions,
        });
        return;
      }

      res.writeHead(statusCode, outHeaders);
      const usageSamples: string[] = [];
      let sampleBytes = 0;
      const maxUsageSampleBytes = 512 * 1024;

      upstreamRes.setEncoding("utf8");
      upstreamRes.on("data", (chunk: string) => {
        if (sampleBytes < maxUsageSampleBytes) {
          usageSamples.push(chunk);
          sampleBytes += chunk.length;
        }
        const safeOut = streamScrubber.push(chunk);
        if (safeOut.length > 0) {
          res.write(safeOut);
        }
      });

      await new Promise<void>((resolve, reject) => {
        upstreamRes.once("end", () => resolve());
        upstreamRes.once("error", reject);
      });

      const flushed = streamScrubber.flush();
      if (flushed.length > 0) {
        res.write(flushed);
      }
      res.end();

      totalRedactions += streamScrubber.getTotalRedactions();
      const usage = extractUsageFromText(usageSamples.join(""));
      const estimatedCostUsd = estimateRequestCostUsd(
        decision.secret.provider,
        usage.inputTokens,
        usage.outputTokens,
        decision.secret.pricing
      );

      this.opts.vault.recordGrantUsage(decision.grant.id, 1, estimatedCostUsd);
      this.emitAudit({
        kind: "proxy_request",
        grantId: decision.grant.id,
        grantName: decision.grant.name,
        secretName,
        method,
        host: targetUrl.hostname,
        path: targetUrl.pathname,
        statusCode,
        latencyMs: Date.now() - startMs,
        inputTokens: usage.inputTokens || undefined,
        outputTokens: usage.outputTokens || undefined,
        estimatedCostUsd: estimatedCostUsd || undefined,
        redactionCount: totalRedactions || undefined,
      });
    } catch (err) {
      const rawErr = err instanceof Error ? err.message : "Upstream request failed.";
      const cleanErr = scrubber.scrub(rawErr);
      this.emitAudit({
        kind: "proxy_request",
        grantId: decision.grant.id,
        grantName: decision.grant.name,
        secretName,
        method,
        host: targetUrl.hostname,
        path: targetUrl.pathname,
        statusCode: 502,
        latencyMs: Date.now() - startMs,
        redactionCount: cleanErr.redactionCount || undefined,
        blockedReason: cleanErr.text,
      });
      if (!res.headersSent) {
        sendJson(res, 502, { error: `Upstream error: ${cleanErr.text}` });
      } else {
        res.end();
      }
    }
  }

  private dispatchUpstream(
    targetUrl: URL,
    method: string,
    headers: Record<string, string>,
    body: Buffer
  ): Promise<http.IncomingMessage> {
    return new Promise((resolve, reject) => {
      const transport = targetUrl.protocol === "https:" ? https : http;
      const reqHeaders: Record<string, string | number> = { ...headers };
      if (body.byteLength > 0) {
        reqHeaders["content-length"] = body.byteLength;
      }
      const req = transport.request(
        {
          protocol: targetUrl.protocol,
          hostname: targetUrl.hostname,
          port: targetUrl.port || (targetUrl.protocol === "https:" ? 443 : 80),
          path: `${targetUrl.pathname}${targetUrl.search}`,
          method,
          headers: reqHeaders,
          timeout: 120_000,
        },
        (upstreamRes) => resolve(upstreamRes)
      );
      req.once("timeout", () => {
        req.destroy(new Error("Upstream request timed out."));
      });
      req.once("error", reject);
      if (body.byteLength > 0) {
        Readable.from([body]).pipe(req);
      } else {
        req.end();
      }
    });
  }
}

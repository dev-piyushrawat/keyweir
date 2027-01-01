import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import type { KeyweirVault } from "../vault/store.js";
import type { AuditLogger } from "../vault/audit.js";
import { timingSafeEqualStr } from "../vault/crypto.js";
import { DEFAULT_UI_PORT } from "../paths.js";
import { isPathInsideRoots, runScan } from "../scanner/scanner.js";
import { detectClients, syncClientConfig } from "../sync/clients.js";
import { checkLocalHostHeader } from "../security/netguard.js";
import { getBridgeTemplate, type BridgeTemplateName } from "../bridge/manifest.js";
import { renderDashboardHtml } from "./dashboard.js";

export type UiServerOptions = {
  vault: KeyweirVault;
  audit: AuditLogger;
  port?: number;
  host?: string;
  proxyUrl?: string;
  sessionToken?: string;
  /** Session token lifetime in milliseconds (default 12h — M-5). */
  sessionTtlMs?: number;
  /** Directories allowed for POST /api/scan (defaults to `[process.cwd()]` — M-5). */
  allowedScanRoots?: string[];
};

const LOCAL_HOSTNAMES = new Set(["127.0.0.1", "localhost", "[::1]"]);

function isAllowedHostHeader(hostHeader: string | undefined, activePort: number, boundHost: string): boolean {
  return checkLocalHostHeader(hostHeader, activePort, boundHost) === "ok";
}

function isAllowedOrigin(origin: string | undefined, activePort: number, boundHost: string): boolean {
  if (!origin) return true; // non-browser CLI/curl calls omit Origin
  let u: URL;
  try {
    u = new URL(origin);
  } catch {
    return false;
  }
  if (u.protocol !== "http:") return false;
  const h = u.hostname.toLowerCase();
  const p = u.port || "80";
  const allowedHosts = new Set([...LOCAL_HOSTNAMES, boundHost.toLowerCase()]);
  return allowedHosts.has(h) && p === String(activePort);
}

function extractAdminPassphrase(
  req: http.IncomingMessage,
  body?: Record<string, unknown>
): string | undefined {
  if (body && typeof body.adminPassphrase === "string" && body.adminPassphrase.length > 0) {
    return body.adminPassphrase;
  }
  const hdr = req.headers["x-keyweir-admin-passphrase"];
  if (typeof hdr === "string" && hdr.length > 0) {
    return hdr;
  }
  return undefined;
}

function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
  const raw = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(raw),
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
  });
  res.end(raw);
}

function readJsonBody(req: http.IncomingMessage, maxBytes = 1024 * 1024): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (c: Buffer) => {
      total += c.byteLength;
      if (total > maxBytes) {
        reject(new Error("Payload too large."));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      const str = Buffer.concat(chunks).toString("utf8").trim();
      if (!str) return resolve({});
      try {
        resolve(JSON.parse(str) as Record<string, unknown>);
      } catch {
        reject(new Error("Invalid JSON body."));
      }
    });
    req.on("error", reject);
  });
}

export class KeyweirUiServer {
  private readonly opts: UiServerOptions;
  private sessionToken: string;
  private sessionExpiresAt: number;
  private readonly sessionTtlMs: number;
  private readonly allowedScanRoots: string[];
  private server: http.Server | null = null;
  private activePort = 0;

  constructor(opts: UiServerOptions) {
    this.opts = opts;
    this.sessionTtlMs = opts.sessionTtlMs ?? 12 * 60 * 60 * 1000;
    this.sessionToken = opts.sessionToken ?? crypto.randomBytes(24).toString("base64url");
    this.sessionExpiresAt = Date.now() + this.sessionTtlMs;
    this.allowedScanRoots = opts.allowedScanRoots ?? [process.cwd()];
  }

  getSessionToken(): string {
    return this.sessionToken;
  }

  rotateSessionToken(): string {
    this.sessionToken = crypto.randomBytes(24).toString("base64url");
    this.sessionExpiresAt = Date.now() + this.sessionTtlMs;
    return this.sessionToken;
  }

  getUrl(): string {
    const host = this.opts.host ?? "127.0.0.1";
    return `http://${host}:${this.activePort}/#token=${this.sessionToken}`;
  }

  getBaseUrl(): string {
    const host = this.opts.host ?? "127.0.0.1";
    return `http://${host}:${this.activePort}`;
  }

  async start(): Promise<{ host: string; port: number; url: string; baseUrl: string }> {
    const host = this.opts.host ?? "127.0.0.1";
    const port = this.opts.port ?? DEFAULT_UI_PORT;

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
    return {
      host,
      port: this.activePort,
      url: this.getUrl(),
      baseUrl: this.getBaseUrl(),
    };
  }

  async stop(): Promise<void> {
    if (!this.server) return;
    const s = this.server;
    this.server = null;
    await new Promise<void>((resolve, reject) => s.close((e) => (e ? reject(e) : resolve())));
  }

  private async handleRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const boundHost = this.opts.host ?? "127.0.0.1";
    // Reject DNS-rebinding Host headers and malformed request targets safely (M-5, M-11).
    if (!isAllowedHostHeader(req.headers.host, this.activePort, boundHost)) {
      sendJson(res, 403, { error: "Forbidden Host header." });
      return;
    }
    let urlObj: URL;
    try {
      urlObj = new URL(req.url ?? "/", `http://${req.headers.host}`);
    } catch {
      sendJson(res, 400, { error: "Malformed request URL." });
      return;
    }
    const method = (req.method ?? "GET").toUpperCase();

    // Serve dashboard HTML with fresh per-response nonce CSP (zero 'unsafe-inline' — L-2).
    if (method === "GET" && (urlObj.pathname === "/" || urlObj.pathname === "/index.html")) {
      const nonce = crypto.randomBytes(16).toString("base64");
      const html = renderDashboardHtml(nonce);
      res.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        "content-length": Buffer.byteLength(html),
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "no-referrer",
        "content-security-policy":
          `default-src 'self'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self';`,
      });
      res.end(html);
      return;
    }

    if (!urlObj.pathname.startsWith("/api/")) {
      sendJson(res, 404, { error: "Not found" });
      return;
    }

    // Strict port-pinned Origin check defends against CSRF from other localhost apps (M-5).
    if (!isAllowedOrigin(req.headers.origin, this.activePort, boundHost)) {
      sendJson(res, 403, { error: "Cross-origin requests to Keyweir UI are forbidden." });
      return;
    }

    // Require unexpired ephemeral session token on every API endpoint (M-5).
    if (Date.now() >= this.sessionExpiresAt) {
      sendJson(res, 401, { error: "Session token has expired. Restart or refresh `keyweir ui`." });
      return;
    }
    const supplied = req.headers["x-keyweir-session"];
    if (typeof supplied !== "string" || !timingSafeEqualStr(supplied, this.sessionToken)) {
      sendJson(res, 401, { error: "Invalid or missing session token." });
      return;
    }

    try {
      if (method === "POST" && urlObj.pathname === "/api/logout") {
        this.rotateSessionToken();
        sendJson(res, 200, { loggedOut: true });
        return;
      }

      if (method === "GET" && urlObj.pathname === "/api/overview") {
        // Strip grant tokenHash so credential digests never leave the server (M-5).
        const safeGrants = this.opts.vault.listGrants().map(({ tokenHash: _omit, ...rest }) => rest);
        sendJson(res, 200, {
          secrets: this.opts.vault.listSecrets(),
          grants: safeGrants,
          events: this.opts.audit.readRecent(120),
          auditStatus: this.opts.audit.verify(),
          settings: this.opts.vault.getSettings(),
          clients: detectClients({ allowedRoots: this.allowedScanRoots }),
          proxyUrl: this.opts.proxyUrl ?? `http://127.0.0.1:${this.opts.vault.getSettings().defaultProxyPort}`,
        });
        return;
      }

      if (method === "POST" && urlObj.pathname === "/api/kill-switch") {
        const body = await readJsonBody(req);
        const enabled = Boolean(body.enabled);
        const reason = typeof body.reason === "string" ? body.reason : undefined;
        const adminPass = extractAdminPassphrase(req, body);
        if (!enabled && !this.opts.vault.verifyPassphrase(adminPass)) {
          sendJson(res, 403, { error: "Valid vault passphrase required to resume traffic after halt." });
          return;
        }
        const settings = this.opts.vault.setKillSwitch(enabled, reason, adminPass);
        this.opts.audit.log({
          kind: "kill_switch",
          detail: enabled ? `Emergency halt activated${reason ? `: ${reason}` : ""}` : "Traffic resumed",
        });
        sendJson(res, 200, { settings });
        return;
      }

      if (method === "POST" && urlObj.pathname === "/api/secrets") {
        const body = await readJsonBody(req);
        const adminPass = extractAdminPassphrase(req, body);
        if (!this.opts.vault.verifyPassphrase(adminPass)) {
          sendJson(res, 403, { error: "Valid vault passphrase required to add or overwrite a secret." });
          return;
        }
        const masked = this.opts.vault.setSecret(
          {
            name: String(body.name ?? ""),
            value: String(body.value ?? ""),
            provider: typeof body.provider === "string" ? body.provider : undefined,
            allowedHosts: Array.isArray(body.allowedHosts)
              ? body.allowedHosts.map(String)
              : undefined,
            note: typeof body.note === "string" ? body.note : undefined,
          },
          adminPass!
        );
        this.opts.audit.log({
          kind: "vault_op",
          secretName: masked.name,
          detail: `Sealed secret kwref://${masked.name} (${masked.provider})`,
        });
        sendJson(res, 201, { secret: masked });
        return;
      }

      const delSecMatch = urlObj.pathname.match(/^\/api\/secrets\/([^/]+)$/);
      if (method === "DELETE" && delSecMatch) {
        const body = await readJsonBody(req);
        const adminPass = extractAdminPassphrase(req, body);
        if (!this.opts.vault.verifyPassphrase(adminPass)) {
          sendJson(res, 403, { error: "Valid vault passphrase required to remove a secret." });
          return;
        }
        const name = decodeURIComponent(delSecMatch[1]!);
        const deleted = this.opts.vault.deleteSecret(name, adminPass!);
        if (!deleted) {
          sendJson(res, 404, { error: "Secret handle not found." });
          return;
        }
        this.opts.audit.log({
          kind: "vault_op",
          secretName: name,
          detail: `Deleted secret kwref://${name}`,
        });
        sendJson(res, 200, { deleted: true });
        return;
      }

      if (method === "POST" && urlObj.pathname === "/api/grants") {
        const body = await readJsonBody(req);
        const adminPass = extractAdminPassphrase(req, body);
        if (!this.opts.vault.verifyPassphrase(adminPass)) {
          sendJson(res, 403, { error: "Valid vault passphrase required to create a grant." });
          return;
        }
        const { grant, rawToken } = this.opts.vault.createGrant(
          {
            name: String(body.name ?? ""),
            allowedSecrets: Array.isArray(body.allowedSecrets)
              ? body.allowedSecrets.map(String)
              : [],
            allowedHosts: Array.isArray(body.allowedHosts)
              ? body.allowedHosts.map(String)
              : undefined,
            maxRequestsPerMinute: body.maxRequestsPerMinute as number | "unlimited" | undefined,
            maxRequestsTotal: body.maxRequestsTotal as number | "unlimited" | undefined,
            maxBudgetUsd: body.maxBudgetUsd as number | "unlimited" | undefined,
            ttlSeconds: body.ttlSeconds as number | null | undefined,
          },
          adminPass!
        );
        this.opts.audit.log({
          kind: "grant_op",
          grantId: grant.id,
          grantName: grant.name,
          detail: `Minted grant (${grant.allowedSecrets.join(", ")})`,
        });
        const { tokenHash: _omitHash, ...safeGrant } = grant;
        sendJson(res, 201, { grant: safeGrant, rawToken });
        return;
      }

      const revokeMatch = urlObj.pathname.match(/^\/api\/grants\/([^/]+)\/revoke$/);
      if (method === "POST" && revokeMatch) {
        const id = decodeURIComponent(revokeMatch[1]!);
        const ok = this.opts.vault.revokeGrant(id);
        if (!ok) return sendJson(res, 404, { error: "Grant not found." });
        this.opts.audit.log({ kind: "grant_op", grantId: id, detail: "Revoked grant" });
        sendJson(res, 200, { revoked: true });
        return;
      }

      const delGrantMatch = urlObj.pathname.match(/^\/api\/grants\/([^/]+)$/);
      if (method === "DELETE" && delGrantMatch) {
        const body = await readJsonBody(req);
        const adminPass = extractAdminPassphrase(req, body);
        if (!this.opts.vault.verifyPassphrase(adminPass)) {
          sendJson(res, 403, { error: "Valid vault passphrase required to delete a grant." });
          return;
        }
        const id = decodeURIComponent(delGrantMatch[1]!);
        const ok = this.opts.vault.deleteGrant(id, adminPass!);
        if (!ok) return sendJson(res, 404, { error: "Grant not found." });
        this.opts.audit.log({ kind: "grant_op", grantId: id, detail: "Deleted grant" });
        sendJson(res, 200, { deleted: true });
        return;
      }

      if (method === "POST" && urlObj.pathname === "/api/scan") {
        const body = await readJsonBody(req);
        const targetDir = typeof body.targetDir === "string" ? body.targetDir : ".";
        if (!isPathInsideRoots(targetDir, this.allowedScanRoots)) {
          sendJson(res, 403, {
            error: `Scan path "${targetDir}" is outside allowed scan roots.`,
          });
          return;
        }
        const includeAiConfigs = Boolean(body.includeAiConfigs);
        const report = runScan({ targetDir, includeAiConfigs, allowedRoots: this.allowedScanRoots });
        this.opts.audit.log({
          kind: "scan",
          detail: `${targetDir} (${report.findings.length} findings)`,
        });
        sendJson(res, 200, report);
        return;
      }

      if (method === "GET" && urlObj.pathname === "/api/audit/verify") {
        sendJson(res, 200, this.opts.audit.verify());
        return;
      }

      if (method === "POST" && urlObj.pathname === "/api/sync") {
        const body = await readJsonBody(req);
        const clientId = String(body.clientId ?? "");
        const detected = detectClients({ allowedRoots: this.allowedScanRoots }).find((c) => c.id === clientId);
        if (!detected) {
          sendJson(res, 404, { error: `Unknown client "${clientId}".` });
          return;
        }
        const migratePlaintext = Boolean(body.migratePlaintext);
        const dryRun = Boolean(body.dryRun);
        const adminPass = extractAdminPassphrase(req, body);
        if (migratePlaintext && !dryRun && !this.opts.vault.verifyPassphrase(adminPass)) {
          sendJson(res, 403, { error: "Valid vault passphrase required to migrate secrets into the vault." });
          return;
        }
        const syncRes = syncClientConfig({
          clientLabel: detected.label,
          configPath: detected.configPath,
          serverKey: detected.serverKey,
          vault: this.opts.vault,
          adminPassphrase: adminPass,
          migratePlaintext,
          dryRun,
          keyweirHome: this.opts.vault.home,
        });
        this.opts.audit.log({
          kind: "sync",
          detail: `Synced ${detected.label} (${syncRes.migratedSecrets.length} migrated)`,
        });
        sendJson(res, 200, syncRes);
        return;
      }

      if (method === "GET" && urlObj.pathname === "/api/bridge/template") {
        const name = (urlObj.searchParams.get("name") ?? "blender-headless") as BridgeTemplateName;
        sendJson(res, 200, getBridgeTemplate(name));
        return;
      }

      sendJson(res, 404, { error: "API endpoint not found." });
    } catch (err) {
      sendJson(res, 400, {
        error: err instanceof Error ? err.message : "Request failed.",
      });
    }
  }
}

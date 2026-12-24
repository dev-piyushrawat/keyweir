import crypto from "node:crypto";
import http from "node:http";
import type { KeyweirVault } from "../vault/store.js";
import type { AuditLogger } from "../vault/audit.js";
import { timingSafeEqualStr } from "../vault/crypto.js";
import { DEFAULT_UI_PORT } from "../paths.js";
import { runScan } from "../scanner/scanner.js";
import { detectClients, syncClientConfig } from "../sync/clients.js";
import { getBridgeTemplate, type BridgeTemplateName } from "../bridge/manifest.js";
import { renderDashboardHtml } from "./dashboard.js";

export type UiServerOptions = {
  vault: KeyweirVault;
  audit: AuditLogger;
  port?: number;
  host?: string;
  proxyUrl?: string;
  sessionToken?: string;
};

function isLocalOrigin(origin: string | undefined): boolean {
  if (!origin) return true; // non-browser CLI/curl calls omit Origin
  try {
    const u = new URL(origin);
    return u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "[::1]";
  } catch {
    return false;
  }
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
  private readonly sessionToken: string;
  private server: http.Server | null = null;
  private activePort = 0;

  constructor(opts: UiServerOptions) {
    this.opts = opts;
    this.sessionToken = opts.sessionToken ?? crypto.randomBytes(24).toString("base64url");
  }

  getSessionToken(): string {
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
    const urlObj = new URL(req.url ?? "/", `http://${req.headers.host ?? "127.0.0.1"}`);
    const method = (req.method ?? "GET").toUpperCase();

    // Serve dashboard HTML at root (never contains session token or secret values).
    if (method === "GET" && (urlObj.pathname === "/" || urlObj.pathname === "/index.html")) {
      const html = renderDashboardHtml();
      res.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        "content-length": Buffer.byteLength(html),
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "no-referrer",
        "content-security-policy":
          "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none';",
      });
      res.end(html);
      return;
    }

    if (!urlObj.pathname.startsWith("/api/")) {
      sendJson(res, 404, { error: "Not found" });
      return;
    }

    // Defend against CSRF / cross-origin attacks against localhost dashboard.
    if (!isLocalOrigin(req.headers.origin)) {
      sendJson(res, 403, { error: "Cross-origin requests to Keyweir UI are forbidden." });
      return;
    }

    // Require ephemeral session token on every API endpoint.
    const supplied = req.headers["x-keyweir-session"];
    if (typeof supplied !== "string" || !timingSafeEqualStr(supplied, this.sessionToken)) {
      sendJson(res, 401, { error: "Invalid or missing session token." });
      return;
    }

    try {
      if (method === "GET" && urlObj.pathname === "/api/overview") {
        sendJson(res, 200, {
          secrets: this.opts.vault.listSecrets(),
          grants: this.opts.vault.listGrants(),
          events: this.opts.audit.readRecent(120),
          auditStatus: this.opts.audit.verify(),
          settings: this.opts.vault.getSettings(),
          clients: detectClients(),
          proxyUrl: this.opts.proxyUrl ?? `http://127.0.0.1:${this.opts.vault.getSettings().defaultProxyPort}`,
        });
        return;
      }

      if (method === "POST" && urlObj.pathname === "/api/kill-switch") {
        const body = await readJsonBody(req);
        const enabled = Boolean(body.enabled);
        const reason = typeof body.reason === "string" ? body.reason : undefined;
        const settings = this.opts.vault.setKillSwitch(enabled, reason);
        this.opts.audit.log({
          kind: "kill_switch",
          detail: enabled ? `Emergency halt activated${reason ? `: ${reason}` : ""}` : "Traffic resumed",
        });
        sendJson(res, 200, { settings });
        return;
      }

      if (method === "POST" && urlObj.pathname === "/api/secrets") {
        const body = await readJsonBody(req);
        const masked = this.opts.vault.setSecret({
          name: String(body.name ?? ""),
          value: String(body.value ?? ""),
          provider: typeof body.provider === "string" ? body.provider : undefined,
          allowedHosts: Array.isArray(body.allowedHosts)
            ? body.allowedHosts.map(String)
            : undefined,
          note: typeof body.note === "string" ? body.note : undefined,
        });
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
        const name = decodeURIComponent(delSecMatch[1]!);
        const deleted = this.opts.vault.deleteSecret(name);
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
        const { grant, rawToken } = this.opts.vault.createGrant({
          name: String(body.name ?? ""),
          allowedSecrets: Array.isArray(body.allowedSecrets)
            ? body.allowedSecrets.map(String)
            : [],
          allowedHosts: Array.isArray(body.allowedHosts)
            ? body.allowedHosts.map(String)
            : undefined,
          maxRequestsPerMinute:
            typeof body.maxRequestsPerMinute === "number" ? body.maxRequestsPerMinute : undefined,
          maxRequestsTotal:
            typeof body.maxRequestsTotal === "number" ? body.maxRequestsTotal : undefined,
          maxBudgetUsd: typeof body.maxBudgetUsd === "number" ? body.maxBudgetUsd : undefined,
          ttlSeconds: typeof body.ttlSeconds === "number" ? body.ttlSeconds : null,
        });
        this.opts.audit.log({
          kind: "grant_op",
          grantId: grant.id,
          grantName: grant.name,
          detail: `Minted grant (${grant.allowedSecrets.join(", ")})`,
        });
        sendJson(res, 201, { grant, rawToken });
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
        const id = decodeURIComponent(delGrantMatch[1]!);
        const ok = this.opts.vault.deleteGrant(id);
        if (!ok) return sendJson(res, 404, { error: "Grant not found." });
        this.opts.audit.log({ kind: "grant_op", grantId: id, detail: "Deleted grant" });
        sendJson(res, 200, { deleted: true });
        return;
      }

      if (method === "POST" && urlObj.pathname === "/api/scan") {
        const body = await readJsonBody(req);
        const targetDir = typeof body.targetDir === "string" ? body.targetDir : ".";
        const includeAiConfigs = Boolean(body.includeAiConfigs);
        const report = runScan({ targetDir, includeAiConfigs });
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
        const detected = detectClients().find((c) => c.id === clientId);
        if (!detected) {
          sendJson(res, 404, { error: `Unknown client "${clientId}".` });
          return;
        }
        const syncRes = syncClientConfig({
          clientLabel: detected.label,
          configPath: detected.configPath,
          serverKey: detected.serverKey,
          vault: this.opts.vault,
          migratePlaintext: Boolean(body.migratePlaintext),
          dryRun: Boolean(body.dryRun),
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

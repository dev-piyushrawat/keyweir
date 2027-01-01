import type http from "node:http";
import { GRANT_TOKEN_PREFIX } from "../paths.js";
import type { KeyweirVault } from "../vault/store.js";
import type { AuditLogger } from "../vault/audit.js";
import type { AuditEvent } from "../types.js";
import type { ResolvedDnsRecord } from "../security/netguard.js";

export function readRequestBody(req: http.IncomingMessage, maxBytes = 15 * 1024 * 1024): Promise<Buffer> {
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

export function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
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

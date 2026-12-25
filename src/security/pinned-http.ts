import http from "node:http";
import https from "node:https";
import { Readable } from "node:stream";
import type { ValidatedUpstreamTarget } from "./netguard.js";

export type PinnedRequestParams = {
  targetUrl: URL;
  validated: ValidatedUpstreamTarget;
  method: string;
  headers: Record<string, string>;
  body?: Buffer;
  timeoutMs?: number;
  signal?: AbortSignal;
};

/**
 * Dispatches an HTTP/HTTPS request pinned strictly to the IP address validated by
 * `assertSafeUpstreamUrl()`, eliminating DNS-rebinding TOCTOU while keeping TLS SNI
 * and the HTTP Host header set to the original hostname (H-2).
 */
export function pinnedHttpRequest(params: PinnedRequestParams): Promise<http.IncomingMessage> {
  const { targetUrl, validated, method, headers } = params;
  const body = params.body ?? Buffer.alloc(0);
  const timeoutMs = params.timeoutMs ?? 120_000;
  const isHttps = targetUrl.protocol === "https:";
  const transport = isHttps ? https : http;

  const reqHeaders: Record<string, string | number> = { ...headers };
  if (!Object.keys(reqHeaders).some((k) => k.toLowerCase() === "host")) {
    reqHeaders.host = targetUrl.host;
  }
  if (body.byteLength > 0) {
    reqHeaders["content-length"] = body.byteLength;
  }

  const lookupFn =
    validated.pinnedAddress && validated.family
      ? (
          _hostname: string,
          opts: unknown,
          cb: (err: NodeJS.ErrnoException | null, address: string | Array<{ address: string; family: number }>, family?: number) => void
        ) => {
          const wantAll = Boolean(
            opts && typeof opts === "object" && (opts as { all?: boolean }).all
          );
          if (wantAll) {
            cb(null, [{ address: validated.pinnedAddress!, family: validated.family! }]);
          } else {
            cb(null, validated.pinnedAddress!, validated.family!);
          }
        }
      : undefined;

  const reqOptions: https.RequestOptions = {
    protocol: targetUrl.protocol,
    hostname: targetUrl.hostname.replace(/^\[|\]$/g, ""),
    port: targetUrl.port || (isHttps ? 443 : 80),
    path: `${targetUrl.pathname}${targetUrl.search}`,
    method,
    headers: reqHeaders,
    timeout: timeoutMs,
    // Disable keep-alive agent reuse so a stale socket cannot bypass per-request pinning.
    agent: false,
    ...(lookupFn ? { lookup: lookupFn as http.RequestOptions["lookup"] } : {}),
    ...(isHttps ? { servername: targetUrl.hostname.replace(/^\[|\]$/g, "") } : {}),
  };

  return new Promise((resolve, reject) => {
    if (params.signal?.aborted) {
      reject(new Error("Upstream request aborted before dispatch."));
      return;
    }
    const req = transport.request(reqOptions, (upstreamRes) => {
      cleanupAbort();
      resolve(upstreamRes);
    });
    const onAbort = () => {
      req.destroy(new Error("Client disconnected before upstream response."));
    };
    const cleanupAbort = () => {
      params.signal?.removeEventListener("abort", onAbort);
    };
    params.signal?.addEventListener("abort", onAbort, { once: true });
    req.once("timeout", () => {
      cleanupAbort();
      req.destroy(new Error("Upstream request timed out."));
    });
    req.once("error", (err) => {
      cleanupAbort();
      reject(err);
    });
    if (body.byteLength > 0) {
      Readable.from([body]).pipe(req);
    } else {
      req.end();
    }
  });
}

/**
 * Convenience wrapper for MCP & Bridge HTTP actions that reads a bounded UTF-8/binary
 * body through a pinned socket with automatic redirect disabling (no `fetch()`).
 */
export async function readPinnedResponse(
  res: http.IncomingMessage,
  maxBytes = 15 * 1024 * 1024
): Promise<Buffer> {
  // Fail closed immediately when declared Content-Length exceeds maxBytes (L-5).
  const declaredRaw = res.headers["content-length"];
  if (typeof declaredRaw === "string") {
    const declared = Number.parseInt(declaredRaw, 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      res.destroy();
      throw new Error(`Upstream response Content-Length (${declared}) exceeded size limit (${maxBytes} bytes).`);
    }
  }
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    res.on("data", (chunk: Buffer) => {
      if (settled) return;
      total += chunk.byteLength;
      if (total > maxBytes) {
        settled = true;
        res.destroy();
        reject(new Error(`Upstream response exceeded size limit (${maxBytes} bytes).`));
        return;
      }
      chunks.push(chunk);
    });
    res.once("end", () => {
      if (!settled) {
        settled = true;
        resolve(Buffer.concat(chunks));
      }
    });
    res.once("error", (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

import type { AuthInjection, SecretEntry } from "../types.js";

/** RFC 9110 token syntax for valid HTTP header field names. */
export const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
/** RFC 9110 §5.5 field value control-char check (forbids NUL, CR, LF, C0 controls except HTAB, DEL). */
const HEADER_VALUE_CTRL_RE = /[\x00-\x08\x0a-\x1f\x7f]/;
const QUERY_PARAM_NAME_RE = /^[A-Za-z0-9_.-]+$/;

export const HOP_BY_HOP_HEADERS = new Set([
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
  "expect",
]);

export const STRIP_CLIENT_AUTH_HEADERS = new Set([
  "authorization",
  "x-api-key",
  "x-goog-api-key",
  "xi-api-key",
  "cookie",
  "referer",
  "origin",
  "forwarded",
  "via",
  "x-real-ip",
  "x-client-ip",
  "true-client-ip",
  "cf-connecting-ip",
]);

export const STRIP_RESPONSE_HEADERS = new Set([
  "set-cookie",
  "set-cookie2",
]);

const PROTECTED_CONFLICT_HEADERS = new Set([
  "host",
  "content-length",
  "transfer-encoding",
  "expect",
  "authorization",
  "x-keyweir-grant",
  "x-keyweir-secret",
  "x-keyweir-target",
  "x-keyweir-inject-header",
  "x-keyweir-inject-prefix",
  "x-keyweir-inject-query",
  "content-type",
]);

export function assertValidHeaderName(header: string, label = "header name"): string {
  if (typeof header !== "string" || !header) {
    throw new Error(`Invalid ${label}: must be a non-empty string.`);
  }
  if (header !== header.trim() || !HEADER_NAME_RE.test(header)) {
    throw new Error(`Invalid ${label} "${header}".`);
  }
  return header.toLowerCase();
}

export function assertValidHeaderValue(value: string, label = "header value"): string {
  if (typeof value !== "string") {
    throw new Error(`Invalid ${label}: expected string.`);
  }
  if (HEADER_VALUE_CTRL_RE.test(value)) {
    throw new Error(`Control characters (CRLF/NUL) are forbidden in ${label}.`);
  }
  return value;
}

/**
 * Returns true if a header is forbidden on outbound requests from user/manifest/proxy
 * callers (hop-by-hop, transport framing, auth credentials, forwarding/identity metadata,
 * `x-keyweir-*`, `x-forwarded-*`, `proxy-*` — FA-M4, FA-M8).
 */
export function isForbiddenOutboundHeader(name: string): boolean {
  const lower = name.toLowerCase();
  return (
    HOP_BY_HOP_HEADERS.has(lower) ||
    STRIP_CLIENT_AUTH_HEADERS.has(lower) ||
    lower.startsWith("x-forwarded-") ||
    lower.startsWith("x-keyweir-") ||
    lower.startsWith("proxy-")
  );
}

/**
 * Validates a header name used for Keyweir secret injection (forbids transport,
 * cookie, forwarding, and `x-keyweir-*` headers while permitting auth headers such
 * as `authorization`, `x-api-key`, `x-goog-api-key`, `xi-api-key`, etc.).
 */
export function assertValidInjectHeaderName(header: string): string {
  const lh = assertValidHeaderName(header.trim(), "injection header name");
  if (
    HOP_BY_HOP_HEADERS.has(lh) ||
    lh === "cookie" ||
    lh === "referer" ||
    lh === "origin" ||
    lh === "forwarded" ||
    lh === "via" ||
    lh === "x-real-ip" ||
    lh === "x-client-ip" ||
    lh === "true-client-ip" ||
    lh === "cf-connecting-ip" ||
    lh.startsWith("proxy-") ||
    lh.startsWith("x-forwarded-") ||
    lh.startsWith("x-keyweir-")
  ) {
    throw new Error(`Forbidden injection header name "${header}".`);
  }
  return lh;
}

function containsActiveGrantToken(value: string, rawGrant: string | null | undefined): boolean {
  if (!rawGrant || rawGrant.length < 6) return false;
  if (value.includes(rawGrant)) return true;
  const enc = encodeURIComponent(rawGrant);
  if (enc !== rawGrant && value.includes(enc)) return true;
  const rawBuf = Buffer.from(rawGrant, "utf8");
  const b64 = rawBuf.toString("base64").replace(/=+$/, "");
  if (b64.length >= 10 && value.includes(b64)) return true;
  const b64u = rawBuf.toString("base64url");
  if (b64u.length >= 10 && value.includes(b64u)) return true;
  const hexLower = rawBuf.toString("hex");
  if (hexLower.length >= 12 && value.toLowerCase().includes(hexLower)) return true;
  return false;
}

/**
 * Inspects Node's `rawHeaders` array for unsafe duplicate/conflicting protected headers
 * (e.g., dual `Content-Length`, `Transfer-Encoding`, `Host`, `Authorization`, `X-Keyweir-Grant`).
 */
export function assertNoConflictingRawHeaders(rawHeaders: string[] | undefined): void {
  if (!rawHeaders || rawHeaders.length === 0) return;
  const seen = new Map<string, string>();
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    const lk = rawHeaders[i]!.toLowerCase();
    const val = rawHeaders[i + 1]!;
    if (!PROTECTED_CONFLICT_HEADERS.has(lk)) continue;
    const prev = seen.get(lk);
    if (prev !== undefined && prev !== val) {
      throw new Error(`Conflicting duplicate HTTP header "${lk}" rejected.`);
    }
    if (prev !== undefined && (lk === "content-length" || lk === "host" || lk === "transfer-encoding")) {
      throw new Error(`Duplicate protected HTTP header "${lk}" rejected.`);
    }
    seen.set(lk, val);
  }
}

/**
 * Validates and filters user/client-supplied outbound headers identically across
 * Proxy, MCP, and Bridge (FA-M4, FA-M8).
 * - When `rejectForbidden` is true (MCP/Bridge), throws on forbidden headers and
 *   duplicate case-variant header keys.
 * - When `rejectForbidden` is false (Proxy passthrough), silently strips forbidden
 *   headers and headers echoing the active grant token, while throwing on malformed
 *   header names or CRLF/control characters.
 */
export function sanitizeOutboundHeaders(
  rawHeaders: Record<string, unknown>,
  options: {
    activeGrantToken?: string | null;
    rejectForbidden?: boolean;
    rejectCaseDuplicates?: boolean;
    rejectNonString?: boolean;
    label?: string;
  } = {}
): Record<string, string> {
  const out: Record<string, string> = {};
  const seenLower = new Set<string>();
  const connectionHopHeaders = new Set<string>();
  const label = options.label ?? "request header";

  // RFC 9110 §7.6.1: collect any custom headers nominated via `Connection:` as hop-by-hop.
  for (const [k, rawVal] of Object.entries(rawHeaders)) {
    if (k.toLowerCase() !== "connection" || rawVal === undefined) continue;
    const connStr =
      typeof rawVal === "string"
        ? rawVal
        : Array.isArray(rawVal)
          ? rawVal.map((item) => String(item)).join(",")
          : String(rawVal);
    for (const part of connStr.split(",")) {
      const token = part.trim().toLowerCase();
      if (token && HEADER_NAME_RE.test(token)) {
        connectionHopHeaders.add(token);
      }
    }
  }

  for (const [k, rawVal] of Object.entries(rawHeaders)) {
    const lk = assertValidHeaderName(k, label);
    if (seenLower.has(lk)) {
      if (options.rejectCaseDuplicates) {
        throw new Error(`Duplicate or conflicting header "${k}" (case-insensitive collision).`);
      }
      continue;
    }
    seenLower.add(lk);

    if (rawVal === undefined) continue;
    let val: string;
    if (typeof rawVal === "string") {
      val = rawVal;
    } else if (!options.rejectNonString && Array.isArray(rawVal)) {
      val = rawVal
        .map((item) => assertValidHeaderValue(String(item), `${label} "${k}"`))
        .join(", ");
    } else if (options.rejectNonString) {
      throw new Error(`Invalid ${label} "${k}": value must be a string.`);
    } else {
      val = String(rawVal);
    }
    assertValidHeaderValue(val, `${label} "${k}"`);

    if (lk === "accept-encoding") {
      // Never allow callers to override Keyweir's uncompressed inspection request.
      continue;
    }
    if (isForbiddenOutboundHeader(lk) || connectionHopHeaders.has(lk)) {
      if (options.rejectForbidden) {
        throw new Error(`Forbidden ${label} "${k}".`);
      }
      continue;
    }
    if (containsActiveGrantToken(val, options.activeGrantToken)) {
      if (options.rejectForbidden) {
        throw new Error(`Header "${k}" must not echo an active Keyweir grant token.`);
      }
      continue;
    }
    out[lk] = val;
  }

  out["accept-encoding"] = "identity";
  return out;
}

/**
 * Validates HTTP action headers declared inside a Bridge manifest (FA-M8).
 */
export function validateManifestActionHeaders(headers: unknown, toolName: string): void {
  if (!headers || typeof headers !== "object" || Array.isArray(headers)) {
    throw new Error(`HTTP tool "${toolName}" headers must be an object.`);
  }
  const seenLower = new Set<string>();
  for (const [hk, hv] of Object.entries(headers as Record<string, unknown>)) {
    const lhk = assertValidHeaderName(hk, `header in HTTP tool "${toolName}"`);
    if (seenLower.has(lhk)) {
      throw new Error(`Duplicate header "${hk}" in HTTP tool "${toolName}" (case-insensitive collision).`);
    }
    seenLower.add(lhk);
    if (typeof hv !== "string") {
      throw new Error(`Header "${hk}" value in HTTP tool "${toolName}" must be a string.`);
    }
    assertValidHeaderValue(hv, `header "${hk}" in HTTP tool "${toolName}"`);
    if (isForbiddenOutboundHeader(lhk) || lhk === "accept-encoding") {
      throw new Error(`Forbidden header "${hk}" in HTTP tool "${toolName}".`);
    }
  }
}

/**
 * Applies a vault secret injection strictly after validating header names, prefixes,
 * usernames, query parameter names, and secret values against CRLF/control chars and
 * forbidden transport headers across Proxy, MCP, and Bridge (FA-M4, FA-M8).
 */
export function applyValidatedSecretInjection(
  headers: Record<string, string>,
  targetUrl: URL,
  secret: SecretEntry,
  override?: AuthInjection
): void {
  const inject = override ?? secret.inject;
  assertValidHeaderValue(secret.value, `secret "${secret.name}"`);
  switch (inject.kind) {
    case "bearer":
      headers.authorization = `Bearer ${secret.value}`;
      break;
    case "header": {
      const hdrName = assertValidInjectHeaderName(inject.header);
      const prefix = inject.prefix ?? "";
      assertValidHeaderValue(prefix, "injection prefix");
      headers[hdrName] = `${prefix}${secret.value}`;
      break;
    }
    case "query":
      if (!QUERY_PARAM_NAME_RE.test(inject.param)) {
        throw new Error(`Invalid injection query parameter "${inject.param}".`);
      }
      targetUrl.searchParams.set(inject.param, secret.value);
      break;
    case "basic":
      assertValidHeaderValue(inject.username, "basic auth username");
      if (inject.username.includes(":")) {
        throw new Error("Basic auth username must not contain ':' (RFC 7617).");
      }
      headers.authorization = `Basic ${Buffer.from(`${inject.username}:${secret.value}`).toString("base64")}`;
      break;
  }
}

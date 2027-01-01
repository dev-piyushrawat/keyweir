import type { TokenPricing } from "../types.js";
import { estimateRequestCostUsd } from "../vault/providers.js";

export const DEFAULT_LLM_RESERVE_MIN_USD = 0.005;
export const DEFAULT_LLM_FALLBACK_USD = 0.005;
export const DEFAULT_UNKNOWN_PROVIDER_RESERVE_USD = 0.05;
export const DEFAULT_UNKNOWN_PROVIDER_FALLBACK_USD = 0.01;
export const DEFAULT_RESERVATION_LEASE_MS = 180_000;
const DEFAULT_ASSUMED_OUTPUT_TOKENS = 2048;
const MAX_PARSED_OUTPUT_TOKENS = 131_072;

export const LLM_PROVIDERS = new Set([
  "openai",
  "anthropic",
  "gemini",
  "openrouter",
  "groq",
  "xai",
  "deepseek",
  "mistral",
]);

function parseMaxOutputTokensFromBody(body: Buffer | undefined): number | undefined {
  if (!body || body.byteLength === 0 || body.byteLength > 512 * 1024) return undefined;
  try {
    const parsed = JSON.parse(body.toString("utf8")) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object") return undefined;
    const candidates = [
      parsed.max_tokens,
      parsed.max_completion_tokens,
      parsed.max_output_tokens,
      (parsed.generationConfig as Record<string, unknown> | undefined)?.maxOutputTokens,
    ];
    for (const c of candidates) {
      if (typeof c === "number" && Number.isSafeInteger(c) && c > 0) {
        return Math.min(c, MAX_PARSED_OUTPUT_TOKENS);
      }
    }
  } catch {
    // Non-JSON or malformed request body; use conservative default output token reserve.
  }
  return undefined;
}

/**
 * Computes a conservative preflight USD reservation before upstream dispatch (N-H2).
 * Never returns `$0.00` for non-LLM or unpriced providers when a budget cap is active.
 */
export function computeConservativePreflightUsd(params: {
  provider: string;
  customPricing?: TokenPricing;
  requestBody?: Buffer;
}): number {
  const { provider, customPricing, requestBody } = params;
  const isKnownLlm = LLM_PROVIDERS.has(provider);

  if (customPricing || isKnownLlm) {
    const bodyBytes = requestBody?.byteLength ?? 0;
    const estInputTokens = Math.max(256, Math.ceil(bodyBytes / 3));
    const estOutputTokens = parseMaxOutputTokensFromBody(requestBody) ?? DEFAULT_ASSUMED_OUTPUT_TOKENS;
    const est = estimateRequestCostUsd(provider, estInputTokens, estOutputTokens, customPricing);
    return Math.max(DEFAULT_LLM_RESERVE_MIN_USD, est);
  }

  return DEFAULT_UNKNOWN_PROVIDER_RESERVE_USD;
}

/**
 * Conservative minimum fallback charge when an HTTP 2xx response omits usage metadata
 * or pricing is unknown so budgeted grants cannot get infinite free calls (H-7, N-H2).
 */
export function computeFallbackCostUsd(
  provider: string,
  statusCode: number,
  hasBudgetCap = false
): number {
  if (statusCode < 200 || statusCode >= 300) return 0;
  if (LLM_PROVIDERS.has(provider)) {
    return DEFAULT_LLM_FALLBACK_USD;
  }
  return hasBudgetCap ? DEFAULT_UNKNOWN_PROVIDER_FALLBACK_USD : 0;
}

const PRE_CONNECT_ERROR_CODES = new Set([
  "ECONNREFUSED",
  "ENOTFOUND",
  "EAI_AGAIN",
  "EHOSTUNREACH",
  "ENETUNREACH",
]);

export function isPreConnectNetworkError(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  return typeof code === "string" && PRE_CONNECT_ERROR_CODES.has(code);
}

/**
 * Computes conservative fallback billing whenever request bytes may have reached
 * the provider (e.g., abort before headers on non-idempotent methods, corrupt gzip/Brotli,
 * blocked binary payload, or decode failure — FA-M3). Never reports `$0.00` for
 * potentially billed LLM or capped requests.
 */
export function computePotentialBillingFallbackUsd(params: {
  provider: string;
  method: string;
  statusCode?: number;
  hasBudgetCap: boolean;
  reservedUsd: number;
  responseReceived: boolean;
  error?: unknown;
}): number {
  const { provider, method, statusCode, hasBudgetCap, reservedUsd, responseReceived, error } = params;
  if (!responseReceived && isPreConnectNetworkError(error)) {
    return 0;
  }
  const upperMethod = method.toUpperCase();
  const nonIdempotent = upperMethod === "POST" || upperMethod === "PUT" || upperMethod === "PATCH" || upperMethod === "DELETE";
  if (responseReceived) {
    const code = statusCode ?? 200;
    if (code >= 200 && code < 300) {
      const baseFallback = computeFallbackCostUsd(provider, code, hasBudgetCap);
      return hasBudgetCap ? Math.max(reservedUsd, baseFallback) : baseFallback;
    }
    return 0;
  }
  if (nonIdempotent) {
    const baseFallback = computeFallbackCostUsd(provider, 200, hasBudgetCap);
    return hasBudgetCap ? Math.max(reservedUsd, baseFallback) : baseFallback;
  }
  return 0;
}


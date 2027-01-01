import type { AgentGrant, VaultData } from "../types.js";
import { matchesKnownSecretPattern } from "../security/scrub.js";

const HANDLE_REGEX = /^[a-z0-9][a-z0-9._-]{0,63}$/;
export const FORBIDDEN_HANDLE_NAMES = new Set([
  "__proto__",
  "constructor",
  "prototype",
  "tostring",
  "valueof",
  "tolocalestring",
  "hasownproperty",
  "isprototypeof",
  "propertyisenumerable",
]);

/**
 * Validates and canonicalizes a handle name strictly — rejects invalid characters
 * (like `/` or spaces) and JS prototype property names (M-8, N-L1).
 */
export function normalizeHandleName(raw: string): string {
  const rawNoPrefix = raw.trim().replace(/^kwref:\/\//i, "");
  if (matchesKnownSecretPattern(rawNoPrefix)) {
    throw new Error(
      'Refusing to use a secret-shaped value as a handle name (value redacted). Pass a logical handle name such as "openai" or "github".'
    );
  }
  const cleaned = rawNoPrefix.toLowerCase();
  if (!cleaned || !HANDLE_REGEX.test(cleaned) || FORBIDDEN_HANDLE_NAMES.has(cleaned)) {
    throw new Error(
      `Invalid secret handle name: "${raw}". Use 1-64 characters matching [a-z0-9][a-z0-9._-]* (no slashes, spaces, or reserved prototype names).`
    );
  }
  return cleaned;
}

export type GrantLimitInput = number | "unlimited";

export function assertNonNegativeFiniteNumber(
  value: unknown,
  label: string,
  options: { integer?: boolean; max?: number } = {}
): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    throw new Error(
      `Invalid ${label}: expected a finite non-negative number (got ${String(value)}).`
    );
  }
  if (options.integer && !Number.isSafeInteger(value)) {
    throw new Error(
      `Invalid ${label}: expected a safe non-negative integer (got ${String(value)}).`
    );
  }
  if (options.max !== undefined && value > options.max) {
    throw new Error(`Invalid ${label}: value ${value} exceeds maximum allowed ${options.max}.`);
  }
  return value;
}

export const MAX_SAFE_BUDGET_USD = 1_000_000_000;
export const MAX_SAFE_TTL_SECONDS = 100 * 365 * 24 * 3600;

export function parseGrantLimit(
  raw: unknown,
  label: string,
  defaultValue: GrantLimitInput,
  opts: { integer?: boolean; max?: number } = {}
): { value: number; unlimited: boolean } {
  if (raw === undefined) {
    if (defaultValue === "unlimited") return { value: 0, unlimited: true };
    return { value: defaultValue, unlimited: false };
  }
  if (raw === "unlimited") {
    return { value: 0, unlimited: true };
  }
  const num = assertNonNegativeFiniteNumber(raw, label, opts);
  return { value: num, unlimited: false };
}

/**
 * Strictly validates a persisted or in-memory AgentGrant record so tampered,
 * corrupted, or JSON-coerced (`null`) numeric fields cannot silently disable
 * rate, request, or spend enforcement (N-H3).
 */
export function validateGrantRecord(grant: unknown, keyHint?: string): asserts grant is AgentGrant {
  if (!grant || typeof grant !== "object" || Array.isArray(grant)) {
    throw new Error(`Malformed grant record${keyHint ? ` "${keyHint}"` : ""}.`);
  }
  const g = grant as Record<string, unknown>;
  if (typeof g.id !== "string" || !g.id || typeof g.name !== "string" || !g.name) {
    throw new Error(`Malformed grant identity${keyHint ? ` "${keyHint}"` : ""}.`);
  }
  if (typeof g.tokenHash !== "string" || !/^[0-9a-f]{64}$/i.test(g.tokenHash)) {
    throw new Error(`Malformed tokenHash on grant "${g.name}".`);
  }
  if (!Array.isArray(g.allowedSecrets) || g.allowedSecrets.some((s) => typeof s !== "string")) {
    throw new Error(`Malformed allowedSecrets on grant "${g.name}".`);
  }
  if (!Array.isArray(g.allowedHosts) || g.allowedHosts.some((h) => typeof h !== "string")) {
    throw new Error(`Malformed allowedHosts on grant "${g.name}".`);
  }
  if (
    !Array.isArray(g.allowedMethods) ||
    g.allowedMethods.length === 0 ||
    g.allowedMethods.some((m) => typeof m !== "string" || !m.trim())
  ) {
    throw new Error(
      `Malformed allowedMethods on grant "${g.name}": must be a non-empty array of HTTP methods.`
    );
  }
  if (typeof g.revoked !== "boolean") {
    throw new Error(`Malformed revoked flag on grant "${g.name}".`);
  }
  if (g.expiresAt !== null && (typeof g.expiresAt !== "string" || Number.isNaN(new Date(g.expiresAt).getTime()))) {
    throw new Error(`Malformed expiresAt timestamp on grant "${g.name}".`);
  }

  if (
    g.committedReservationIds !== undefined &&
    (!Array.isArray(g.committedReservationIds) ||
      g.committedReservationIds.some((id) => typeof id !== "string" || !id))
  ) {
    throw new Error(`Malformed committedReservationIds on grant "${g.name}".`);
  }
  if (
    g.pinnedReservationIds !== undefined &&
    (!Array.isArray(g.pinnedReservationIds) ||
      g.pinnedReservationIds.some((id) => typeof id !== "string" || !id))
  ) {
    throw new Error(`Malformed pinnedReservationIds on grant "${g.name}".`);
  }

  for (const flag of ["unlimitedRpm", "unlimitedRequests", "unlimitedBudget", "ephemeral"] as const) {
    if (g[flag] !== undefined && typeof g[flag] !== "boolean") {
      throw new Error(`Malformed ${flag} flag on grant "${g.name}".`);
    }
  }
  if (g.parentGrantId !== undefined && (typeof g.parentGrantId !== "string" || !g.parentGrantId)) {
    throw new Error(`Malformed parentGrantId on grant "${g.name}".`);
  }

  assertNonNegativeFiniteNumber(g.maxRequestsPerMinute, `grant "${g.name}" maxRequestsPerMinute`, {
    integer: true,
  });
  assertNonNegativeFiniteNumber(g.maxRequestsTotal, `grant "${g.name}" maxRequestsTotal`, {
    integer: true,
  });
  assertNonNegativeFiniteNumber(g.maxBudgetUsd, `grant "${g.name}" maxBudgetUsd`, {
    max: MAX_SAFE_BUDGET_USD,
  });
  assertNonNegativeFiniteNumber(g.requestsUsed, `grant "${g.name}" requestsUsed`, {
    integer: true,
  });
  assertNonNegativeFiniteNumber(g.spendUsd, `grant "${g.name}" spendUsd`, {
    max: MAX_SAFE_BUDGET_USD,
  });
}

export function validateVaultData(data: unknown): asserts data is VaultData {
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    throw new Error("Malformed vault payload: expected an object.");
  }
  const d = data as Record<string, unknown>;
  if (!d.secrets || typeof d.secrets !== "object" || Array.isArray(d.secrets)) {
    throw new Error("Malformed vault payload: secrets must be an object.");
  }
  if (!d.grants || typeof d.grants !== "object" || Array.isArray(d.grants)) {
    throw new Error("Malformed vault payload: grants must be an object.");
  }
  if (!d.settings || typeof d.settings !== "object" || Array.isArray(d.settings)) {
    throw new Error("Malformed vault payload: settings must be an object.");
  }
  const s = d.settings as Record<string, unknown>;
  if (typeof s.killSwitch !== "boolean") {
    throw new Error("Malformed vault settings: killSwitch must be a boolean.");
  }
  for (const [k, secret] of Object.entries(d.secrets as Record<string, unknown>)) {
    if (FORBIDDEN_HANDLE_NAMES.has(k.toLowerCase())) {
      throw new Error(`Reserved prototype key "${k}" is forbidden in vault secrets.`);
    }
    if (!secret || typeof secret !== "object" || Array.isArray(secret)) {
      throw new Error(`Malformed secret entry "${k}".`);
    }
    const sec = secret as Record<string, unknown>;
    if (sec.pricing !== undefined) {
      if (!sec.pricing || typeof sec.pricing !== "object" || Array.isArray(sec.pricing)) {
        throw new Error(`Malformed pricing config on secret "${k}".`);
      }
      const p = sec.pricing as Record<string, unknown>;
      assertNonNegativeFiniteNumber(p.inputPerMillionUsd, `secret "${k}" inputPerMillionUsd`, {
        max: MAX_SAFE_BUDGET_USD,
      });
      assertNonNegativeFiniteNumber(p.outputPerMillionUsd, `secret "${k}" outputPerMillionUsd`, {
        max: MAX_SAFE_BUDGET_USD,
      });
    }
  }
  for (const [k, grant] of Object.entries(d.grants as Record<string, unknown>)) {
    if (FORBIDDEN_HANDLE_NAMES.has(k.toLowerCase())) {
      throw new Error(`Reserved prototype key "${k}" is forbidden in vault grants.`);
    }
    validateGrantRecord(grant, k);
  }
  if (d.rawRunApprovals !== undefined) {
    if (!d.rawRunApprovals || typeof d.rawRunApprovals !== "object" || Array.isArray(d.rawRunApprovals)) {
      throw new Error("Malformed vault payload: rawRunApprovals must be an object.");
    }
    for (const [k, raw] of Object.entries(d.rawRunApprovals as Record<string, unknown>)) {
      if (FORBIDDEN_HANDLE_NAMES.has(k.toLowerCase())) {
        throw new Error(`Reserved prototype key "${k}" is forbidden in rawRunApprovals.`);
      }
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
        throw new Error(`Malformed rawRunApproval entry "${k}".`);
      }
      const r = raw as Record<string, unknown>;
      if (
        typeof r.id !== "string" ||
        !r.id ||
        typeof r.digest !== "string" ||
        !/^[0-9a-f]{64}$/i.test(r.digest) ||
        typeof r.command !== "string" ||
        !r.command ||
        !Array.isArray(r.args) ||
        r.args.some((a) => typeof a !== "string") ||
        !r.envBindings ||
        typeof r.envBindings !== "object" ||
        Array.isArray(r.envBindings) ||
        Object.entries(r.envBindings as Record<string, unknown>).some(
          ([ek, hv]) => !ek || typeof hv !== "string" || !hv
        ) ||
        !Array.isArray(r.handles) ||
        r.handles.some((h) => typeof h !== "string" || !h) ||
        typeof r.approvedAt !== "string" ||
        Number.isNaN(new Date(r.approvedAt).getTime())
      ) {
        throw new Error(`Malformed rawRunApproval fields on "${k}".`);
      }
    }
  }
}

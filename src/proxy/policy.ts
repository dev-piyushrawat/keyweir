import type { AgentGrant, SecretEntry, VaultSettings } from "../types.js";
import { isHostAllowed } from "../security/netguard.js";

export type PolicyDecision =
  | { allowed: true; grant: AgentGrant; secret: SecretEntry }
  | { allowed: false; status: number; reason: string };

/**
 * In-memory sliding-window rate limiter per grant (60-second window).
 */
export class RateLimiter {
  private readonly windows = new Map<string, number[]>();

  checkAndConsume(grantId: string, maxPerMinute: number, nowMs = Date.now()): boolean {
    if (maxPerMinute <= 0) return true;
    const cutoff = nowMs - 60_000;
    const arr = (this.windows.get(grantId) ?? []).filter((t) => t > cutoff);
    if (arr.length >= maxPerMinute) {
      this.windows.set(grantId, arr);
      return false;
    }
    arr.push(nowMs);
    this.windows.set(grantId, arr);
    return true;
  }

  remaining(grantId: string, maxPerMinute: number, nowMs = Date.now()): number {
    if (maxPerMinute <= 0) return Infinity;
    const cutoff = nowMs - 60_000;
    const arr = (this.windows.get(grantId) ?? []).filter((t) => t > cutoff);
    return Math.max(0, maxPerMinute - arr.length);
  }
}

export function evaluateGrantPolicy(params: {
  settings: VaultSettings;
  grant: AgentGrant | null;
  secret: SecretEntry | undefined;
  secretName: string;
  targetHost: string;
  method: string;
  rateLimiter: RateLimiter;
  nowMs?: number;
}): PolicyDecision {
  const nowMs = params.nowMs ?? Date.now();

  if (params.settings.killSwitch) {
    return {
      allowed: false,
      status: 503,
      reason: `Global emergency kill switch is active${params.settings.killSwitchReason ? `: ${params.settings.killSwitchReason}` : "."}`,
    };
  }

  const grant = params.grant;
  if (!grant) {
    return { allowed: false, status: 401, reason: "Missing or invalid Keyweir agent grant token." };
  }
  if (grant.revoked) {
    return { allowed: false, status: 403, reason: `Grant "${grant.name}" has been revoked.` };
  }
  if (grant.expiresAt && new Date(grant.expiresAt).getTime() <= nowMs) {
    return { allowed: false, status: 403, reason: `Grant "${grant.name}" has expired.` };
  }

  if (!grant.allowedSecrets.includes(params.secretName)) {
    return {
      allowed: false,
      status: 403,
      reason: `Grant "${grant.name}" is not authorized to use handle "${params.secretName}".`,
    };
  }

  const secret = params.secret;
  if (!secret) {
    return { allowed: false, status: 404, reason: `Secret handle "${params.secretName}" not found.` };
  }

  const method = params.method.toUpperCase();
  if (grant.allowedMethods.length > 0 && !grant.allowedMethods.includes(method)) {
    return {
      allowed: false,
      status: 403,
      reason: `HTTP method "${method}" is not allowed for grant "${grant.name}".`,
    };
  }

  // Enforce secret-level host allowlist if configured.
  if (secret.allowedHosts.length > 0 && !isHostAllowed(params.targetHost, secret.allowedHosts)) {
    return {
      allowed: false,
      status: 403,
      reason: `Host "${params.targetHost}" is not allowed for secret handle "${secret.name}".`,
    };
  }

  // Enforce grant-level host allowlist.
  if (grant.allowedHosts.length > 0 && !isHostAllowed(params.targetHost, grant.allowedHosts)) {
    return {
      allowed: false,
      status: 403,
      reason: `Host "${params.targetHost}" is not allowed for grant "${grant.name}".`,
    };
  }

  // If neither grant nor secret specified hosts, fail closed to prevent arbitrary exfiltration!
  if (secret.allowedHosts.length === 0 && grant.allowedHosts.length === 0) {
    return {
      allowed: false,
      status: 403,
      reason: `No allowedHosts configured for secret "${secret.name}" or grant "${grant.name}". Refusing open relay.`,
    };
  }

  if (grant.maxRequestsTotal > 0 && grant.requestsUsed >= grant.maxRequestsTotal) {
    return {
      allowed: false,
      status: 429,
      reason: `Grant "${grant.name}" reached its total request cap (${grant.maxRequestsTotal}).`,
    };
  }

  if (grant.maxBudgetUsd > 0 && grant.spendUsd >= grant.maxBudgetUsd) {
    return {
      allowed: false,
      status: 429,
      reason: `Grant "${grant.name}" reached its spend cap ($${grant.maxBudgetUsd.toFixed(4)}).`,
    };
  }

  if (!params.rateLimiter.checkAndConsume(grant.id, grant.maxRequestsPerMinute, nowMs)) {
    return {
      allowed: false,
      status: 429,
      reason: `Rate limit exceeded for grant "${grant.name}" (${grant.maxRequestsPerMinute}/min).`,
    };
  }

  return { allowed: true, grant, secret };
}

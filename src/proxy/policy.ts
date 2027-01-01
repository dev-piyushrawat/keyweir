import crypto from "node:crypto";
import fs from "node:fs";
import type { AgentGrant, SecretEntry, TokenPricing, VaultSettings } from "../types.js";
import { isHostAllowed } from "../security/netguard.js";
import { atomicWriteFile } from "../vault/crypto.js";
import { isPidAlive, withFileLock } from "../vault/lock.js";
import { estimateRequestCostUsd } from "../vault/providers.js";
import {
  assertNonNegativeFiniteNumber,
  validateGrantRecord,
  type KeyweirVault,
} from "../vault/store.js";

export type PolicyDecision =
  | { allowed: true; grant: AgentGrant; secret: SecretEntry }
  | { allowed: false; status: number; reason: string };

/**
 * Budget semantics (N-H2):
 * Keyweir enforces a **conservative estimated maximum**, not an exact provider-side
 * hard billing cap (because actual upstream token consumption is unknown until the
 * provider finishes responding). Before dispatch, Keyweir atomically reserves a
 * conservative preflight estimate in a cross-process locked ledger (`quotas.json`).
 * When remaining budget is smaller than the conservative estimate (and `strictBudget`
 * is false), Keyweir reserves the *entire* remaining budget so at most ONE request
 * may run in flight until reconciliation finishes, preventing concurrent bursts from
 * multiplying overspend. Always pair with provider-side hard billing caps.
 */
export const DEFAULT_LLM_RESERVE_MIN_USD = 0.005;
export const DEFAULT_LLM_FALLBACK_USD = 0.005;
export const DEFAULT_UNKNOWN_PROVIDER_RESERVE_USD = 0.05;
export const DEFAULT_UNKNOWN_PROVIDER_FALLBACK_USD = 0.01;
export const DEFAULT_RESERVATION_LEASE_MS = 180_000;
const DEFAULT_ASSUMED_OUTPUT_TOKENS = 2048;
const MAX_PARSED_OUTPUT_TOKENS = 131_072;

const LLM_PROVIDERS = new Set([
  "openai",
  "anthropic",
  "gemini",
  "openrouter",
  "groq",
  "xai",
  "deepseek",
  "mistral",
]);

function validateRateLimitState(raw: unknown): Record<string, number[]> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("Corrupted rate limit state: expected JSON object.");
  }
  const out: Record<string, number[]> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (!Array.isArray(v) || v.some((t) => typeof t !== "number" || !Number.isFinite(t) || t < 0)) {
      throw new Error(`Corrupted rate limit state entry for "${k}".`);
    }
    out[k] = v as number[];
  }
  return out;
}

/**
 * Sliding-window rate limiter per grant (60-second window).
 * Persisted via lock-protected JSON (`statePath`) and fails closed on corrupt state (N-H3, N-M7).
 */
export class RateLimiter {
  private readonly windows = new Map<string, number[]>();
  private readonly statePath: string | undefined;

  constructor(statePath?: string) {
    this.statePath = statePath;
  }

  private loadState(): Record<string, number[]> {
    if (!this.statePath || !fs.existsSync(this.statePath)) return {};
    let parsed: unknown;
    try {
      parsed = JSON.parse(fs.readFileSync(this.statePath, "utf8"));
    } catch {
      throw new Error(
        `Corrupted rate limit state at "${this.statePath}"; refusing to fail open.`
      );
    }
    return validateRateLimitState(parsed);
  }

  checkAndConsume(
    grantId: string,
    maxPerMinute: number,
    nowMs = Date.now(),
    unlimited = false
  ): boolean {
    if (unlimited) return true;
    const limit = assertNonNegativeFiniteNumber(maxPerMinute, "maxRequestsPerMinute", {
      integer: true,
    });
    if (limit === 0) return false;
    const cutoff = nowMs - 60_000;

    if (this.statePath) {
      return withFileLock(`${this.statePath}.lock`, () => {
        const state = this.loadState();
        const arr = (state[grantId] ?? []).filter((t) => t > cutoff);
        if (arr.length >= limit) {
          state[grantId] = arr;
          atomicWriteFile(this.statePath!, JSON.stringify(state));
          return false;
        }
        arr.push(nowMs);
        state[grantId] = arr;
        for (const [k, v] of Object.entries(state)) {
          const filtered = v.filter((t) => t > cutoff);
          if (filtered.length === 0) delete state[k];
          else state[k] = filtered;
        }
        atomicWriteFile(this.statePath!, JSON.stringify(state));
        return true;
      });
    }

    const arr = (this.windows.get(grantId) ?? []).filter((t) => t > cutoff);
    if (arr.length >= limit) {
      this.windows.set(grantId, arr);
      return false;
    }
    arr.push(nowMs);
    this.windows.set(grantId, arr);
    return true;
  }

  remaining(
    grantId: string,
    maxPerMinute: number,
    nowMs = Date.now(),
    unlimited = false
  ): number {
    if (unlimited) return Infinity;
    const limit = assertNonNegativeFiniteNumber(maxPerMinute, "maxRequestsPerMinute", {
      integer: true,
    });
    if (limit === 0) return 0;
    const cutoff = nowMs - 60_000;
    const source = this.statePath
      ? (this.loadState()[grantId] ?? [])
      : (this.windows.get(grantId) ?? []);
    return Math.max(0, limit - source.filter((t) => t > cutoff).length);
  }
}

/**
 * In-memory reservation tracker retained for backward compatibility and single-process callers.
 * For cross-process atomic enforcement across Proxy, MCP, and Bridge, use `QuotaLedger`.
 */
export class QuotaReservations {
  private readonly active = new Map<string, { requests: number; spendUsd: number }>();

  get(grantId: string): { requests: number; spendUsd: number } {
    return this.active.get(grantId) ?? { requests: 0, spendUsd: 0 };
  }

  reserve(grantId: string, addRequests: number, addSpendUsd: number): () => void {
    const reqDelta = assertNonNegativeFiniteNumber(addRequests, "addRequests", { integer: true });
    const spendDelta = assertNonNegativeFiniteNumber(addSpendUsd, "addSpendUsd");
    const cur = this.get(grantId);
    const next = {
      requests: cur.requests + reqDelta,
      spendUsd: Number((cur.spendUsd + spendDelta).toFixed(6)),
    };
    this.active.set(grantId, next);
    let released = false;
    return () => {
      if (released) return;
      released = true;
      const latest = this.get(grantId);
      const remReq = Math.max(0, latest.requests - reqDelta);
      const remSpend = Math.max(0, Number((latest.spendUsd - spendDelta).toFixed(6)));
      if (remReq === 0 && remSpend === 0) {
        this.active.delete(grantId);
      } else {
        this.active.set(grantId, { requests: remReq, spendUsd: remSpend });
      }
    };
  }
}

export type ActiveQuotaReservation = {
  id: string;
  grantId: string;
  requests: number;
  spendUsd: number;
  pid: number;
  createdAt: number;
  expiresAt: number;
  /**
   * Durable write-ahead state (FA-M1):
   * - `"active"`: reserved preflight before dispatch (reapable on expiry or dead PID).
   * - `"dispatched"`: durably persisted BEFORE network/command dispatch; NEVER reaped
   *   solely on expiry or dead PID (must be reconciled into vault.enc.json first).
   * - `"pending_commit"`: settlement intent persisted; NEVER reaped until committed.
   */
  status?: "active" | "dispatched" | "pending_commit";
  dispatchedAt?: number;
  pendingRequests?: number;
  pendingSpendUsd?: number;
};

type QuotaLedgerState = {
  version: 1;
  reservations: ActiveQuotaReservation[];
};

export type QuotaReservationHandle = {
  id: string;
  reservedUsd: number;
  /**
   * Durably transitions an `"active"` lease to `"dispatched"` in `quotas.json` BEFORE
   * network or subprocess dispatch. Throws if persistence fails so callers MUST block
   * dispatch (FA-M1).
   */
  markDispatched: () => void;
  /**
   * Durably records pending intent FIRST, commits usage idempotently to vault with a
   * non-evictable pin until `quotas.json` cleanup succeeds, and removes the lease ONLY
   * after durable vault accounting succeeds (FA-M1). Calling commit() again after a
   * transient failure retries safely; calling it after success is a no-op.
   */
  commit: (addRequests: number, actualSpendUsd: number) => void;
  /**
   * Releases an active (un-dispatched, uncommitted) reservation idempotently. Refuses
   * to delete any reservation that has transitioned to `"dispatched"` or `"pending_commit"`.
   */
  release: () => void;
};

export type AcquireQuotaResult =
  | {
      allowed: true;
      grant: AgentGrant;
      secret: SecretEntry | null;
      reservation: QuotaReservationHandle;
    }
  | {
      allowed: false;
      status: number;
      reason: string;
    };

function validateQuotaLedgerState(raw: unknown): QuotaLedgerState {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("Corrupted quota ledger state: expected JSON object.");
  }
  const rec = raw as Record<string, unknown>;
  if (rec.version !== 1 || !Array.isArray(rec.reservations)) {
    throw new Error("Corrupted quota ledger state: invalid version or reservations array.");
  }
  const clean: ActiveQuotaReservation[] = [];
  const seenIds = new Set<string>();
  for (const item of rec.reservations) {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      throw new Error("Corrupted quota ledger entry.");
    }
    const e = item as Record<string, unknown>;
    if (typeof e.id !== "string" || !e.id || typeof e.grantId !== "string" || !e.grantId) {
      throw new Error("Corrupted quota ledger entry identifiers.");
    }
    if (seenIds.has(e.id)) {
      throw new Error(`Corrupted quota ledger state: duplicate reservation id "${e.id}".`);
    }
    seenIds.add(e.id);
    const requests = assertNonNegativeFiniteNumber(e.requests, "quota.requests", { integer: true });
    const spendUsd = assertNonNegativeFiniteNumber(e.spendUsd, "quota.spendUsd");
    if (typeof e.pid !== "number" || !Number.isInteger(e.pid) || e.pid <= 0) {
      throw new Error("Corrupted quota ledger entry pid.");
    }
    const createdAt = assertNonNegativeFiniteNumber(e.createdAt, "quota.createdAt");
    const expiresAt = assertNonNegativeFiniteNumber(e.expiresAt, "quota.expiresAt");
    let status: "active" | "dispatched" | "pending_commit" | undefined;
    if (e.status !== undefined) {
      if (e.status !== "active" && e.status !== "dispatched" && e.status !== "pending_commit") {
        throw new Error("Corrupted quota ledger entry status.");
      }
      status = e.status;
    }
    let dispatchedAt: number | undefined;
    if (e.dispatchedAt !== undefined) {
      dispatchedAt = assertNonNegativeFiniteNumber(e.dispatchedAt, "quota.dispatchedAt");
    }
    let pendingRequests: number | undefined;
    let pendingSpendUsd: number | undefined;
    if (e.pendingRequests !== undefined) {
      pendingRequests = assertNonNegativeFiniteNumber(e.pendingRequests, "quota.pendingRequests", {
        integer: true,
      });
    }
    if (e.pendingSpendUsd !== undefined) {
      pendingSpendUsd = assertNonNegativeFiniteNumber(e.pendingSpendUsd, "quota.pendingSpendUsd");
    }
    clean.push({
      id: e.id,
      grantId: e.grantId,
      requests,
      spendUsd,
      pid: e.pid,
      createdAt,
      expiresAt,
      ...(status ? { status } : {}),
      ...(dispatchedAt !== undefined ? { dispatchedAt } : {}),
      ...(pendingRequests !== undefined ? { pendingRequests } : {}),
      ...(pendingSpendUsd !== undefined ? { pendingSpendUsd } : {}),
    });
  }
  return { version: 1, reservations: clean };
}

function isReservationLive(r: ActiveQuotaReservation, nowMs: number): boolean {
  // Dispatched and pending_commit leases must NEVER be reaped solely on expiry or dead PID (FA-M1).
  if (r.status === "pending_commit" || r.status === "dispatched") return true;
  return r.expiresAt > nowMs && isPidAlive(r.pid);
}

function isReservationReconcilable(r: ActiveQuotaReservation, nowMs: number): boolean {
  if (r.status === "pending_commit") return true;
  if (r.status === "dispatched") {
    return r.expiresAt <= nowMs || !isPidAlive(r.pid);
  }
  return false;
}

/**
 * Cross-process atomic reservation ledger (`<vault.home>/quotas.json`) shared by
 * Proxy, MCP, and Bridge operations so concurrent requests across independent
 * processes cannot race past `maxRequestsTotal`, `maxRequestsPerMinute`, or
 * `maxBudgetUsd` (N-H2, FA-M1). Active leases owned by crashed processes (`!isPidAlive`)
 * or past `expiresAt` are reaped; `"pending_commit"` leases persist and reconcile
 * idempotently into `vault.enc.json` without losing charges or double-billing.
 */
export class QuotaLedger {
  readonly statePath: string;
  readonly lockPath: string;

  constructor(statePath: string) {
    this.statePath = statePath;
    this.lockPath = `${statePath}.lock`;
  }

  private loadStateUnlocked(): QuotaLedgerState {
    if (!fs.existsSync(this.statePath)) {
      return { version: 1, reservations: [] };
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(fs.readFileSync(this.statePath, "utf8"));
    } catch {
      throw new Error(
        `Corrupted quota ledger at "${this.statePath}"; refusing to fail open.`
      );
    }
    return validateQuotaLedgerState(parsed);
  }

  private saveStateUnlocked(state: QuotaLedgerState): void {
    atomicWriteFile(this.statePath, JSON.stringify(state));
  }

  private removeIfActiveById(id: string): void {
    withFileLock(this.lockPath, () => {
      const state = this.loadStateUnlocked();
      const nowMs = Date.now();
      const next = state.reservations.filter((r) => {
        if (r.id === id) {
          // Never remove a dispatched or pending_commit lease through release()!
          return r.status === "pending_commit" || r.status === "dispatched";
        }
        return isReservationLive(r, nowMs);
      });
      this.saveStateUnlocked({ version: 1, reservations: next });
    });
  }

  private removeCommittedById(id: string): void {
    withFileLock(this.lockPath, () => {
      const state = this.loadStateUnlocked();
      const nowMs = Date.now();
      const next = state.reservations.filter((r) => r.id !== id && isReservationLive(r, nowMs));
      this.saveStateUnlocked({ version: 1, reservations: next });
    });
  }

  private markDispatchedEntry(id: string): void {
    withFileLock(this.lockPath, () => {
      const state = this.loadStateUnlocked();
      const entry = state.reservations.find((r) => r.id === id);
      if (!entry) {
        throw new Error(`Cannot mark missing reservation "${id}" as dispatched; blocking request.`);
      }
      if (entry.status === "dispatched" || entry.status === "pending_commit") {
        return;
      }
      entry.status = "dispatched";
      entry.dispatchedAt = Date.now();
      entry.pendingRequests = entry.requests;
      entry.pendingSpendUsd = entry.spendUsd;
      this.saveStateUnlocked(state);
    });
  }

  private markPendingCommit(id: string, reqDelta: number, spendDelta: number): void {
    withFileLock(this.lockPath, () => {
      const state = this.loadStateUnlocked();
      const entry = state.reservations.find((r) => r.id === id);
      if (!entry) return;
      if (entry.status === "pending_commit") {
        // Keep the originally recorded intent idempotent on retries!
        return;
      }
      entry.status = "pending_commit";
      entry.pendingRequests = reqDelta;
      entry.pendingSpendUsd = spendDelta;
      entry.requests = reqDelta;
      entry.spendUsd = spendDelta;
      this.saveStateUnlocked(state);
    });
  }

  /**
   * Flushes any durable `"pending_commit"` leases and dead/expired `"dispatched"` leases
   * into the vault (strict lock order: `quotas.lock` -> `vault.lock`). Uses non-evictable
   * `pinUntilCleared` IDs in `vault.enc.json` until `quotas.json` cleanup succeeds (FA-M1).
   */
  private reconcilePendingCommitsUnlocked(vault: KeyweirVault, nowMs: number): ActiveQuotaReservation[] {
    const state = this.loadStateUnlocked();
    const toReconcile = state.reservations.filter((r) => isReservationReconcilable(r, nowMs));
    const live = state.reservations.filter(
      (r) => !isReservationReconcilable(r, nowMs) && isReservationLive(r, nowMs)
    );
    if (toReconcile.length === 0) {
      return live;
    }

    const remainingPending: ActiveQuotaReservation[] = [];
    const cleared: Array<{ grantId: string; id: string }> = [];
    let firstErr: unknown = null;
    for (let i = 0; i < toReconcile.length; i++) {
      const entry = toReconcile[i]!;
      const reqDelta = entry.pendingRequests ?? entry.requests;
      const spendDelta = entry.pendingSpendUsd ?? entry.spendUsd;
      try {
        vault.recordGrantUsage(entry.grantId, reqDelta, spendDelta, {
          leaseId: entry.id,
          pinUntilCleared: true,
        });
        cleared.push({ grantId: entry.grantId, id: entry.id });
      } catch (err) {
        firstErr = firstErr ?? err;
        // Preserve this and all subsequent unresolved entries so nothing is ever lost.
        remainingPending.push(entry);
      }
    }
    this.saveStateUnlocked({ version: 1, reservations: [...live, ...remainingPending] });
    // Unpin ONLY after quotas.json has durably dropped the reconciled entries.
    for (const item of cleared) {
      try {
        vault.clearPinnedReservationId(item.grantId, item.id);
      } catch {
        // Best-effort cleanup; leaving the pin preserves idempotency safely.
      }
    }
    if (firstErr !== null) {
      throw firstErr;
    }
    return live;
  }

  /** Explicitly reconciles any interrupted `"pending_commit"` reservations into `vault`. */
  reconcilePendingCommits(vault: KeyweirVault, nowMs = Date.now()): void {
    if (!fs.existsSync(this.statePath)) return;
    withFileLock(this.lockPath, () => {
      this.reconcilePendingCommitsUnlocked(vault, nowMs);
    });
  }

  getActiveTotals(grantId: string, nowMs = Date.now()): { requests: number; spendUsd: number } {
    if (!fs.existsSync(this.statePath)) return { requests: 0, spendUsd: 0 };
    return withFileLock(this.lockPath, () => {
      const state = this.loadStateUnlocked();
      let requests = 0;
      let spendUsd = 0;
      for (const r of state.reservations) {
        if (!isReservationLive(r, nowMs)) continue;
        if (r.grantId === grantId) {
          requests += r.requests;
          spendUsd = Number((spendUsd + r.spendUsd).toFixed(6));
        }
      }
      return { requests, spendUsd };
    });
  }

  tryAcquire(params: {
    vault: KeyweirVault;
    grantId: string;
    secretName: string;
    targetHost: string;
    method: string;
    rateLimiter: RateLimiter;
    preflightUsd: number;
    strictBudget?: boolean;
    skipHostCheck?: boolean;
    skipBudgetCheck?: boolean;
    skipSecretCheck?: boolean;
    leaseMs?: number;
    nowMs?: number;
  }): AcquireQuotaResult {
    const nowMs = params.nowMs ?? Date.now();
    const leaseMs = params.leaseMs ?? DEFAULT_RESERVATION_LEASE_MS;
    const preflightUsd = assertNonNegativeFiniteNumber(params.preflightUsd, "preflightUsd");

    const acquired = withFileLock<
      | {
          allowed: true;
          id: string;
          quotaGrantId: string;
          reservedUsd: number;
          grant: AgentGrant;
          secret: SecretEntry | null;
        }
      | { allowed: false; status: number; reason: string }
    >(this.lockPath, () => {
      // First durably reconcile any prior pending_commit leases before evaluating caps (FA-M1).
      const live = fs.existsSync(this.statePath)
        ? this.reconcilePendingCommitsUnlocked(params.vault, nowMs)
        : [];

      // Re-read vault state strictly INSIDE quotas.lock (after any prior committer
      // finished writing vault.enc.json and deleting its lease) so no concurrent
      // process can ever observe (oldRequestsUsed + 0 active lease) — N-H2!
      const freshSettings = params.vault.getSettings();
      const freshGrant = params.vault.getGrant(params.grantId) ?? null;
      const parentGrant =
        freshGrant?.parentGrantId
          ? (params.vault.getGrant(freshGrant.parentGrantId) ?? null)
          : null;
      const freshSecret = params.skipSecretCheck ? undefined : params.vault.getSecret(params.secretName);
      const freshCheck = evaluateGrantPolicy({
        settings: freshSettings,
        grant: freshGrant,
        parentGrant,
        secret: freshSecret,
        secretName: params.secretName,
        targetHost: params.targetHost,
        method: params.method,
        rateLimiter: params.rateLimiter,
        nowMs,
        skipRateLimit: true,
        skipQuotaChecks: true,
        skipHostCheck: params.skipHostCheck,
        skipSecretCheck: params.skipSecretCheck,
      });
      if (!freshCheck.allowed) {
        this.saveStateUnlocked({ version: 1, reservations: live });
        return freshCheck;
      }

      // Ephemeral child run tokens share the parent grant's RPM, total request, and budget quotas.
      const quotaGrant = parentGrant ?? freshCheck.grant;
      const quotaGrantId = quotaGrant.id;

      let activeRequests = 0;
      let activeSpend = 0;
      for (const r of live) {
        if (r.grantId === quotaGrantId) {
          activeRequests += r.requests;
          activeSpend = Number((activeSpend + r.spendUsd).toFixed(6));
        }
      }

      const g = quotaGrant;
      if (!g.unlimitedRequests && g.requestsUsed + activeRequests >= g.maxRequestsTotal) {
        this.saveStateUnlocked({ version: 1, reservations: live });
        return {
          allowed: false,
          status: 429,
          reason: `Grant "${g.name}" reached its total request cap (${g.maxRequestsTotal}).`,
        };
      }

      let reservedUsd = 0;
      if (!params.skipBudgetCheck && !g.unlimitedBudget) {
        if (g.maxBudgetUsd === 0) {
          this.saveStateUnlocked({ version: 1, reservations: live });
          return {
            allowed: false,
            status: 429,
            reason: `Grant "${g.name}" has a zero spend cap ($0.0000).`,
          };
        }
        const remaining = Number((g.maxBudgetUsd - (g.spendUsd + activeSpend)).toFixed(6));
        if (remaining <= 0) {
          this.saveStateUnlocked({ version: 1, reservations: live });
          return {
            allowed: false,
            status: 429,
            reason: `Grant "${g.name}" reached its spend cap ($${g.maxBudgetUsd.toFixed(4)}).`,
          };
        }
        if (params.strictBudget && preflightUsd > remaining) {
          this.saveStateUnlocked({ version: 1, reservations: live });
          return {
            allowed: false,
            status: 429,
            reason: `Conservative preflight reserve ($${preflightUsd.toFixed(4)}) exceeds remaining budget ($${remaining.toFixed(4)}).`,
          };
        }
        // When remaining budget is smaller than the conservative estimate, reserve
        // ALL remaining budget so at most ONE request may run concurrently (N-H2).
        reservedUsd = Number(Math.min(preflightUsd, remaining).toFixed(6));
      }

      if (
        !params.rateLimiter.checkAndConsume(
          quotaGrantId,
          g.maxRequestsPerMinute,
          nowMs,
          Boolean(g.unlimitedRpm)
        )
      ) {
        this.saveStateUnlocked({ version: 1, reservations: live });
        return {
          allowed: false,
          status: 429,
          reason: `Rate limit exceeded for grant "${g.name}" (${g.unlimitedRpm ? "unlimited" : `${g.maxRequestsPerMinute}/min`}).`,
        };
      }

      const id = `res_${process.pid}_${crypto.randomBytes(6).toString("hex")}`;
      live.push({
        id,
        grantId: quotaGrantId,
        requests: 1,
        spendUsd: reservedUsd,
        pid: process.pid,
        createdAt: nowMs,
        expiresAt: nowMs + leaseMs,
        status: "active",
      });
      this.saveStateUnlocked({ version: 1, reservations: live });
      return {
        allowed: true,
        id,
        quotaGrantId,
        reservedUsd,
        grant: freshCheck.grant,
        secret: params.skipSecretCheck ? null : freshCheck.secret,
      };
    });

    if (!acquired.allowed) {
      return acquired;
    }

    let settled = false;
    let markedDispatched = false;
    let markedPending = false;
    const handle: QuotaReservationHandle = {
      id: acquired.id,
      reservedUsd: acquired.reservedUsd,
      markDispatched: () => {
        if (settled) {
          throw new Error(`Reservation "${acquired.id}" is already settled.`);
        }
        if (markedDispatched || markedPending) return;
        this.markDispatchedEntry(acquired.id);
        markedDispatched = true;
      },
      commit: (addRequests: number, actualSpendUsd: number) => {
        if (settled) return;
        const reqDelta = assertNonNegativeFiniteNumber(addRequests, "addRequests", { integer: true });
        const spendDelta = assertNonNegativeFiniteNumber(actualSpendUsd, "actualSpendUsd");
        // Phase 1: durably mark intent in quotas.json BEFORE attempting vault write (FA-M1).
        if (!markedPending) {
          try {
            this.markPendingCommit(acquired.id, reqDelta, spendDelta);
            markedPending = true;
          } catch (walErr) {
            // If quotas.json cannot be written (e.g., ENOSPC), attempt direct durable
            // fallback into vault.enc.json using a non-evictable pin until quotas.json recovers.
            try {
              params.vault.recordGrantUsage(acquired.quotaGrantId, reqDelta, spendDelta, {
                leaseId: acquired.id,
                pinUntilCleared: true,
              });
              settled = true;
              let removed = false;
              try {
                this.removeCommittedById(acquired.id);
                removed = true;
              } catch {
                // Best-effort cleanup; pin prevents double-charge across any number of commits.
              }
              if (removed) {
                try {
                  params.vault.clearPinnedReservationId(acquired.quotaGrantId, acquired.id);
                } catch {
                  // Best-effort unpin.
                }
              }
              return;
            } catch {
              // Both stores unavailable; the durable `"dispatched"` entry stays on disk
              // indefinitely (never reaped on expiry/dead PID) and reconciles on recovery.
              throw walErr;
            }
          }
        }
        // Phase 2: idempotently commit usage to vault with non-evictable pin; ONLY delete
        // lease from quotas.json after durable vault accounting succeeds!
        params.vault.recordGrantUsage(acquired.quotaGrantId, reqDelta, spendDelta, {
          leaseId: acquired.id,
          pinUntilCleared: true,
        });
        this.removeCommittedById(acquired.id);
        settled = true;
        try {
          params.vault.clearPinnedReservationId(acquired.quotaGrantId, acquired.id);
        } catch {
          // Best-effort unpin; quotas.json no longer holds the entry.
        }
      },
      release: () => {
        if (settled || markedPending || markedDispatched) return;
        settled = true;
        this.removeIfActiveById(acquired.id);
      },
    };

    return {
      allowed: true,
      grant: acquired.grant,
      secret: acquired.secret,
      reservation: handle,
    };
  }
}

export function evaluateGrantPolicy(params: {
  settings: VaultSettings;
  grant: AgentGrant | null;
  parentGrant?: AgentGrant | null;
  secret: SecretEntry | undefined;
  secretName: string;
  targetHost: string;
  method: string;
  rateLimiter: RateLimiter;
  reservations?: QuotaReservations;
  nowMs?: number;
  skipRateLimit?: boolean;
  skipQuotaChecks?: boolean;
  skipHostCheck?: boolean;
  skipSecretCheck?: boolean;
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

  // Re-validate deserialized grant state before making any policy decision (N-H3).
  try {
    validateGrantRecord(grant);
  } catch (err) {
    return {
      allowed: false,
      status: 403,
      reason: err instanceof Error ? err.message : "Corrupted grant record; failing closed.",
    };
  }

  if (grant.revoked) {
    return { allowed: false, status: 403, reason: `Grant "${grant.name}" has been revoked.` };
  }
  if (grant.expiresAt && new Date(grant.expiresAt).getTime() <= nowMs) {
    return { allowed: false, status: 403, reason: `Grant "${grant.name}" has expired.` };
  }
  if (grant.parentGrantId) {
    const parent = params.parentGrant ?? null;
    if (!parent) {
      return { allowed: false, status: 403, reason: `Parent grant for ephemeral token "${grant.name}" no longer exists.` };
    }
    try {
      validateGrantRecord(parent);
    } catch (err) {
      return {
        allowed: false,
        status: 403,
        reason: err instanceof Error ? err.message : "Corrupted parent grant record; failing closed.",
      };
    }
    if (parent.revoked) {
      return { allowed: false, status: 403, reason: `Parent grant "${parent.name}" has been revoked.` };
    }
    if (parent.expiresAt && new Date(parent.expiresAt).getTime() <= nowMs) {
      return { allowed: false, status: 403, reason: `Parent grant "${parent.name}" has expired.` };
    }
  }

  const secret = params.secret;
  if (!params.skipSecretCheck) {
    if (!grant.allowedSecrets.includes(params.secretName)) {
      return {
        allowed: false,
        status: 403,
        reason: `Grant "${grant.name}" is not authorized to use handle "${params.secretName}".`,
      };
    }
    if (!secret) {
      return { allowed: false, status: 404, reason: `Secret handle "${params.secretName}" not found.` };
    }
  }

  const method = params.method.toUpperCase();
  // Empty allowedMethods is strictly deny-all (fail closed — FA-M9).
  if (grant.allowedMethods.length === 0 || !grant.allowedMethods.includes(method)) {
    return {
      allowed: false,
      status: 403,
      reason: `HTTP method "${method}" is not allowed for grant "${grant.name}".`,
    };
  }

  if (!params.skipHostCheck && secret) {
    if (secret.allowedHosts.length > 0 && !isHostAllowed(params.targetHost, secret.allowedHosts)) {
      return {
        allowed: false,
        status: 403,
        reason: `Host "${params.targetHost}" is not allowed for secret handle "${secret.name}".`,
      };
    }

    if (grant.allowedHosts.length > 0 && !isHostAllowed(params.targetHost, grant.allowedHosts)) {
      return {
        allowed: false,
        status: 403,
        reason: `Host "${params.targetHost}" is not allowed for grant "${grant.name}".`,
      };
    }

    if (secret.allowedHosts.length === 0 && grant.allowedHosts.length === 0) {
      return {
        allowed: false,
        status: 403,
        reason: `No allowedHosts configured for secret "${secret.name}" or grant "${grant.name}". Refusing open relay.`,
      };
    }
  }

  if (!params.skipQuotaChecks) {
    const inFlight = params.reservations?.get(grant.id) ?? { requests: 0, spendUsd: 0 };

    if (!grant.unlimitedRequests && grant.requestsUsed + inFlight.requests >= grant.maxRequestsTotal) {
      return {
        allowed: false,
        status: 429,
        reason: `Grant "${grant.name}" reached its total request cap (${grant.maxRequestsTotal}).`,
      };
    }

    if (!grant.unlimitedBudget) {
      if (grant.maxBudgetUsd === 0) {
        return {
          allowed: false,
          status: 429,
          reason: `Grant "${grant.name}" has a zero spend cap ($0.0000).`,
        };
      }
      if (grant.spendUsd + inFlight.spendUsd >= grant.maxBudgetUsd) {
        return {
          allowed: false,
          status: 429,
          reason: `Grant "${grant.name}" reached its spend cap ($${grant.maxBudgetUsd.toFixed(4)}).`,
        };
      }
    }
  }

  if (!params.skipRateLimit) {
    if (
      !params.rateLimiter.checkAndConsume(
        grant.id,
        grant.maxRequestsPerMinute,
        nowMs,
        Boolean(grant.unlimitedRpm)
      )
    ) {
      return {
        allowed: false,
        status: 429,
        reason: `Rate limit exceeded for grant "${grant.name}" (${grant.unlimitedRpm ? "unlimited" : `${grant.maxRequestsPerMinute}/min`}).`,
      };
    }
  }

  return { allowed: true, grant, secret: secret as SecretEntry };
}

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

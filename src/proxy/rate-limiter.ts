import fs from "node:fs";
import { atomicWriteFile } from "../vault/crypto.js";
import { withFileLock } from "../vault/lock.js";
import { assertNonNegativeFiniteNumber } from "../vault/store.js";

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

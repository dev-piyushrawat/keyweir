import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { tightenPermissions } from "./crypto.js";

const SLEEP_ARRAY = new Int32Array(new SharedArrayBuffer(4));
const RECLAIM_CORRUPT_STALE_MS = 5000;

function sleepSync(ms: number): void {
  try {
    Atomics.wait(SLEEP_ARRAY, 0, 0, ms);
  } catch {
    const end = Date.now() + ms;
    while (Date.now() < end) {
      // Fallback busy wait only if Atomics.wait is unavailable
    }
  }
}

export function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    // EPERM means the process exists but belongs to another user.
    return code === "EPERM";
  }
}

type LockMetadata = {
  pid?: number;
  at?: number;
  token?: string;
};

type LockSnapshot = {
  stale: boolean;
  reason?: "dead" | "corrupt";
  ino: bigint;
  token: string | null;
  pid: number | null;
  ageMs: number;
};

function readLockMetadata(lockPath: string): LockMetadata | null {
  try {
    const raw = fs.readFileSync(lockPath, "utf8");
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    return parsed as LockMetadata;
  } catch {
    return null;
  }
}

/**
 * Evaluates whether a lockfile is safely reclaimable (FA-M2):
 * - A lock with valid metadata whose PID is currently alive is NEVER reclaimed
 *   solely because its age exceeds `staleMs`.
 * - A lock whose PID is provably dead is immediately reclaimable.
 * - A missing/empty/corrupt/partially-written lockfile is only reclaimable after
 *   `staleMs` has elapsed so in-flight creators are never disrupted.
 */
function inspectLockSnapshot(lockPath: string, staleMs: number): LockSnapshot {
  const stat = fs.statSync(lockPath, { bigint: true });
  const ageMs = Date.now() - Number(stat.mtimeMs);
  const meta = readLockMetadata(lockPath);

  const hasValidPid = typeof meta?.pid === "number" && Number.isInteger(meta.pid) && meta.pid > 0;
  const hasValidToken = typeof meta?.token === "string" && meta.token.length > 0;

  if (hasValidPid && hasValidToken) {
    if (!isPidAlive(meta!.pid!)) {
      return {
        stale: true,
        reason: "dead",
        ino: stat.ino,
        token: meta!.token!,
        pid: meta!.pid!,
        ageMs,
      };
    }
    return {
      stale: false,
      ino: stat.ino,
      token: meta!.token!,
      pid: meta!.pid!,
      ageMs,
    };
  }

  // Corrupt or partially written metadata: wait full staleMs before considering recovery.
  if (ageMs > staleMs) {
    return {
      stale: true,
      reason: "corrupt",
      ino: stat.ino,
      token: null,
      pid: null,
      ageMs,
    };
  }
  return {
    stale: false,
    ino: stat.ino,
    token: null,
    pid: null,
    ageMs,
  };
}

function snapshotsMatch(a: LockSnapshot, b: LockSnapshot): boolean {
  return (
    a.stale &&
    b.stale &&
    a.reason === b.reason &&
    a.ino === b.ino &&
    a.token === b.token &&
    a.pid === b.pid
  );
}

/**
 * Serializes stale-lock recovery behind a short-lived `.reclaim` guard and strictly
 * verifies `(reason, ino, token, pid)` before every unlink so a racing process never
 * removes a freshly acquired lock or guard (N-M1, FA-M2).
 */
function tryReclaimStaleLock(
  lockPath: string,
  expected: LockSnapshot,
  staleMs: number,
  strictPermissions: boolean
): boolean {
  if (!expected.stale) return false;
  const reclaimPath = `${lockPath}.reclaim`;
  const reclaimToken = crypto.randomBytes(16).toString("hex");
  let rfd: number;
  let myReclaimIno: bigint;
  try {
    rfd = fs.openSync(reclaimPath, "wx", 0o600);
    try {
      fs.writeFileSync(
        rfd,
        JSON.stringify({ pid: process.pid, at: Date.now(), token: reclaimToken }),
        "utf8"
      );
      fs.fsyncSync(rfd);
      myReclaimIno = fs.fstatSync(rfd, { bigint: true }).ino;
      tightenPermissions(reclaimPath, false, strictPermissions);
    } catch (writeErr) {
      try {
        fs.closeSync(rfd);
      } catch {
        // ignore
      }
      try {
        const rs = fs.statSync(reclaimPath, { bigint: true });
        const rm = readLockMetadata(reclaimPath);
        if (rm?.token === reclaimToken && rm?.pid === process.pid) {
          fs.unlinkSync(reclaimPath);
        } else if (rs.size === 0n) {
          // Only unlink if still empty from our failed write.
          fs.unlinkSync(reclaimPath);
        }
      } catch {
        // ignore
      }
      if (strictPermissions) throw writeErr;
      return false;
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "EEXIST") {
      // Only reclaim an abandoned `.reclaim` guard if its owner is dead (or corrupt & expired)
      // AND its `(ino, token, pid)` still match on re-verification (FA-M2).
      try {
        const rSnap = inspectLockSnapshot(reclaimPath, RECLAIM_CORRUPT_STALE_MS);
        if (rSnap.stale) {
          const rCheck = inspectLockSnapshot(reclaimPath, RECLAIM_CORRUPT_STALE_MS);
          if (snapshotsMatch(rSnap, rCheck)) {
            fs.unlinkSync(reclaimPath);
          }
        }
      } catch {
        // ignore race
      }
      return false;
    }
    if (strictPermissions) throw err;
    return false;
  }

  try {
    if (!fs.existsSync(lockPath)) return false;
    const current = inspectLockSnapshot(lockPath, staleMs);
    if (!snapshotsMatch(expected, current)) return false;
    fs.unlinkSync(lockPath);
    return true;
  } catch {
    return false;
  } finally {
    try {
      fs.closeSync(rfd);
    } catch {
      // ignore
    }
    try {
      const curStat = fs.statSync(reclaimPath, { bigint: true });
      const rm = readLockMetadata(reclaimPath);
      if (curStat.ino === myReclaimIno && rm?.token === reclaimToken && rm?.pid === process.pid) {
        fs.unlinkSync(reclaimPath);
      }
    } catch {
      // ignore
    }
  }
}

export type FileLockOptions = {
  timeoutMs?: number;
  /** Used strictly for corrupt/partial lock metadata recovery (never overrides live PIDs). */
  staleMs?: number;
  /** When true, throw if OS filesystem permission hardening (`icacls`/`chmod`) fails. */
  strictPermissions?: boolean;
};

/**
 * Acquires an ownership-verified exclusive cross-process lockfile using O_CREAT | O_EXCL (`"wx"`),
 * writes and fsyncs metadata immediately before tightening permissions, never reclaims locks
 * held by live PIDs based on age, and releases ONLY if `(ino, token, pid)` match (N-M1, FA-M2).
 */
export function withFileLock<T>(
  lockPath: string,
  fn: () => T,
  options: FileLockOptions = {}
): T {
  // Windows spawns icacls.exe inside vault/quota critical sections, so 4+ competing
  // processes can exceed 5s under load; keep explicit options.timeoutMs honored verbatim.
  const timeoutMs = options.timeoutMs ?? 15_000;
  const staleMs = options.staleMs ?? 15_000;
  const strictPermissions = Boolean(options.strictPermissions);
  const dir = path.dirname(lockPath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    tightenPermissions(dir, true, strictPermissions);
  }

  const ownerToken = crypto.randomBytes(16).toString("hex");
  const deadline = Date.now() + timeoutMs;
  let fd: number | null = null;
  let myIno = 0n;
  let attempt = 0;

  while (fd === null) {
    try {
      fd = fs.openSync(lockPath, "wx", 0o600);
      try {
        // Write & fsync owner metadata immediately (before spawning icacls) to minimize
        // the empty-file window and prevent misclassifying an active lock as corrupt (FA-M2).
        fs.writeFileSync(
          fd,
          JSON.stringify({ pid: process.pid, at: Date.now(), token: ownerToken }),
          "utf8"
        );
        fs.fsyncSync(fd);
        myIno = fs.fstatSync(fd, { bigint: true }).ino;
        tightenPermissions(lockPath, false, strictPermissions);
      } catch (writeErr) {
        try {
          fs.closeSync(fd);
        } catch {
          // ignore
        }
        fd = null;
        try {
          const curStat = fs.statSync(lockPath, { bigint: true });
          const meta = readLockMetadata(lockPath);
          if (
            (myIno === 0n && curStat.size === 0n) ||
            (curStat.ino === myIno && meta?.token === ownerToken && meta?.pid === process.pid)
          ) {
            fs.unlinkSync(lockPath);
          }
        } catch {
          // ignore
        }
        throw writeErr;
      }
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      const transientWinLockError =
        process.platform === "win32" &&
        (code === "EPERM" || code === "EBUSY" || code === "EACCES");
      if (transientWinLockError && Date.now() < deadline) {
        // Windows NTFS can briefly return EPERM/EBUSY/EACCES while a concurrent unlink
        // is in DELETE_PENDING or icacls.exe is tightening ACLs.
        attempt++;
        sleepSync(Math.min(50, 5 + attempt * 3 + Math.floor(Math.random() * 7)));
        continue;
      }
      if (code !== "EEXIST") throw err;

      try {
        const snapshot = inspectLockSnapshot(lockPath, staleMs);
        if (snapshot.stale && tryReclaimStaleLock(lockPath, snapshot, staleMs, strictPermissions)) {
          continue;
        }
      } catch {
        // Lock disappeared between EEXIST and stat; retry immediately.
        continue;
      }

      if (Date.now() >= deadline) {
        throw new Error(`Timed out waiting for lock "${lockPath}" after ${timeoutMs}ms.`);
      }
      attempt++;
      sleepSync(Math.min(50, 5 + attempt * 3 + Math.floor(Math.random() * 7)));
    }
  }

  try {
    fs.closeSync(fd);
  } catch {
    // ignore
  }
  fd = null;

  try {
    return fn();
  } finally {
    // Ownership-safe release: verify exact (inode, token, pid) before unlinking (N-M1, FA-M2).
    try {
      const curStat = fs.statSync(lockPath, { bigint: true });
      const meta = readLockMetadata(lockPath);
      if (curStat.ino === myIno && meta?.token === ownerToken && meta?.pid === process.pid) {
        fs.unlinkSync(lockPath);
      }
    } catch {
      // ignore
    }
  }
}

import fs from "node:fs";
import path from "node:path";
import { getKeyweirHome } from "../paths.js";
import { atomicWriteFile, sha256Hex, timingSafeEqualStr } from "../vault/crypto.js";
import { withFileLock } from "../vault/lock.js";
import type { KeyweirVault } from "../vault/store.js";

/** Maximum accepted bridge manifest size (1 MiB). */
export const MAX_BRIDGE_MANIFEST_BYTES = 1 * 1024 * 1024;
/** Maximum accepted approved Blender/bridge script size (2 MiB). */
export const MAX_APPROVED_SCRIPT_BYTES = 2 * 1024 * 1024;

export type ApprovalKind = "manifest" | "script";

export type BridgeApprovalEntry = {
  kind: ApprovalKind;
  path: string;
  sha256: string;
  approvedAt: string;
};

type ApprovalStore = {
  version: 1;
  entries: Record<string, BridgeApprovalEntry>;
};

export function getApprovalsPath(home = getKeyweirHome()): string {
  return path.join(home, "approvals.json");
}

function normalizeApprovalKey(filePath: string): { key: string; realPath: string } {
  const abs = path.resolve(filePath);
  const realPath = fs.existsSync(abs) ? fs.realpathSync(abs) : abs;
  const key = process.platform === "win32" ? realPath.toLowerCase() : realPath;
  return { key, realPath };
}

export function readAndHashFileBounded(
  filePath: string,
  maxBytes: number,
  label: string
): { buf: Buffer; realPath: string; sha256: string } {
  const { realPath } = normalizeApprovalKey(filePath);
  const fd = fs.openSync(realPath, "r");
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) {
      throw new Error(`${label} "${filePath}" is not a regular file.`);
    }
    if (stat.size > maxBytes) {
      throw new Error(
        `${label} "${filePath}" exceeds maximum allowed size (${maxBytes} bytes).`
      );
    }
    const buf = Buffer.alloc(stat.size + 1);
    let offset = 0;
    while (offset < buf.byteLength) {
      const n = fs.readSync(fd, buf, offset, buf.byteLength - offset, offset);
      if (n === 0) break;
      offset += n;
    }
    if (offset > maxBytes) {
      throw new Error(
        `${label} "${filePath}" grew beyond maximum allowed size (${maxBytes} bytes) while reading.`
      );
    }
    const slice = buf.subarray(0, offset);
    return { buf: slice, realPath, sha256: sha256Hex(slice) };
  } finally {
    fs.closeSync(fd);
  }
}

function loadStoreUnlocked(home: string): ApprovalStore {
  const p = getApprovalsPath(home);
  if (!fs.existsSync(p)) {
    return { version: 1, entries: {} };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(p, "utf8"));
  } catch {
    throw new Error(`Corrupted bridge approvals file at "${p}"; failing closed.`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Corrupted bridge approvals file at "${p}"; expected JSON object.`);
  }
  const rec = parsed as Record<string, unknown>;
  if (rec.version !== 1 || !rec.entries || typeof rec.entries !== "object" || Array.isArray(rec.entries)) {
    throw new Error(`Corrupted bridge approvals file at "${p}"; invalid schema.`);
  }
  const entries: Record<string, BridgeApprovalEntry> = {};
  for (const [k, v] of Object.entries(rec.entries as Record<string, unknown>)) {
    if (!v || typeof v !== "object" || Array.isArray(v)) {
      throw new Error(`Corrupted approval entry for "${k}".`);
    }
    const e = v as Record<string, unknown>;
    if (
      (e.kind !== "manifest" && e.kind !== "script") ||
      typeof e.path !== "string" ||
      typeof e.sha256 !== "string" ||
      !/^[0-9a-f]{64}$/i.test(e.sha256) ||
      typeof e.approvedAt !== "string"
    ) {
      throw new Error(`Corrupted approval entry fields for "${k}".`);
    }
    entries[k] = {
      kind: e.kind,
      path: e.path,
      sha256: e.sha256.toLowerCase(),
      approvedAt: e.approvedAt,
    };
  }
  return { version: 1, entries };
}

/**
 * Pins a bridge manifest or Blender script by its exact SHA-256 hash inside
 * `<KEYWEIR_HOME>/approvals.json`. Requires a valid vault passphrase.
 */
export function approveBridgeFile(opts: {
  filePath: string;
  kind: ApprovalKind;
  vault: KeyweirVault;
  adminPassphrase: string;
  home?: string;
}): BridgeApprovalEntry {
  opts.vault.assertAdminPassphrase(
    opts.adminPassphrase,
    `approving bridge ${opts.kind} "${path.basename(opts.filePath)}"`
  );
  const home = opts.home ?? opts.vault.home;
  const maxBytes = opts.kind === "manifest" ? MAX_BRIDGE_MANIFEST_BYTES : MAX_APPROVED_SCRIPT_BYTES;
  const { realPath, sha256 } = readAndHashFileBounded(
    opts.filePath,
    maxBytes,
    opts.kind === "manifest" ? "Bridge manifest" : "Script"
  );
  const key = process.platform === "win32" ? realPath.toLowerCase() : realPath;
  const storePath = getApprovalsPath(home);
  const entry: BridgeApprovalEntry = {
    kind: opts.kind,
    path: realPath,
    sha256,
    approvedAt: new Date().toISOString(),
  };
  withFileLock(`${storePath}.lock`, () => {
    const store = loadStoreUnlocked(home);
    store.entries[key] = entry;
    atomicWriteFile(storePath, JSON.stringify(store, null, 2));
  });
  return entry;
}

export function revokeBridgeApproval(filePath: string, home = getKeyweirHome()): boolean {
  const { key } = normalizeApprovalKey(filePath);
  const storePath = getApprovalsPath(home);
  if (!fs.existsSync(storePath)) return false;
  return withFileLock(`${storePath}.lock`, () => {
    const store = loadStoreUnlocked(home);
    if (!Object.hasOwn(store.entries, key)) return false;
    delete store.entries[key];
    atomicWriteFile(storePath, JSON.stringify(store, null, 2));
    return true;
  });
}

export function listBridgeApprovals(home = getKeyweirHome()): BridgeApprovalEntry[] {
  const storePath = getApprovalsPath(home);
  if (!fs.existsSync(storePath)) return [];
  return withFileLock(`${storePath}.lock`, () => {
    const store = loadStoreUnlocked(home);
    return Object.values(store.entries).sort((a, b) => a.path.localeCompare(b.path));
  });
}

/**
 * Reads bounded bytes of `filePath` and verifies its canonical path, kind, and exact
 * SHA-256 digest match an approved entry in `<KEYWEIR_HOME>/approvals.json`.
 */
export function verifyApprovedFile(
  filePath: string,
  kind: ApprovalKind,
  maxBytes: number,
  home = getKeyweirHome()
): { buf: Buffer; realPath: string; sha256: string } {
  const label = kind === "manifest" ? "Bridge manifest" : "Script";
  const fileInfo = readAndHashFileBounded(filePath, maxBytes, label);
  const key = process.platform === "win32" ? fileInfo.realPath.toLowerCase() : fileInfo.realPath;
  const storePath = getApprovalsPath(home);
  if (!fs.existsSync(storePath)) {
    throw new Error(
      `${label} "${fileInfo.realPath}" has not been approved. Run \`keyweir bridge approve "${fileInfo.realPath}" --kind ${kind}\` after reviewing it.`
    );
  }
  const entry = withFileLock(`${storePath}.lock`, () => {
    const store = loadStoreUnlocked(home);
    return Object.hasOwn(store.entries, key) ? store.entries[key] : undefined;
  });
  if (!entry || entry.kind !== kind) {
    throw new Error(
      `${label} "${fileInfo.realPath}" has not been approved. Run \`keyweir bridge approve "${fileInfo.realPath}" --kind ${kind}\` after reviewing it.`
    );
  }
  if (!timingSafeEqualStr(entry.sha256, fileInfo.sha256)) {
    throw new Error(
      `${label} "${fileInfo.realPath}" was modified after approval (expected SHA-256 ${entry.sha256.slice(0, 12)}…, got ${fileInfo.sha256.slice(0, 12)}…). Re-review and re-approve it.`
    );
  }
  return fileInfo;
}

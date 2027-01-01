import fs from "node:fs";
import path from "node:path";
import { MAX_APPROVED_SCRIPT_BYTES, verifyApprovedFile } from "./approvals.js";

export type BridgeExecutionResult = {
  ok: boolean;
  needsConfirmation?: boolean;
  confirmToken?: string;
  preview?: Record<string, unknown>;
  output?: unknown;
  error?: string;
  redactionCount?: number;
};

export function interpolate(
  template: string,
  values: Record<string, unknown>,
  urlEncode = false
): string {
  return template.replace(/\{\{([a-zA-Z0-9_.-]+)\}\}/g, (_match, key: string) => {
    const val = values[key];
    if (val === undefined || val === null) return "";
    const str = String(val);
    return urlEncode ? encodeURIComponent(str) : str;
  });
}

export function interpolateDeep(
  node: unknown,
  values: Record<string, unknown>
): unknown {
  if (typeof node === "string") {
    return interpolate(node, values, false);
  }
  if (Array.isArray(node)) {
    return node.map((item) => interpolateDeep(item, values));
  }
  if (node && typeof node === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      out[k] = interpolateDeep(v, values);
    }
    return out;
  }
  return node;
}

/**
 * Resolves a path strictly inside `rootDir` using canonical realpaths so symlinks
 * and Windows junctions cannot escape the workspace sandbox (H-8).
 */
export function resolveRealPathWithMissingTail(targetPath: string): string {
  const abs = path.resolve(targetPath);
  const missingSegments: string[] = [];
  let cursor = abs;
  while (true) {
    try {
      const real = fs.realpathSync(cursor);
      return missingSegments.length > 0
        ? path.join(real, ...missingSegments.reverse())
        : real;
    } catch {
      const parent = path.dirname(cursor);
      if (parent === cursor) return abs;
      missingSegments.push(path.basename(cursor));
      cursor = parent;
    }
  }
}

export function isInsideRoot(realRoot: string, realTarget: string): boolean {
  const a = process.platform === "win32" ? realRoot.toLowerCase() : realRoot;
  const b = process.platform === "win32" ? realTarget.toLowerCase() : realTarget;
  const rel = path.relative(a, b);
  return !rel.startsWith("..") && !path.isAbsolute(rel);
}

export function resolveContainedPath(rawPath: string, rootDir: string): string {
  const absRoot = path.resolve(rootDir);
  const realRoot = resolveRealPathWithMissingTail(absRoot);
  const resolved = path.resolve(realRoot, rawPath);
  // First lexical containment check.
  if (!isInsideRoot(realRoot, resolved)) {
    throw new Error(`Path "${rawPath}" escapes workspace sandbox "${absRoot}".`);
  }
  // Then realpath containment check (defeats symlinks and Windows junctions — H-8).
  const realResolved = resolveRealPathWithMissingTail(resolved);
  if (!isInsideRoot(realRoot, realResolved)) {
    throw new Error(`Path "${rawPath}" escapes workspace sandbox via symlink/junction.`);
  }
  return realResolved;
}

export type PendingConfirmation = {
  token: string;
  toolName: string;
  argsDigest: string;
  expiresAt: number;
};

export const CONFIRM_TTL_MS = 2 * 60 * 1000;
export const MAX_PENDING_CONFIRMATIONS = 100;

export function isBlenderExecutable(exePath: string): boolean {
  const base = path.basename(exePath).toLowerCase().replace(/\.(?:exe|cmd|bat|com)$/i, "");
  return /^blender(?:[-_.]?\d+(?:\.\d+)*)?$/.test(base);
}

export function enforceBlenderSafety(
  resolvedArgs: string[],
  workspaceRoot: string,
  vaultHome: string
): void {
  let firstBlendIdx = -1;
  let factoryIdx = -1;
  let disableAutoexecIdx = -1;
  const pythonScripts: string[] = [];

  for (let i = 0; i < resolvedArgs.length; i++) {
    const arg = resolvedArgs[i]!;
    const lower = arg.toLowerCase();
    if (arg === "--factory-startup" && factoryIdx === -1) factoryIdx = i;
    if ((arg === "--disable-autoexec" || arg === "-Y") && disableAutoexecIdx === -1) {
      disableAutoexecIdx = i;
    }
    if (firstBlendIdx === -1 && lower.endsWith(".blend")) {
      firstBlendIdx = i;
    }
    if (arg === "--python-expr" || arg.startsWith("--python-expr=")) {
      throw new Error("Inline Blender `--python-expr` is blocked; use an approved .py script file with `keyweir bridge approve --kind script`.");
    }
    if (arg === "--python" || arg === "-P") {
      const script = resolvedArgs[i + 1];
      if (!script) throw new Error(`Blender flag "${arg}" requires a script path.`);
      pythonScripts.push(script);
    } else if (arg.startsWith("--python=")) {
      pythonScripts.push(arg.slice("--python=".length));
    }
  }

  if (firstBlendIdx !== -1) {
    if (factoryIdx === -1 || factoryIdx > firstBlendIdx) {
      throw new Error("Blender invocations opening a .blend file must pass `--factory-startup` before the .blend argument.");
    }
    if (disableAutoexecIdx === -1 || disableAutoexecIdx > firstBlendIdx) {
      throw new Error("Blender invocations opening a .blend file must pass `--disable-autoexec` before the .blend argument.");
    }
  }

  for (const scriptArg of pythonScripts) {
    const resolvedScript = resolveContainedPath(scriptArg, workspaceRoot);
    verifyApprovedFile(resolvedScript, "script", MAX_APPROVED_SCRIPT_BYTES, vaultHome);
  }
}

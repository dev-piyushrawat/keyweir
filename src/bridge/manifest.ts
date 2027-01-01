import fs from "node:fs";
import path from "node:path";
import { sanitizeOutboundHeaders, validateManifestActionHeaders } from "../security/http-headers.js";
import { assertSafeStaticDestination } from "../security/netguard.js";

/** Maximum OpenAPI JSON specification file size accepted by `keyweir bridge from-openapi` (5 MiB — B-M2). */
export const MAX_OPENAPI_SPEC_BYTES = 5 * 1024 * 1024;
const MAX_OPENAPI_REF_DEPTH = 16;
const OPENAPI_PARAM_NAME_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/;

export type BridgeParamType = "string" | "number" | "integer" | "boolean" | "path";

export type BridgeParamSpec = {
  type: BridgeParamType;
  description?: string;
  required?: boolean;
  default?: string | number | boolean;
  enum?: Array<string | number>;
  pattern?: string;
  min?: number;
  max?: number;
  /** For type "path": ensures resolved path stays strictly inside the bridge workspace root. */
  mustStayInside?: boolean;
  /** For command args: permit values starting with "-" (disabled by default to stop CLI flag injection — M-4). */
  allowLeadingDash?: boolean;
};

export type BridgeCommandAction = {
  kind: "command";
  executable: string;
  /** Each entry is passed as a literal argv item (never through a shell!). Supports `{{param}}`. */
  args: string[];
  cwd?: string;
  /** Map of ENV_VAR_NAME -> vault secret handle name */
  secretEnv?: Record<string, string>;
  timeoutMs?: number;
};

export type BridgeHttpAction = {
  kind: "http";
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  /** Supports `{{param}}` path/query placeholders (URL-encoded automatically). */
  url: string;
  /** Vault secret handle used for upstream auth injection. */
  secret: string;
  headers?: Record<string, string>;
  /** Optional JSON body template supporting `{{param}}`. */
  bodyTemplate?: Record<string, unknown> | string;
};

export type BridgeToolSpec = {
  name: string;
  description: string;
  params: Record<string, BridgeParamSpec>;
  action: BridgeCommandAction | BridgeHttpAction;
  /** If true, requires a two-step dry-run confirmation token before executing. */
  requireConfirm?: boolean;
  /** Optional per-tool max calls per minute (0 = unlimited). */
  maxPerMinute?: number;
};

export type BridgeManifest = {
  $schema?: string;
  version: 1;
  name: string;
  description: string;
  category?: "gamedev" | "3d" | "automation" | "api" | "custom";
  /** Optional sandbox root directory for `path` parameters. */
  workspaceRoot?: string;
  tools: BridgeToolSpec[];
};

const TOOL_NAME_RE = /^[a-z][a-z0-9_-]{1,63}$/;
const ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const VALID_PARAM_TYPES = new Set<BridgeParamType>([
  "string",
  "number",
  "integer",
  "boolean",
  "path",
]);
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const FORBIDDEN_EXECUTABLES = new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "fish",
  "csh",
  "tcsh",
  "ksh",
  "ash",
  "cmd",
  "powershell",
  "powershell_ise",
  "pwsh",
  "pwsh-preview",
  "wscript",
  "cscript",
  "mshta",
  "rundll32",
  "regsvr32",
  "certutil",
  "bitsadmin",
  "forfiles",
  "msbuild",
  "installutil",
  "cmstp",
  "msiexec",
  "wsl",
  "wslconfig",
  "wmic",
  "conhost",
  "explorer",
  "control",
  "pcalua",
  "hh",
  "odbcconf",
  "mavinject",
  "scriptrunner",
  "csi",
  "rcsi",
  "dnx",
  "dotnet",
  "csc",
  "vbc",
  "jsc",
  "ilasm",
  "java",
  "javaw",
  "jshell",
  "python",
  "python2",
  "python3",
  "pythonw",
  "py",
  "pyw",
  "pypy",
  "pypy3",
  "perl",
  "ruby",
  "php",
  "lua",
  "bun",
  "deno",
  "tclsh",
  "wish",
  "rscript",
  "julia",
  "elixir",
  "erl",
  "escript",
  "groovy",
  "nix",
  "expect",
  "git",
  "git-bash",
  "busybox",
  "cygwin",
  "mintty",
  "ssh",
  "scp",
  "sftp",
  "ftp",
  "tftp",
  "rsync",
  "curl",
  "wget",
  "env",
  "xargs",
  "awk",
  "sed",
  "find",
  "findstr",
  "make",
  "nmake",
  "ninja",
  "tar",
  "zip",
  "unzip",
  "7z",
  "robocopy",
  "xcopy",
  "icacls",
  "net",
  "net1",
  "sc",
  "schtasks",
  "reg",
  "regedit",
  "where",
  "which",
  "taskkill",
  "kill",
  "chmod",
  "chown",
  "cp",
  "mv",
  "rm",
  "ln",
  "socat",
  "nc",
  "ncat",
  "netcat",
  "openssl",
  "sqlcmd",
  "osql",
  "bcp",
  "psql",
  "mysql",
  "sqlite3",
  "mongo",
  "mongosh",
  "redis-cli",
  "docker",
  "podman",
  "kubectl",
  "helm",
  "terraform",
  "ansible",
  "eval",
  "exec",
  "su",
  "sudo",
  "doas",
  "runas",
]);
const FORBIDDEN_EXE_PATTERNS = [
  /^python(?:[-_.]?\d+)*w?$/,
  /^py(?:[-_.]?\d+)*w?$/,
  /^pypy(?:[-_.]?\d+)*$/,
  /^cmd(?:[-_.]?(?:32|64|x64|x86|\d+))?$/,
  /^(?:bash|sh|zsh|dash|ksh|csh|tcsh|ash|pwsh|powershell|perl|ruby|php|lua|deno|bun|tclsh|wish|rscript|java|javaw|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|msiexec|wsl|wmic)(?:[-_.]?(?:\d+(?:\.\d+)*|ise|preview|static|32|64|x64|x86))*$/,
];
const NODE_EXE_RE = /^node(?:js)?(?:[-_.]?(?:\d+(?:\.\d+)*|x64|x86|64|32|lts|current))*$/;
// Windows 8.3 short-name executable alias detection (FA-H2): matches `PREFIX~N` on the
// executable basename only (never rejecting legitimate parent dirs like `C:\PROGRA~1\...`
// or normal names containing a tilde like `my~tool`).
const SHORT_NAME_BASENAME_RE = /^([a-z0-9_-]{1,6})~\d+$/;
const SHORT_NAME_FORBIDDEN_PREFIXES = new Set([
  "powers",
  "power",
  "pow",
  "pwsh",
  "cmd",
  "sh",
  "bash",
  "zsh",
  "dash",
  "ksh",
  "csh",
  "tcsh",
  "ash",
  "wscrip",
  "cscrip",
  "mshta",
  "rundll",
  "regsvr",
  "certut",
  "bitsad",
  "forfil",
  "msbuil",
  "instal",
  "msiexe",
  "wslcon",
  "wsl",
  "wmic",
  "conhos",
  "explor",
  "contro",
  "pcalua",
  "odbcco",
  "mavinj",
  "script",
  "python",
  "pytho",
  "py",
  "pypy",
  "node",
  "nodejs",
  "perl",
  "ruby",
  "php",
  "lua",
  "deno",
  "bun",
  "tclsh",
  "rscrip",
  "java",
  "javaw",
  "jshell",
  "dotnet",
  "git-ba",
  "busybo",
  "cygwin",
  "schtas",
  "taskki",
  "roboco",
  "regedi",
  "findst",
  "openss",
  "icacls",
  "curl",
  "wget",
  "tar",
  "nc",
  "ncat",
  "socat",
  "sc",
  "su",
  "sudo",
  "runas",
]);
const WINDOWS_SYSTEM_DIR_RE = /(?:^|[\\/])(?:windows|system32|syswow64|windowspowershell)(?:[\\/]|$)/i;
const SCRIPT_EXT_RE = /\.(cmd|bat|ps1|psm1|psd1|vbs|vbe|js|jse|mjs|cjs|wsf|wsh|hta|scr|pif)$/i;
const NODE_EVAL_FLAGS = new Set([
  "-e",
  "--eval",
  "-p",
  "--print",
  "-r",
  "--require",
  "--import",
  "--loader",
  "--experimental-loader",
  "--experimental-vm-modules",
  "--experimental-network-imports",
  "--experimental-specifier-resolution",
  "--env-file",
  "--env-file-if-exists",
  "--watch",
  "--watch-path",
  "--inspect",
  "--inspect-brk",
  "--inspect-wait",
  "--conditions",
  "-C",
  "-i",
  "--interactive",
  "-c",
  "--check",
]);
const ATTACHED_NODE_FLAG_RE = /^-(?:e|p|r|c|i).+/;
const STRIP_WIN_EXT_RE =
  /\.(exe|cmd|bat|com|ps1|psm1|psd1|vbs|vbe|js|jse|mjs|cjs|wsf|wsh|scr|pif|hta|dll|msi|msp|cpl|inf)$/;

export function isForbiddenExecutableName(exeNorm: string): boolean {
  if (FORBIDDEN_EXECUTABLES.has(exeNorm)) return true;
  if (FORBIDDEN_EXE_PATTERNS.some((re) => re.test(exeNorm))) return true;
  const sn = exeNorm.match(SHORT_NAME_BASENAME_RE);
  if (sn?.[1] && SHORT_NAME_FORBIDDEN_PREFIXES.has(sn[1])) return true;
  return false;
}

export function isNodeExecutable(exeNorm: string): boolean {
  return NODE_EXE_RE.test(exeNorm);
}

export function isWindowsShortNameAlias(rawExecutable: string): boolean {
  const exeNorm = normalizeExecutableName(rawExecutable);
  return SHORT_NAME_BASENAME_RE.test(exeNorm);
}

function hasPathSeparator(raw: string): boolean {
  return raw.includes("/") || raw.includes("\\");
}

function canonicalizeExistingExecutablePath(rawPath: string): string | null {
  try {
    const resolved = path.resolve(rawPath);
    const stat = fs.statSync(resolved);
    if (!stat.isFile()) return null;
    const real = fs.realpathSync(resolved);
    return process.platform === "win32" ? real.toLowerCase() : real;
  } catch {
    return null;
  }
}

/**
 * Resolves a bare executable name strictly from non-cwd, absolute `PATH` entries
 * (defeating Windows cwd binary hijacking and relative `.` PATH entries — FA-H2).
 */
export function resolveBareExecutableFromPath(bareName: string, cwd: string): string | null {
  if (hasPathSeparator(bareName)) return null;
  const envPath = process.env.PATH ?? "";
  const sep = process.platform === "win32" ? ";" : ":";
  const cwdNorm = process.platform === "win32" ? path.resolve(cwd).toLowerCase() : path.resolve(cwd);
  const dirs = envPath.split(sep).map((d) => d.trim().replace(/^"|"$/g, "")).filter(Boolean);
  const exts =
    process.platform === "win32"
      ? path.extname(bareName)
        ? [""]
        : (process.env.PATHEXT ?? ".EXE;.COM").split(";").filter(Boolean)
      : [""];

  for (const dir of dirs) {
    if (dir === "." || !path.isAbsolute(dir)) continue;
    const dirNorm = process.platform === "win32" ? path.resolve(dir).toLowerCase() : path.resolve(dir);
    if (dirNorm === cwdNorm) continue;
    for (const ext of exts) {
      if (process.platform === "win32" && SCRIPT_EXT_RE.test(ext)) continue;
      const candidate = path.join(dir, `${bareName}${ext}`);
      const canonical = canonicalizeExistingExecutablePath(candidate);
      if (canonical) return canonical;
    }
  }
  return null;
}

/**
 * Enforces strict `allowedExecutables` authorization (FA-H2):
 * - Explicit path executable (contains `/` or `\`) NEVER matches a bare-name allowlist
 *   entry (`"blender"` cannot authorize `C:\Temp\evil\blender.exe`). It must match the
 *   canonical `realpathSync` of an explicit path entry in `allowedExecutables`.
 * - Bare executable name matches only a bare-name allowlist entry with matching normalized
 *   identity and no script extension mismatch, and is resolved strictly from non-cwd `PATH`
 *   at execution time.
 */
function checkAllowedExecutables(
  rawExe: string,
  exeNorm: string,
  allowedExecutables: string[],
  toolName: string
): void {
  const exeHasSep = hasPathSeparator(rawExe);

  if (exeHasSep) {
    const canonicalExe = canonicalizeExistingExecutablePath(rawExe);
    if (!canonicalExe) {
      throw new Error(
        `Executable "${rawExe}" in tool "${toolName}" could not be safely canonicalized against allowedExecutables (missing or non-file path).`
      );
    }
    for (const entry of allowedExecutables) {
      if (!hasPathSeparator(entry)) continue;
      assertSafeExecutableString(entry);
      const canonicalEntry = canonicalizeExistingExecutablePath(entry);
      if (canonicalEntry && canonicalEntry === canonicalExe) {
        return;
      }
    }
    throw new Error(
      `Executable "${rawExe}" is not authorized by canonical path in allowedExecutables for tool "${toolName}". Bare name entries do not authorize arbitrary paths.`
    );
  }

  // Bare executable name: reject script extensions if not explicitly listed, and match only bare entries.
  const exeExt = path.extname(rawExe);
  const rawLower = rawExe.toLowerCase();
  for (const entry of allowedExecutables) {
    if (hasPathSeparator(entry)) continue;
    assertSafeExecutableString(entry);
    const entryNorm = normalizeExecutableName(entry);
    if (entryNorm !== exeNorm) continue;
    if (exeExt && SCRIPT_EXT_RE.test(exeExt) && entry.toLowerCase() !== rawLower) {
      continue;
    }
    return;
  }
  throw new Error(
    `Executable "${rawExe}" (normalized: "${exeNorm}") is not in allowedExecutables for tool "${toolName}".`
  );
}

function isUnsafeNodeFlag(arg: string): boolean {
  const trimmed = arg.trim();
  const base = trimmed.split("=")[0] ?? "";
  return NODE_EVAL_FLAGS.has(base) || ATTACHED_NODE_FLAG_RE.test(trimmed);
}

/**
 * Rejects ambiguous, drive-relative, ADS, UNC/device, traversal, wildcard, quoted,
 * or trailing-dot/whitespace executable paths before normalization (FA-H2).
 */
export function assertSafeExecutableString(raw: string): void {
  if (!raw || !raw.trim()) {
    throw new Error("Executable must be a non-empty string.");
  }
  // Reject ASCII control chars and invisible Unicode format/separator chars (e.g. \u200B, \u202E, \uFEFF).
  if (/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(raw)) {
    throw new Error(
      `Executable "${raw}" contains forbidden control or invisible Unicode format characters.`
    );
  }
  if (/[\s.]+$/.test(raw)) {
    throw new Error(
      `Executable "${raw}" must not end with trailing dots or whitespace (ambiguous Windows path).`
    );
  }
  if (/["'`*?]/.test(raw)) {
    throw new Error(`Executable "${raw}" contains forbidden wildcard or quote characters.`);
  }
  if (/^(?:\\\\|\/\/)/.test(raw)) {
    throw new Error(`Executable "${raw}" must not use UNC or Windows device paths.`);
  }
  if (/^[A-Za-z]:(?![\\/])/.test(raw)) {
    throw new Error(
      `Executable "${raw}" uses a forbidden drive-relative Windows path (e.g. C:cmd.exe).`
    );
  }
  const colonCheckTarget = /^[A-Za-z]:[\\/]/.test(raw) ? raw.slice(2) : raw;
  if (colonCheckTarget.includes(":")) {
    throw new Error(
      `Executable "${raw}" contains forbidden colon / NTFS alternate data stream syntax.`
    );
  }
  const segments = raw.split(/[\\/]/);
  if (segments.some((seg) => seg === "..")) {
    throw new Error(`Executable "${raw}" must not contain parent-directory traversal ("..").`);
  }
  const lastSeg = segments[segments.length - 1] ?? "";
  if (!lastSeg || /[\s.]+$/.test(lastSeg)) {
    throw new Error(`Executable "${raw}" has an invalid or ambiguous basename.`);
  }
  // Reject Windows 8.3 short-name aliases on the executable basename when matching known
  // forbidden prefixes or residing inside Windows system directories (without rejecting
  // legitimate paths that merely contain a tilde, e.g. `C:\PROGRA~1\...\blender.exe`).
  const baseNorm = normalizeExecutableName(lastSeg);
  if (SHORT_NAME_BASENAME_RE.test(baseNorm)) {
    const snMatch = baseNorm.match(SHORT_NAME_BASENAME_RE);
    const parentDir = segments.slice(0, -1).join("/");
    if (
      (snMatch?.[1] && SHORT_NAME_FORBIDDEN_PREFIXES.has(snMatch[1])) ||
      WINDOWS_SYSTEM_DIR_RE.test(parentDir)
    ) {
      throw new Error(
        `Executable "${raw}" uses a forbidden Windows 8.3 short-name executable alias.`
      );
    }
  }
}

/**
 * Normalizes a command executable across POSIX and Windows quirks (drive-relative
 * prefixes, trailing dots/spaces, alternate data streams, directory prefixes, and
 * runnable extensions — N-M3, FA-H2).
 */
export function normalizeExecutableName(raw: string): string {
  let clean = raw.trim().replace(/[\s.]+$/g, "");
  // Strip Windows drive-relative prefix (e.g. `C:cmd.exe` -> `cmd.exe`) so it never collapses to `"c"`.
  clean = clean.replace(/^[A-Za-z]:(?![\\/])/, "");
  // Strip any directory components using both POSIX and Windows separators.
  clean = clean.replace(/^.*[\\/]/, "");
  // Strip Windows NTFS alternate data stream suffix (e.g. `powershell.exe:foo`).
  const colonIdx = clean.indexOf(":");
  if (colonIdx !== -1) clean = clean.slice(0, colonIdx);
  clean = clean.replace(/[\s.]+$/g, "").toLowerCase();
  // Repeatedly strip trailing runnable extensions in case of double suffixes.
  while (STRIP_WIN_EXT_RE.test(clean)) {
    clean = clean.replace(STRIP_WIN_EXT_RE, "").replace(/[\s.]+$/g, "");
  }
  return clean;
}

const FORBIDDEN_ENV_BINDINGS = new Set([
  "KEYWEIR_MASTER_KEY",
  "KEYWEIR_HOME",
  "PATH",
  "PATHEXT",
  "LD_PRELOAD",
  "LD_LIBRARY_PATH",
  "DYLD_INSERT_LIBRARIES",
  "NODE_OPTIONS",
  "COMSPEC",
  "SYSTEMROOT",
]);

const MAX_SAFE_PATTERN_LEN = 128;
const MAX_SAFE_PATTERN_TOKENS = 64;
const MAX_SAFE_QUANTIFIER_BOUND = 256;
const MAX_SAFE_ALT_BRANCHES = 8;

type CharSet = {
  ascii: Uint8Array; // 128 entries: 1 if char code is matched
  nonAscii: boolean; // conservative flag for any code point >= 128
};

function makeCharSet(fill = 0, nonAscii = false): CharSet {
  const ascii = new Uint8Array(128);
  if (fill) ascii.fill(1);
  return { ascii, nonAscii };
}

function csAddChar(cs: CharSet, ch: string): void {
  const code = ch.charCodeAt(0);
  if (code < 128) cs.ascii[code] = 1;
  else cs.nonAscii = true;
}

function csAddRange(cs: CharSet, start: string, end: string): boolean {
  const a = start.charCodeAt(0);
  const b = end.charCodeAt(0);
  if (a > b) return false;
  const hi = Math.min(b, 127);
  for (let c = a; c <= hi; c++) {
    cs.ascii[c] = 1;
  }
  if (b >= 128) cs.nonAscii = true;
  return true;
}

function csUnion(a: CharSet, b: CharSet): CharSet {
  const out = makeCharSet(0, a.nonAscii || b.nonAscii);
  for (let i = 0; i < 128; i++) {
    out.ascii[i] = a.ascii[i]! | b.ascii[i]!;
  }
  return out;
}

function csNegate(cs: CharSet): CharSet {
  const out = makeCharSet(0, true); // conservative: negated classes may match non-ASCII
  for (let i = 0; i < 128; i++) {
    out.ascii[i] = cs.ascii[i]! ? 0 : 1;
  }
  return out;
}

function csIntersects(a: CharSet, b: CharSet): boolean {
  if (a.nonAscii && b.nonAscii) return true;
  for (let i = 0; i < 128; i++) {
    if (a.ascii[i]! && b.ascii[i]!) return true;
  }
  return false;
}

function csShorthand(code: string): CharSet | null {
  if (code === "d") {
    const cs = makeCharSet();
    csAddRange(cs, "0", "9");
    return cs;
  }
  if (code === "w") {
    const cs = makeCharSet();
    csAddRange(cs, "0", "9");
    csAddRange(cs, "A", "Z");
    csAddRange(cs, "a", "z");
    csAddChar(cs, "_");
    return cs;
  }
  if (code === "s") {
    const cs = makeCharSet(0, true); // Unicode whitespace exists >= 128
    for (const c of [" ", "\t", "\n", "\r", "\f", "\v"]) csAddChar(cs, c);
    return cs;
  }
  if (code === "D") return csNegate(csShorthand("d")!);
  if (code === "W") return csNegate(csShorthand("w")!);
  if (code === "S") return csNegate(csShorthand("s")!);
  return null;
}

function csDot(): CharSet {
  const cs = makeCharSet(1, true);
  cs.ascii[10] = 0; // \n
  cs.ascii[13] = 0; // \r
  return cs;
}

const ALLOWED_ESCAPED_LITERALS = new Set([
  ".", "-", "/", "\\", "+", "*", "?", "(", ")", "[", "]", "{", "}", "^", "$", "|",
]);

function parseBoundedQuantifier(
  src: string,
  pos: number
): { min: number; max: number; nextPos: number } | null {
  const ch = src[pos];
  if (ch === "?") return { min: 0, max: 1, nextPos: pos + 1 };
  if (ch === "*") return { min: 0, max: Infinity, nextPos: pos + 1 };
  if (ch === "+") return { min: 1, max: Infinity, nextPos: pos + 1 };
  if (ch === "{") {
    const close = src.indexOf("}", pos + 1);
    if (close === -1) return null;
    const body = src.slice(pos + 1, close);
    const m = body.match(/^(\d{1,4})(?:,(\d{0,4}))?$/);
    if (!m) return null;
    const min = Number.parseInt(m[1]!, 10);
    if (!Number.isSafeInteger(min) || min > MAX_SAFE_QUANTIFIER_BOUND) return null;
    if (m[2] === undefined) {
      return { min, max: min, nextPos: close + 1 };
    }
    if (m[2] === "") {
      return { min, max: Infinity, nextPos: close + 1 };
    }
    const max = Number.parseInt(m[2], 10);
    if (!Number.isSafeInteger(max) || max < min || max > MAX_SAFE_QUANTIFIER_BOUND) return null;
    return { min, max, nextPos: close + 1 };
  }
  return null;
}

function parseCharClassAtom(src: string, start: number): { cs: CharSet; nextPos: number } | null {
  let pos = start + 1; // skip '['
  if (pos >= src.length) return null;
  let negated = false;
  if (src[pos] === "^") {
    negated = true;
    pos += 1;
  }
  let cs = makeCharSet();
  let hasMember = false;

  const readUnit = (): { kind: "char"; ch: string } | { kind: "set"; set: CharSet } | null => {
    if (pos >= src.length) return null;
    const c = src[pos]!;
    if (c === "\\") {
      if (pos + 1 >= src.length) return null;
      const esc = src[pos + 1]!;
      pos += 2;
      const sh = csShorthand(esc);
      if (sh) return { kind: "set", set: sh };
      if (ALLOWED_ESCAPED_LITERALS.has(esc)) return { kind: "char", ch: esc };
      return null;
    }
    if (c === "[") return null;
    pos += 1;
    return { kind: "char", ch: c };
  };

  while (pos < src.length && src[pos] !== "]") {
    const first = readUnit();
    if (!first) return null;
    hasMember = true;
    if (first.kind === "set") {
      cs = csUnion(cs, first.set);
      continue;
    }
    if (pos < src.length && src[pos] === "-" && pos + 1 < src.length && src[pos + 1] !== "]") {
      pos += 1; // consume '-'
      const second = readUnit();
      if (!second || second.kind !== "char") return null;
      if (!csAddRange(cs, first.ch, second.ch)) return null;
    } else {
      csAddChar(cs, first.ch);
    }
  }
  if (!hasMember || pos >= src.length || src[pos] !== "]") return null;
  return { cs: negated ? csNegate(cs) : cs, nextPos: pos + 1 };
}

type PatternAtom = { cs: CharSet; min: number; max: number };

function validateSafeBranch(branch: string, requireAnchorForVariable: boolean): boolean {
  if (!branch) return false;
  let pos = 0;
  let end = branch.length;
  let anchoredStart = false;
  if (branch[pos] === "^") {
    anchoredStart = true;
    pos += 1;
  }
  if (end > pos && branch[end - 1] === "$" && (end - 2 < pos || branch[end - 2] !== "\\")) {
    end -= 1;
  }

  const atoms: PatternAtom[] = [];
  let hasVariable = false;

  while (pos < end) {
    if (atoms.length >= MAX_SAFE_PATTERN_TOKENS) return false;
    const ch = branch[pos]!;
    // Reject groups, alternations, anchors inside branches, and stray quantifiers/brackets.
    if (ch === "(" || ch === ")" || ch === "|" || ch === "^" || ch === "$" || ch === "]" || ch === "}") {
      return false;
    }
    if (ch === "+" || ch === "*" || ch === "?" || ch === "{") {
      return false;
    }

    let cs: CharSet;
    if (ch === "\\") {
      if (pos + 1 >= end) return false;
      const esc = branch[pos + 1]!;
      pos += 2;
      const sh = csShorthand(esc);
      if (sh) {
        cs = sh;
      } else if (ALLOWED_ESCAPED_LITERALS.has(esc)) {
        cs = makeCharSet();
        csAddChar(cs, esc);
      } else {
        // Rejects backreferences (\1..\9), \b, \x, \u, \p, etc. outside the bounded grammar.
        return false;
      }
    } else if (ch === "[") {
      const parsed = parseCharClassAtom(branch.slice(0, end), pos);
      if (!parsed) return false;
      cs = parsed.cs;
      pos = parsed.nextPos;
    } else if (ch === ".") {
      cs = csDot();
      pos += 1;
    } else {
      cs = makeCharSet();
      csAddChar(cs, ch);
      pos += 1;
    }

    let min = 1;
    let max = 1;
    if (pos < end && (branch[pos] === "?" || branch[pos] === "*" || branch[pos] === "+" || branch[pos] === "{")) {
      const q = parseBoundedQuantifier(branch.slice(0, end), pos);
      if (!q) return false;
      // Reject lazy/possessive modifiers like +? or *+ outside the grammar.
      if (q.nextPos < end && (branch[q.nextPos] === "?" || branch[q.nextPos] === "+")) {
        return false;
      }
      min = q.min;
      max = q.max;
      pos = q.nextPos;
    }
    if (min !== max) hasVariable = true;
    atoms.push({ cs, min, max });
  }

  // Unanchored variable-length patterns can trigger O(n^2) re-scanning on non-matching input.
  if (requireAnchorForVariable && hasVariable && !anchoredStart) {
    return false;
  }

  // Provable LL(1) disjointness check: every variably-quantified atom must be disjoint
  // from every reachable following atom up to and including the first mandatory barrier.
  for (let i = 0; i < atoms.length; i++) {
    const cur = atoms[i]!;
    if (cur.min === cur.max) continue;
    for (let j = i + 1; j < atoms.length; j++) {
      const next = atoms[j]!;
      if (csIntersects(cur.cs, next.cs)) {
        return false;
      }
      if (next.min >= 1) {
        break;
      }
    }
  }
  return true;
}

/**
 * Provably bounded safe pattern grammar (BSPG) validator replacing heuristics (FA-H3).
 * Accepts strictly:
 *   1. A single sequence of literals, simple escapes, `.`, `[...]` classes, and single-atom
 *      quantifiers (no groups, no backreferences, no lookarounds, bounded length/tokens/bounds).
 *   2. An anchored top-level alternation `^(B1|B2|...|Bk)$` (max 8 branches, no nesting).
 * Variable-length quantifiers require `^` anchoring and LL(1) character-set disjointness up
 * to the next mandatory barrier, guaranteeing linear-time matching with zero polynomial or
 * exponential backtracking.
 */
export function isSafeRegexPattern(pattern: string): boolean {
  if (typeof pattern !== "string" || !pattern || pattern.length > MAX_SAFE_PATTERN_LEN) {
    return false;
  }

  if (pattern.startsWith("^(") && pattern.endsWith(")$")) {
    const inner = pattern.slice(2, -2);
    if (!inner || inner.startsWith("?")) return false;
    const branches = inner.split("|");
    if (branches.length < 2 || branches.length > MAX_SAFE_ALT_BRANCHES) return false;
    for (const b of branches) {
      if (!validateSafeBranch(`^${b}$`, true)) return false;
    }
  } else {
    if (!validateSafeBranch(pattern, true)) return false;
  }

  try {
    new RegExp(pattern);
    return true;
  } catch {
    return false;
  }
}

function hasPathTraversalSegments(pathname: string): boolean {
  const lower = pathname.toLowerCase();
  if (lower.includes("\\") || lower.includes("%5c") || lower.includes("%2e%2e")) return true;
  const segments = pathname.split("/");
  return segments.some((seg) => seg === ".." || seg === ".");
}

export type ValidateManifestOptions = {
  allowHttpForTests?: boolean;
  allowShellExecutable?: boolean;
  /** Optional strict executable allowlist (normalized names, e.g. `["blender", "godot"]`). */
  allowedExecutables?: string[];
};

export function validateBridgeManifest(
  input: unknown,
  options: ValidateManifestOptions = {}
): BridgeManifest {
  if (!input || typeof input !== "object") {
    throw new Error("Bridge manifest must be a JSON object.");
  }
  const m = input as Record<string, unknown>;
  if (m.version !== 1) {
    throw new Error(`Unsupported bridge manifest version "${String(m.version)}". Expected 1.`);
  }
  if (typeof m.name !== "string" || !m.name.trim()) {
    throw new Error("Bridge manifest requires a non-empty `name`.");
  }
  if (!Array.isArray(m.tools) || m.tools.length === 0) {
    throw new Error("Bridge manifest must define at least one tool in `tools`.");
  }

  const seenNames = new Set<string>();
  const tools: BridgeToolSpec[] = [];

  for (const rawTool of m.tools) {
    if (!rawTool || typeof rawTool !== "object") {
      throw new Error("Each bridge tool must be an object.");
    }
    const t = rawTool as Record<string, unknown>;
    if (typeof t.name !== "string" || !TOOL_NAME_RE.test(t.name)) {
      throw new Error(
        `Invalid bridge tool name "${String(t.name)}". Use lowercase letters, digits, "_" or "-" (2-64 chars).`
      );
    }
    if (seenNames.has(t.name)) {
      throw new Error(`Duplicate bridge tool name "${t.name}".`);
    }
    seenNames.add(t.name);

    if (typeof t.description !== "string" || !t.description.trim()) {
      throw new Error(`Tool "${t.name}" requires a description.`);
    }
    if (!t.action || typeof t.action !== "object") {
      throw new Error(`Tool "${t.name}" requires an action object.`);
    }

    // Validate params schema and guard against prototype keys / ReDoS regexes (M-4).
    const safeParams: Record<string, BridgeParamSpec> = {};
    if (t.params !== undefined) {
      if (!t.params || typeof t.params !== "object" || Array.isArray(t.params)) {
        throw new Error(`Tool "${t.name}" params must be an object.`);
      }
      for (const [pName, pRaw] of Object.entries(t.params as Record<string, unknown>)) {
        if (FORBIDDEN_KEYS.has(pName)) {
          throw new Error(`Forbidden parameter name "${pName}" in tool "${t.name}".`);
        }
        if (!pRaw || typeof pRaw !== "object" || Array.isArray(pRaw)) {
          throw new Error(`Parameter "${pName}" in tool "${t.name}" must be an object.`);
        }
        const p = pRaw as Record<string, unknown>;
        if (typeof p.type !== "string" || !VALID_PARAM_TYPES.has(p.type as BridgeParamType)) {
          throw new Error(
            `Invalid type "${String(p.type)}" for parameter "${pName}" in tool "${t.name}".`
          );
        }
        if (p.pattern !== undefined) {
          if (typeof p.pattern !== "string" || !isSafeRegexPattern(p.pattern)) {
            throw new Error(
              `Unsafe or invalid regex pattern for parameter "${pName}" in tool "${t.name}".`
            );
          }
        }
        safeParams[pName] = p as BridgeParamSpec;
      }
    }

    const action = t.action as Record<string, unknown>;
    if (action.kind === "command") {
      if (typeof action.executable !== "string" || !action.executable.trim()) {
        throw new Error(`Command tool "${t.name}" requires a non-empty executable.`);
      }
      assertSafeExecutableString(action.executable);
      if (!Array.isArray(action.args) || action.args.some((a) => typeof a !== "string")) {
        throw new Error(`Command tool "${t.name}" requires \`args\` as an array of strings.`);
      }
      const exeNorm = normalizeExecutableName(action.executable);
      if (!exeNorm) {
        throw new Error(`Command tool "${t.name}" has an invalid executable name.`);
      }
      if (options.allowedExecutables && options.allowedExecutables.length > 0) {
        checkAllowedExecutables(action.executable, exeNorm, options.allowedExecutables, t.name);
      }
      if (!options.allowShellExecutable && isForbiddenExecutableName(exeNorm)) {
        throw new Error(
          `Blocked shell/scripting interpreter executable "${action.executable}" in tool "${t.name}". Wrap a specific binary or script directly.`
        );
      }
      if (!options.allowShellExecutable && isNodeExecutable(exeNorm)) {
        const argsList = action.args as string[];
        const firstArg = argsList[0]?.trim() ?? "";
        const phMatch = firstArg.match(/^\{\{([a-zA-Z0-9_.-]+)\}\}$/);
        const scriptParamName = phMatch?.[1];
        const scriptSpec = scriptParamName ? safeParams[scriptParamName] : undefined;
        const firstIsPathParam = Boolean(scriptSpec?.type === "path");
        const hasEvalFlag = argsList.some((a) => isUnsafeNodeFlag(a));
        if (argsList.length === 0 || hasEvalFlag || !firstIsPathParam) {
          throw new Error(
            `Blocked unsafe "${action.executable}" invocation in tool "${t.name}". Node bridges must invoke a workspace script via a \`path\` parameter (no bare node or eval/loader flags).`
          );
        }
        if (scriptSpec!.mustStayInside === false) {
          throw new Error(
            `Node bridge script parameter "${scriptParamName}" in tool "${t.name}" must stay inside workspaceRoot (mustStayInside: false is forbidden).`
          );
        }
        if (typeof scriptSpec!.default === "string") {
          const defVal = scriptSpec!.default;
          if (
            path.isAbsolute(defVal) ||
            /^[A-Za-z]:/.test(defVal) ||
            defVal.split(/[\\/]/).some((seg) => seg === "..")
          ) {
            throw new Error(
              `Node bridge script parameter "${scriptParamName}" default "${defVal}" must be a relative path inside workspaceRoot.`
            );
          }
        }
      }
      if (action.timeoutMs !== undefined) {
        if (
          typeof action.timeoutMs !== "number" ||
          !Number.isSafeInteger(action.timeoutMs) ||
          action.timeoutMs <= 0 ||
          action.timeoutMs > 600_000
        ) {
          throw new Error(
            `Command tool "${t.name}" timeoutMs must be an integer between 1 and 600000.`
          );
        }
      }
      if (action.secretEnv !== undefined) {
        if (!action.secretEnv || typeof action.secretEnv !== "object" || Array.isArray(action.secretEnv)) {
          throw new Error(`Command tool "${t.name}" secretEnv must be an object.`);
        }
        for (const [envKey, handle] of Object.entries(action.secretEnv as Record<string, unknown>)) {
          if (!ENV_NAME_RE.test(envKey) || FORBIDDEN_ENV_BINDINGS.has(envKey.toUpperCase())) {
            throw new Error(
              `Forbidden or invalid secretEnv variable "${envKey}" in tool "${t.name}".`
            );
          }
          if (typeof handle !== "string" || !handle.trim()) {
            throw new Error(`Invalid secret handle for "${envKey}" in tool "${t.name}".`);
          }
        }
      }
    } else if (action.kind === "http") {
      if (typeof action.url !== "string" || !action.url.trim()) {
        throw new Error(`HTTP tool "${t.name}" requires a non-empty url.`);
      }
      const urlTrim = action.url.trim();
      const testUrlStr = urlTrim.replace(/\{\{[a-zA-Z0-9_.-]+\}\}/g, "placeholder");
      let parsedUrl: URL;
      try {
        parsedUrl = new URL(testUrlStr);
      } catch {
        throw new Error(`HTTP tool "${t.name}" has an invalid URL "${urlTrim}".`);
      }
      if (
        parsedUrl.protocol !== "https:" &&
        !(options.allowHttpForTests && parsedUrl.protocol === "http:")
      ) {
        throw new Error(
          `HTTP tool "${t.name}" must use HTTPS (got "${parsedUrl.protocol}").`
        );
      }
      if (parsedUrl.username || parsedUrl.password) {
        throw new Error(`HTTP tool "${t.name}" URL must not contain embedded userinfo credentials.`);
      }
      if (urlTrim.includes("\\") || hasPathTraversalSegments(urlTrim.split("?")[0]?.replace(/^[a-z]+:\/\/[^/]*/i, "") ?? "")) {
        throw new Error(`HTTP tool "${t.name}" URL contains disallowed path traversal segments.`);
      }
      if (typeof action.secret !== "string" || !action.secret.trim()) {
        throw new Error(`HTTP tool "${t.name}" requires a vault \`secret\` handle name.`);
      }
      if (action.headers !== undefined) {
        validateManifestActionHeaders(action.headers, t.name);
      }
    } else {
      throw new Error(`Tool "${t.name}" has invalid action.kind "${String(action.kind)}".`);
    }

    tools.push({
      name: t.name,
      description: t.description,
      params: safeParams,
      action: t.action as BridgeCommandAction | BridgeHttpAction,
      requireConfirm: Boolean(t.requireConfirm),
      maxPerMinute: typeof t.maxPerMinute === "number" ? Math.max(0, t.maxPerMinute) : 0,
    });
  }

  return {
    $schema: typeof m.$schema === "string" ? m.$schema : undefined,
    version: 1,
    name: m.name.trim(),
    description: typeof m.description === "string" ? m.description : "",
    category:
      typeof m.category === "string"
        ? (m.category as BridgeManifest["category"])
        : "custom",
    workspaceRoot: typeof m.workspaceRoot === "string" ? m.workspaceRoot : undefined,
    tools,
  };
}

export function bridgeToolToMcpSchema(tool: BridgeToolSpec): {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
} {
  const properties: Record<string, Record<string, unknown>> = {};
  const required: string[] = [];

  for (const [paramName, spec] of Object.entries(tool.params)) {
    const prop: Record<string, unknown> = {
      type: spec.type === "path" ? "string" : spec.type,
      description: spec.description ?? "",
    };
    if (spec.enum) prop.enum = spec.enum;
    if (spec.pattern) prop.pattern = spec.pattern;
    if (typeof spec.min === "number") prop.minimum = spec.min;
    if (typeof spec.max === "number") prop.maximum = spec.max;
    if (spec.default !== undefined) prop.default = spec.default;
    properties[paramName] = prop;
    if (spec.required) required.push(paramName);
  }

  if (tool.requireConfirm) {
    properties.__confirmToken = {
      type: "string",
      description:
        "One-time confirmation token returned by a dry-run call to this gated tool.",
    };
  }

  return {
    name: tool.name,
    description: tool.requireConfirm
      ? `[CONFIRM REQUIRED] ${tool.description}`
      : tool.description,
    inputSchema: {
      type: "object",
      properties,
      required,
      additionalProperties: false,
    },
  };
}

export type BridgeTemplateName =
  | "blender-headless"
  | "godot-cli"
  | "rest-api"
  | "script-runner";

export function getBridgeTemplate(name: BridgeTemplateName): BridgeManifest {
  switch (name) {
    case "blender-headless":
      return {
        version: 1,
        name: "blender-studio-bridge",
        description:
          "Headless Blender CLI bridge for inspecting and converting 3D assets. Runs trusted code with the current OS user's permissions (not sandboxed); scripts and manifests require SHA-256 approval via `keyweir bridge approve`.",
        category: "3d",
        workspaceRoot: ".",
        tools: [
          {
            name: "blender_run_script",
            description:
              "Runs an approved Python script (pinned by SHA-256) inside Blender in background mode with --factory-startup and --disable-autoexec. Executes trusted code as the current OS user (not sandboxed).",
            requireConfirm: true,
            params: {
              blendFile: {
                type: "path",
                description: "Relative path to the .blend file inside the workspace.",
                required: true,
                mustStayInside: true,
              },
              scriptFile: {
                type: "path",
                description: "Relative path to the approved bpy Python script inside the workspace.",
                required: true,
                mustStayInside: true,
              },
            },
            action: {
              kind: "command",
              executable: "blender",
              args: [
                "--background",
                "--factory-startup",
                "--disable-autoexec",
                "{{blendFile}}",
                "--python",
                "{{scriptFile}}",
              ],
              timeoutMs: 120_000,
            },
            maxPerMinute: 12,
          },
          {
            name: "blender_version",
            description: "Checks the installed Blender version available on PATH.",
            params: {},
            action: {
              kind: "command",
              executable: "blender",
              args: ["--version"],
              timeoutMs: 10_000,
            },
          },
        ],
      };

    case "godot-cli":
      return {
        version: 1,
        name: "godot-gamedev-bridge",
        description:
          "Godot headless CLI bridge for validating scenes and exporting builds. Runs trusted code with the current OS user's permissions (not sandboxed).",
        category: "gamedev",
        workspaceRoot: ".",
        tools: [
          {
            name: "godot_check_project",
            description: "Runs Godot headless editor import/check on the workspace project (trusted code, not sandboxed; confirmation required).",
            requireConfirm: true,
            params: {
              projectDir: {
                type: "path",
                description: "Relative path to the Godot project directory.",
                required: true,
                mustStayInside: true,
                default: ".",
              },
            },
            action: {
              kind: "command",
              executable: "godot",
              args: ["--headless", "--path", "{{projectDir}}", "--quit"],
              timeoutMs: 60_000,
            },
          },
          {
            name: "godot_export_release",
            description: "Exports a Godot preset build (confirmation required).",
            requireConfirm: true,
            params: {
              projectDir: {
                type: "path",
                required: true,
                mustStayInside: true,
                description: "Godot project directory.",
              },
              preset: {
                type: "string",
                required: true,
                pattern: "^[A-Za-z0-9 ._-]{1,64}$",
                description: "Export preset name defined in export_presets.cfg.",
              },
              outputPath: {
                type: "path",
                required: true,
                mustStayInside: true,
                description: "Output binary/pack path inside workspace.",
              },
            },
            action: {
              kind: "command",
              executable: "godot",
              args: [
                "--headless",
                "--path",
                "{{projectDir}}",
                "--export-release",
                "{{preset}}",
                "{{outputPath}}",
              ],
              timeoutMs: 300_000,
            },
          },
        ],
      };

    case "rest-api":
      return {
        version: 1,
        name: "meshy-3d-api-bridge",
        description:
          "Scoped REST automation bridge injecting a Keyweir vault handle (`meshy`) on the proxy side with response scrubbing for accidental leaks.",
        category: "api",
        tools: [
          {
            name: "meshy_get_task",
            description: "Fetches status of a Meshy text-to-3D generation task.",
            params: {
              taskId: {
                type: "string",
                required: true,
                pattern: "^[A-Za-z0-9_-]{6,80}$",
                description: "Meshy task ID.",
              },
            },
            action: {
              kind: "http",
              method: "GET",
              url: "https://api.meshy.ai/v2/text-to-3d/{{taskId}}",
              secret: "meshy",
            },
            maxPerMinute: 30,
          },
          {
            name: "meshy_create_preview",
            description: "Starts a new Meshy text-to-3D preview job (confirmation required).",
            requireConfirm: true,
            params: {
              prompt: {
                type: "string",
                required: true,
                description: "3D asset description prompt.",
              },
              artStyle: {
                type: "string",
                enum: ["realistic", "sculpture"],
                default: "realistic",
                description: "Generation art style.",
              },
            },
            action: {
              kind: "http",
              method: "POST",
              url: "https://api.meshy.ai/v2/text-to-3d",
              secret: "meshy",
              bodyTemplate: {
                mode: "preview",
                prompt: "{{prompt}}",
                art_style: "{{artStyle}}",
              },
            },
          },
        ],
      };

    case "script-runner":
    default:
      return {
        version: 1,
        name: "local-automation-bridge",
        description:
          "Wrap a local Node automation script as a schema-validated MCP tool. Runs trusted code as the current OS user (not sandboxed); bind `secretEnv` explicitly only when needed (proxy-token mode by default).",
        category: "automation",
        workspaceRoot: ".",
        tools: [
          {
            name: "run_node_task",
            description: "Runs an approved workspace Node.js script as trusted code (not sandboxed).",
            requireConfirm: true,
            params: {
              script: {
                type: "path",
                required: true,
                mustStayInside: true,
                description: "Relative path to the .mjs/.js script.",
              },
              inputArg: {
                type: "string",
                description: "Optional literal argument passed to the script.",
                default: "",
              },
            },
            action: {
              kind: "command",
              executable: "node",
              args: ["{{script}}", "{{inputArg}}"],
              timeoutMs: 60_000,
            },
          },
        ],
      };
  }
}

function resolveLocalOpenApiRef(
  rootSpec: Record<string, unknown>,
  node: unknown,
  seen = new Set<string>(),
  depth = 0
): Record<string, unknown> {
  if (!node || typeof node !== "object" || Array.isArray(node)) {
    throw new Error("Invalid OpenAPI object (expected JSON object).");
  }
  const obj = node as Record<string, unknown>;
  if (!Object.hasOwn(obj, "$ref")) {
    return obj;
  }
  const ref = obj.$ref;
  if (typeof ref !== "string" || !ref.startsWith("#/")) {
    throw new Error(
      `Unsupported or unsafe OpenAPI $ref "${String(ref)}". Only local JSON Pointer references ("#/...") are permitted.`
    );
  }
  if (depth >= MAX_OPENAPI_REF_DEPTH) {
    throw new Error(`OpenAPI $ref nesting exceeded maximum depth (${MAX_OPENAPI_REF_DEPTH}).`);
  }
  if (seen.has(ref)) {
    throw new Error(`Cyclic OpenAPI $ref detected: "${ref}".`);
  }
  const segments = ref
    .slice(2)
    .split("/")
    .map((s) => s.replace(/~1/g, "/").replace(/~0/g, "~"));
  if (segments.length === 0 || segments.some((s) => !s || FORBIDDEN_KEYS.has(s))) {
    throw new Error(`Rejected malformed or unsafe OpenAPI $ref "${ref}".`);
  }
  let cur: unknown = rootSpec;
  for (const seg of segments) {
    if (!cur || typeof cur !== "object" || Array.isArray(cur) || !Object.hasOwn(cur, seg)) {
      throw new Error(`Unresolvable local OpenAPI $ref "${ref}".`);
    }
    cur = (cur as Record<string, unknown>)[seg];
  }
  const nextSeen = new Set(seen);
  nextSeen.add(ref);
  return resolveLocalOpenApiRef(rootSpec, cur, nextSeen, depth + 1);
}

function extractAndValidatePathPlaceholders(routePath: string): string[] {
  if (routePath.includes("{{") || routePath.includes("}}")) {
    throw new Error(`Rejected unsafe OpenAPI route path "${routePath}" (template braces forbidden).`);
  }
  const found: string[] = [];
  let i = 0;
  while (i < routePath.length) {
    const ch = routePath[i]!;
    if (ch === "}") {
      throw new Error(`Malformed OpenAPI route path "${routePath}" (unmatched "}").`);
    }
    if (ch === "{") {
      const closeIdx = routePath.indexOf("}", i + 1);
      if (closeIdx === -1) {
        throw new Error(`Malformed OpenAPI route path "${routePath}" (unclosed "{").`);
      }
      const name = routePath.slice(i + 1, closeIdx);
      if (name.includes("{") || FORBIDDEN_KEYS.has(name) || !OPENAPI_PARAM_NAME_RE.test(name)) {
        throw new Error(`Rejected unsafe OpenAPI path placeholder "{${name}}" in "${routePath}".`);
      }
      found.push(name);
      i = closeIdx + 1;
      continue;
    }
    i++;
  }
  return found;
}

/**
 * Converts an OpenAPI 3.x JSON specification into a Keyweir Bridge manifest
 * wired to a single vault secret handle so the proxy injects the credential instead of placing it in the manifest.
 */
export function bridgeFromOpenApi(
  spec: Record<string, unknown>,
  options: { secretHandle: string; baseUrl?: string; name?: string }
): BridgeManifest {
  if (!spec || typeof spec !== "object" || Array.isArray(spec)) {
    throw new Error("OpenAPI spec must be a JSON object.");
  }
  if (typeof options.secretHandle !== "string" || !options.secretHandle.trim()) {
    throw new Error("OpenAPI conversion requires a non-empty `secretHandle`.");
  }
  if (options.name !== undefined && (typeof options.name !== "string" || !options.name.trim())) {
    throw new Error("OpenAPI bridge `name` option must be a non-empty string.");
  }

  const info =
    spec.info !== undefined
      ? spec.info && typeof spec.info === "object" && !Array.isArray(spec.info)
        ? (spec.info as Record<string, unknown>)
        : (() => {
            throw new Error("OpenAPI spec `info` must be an object.");
          })()
      : ({} as Record<string, unknown>);
  const servers = Array.isArray(spec.servers)
    ? (spec.servers as Array<Record<string, unknown>>)
    : [];
  const rawBaseUrl = (
    options.baseUrl ??
    (typeof servers[0]?.url === "string" ? servers[0].url : "")
  ).trim();
  const baseUrl = rawBaseUrl.replace(/\/$/, "");

  if (!baseUrl) {
    throw new Error("OpenAPI spec has no server URL. Pass --base-url https://api.example.com");
  }
  if (/[\r\n\0\\]/.test(baseUrl)) {
    throw new Error(`Invalid OpenAPI base URL "${baseUrl}".`);
  }
  let parsedBase: URL;
  try {
    parsedBase = new URL(baseUrl);
  } catch {
    throw new Error(`Invalid OpenAPI base URL "${baseUrl}".`);
  }
  if (parsedBase.protocol !== "https:") {
    throw new Error(
      `OpenAPI base URL must use HTTPS (got "${parsedBase.protocol}"). Refusing insecure target "${baseUrl}".`
    );
  }
  if (parsedBase.username || parsedBase.password) {
    throw new Error(
      `OpenAPI base URL must not contain embedded userinfo credentials ("${parsedBase.origin}").`
    );
  }
  if (baseUrl.includes("?") || parsedBase.search !== "") {
    throw new Error("OpenAPI base URL must not contain a query string.");
  }
  if (baseUrl.includes("#") || parsedBase.hash !== "") {
    throw new Error("OpenAPI base URL must not contain a URL fragment.");
  }
  // Reuse netguard's static port, localhost/.local/.internal, and private/reserved IP policy (B-M2).
  assertSafeStaticDestination(parsedBase);
  if (hasPathTraversalSegments(parsedBase.pathname)) {
    throw new Error(
      `OpenAPI base URL contains disallowed path traversal segments ("${parsedBase.pathname}").`
    );
  }

  const pathsRaw = spec.paths;
  if (pathsRaw !== undefined && (!pathsRaw || typeof pathsRaw !== "object" || Array.isArray(pathsRaw))) {
    throw new Error("OpenAPI spec `paths` must be an object.");
  }
  const paths = (pathsRaw ?? {}) as Record<string, Record<string, unknown>>;
  const tools: BridgeToolSpec[] = [];
  const usedNames = new Set<string>();

  for (const [routePath, pathItemRaw] of Object.entries(paths)) {
    if (FORBIDDEN_KEYS.has(routePath)) {
      throw new Error(`Rejected unsafe OpenAPI route path "${routePath}".`);
    }
    if (!pathItemRaw || typeof pathItemRaw !== "object" || Array.isArray(pathItemRaw)) continue;
    if (
      /[\r\n\0?#]/.test(routePath) ||
      !routePath.startsWith("/") ||
      hasPathTraversalSegments(routePath)
    ) {
      throw new Error(`Rejected unsafe OpenAPI route path "${routePath}".`);
    }
    const pathPlaceholders = extractAndValidatePathPlaceholders(routePath);
    const pathLevelParams = Array.isArray(pathItemRaw.parameters)
      ? (pathItemRaw.parameters as unknown[])
      : [];

    for (const [rawMethod, opRaw] of Object.entries(pathItemRaw)) {
      if (rawMethod === "parameters") continue;
      const method = rawMethod.toUpperCase();
      if (!["GET", "POST", "PUT", "PATCH", "DELETE"].includes(method)) continue;
      if (!opRaw || typeof opRaw !== "object" || Array.isArray(opRaw)) continue;
      const op = opRaw as Record<string, unknown>;

      let toolName = (
        typeof op.operationId === "string" && op.operationId.trim()
          ? op.operationId
          : `${method}_${routePath}`
      )
        .toLowerCase()
        .replace(/[^a-z0-9_-]+/g, "_")
        .replace(/^[^a-z]+/, "op_")
        .replace(/_+/g, "_")
        .replace(/_$/, "")
        .slice(0, 60);

      if (toolName.length < 2) toolName = `op_${tools.length + 1}`;
      let uniqueName = toolName;
      let i = 2;
      while (usedNames.has(uniqueName)) {
        uniqueName = `${toolName.slice(0, 56)}_${i++}`;
      }
      usedNames.add(uniqueName);

      // Merge path-item and operation parameters (operation overrides by `in:name`), resolving local `$ref`.
      const opLevelParams = Array.isArray(op.parameters) ? (op.parameters as unknown[]) : [];
      const mergedParams = new Map<string, Record<string, unknown>>();
      for (const rawParam of [...pathLevelParams, ...opLevelParams]) {
        const resolved = resolveLocalOpenApiRef(spec, rawParam);
        if (typeof resolved.name !== "string" || !resolved.name.trim()) {
          throw new Error(`OpenAPI parameter in "${method} ${routePath}" is missing a valid name.`);
        }
        const pIn = resolved.in;
        if (pIn === "cookie") {
          throw new Error(
            `Unsupported OpenAPI parameter location "cookie" for parameter "${resolved.name}". Keyweir strips cookies and does not forward cookie parameters.`
          );
        }
        if (pIn !== "path" && pIn !== "query" && pIn !== "header") {
          throw new Error(
            `Unsupported OpenAPI parameter location "${String(pIn)}" for parameter "${resolved.name}".`
          );
        }
        if (FORBIDDEN_KEYS.has(resolved.name) || !OPENAPI_PARAM_NAME_RE.test(resolved.name)) {
          throw new Error(`Rejected unsafe OpenAPI parameter name "${resolved.name}".`);
        }
        mergedParams.set(`${pIn}:${resolved.name.toLowerCase()}`, resolved);
      }

      const params: Record<string, BridgeParamSpec> = {};
      const queryParts: string[] = [];
      const headerMap: Record<string, string> = {};
      const declaredPathParams = new Set<string>();
      const usedParamKeysLower = new Set<string>();

      for (const p of mergedParams.values()) {
        const pName = p.name as string;
        const pIn = p.in as "path" | "query" | "header";
        if (usedParamKeysLower.has(pName.toLowerCase())) {
          throw new Error(
            `Duplicate OpenAPI parameter name "${pName}" across locations in "${method} ${routePath}".`
          );
        }
        usedParamKeysLower.add(pName.toLowerCase());

        const schema =
          p.schema !== undefined ? resolveLocalOpenApiRef(spec, p.schema) : ({} as Record<string, unknown>);
        const rawType = schema.type;
        const type: BridgeParamType =
          rawType === "integer" || rawType === "number" || rawType === "boolean"
            ? rawType
            : "string";

        if (pIn === "header") {
          // Reject forbidden auth/transport/forwarding/x-keyweir-* headers at conversion time (B-M2, FA-M4).
          sanitizeOutboundHeaders(
            { ...headerMap, [pName]: "placeholder" },
            {
              rejectForbidden: true,
              rejectCaseDuplicates: true,
              label: `OpenAPI header parameter "${pName}"`,
            }
          );
          Object.defineProperty(headerMap, pName, {
            enumerable: true,
            writable: true,
            configurable: true,
            value: `{{${pName}}}`,
          });
        }

        Object.defineProperty(params, pName, {
          enumerable: true,
          writable: true,
          configurable: true,
          value: {
            type,
            required: pIn === "path" ? true : Boolean(p.required),
            description: typeof p.description === "string" ? p.description : `${pIn} param`,
            enum: Array.isArray(schema.enum)
              ? (schema.enum.filter(
                  (v): v is string | number => typeof v === "string" || typeof v === "number"
                ) as Array<string | number>)
              : undefined,
          },
        });
        if (pIn === "path") {
          declaredPathParams.add(pName);
        } else if (pIn === "query") {
          queryParts.push(`${encodeURIComponent(pName)}={{${pName}}}`);
        }
      }

      // Every `{placeholder}` in routePath must be declared as an `in: "path"` parameter (B-M2).
      for (const ph of pathPlaceholders) {
        if (!declaredPathParams.has(ph)) {
          throw new Error(
            `OpenAPI route "${method} ${routePath}" references undeclared path parameter "{${ph}}".`
          );
        }
      }

      const convertedPath = routePath.replace(/\{([^}]+)\}/g, "{{$1}}");
      const fullUrl =
        queryParts.length > 0
          ? `${baseUrl}${convertedPath}?${queryParts.join("&")}`
          : `${baseUrl}${convertedPath}`;

      const description =
        typeof op.summary === "string" && op.summary.trim()
          ? op.summary.trim()
          : typeof op.description === "string" && op.description.trim()
            ? op.description.trim().slice(0, 200)
            : `${method} ${routePath}`;

      const hasRequestBody =
        Boolean(op.requestBody) && ["POST", "PUT", "PATCH"].includes(method);
      if (hasRequestBody) {
        if (usedParamKeysLower.has("bodyjson")) {
          throw new Error(
            `OpenAPI route "${method} ${routePath}" parameter collides with reserved "bodyJson" payload parameter.`
          );
        }
        params.bodyJson = {
          type: "string",
          required: false,
          description: "Optional JSON string request payload.",
        };
      }

      tools.push({
        name: uniqueName,
        description,
        params,
        requireConfirm: method === "DELETE",
        action: {
          kind: "http",
          method: method as BridgeHttpAction["method"],
          url: fullUrl,
          secret: options.secretHandle.trim(),
          headers: Object.keys(headerMap).length > 0 ? headerMap : undefined,
          bodyTemplate: hasRequestBody ? "{{bodyJson}}" : undefined,
        },
      });
    }
  }

  // Validate info.title after URL/route/parameter checks so invalid security specs fail with specific reasons.
  let manifestName: string;
  if (options.name !== undefined) {
    manifestName = options.name.trim();
  } else {
    if (typeof info.title !== "string" || !info.title.trim()) {
      throw new Error("OpenAPI spec requires a non-empty string `info.title`.");
    }
    manifestName = info.title
      .toLowerCase()
      .replace(/[^a-z0-9-]+/g, "-")
      .replace(/^-+|-+$/g, "");
    if (!manifestName) {
      throw new Error("OpenAPI spec `info.title` must produce a valid non-empty manifest name.");
    }
  }

  const manifest: BridgeManifest = {
    version: 1,
    name: manifestName,
    description:
      typeof info.description === "string" && info.description.trim()
        ? info.description.trim().slice(0, 240)
        : `Generated from OpenAPI spec using Keyweir vault handle "${options.secretHandle.trim()}".`,
    category: "api",
    tools,
  };
  return validateBridgeManifest(manifest);
}

import fs from "node:fs";
import path from "node:path";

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
export const FORBIDDEN_EXE_PATTERNS = [
  /^python(?:[-_.]?\d+)*w?$/,
  /^py(?:[-_.]?\d+)*w?$/,
  /^pypy(?:[-_.]?\d+)*$/,
  /^cmd(?:[-_.]?(?:32|64|x64|x86|\d+))?$/,
  /^(?:bash|sh|zsh|dash|ksh|csh|tcsh|ash|pwsh|powershell|perl|ruby|php|lua|deno|bun|tclsh|wish|rscript|java|javaw|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|msiexec|wsl|wmic)(?:[-_.]?(?:\d+(?:\.\d+)*|ise|preview|static|32|64|x64|x86))*$/,
];
export const NODE_EXE_RE = /^node(?:js)?(?:[-_.]?(?:\d+(?:\.\d+)*|x64|x86|64|32|lts|current))*$/;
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
export const WINDOWS_SYSTEM_DIR_RE = /(?:^|[\\/])(?:windows|system32|syswow64|windowspowershell)(?:[\\/]|$)/i;
export const SCRIPT_EXT_RE = /\.(cmd|bat|ps1|psm1|psd1|vbs|vbe|js|jse|mjs|cjs|wsf|wsh|hta|scr|pif)$/i;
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
export function checkAllowedExecutables(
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

export function isUnsafeNodeFlag(arg: string): boolean {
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

export const FORBIDDEN_ENV_BINDINGS = new Set([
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

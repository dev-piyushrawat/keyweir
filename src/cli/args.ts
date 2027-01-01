import fs from "node:fs";
import type { BridgeTemplateName } from "../bridge/manifest.js";

export type CommandFlagSpec = {
  valueFlags?: readonly string[];
  booleanFlags?: readonly string[];
  repeatableValueFlags?: readonly string[];
};

export type ParsedArgs = {
  cmd: string | undefined;
  sub: string | undefined;
  positionals: string[];
  flags: Record<string, string | boolean>;
  multiFlags: Record<string, string[]>;
  passthrough: string[];
};

export const VALID_BRIDGE_TEMPLATES: readonly BridgeTemplateName[] = [
  "blender-headless",
  "godot-cli",
  "rest-api",
  "script-runner",
];

const GLOBAL_FLAG_SPEC: CommandFlagSpec = {
  booleanFlags: ["help", "version"],
};

const SUBCOMMAND_COMMANDS = new Set(["grant", "bridge", "audit"]);
const RUN_SUBCOMMANDS = new Set(["approve", "approvals", "revoke-approval"]);

export const COMMAND_FLAG_SPECS: Record<string, CommandFlagSpec> = {
  help: { booleanFlags: ["help"] },
  init: { booleanFlags: ["trust-device", "force", "help"] },
  set: { valueFlags: ["value", "hosts", "provider", "note"], booleanFlags: ["value-stdin", "help"] },
  list: { booleanFlags: ["json", "help"] },
  rm: { booleanFlags: ["help"] },
  scan: { booleanFlags: ["ai-configs", "all", "json", "fail-on-leak", "migrate", "help"] },
  grant: { booleanFlags: ["help"] },
  "grant create": {
    valueFlags: ["secrets", "hosts", "rpm", "max-requests", "budget", "ttl"],
    booleanFlags: ["help"],
  },
  "grant list": { booleanFlags: ["json", "help"] },
  "grant revoke": { booleanFlags: ["help"] },
  run: {
    valueFlags: ["grant"],
    repeatableValueFlags: ["env"],
    booleanFlags: ["inject-raw", "allow-unscrubbable-short-secret", "help"],
  },
  "run approve": {
    repeatableValueFlags: ["env"],
    booleanFlags: ["help"],
  },
  "run approvals": { booleanFlags: ["json", "help"] },
  "run revoke-approval": { booleanFlags: ["help"] },
  proxy: { valueFlags: ["port"], booleanFlags: ["help"] },
  ui: { valueFlags: ["port", "proxy-port"], booleanFlags: ["help"] },
  serve: { valueFlags: ["port", "proxy-port"], booleanFlags: ["help"] },
  mcp: { valueFlags: ["grant", "bridge", "allowed-executables"], booleanFlags: ["unscoped", "help"] },
  sync: { valueFlags: ["client", "grant", "bridge"], booleanFlags: ["migrate", "approve-raw", "dry-run", "help"] },
  bridge: { booleanFlags: ["help"] },
  "bridge init": { valueFlags: ["template", "out"], booleanFlags: ["force", "help"] },
  "bridge from-openapi": { valueFlags: ["secret", "base-url", "out"], booleanFlags: ["force", "help"] },
  "bridge validate": { booleanFlags: ["help"] },
  "bridge approve": { valueFlags: ["kind"], booleanFlags: ["help"] },
  "bridge approvals": { booleanFlags: ["json", "help"] },
  "bridge revoke-approval": { booleanFlags: ["help"] },
  halt: { valueFlags: ["reason"], booleanFlags: ["help"] },
  resume: { booleanFlags: ["help"] },
  audit: { booleanFlags: ["help"] },
  "audit verify": { booleanFlags: ["help"] },
  doctor: { booleanFlags: ["json", "help"] },
};

function parseFlagsForSpec(
  tokens: string[],
  spec: CommandFlagSpec,
  cmdLabel: string
): { positionals: string[]; flags: Record<string, string | boolean>; multiFlags: Record<string, string[]> } {
  const valueSet = new Set(spec.valueFlags ?? []);
  const boolSet = new Set(spec.booleanFlags ?? []);
  const multiSet = new Set(spec.repeatableValueFlags ?? []);
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};
  const multiFlags: Record<string, string[]> = {};

  for (let i = 0; i < tokens.length; i++) {
    const arg = tokens[i]!;
    if (arg === "-h") {
      if (!boolSet.has("help")) {
        throw new Error(`Unknown flag "-h" for "${cmdLabel}".`);
      }
      flags.help = true;
      continue;
    }
    if (arg === "-v") {
      if (!boolSet.has("version")) {
        throw new Error(`Unknown flag "-v" for "${cmdLabel}". Run \`keyweir --help\`.`);
      }
      flags.version = true;
      continue;
    }
    if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      const key = eq === -1 ? arg.slice(2) : arg.slice(2, eq);
      const hasInline = eq !== -1;
      const inlineVal = hasInline ? arg.slice(eq + 1) : undefined;
      if (!key) {
        throw new Error(`Invalid empty flag "${arg}".`);
      }
      if (boolSet.has(key)) {
        if (hasInline) {
          throw new Error(`Boolean flag "--${key}" does not accept a value.`);
        }
        flags[key] = true;
        continue;
      }
      if (valueSet.has(key) || multiSet.has(key)) {
        let value: string;
        if (hasInline) {
          value = inlineVal!;
        } else {
          const next = tokens[i + 1];
          if (next === undefined || next.startsWith("--")) {
            throw new Error(`Flag "--${key}" requires a value.`);
          }
          value = next;
          i++;
        }
        if (value.trim() === "") {
          throw new Error(`Flag "--${key}" must not be empty.`);
        }
        if (multiSet.has(key)) {
          (multiFlags[key] ??= []).push(value);
        } else {
          if (Object.hasOwn(flags, key)) {
            throw new Error(`Duplicate flag "--${key}" is not allowed.`);
          }
          flags[key] = value;
        }
        continue;
      }
      throw new Error(`Unknown flag "--${key}" for command "${cmdLabel}". Run \`keyweir --help\`.`);
    }
    if (arg.startsWith("-") && arg.length > 1) {
      throw new Error(`Unknown flag "${arg}" for command "${cmdLabel}". Run \`keyweir --help\`.`);
    }
    positionals.push(arg);
  }
  return { positionals, flags, multiFlags };
}

export function parseArgs(argv: string[]): ParsedArgs {
  const dashDash = argv.indexOf("--");
  const head = dashDash === -1 ? argv : argv.slice(0, dashDash);
  const passthrough = dashDash === -1 ? [] : argv.slice(dashDash + 1);

  if (head.length === 0 || head[0]!.startsWith("-")) {
    const parsed = parseFlagsForSpec(head, GLOBAL_FLAG_SPEC, "keyweir");
    if (parsed.positionals.length > 0 && !parsed.flags.help && !parsed.flags.version) {
      throw new Error(`Unexpected argument "${parsed.positionals[0]}" before command. Run \`keyweir --help\`.`);
    }
    return { cmd: undefined, sub: undefined, ...parsed, passthrough };
  }

  const cmd = head[0]!;
  let sub: string | undefined;
  let restStart = 1;
  if (
    head.length > 1 &&
    !head[1]!.startsWith("-") &&
    (SUBCOMMAND_COMMANDS.has(cmd) || (cmd === "run" && RUN_SUBCOMMANDS.has(head[1]!)))
  ) {
    sub = head[1]!;
    restStart = 2;
  }

  const specKey = sub && Object.hasOwn(COMMAND_FLAG_SPECS, `${cmd} ${sub}`)
    ? `${cmd} ${sub}`
    : Object.hasOwn(COMMAND_FLAG_SPECS, cmd)
      ? cmd
      : undefined;

  if (!specKey) {
    throw new Error(`Unknown command "${cmd}". Run \`keyweir --help\`.`);
  }

  const parsed = parseFlagsForSpec(head.slice(restStart), COMMAND_FLAG_SPECS[specKey]!, specKey);
  return { cmd, sub, ...parsed, passthrough };
}

export function parseLimitArg(
  raw: string | boolean | undefined,
  fallback: number | "unlimited",
  flagName: string,
  options?: { integer?: boolean }
): number | "unlimited" {
  if (raw === undefined) return fallback;
  if (typeof raw !== "string") {
    throw new Error(`Invalid --${flagName} value "${String(raw)}". Provide a non-negative number or "unlimited".`);
  }
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) {
    throw new Error(`Flag "--${flagName}" must not be empty. Provide a non-negative number or "unlimited".`);
  }
  if (trimmed === "unlimited") return "unlimited";
  if (!/^\d+(?:\.\d+)?$/.test(trimmed)) {
    throw new Error(`Invalid --${flagName} value "${raw}". Provide a finite non-negative number or "unlimited".`);
  }
  const n = Number(trimmed);
  if (!Number.isFinite(n) || n < 0) {
    throw new Error(`Invalid --${flagName} value "${raw}". Provide a finite non-negative number or "unlimited".`);
  }
  if (options?.integer && !Number.isSafeInteger(n)) {
    throw new Error(`Invalid --${flagName} value "${raw}". Must be a safe non-negative integer or "unlimited".`);
  }
  return n;
}

export function parseTtlSeconds(raw: string | boolean | undefined): number | null {
  if (raw === undefined) return null;
  if (typeof raw !== "string") {
    throw new Error(`Invalid --ttl value "${String(raw)}". Examples: 30m, 24h, 7d.`);
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error('Flag "--ttl" must not be empty. Examples: 30m, 24h, 7d.');
  }
  const m = trimmed.match(/^(\d+)(s|m|h|d)?$/i);
  if (!m) throw new Error(`Invalid --ttl "${raw}". Examples: 30m, 24h, 7d.`);
  const n = Number(m[1]);
  const unit = (m[2] ?? "s").toLowerCase();
  const mult = unit === "d" ? 86400 : unit === "h" ? 3600 : unit === "m" ? 60 : 1;
  const total = n * mult;
  if (!Number.isSafeInteger(total) || total <= 0) {
    throw new Error(`Invalid --ttl "${raw}": must be a positive duration (e.g. 30m, 24h, 7d).`);
  }
  return total;
}

export function parsePortArg(raw: string | boolean | undefined, fallback: number, flagName: string): number {
  if (raw === undefined) return fallback;
  if (typeof raw !== "string") {
    throw new Error(`Invalid --${flagName} value "${String(raw)}". Must be an integer between 1 and 65535.`);
  }
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`Invalid --${flagName} value "${raw}". Must be an integer between 1 and 65535.`);
  }
  const port = Number(trimmed);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid --${flagName} value "${raw}". Must be an integer between 1 and 65535.`);
  }
  return port;
}

export function parseEnvBindings(rawValues: string[] | undefined): Record<string, string> {
  const envBindings: Record<string, string> = {};
  if (!rawValues) return envBindings;
  for (const rawEntry of rawValues) {
    const items = rawEntry.split(",");
    for (const item of items) {
      const trimmedItem = item.trim();
      if (!trimmedItem) {
        throw new Error(`Invalid --env value "${rawEntry}": empty assignment entry.`);
      }
      const eq = trimmedItem.indexOf("=");
      if (eq === -1) {
        throw new Error(`Invalid --env assignment "${trimmedItem}": expected VAR=handle.`);
      }
      const key = trimmedItem.slice(0, eq).trim();
      const val = trimmedItem.slice(eq + 1).trim();
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
        throw new Error(`Invalid --env variable name "${key}" in "${trimmedItem}".`);
      }
      if (!val) {
        throw new Error(`Invalid --env assignment "${trimmedItem}": handle value must not be empty.`);
      }
      envBindings[key] = val;
    }
  }
  return envBindings;
}

export function parseCommaListFlag(raw: string | boolean | undefined, flagName: string): string[] | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== "string") {
    throw new Error(`Flag "--${flagName}" requires a comma-separated value.`);
  }
  const items = raw.split(",").map((s) => s.trim()).filter(Boolean);
  if (items.length === 0) {
    throw new Error(`Flag "--${flagName}" must contain at least one non-empty entry.`);
  }
  return items;
}

export function readBoundedUtf8File(filePath: string, maxBytes: number, label: string): string {
  const fd = fs.openSync(filePath, "r");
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
    const chunks: Buffer[] = [];
    const buf = Buffer.alloc(64 * 1024);
    let total = 0;
    while (true) {
      const bytesRead = fs.readSync(fd, buf, 0, buf.byteLength, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) {
        throw new Error(
          `${label} "${filePath}" grew beyond maximum allowed size (${maxBytes} bytes) while reading.`
        );
      }
      chunks.push(Buffer.from(buf.subarray(0, bytesRead)));
    }
    return Buffer.concat(chunks, total).toString("utf8");
  } finally {
    fs.closeSync(fd);
  }
}

export function refuseOverwriteWithoutForce(outPath: string, force: boolean): void {
  if (fs.existsSync(outPath) && !force) {
    throw new Error(`Output file "${outPath}" already exists. Pass --force to overwrite.`);
  }
}

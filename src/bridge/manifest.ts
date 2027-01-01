import path from "node:path";
import { assertSafeStaticDestination } from "../security/netguard.js";
import { validateManifestActionHeaders } from "../security/http-headers.js";
import {
  FORBIDDEN_ENV_BINDINGS,
  assertSafeExecutableString,
  checkAllowedExecutables,
  isForbiddenExecutableName,
  isNodeExecutable,
  isUnsafeNodeFlag,
  isWindowsShortNameAlias,
  normalizeExecutableName,
  resolveBareExecutableFromPath,
} from "./exec-policy.js";
import { isSafeRegexPattern } from "./regex-safety.js";
import { getBridgeTemplate, type BridgeTemplateName } from "./templates.js";
import { MAX_OPENAPI_SPEC_BYTES, bridgeFromOpenApi } from "./openapi.js";

export {
  MAX_OPENAPI_SPEC_BYTES,
  assertSafeExecutableString,
  isForbiddenExecutableName,
  isNodeExecutable,
  isWindowsShortNameAlias,
  normalizeExecutableName,
  resolveBareExecutableFromPath,
  isSafeRegexPattern,
  getBridgeTemplate,
  bridgeFromOpenApi,
  type BridgeTemplateName,
};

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
export const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export function hasPathTraversalSegments(pathname: string): boolean {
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

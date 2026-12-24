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

export function validateBridgeManifest(input: unknown): BridgeManifest {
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
    const action = t.action as Record<string, unknown>;
    if (action.kind === "command") {
      if (typeof action.executable !== "string" || !action.executable.trim()) {
        throw new Error(`Command tool "${t.name}" requires a non-empty executable.`);
      }
      if (!Array.isArray(action.args) || action.args.some((a) => typeof a !== "string")) {
        throw new Error(`Command tool "${t.name}" requires \`args\` as an array of strings.`);
      }
    } else if (action.kind === "http") {
      if (typeof action.url !== "string" || !action.url.trim()) {
        throw new Error(`HTTP tool "${t.name}" requires a non-empty url.`);
      }
      if (typeof action.secret !== "string" || !action.secret.trim()) {
        throw new Error(`HTTP tool "${t.name}" requires a vault \`secret\` handle name.`);
      }
    } else {
      throw new Error(`Tool "${t.name}" has invalid action.kind "${String(action.kind)}".`);
    }

    tools.push({
      name: t.name,
      description: t.description,
      params: (t.params as Record<string, BridgeParamSpec>) ?? {},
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
          "Safe headless Blender CLI bridge for inspecting, validating, and converting 3D assets with zero shell injection and workspace confinement.",
        category: "3d",
        workspaceRoot: ".",
        tools: [
          {
            name: "blender_run_script",
            description:
              "Runs a trusted Python script inside Blender in background mode on a workspace .blend file.",
            params: {
              blendFile: {
                type: "path",
                description: "Relative path to the .blend file inside the workspace.",
                required: true,
                mustStayInside: true,
              },
              scriptFile: {
                type: "path",
                description: "Relative path to the bpy Python script inside the workspace.",
                required: true,
                mustStayInside: true,
              },
            },
            action: {
              kind: "command",
              executable: "blender",
              args: ["--background", "{{blendFile}}", "--python", "{{scriptFile}}"],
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
          "Safe Godot headless CLI bridge for validating scenes, running scripts, and exporting builds with confirmation gates.",
        category: "gamedev",
        workspaceRoot: ".",
        tools: [
          {
            name: "godot_check_project",
            description: "Runs Godot headless editor import/check on the workspace project.",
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
          "Zero-leak REST automation bridge injecting a Keyweir vault handle (`meshy`) without exposing the API key to the agent.",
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
          "Wrap any local Python or Node automation script as a key-isolated, schema-validated MCP tool.",
        category: "automation",
        workspaceRoot: ".",
        tools: [
          {
            name: "run_node_task",
            description: "Runs a workspace Node.js script with vault key injection and scrubbed output.",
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
              secretEnv: {
                OPENAI_API_KEY: "openai",
              },
              timeoutMs: 60_000,
            },
          },
        ],
      };
  }
}

/**
 * Converts an OpenAPI 3.x JSON specification into a Keyweir Bridge manifest
 * wired to a single vault secret handle so agents never see the API key.
 */
export function bridgeFromOpenApi(
  spec: Record<string, unknown>,
  options: { secretHandle: string; baseUrl?: string; name?: string }
): BridgeManifest {
  const info = (spec.info ?? {}) as Record<string, unknown>;
  const servers = Array.isArray(spec.servers)
    ? (spec.servers as Array<Record<string, unknown>>)
    : [];
  const baseUrl = (
    options.baseUrl ??
    (typeof servers[0]?.url === "string" ? servers[0].url : "")
  ).replace(/\/$/, "");

  if (!baseUrl) {
    throw new Error("OpenAPI spec has no server URL. Pass --base-url https://api.example.com");
  }

  const paths = (spec.paths ?? {}) as Record<string, Record<string, unknown>>;
  const tools: BridgeToolSpec[] = [];
  const usedNames = new Set<string>();

  for (const [routePath, methods] of Object.entries(paths)) {
    if (!methods || typeof methods !== "object") continue;
    for (const [rawMethod, opRaw] of Object.entries(methods)) {
      const method = rawMethod.toUpperCase();
      if (!["GET", "POST", "PUT", "PATCH", "DELETE"].includes(method)) continue;
      if (!opRaw || typeof opRaw !== "object") continue;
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

      const params: Record<string, BridgeParamSpec> = {};
      const rawParams = Array.isArray(op.parameters)
        ? (op.parameters as Array<Record<string, unknown>>)
        : [];
      const queryParts: string[] = [];

      for (const p of rawParams) {
        if (typeof p.name !== "string") continue;
        const pIn = p.in;
        if (pIn !== "path" && pIn !== "query") continue;
        const schema = (p.schema ?? {}) as Record<string, unknown>;
        const rawType = schema.type;
        const type: BridgeParamType =
          rawType === "integer" || rawType === "number" || rawType === "boolean"
            ? rawType
            : "string";
        params[p.name] = {
          type,
          required: pIn === "path" ? true : Boolean(p.required),
          description: typeof p.description === "string" ? p.description : `${pIn} param`,
          enum: Array.isArray(schema.enum)
            ? (schema.enum.filter(
                (v): v is string | number => typeof v === "string" || typeof v === "number"
              ) as Array<string | number>)
            : undefined,
        };
        if (pIn === "query") {
          queryParts.push(`${encodeURIComponent(p.name)}={{${p.name}}}`);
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
          secret: options.secretHandle,
          bodyTemplate: hasRequestBody ? "{{bodyJson}}" : undefined,
        },
      });
    }
  }

  const manifestName =
    options.name ??
    (typeof info.title === "string"
      ? info.title.toLowerCase().replace(/[^a-z0-9-]+/g, "-")
      : "openapi-bridge");

  return {
    version: 1,
    name: manifestName,
    description:
      typeof info.description === "string" && info.description.trim()
        ? info.description.trim().slice(0, 240)
        : `Generated from OpenAPI spec using Keyweir vault handle "${options.secretHandle}".`,
    category: "api",
    tools,
  };
}

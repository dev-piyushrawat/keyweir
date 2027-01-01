import { assertSafeStaticDestination } from "../security/netguard.js";
import { sanitizeOutboundHeaders, validateManifestActionHeaders } from "../security/http-headers.js";
import type { BridgeHttpAction, BridgeManifest, BridgeParamSpec, BridgeParamType, BridgeToolSpec } from "./manifest.js";
import { FORBIDDEN_KEYS, hasPathTraversalSegments, validateBridgeManifest } from "./manifest.js";

export const MAX_OPENAPI_SPEC_BYTES = 5 * 1024 * 1024;
export const MAX_OPENAPI_REF_DEPTH = 16;
export const OPENAPI_PARAM_NAME_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/;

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


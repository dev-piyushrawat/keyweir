import type { KeyweirVault } from "../vault/store.js";
import type { AuditLogger } from "../vault/audit.js";
import { isPathInsideRoots } from "../scanner/scanner.js";
import type { ResolvedDnsRecord } from "../security/netguard.js";
import type { BridgeRunner } from "../bridge/runner.js";

/** Maximum accepted JSON-RPC line length on `serveStdio()` (1 MiB — B-L6). */
export const MAX_MCP_LINE_BYTES = 1 * 1024 * 1024;
/** Maximum concurrent in-flight JSON-RPC handlers in `serveStdio()` (B-L6). */
export const MAX_MCP_CONCURRENT_REQUESTS = 8;
/** Maximum queued pending JSON-RPC requests waiting for a concurrency slot (FR-L1). */
export const MAX_MCP_PENDING_REQUESTS = 32;

export type McpStdioOptions = {
  input?: NodeJS.ReadableStream;
  output?: NodeJS.WritableStream;
  maxLineBytes?: number;
  maxConcurrent?: number;
  maxPending?: number;
};

export type JsonRpcRequest = {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
};

export type KeyweirMcpOptions = {
  vault: KeyweirVault;
  audit: AuditLogger;
  grantNameOrId?: string;
  bridges?: BridgeRunner[];
  /** Explicit allowlist of directories `keyweir_scan_path` may inspect (defaults to `[process.cwd()]` — L-5). */
  allowedScanRoots?: string[];
  /** Streaming byte ceiling for `keyweir_http_request` responses (default 15 MB — L-5). */
  maxResponseBytes?: number;
  /** If true, reject requests whose conservative preflight reserve exceeds remaining budget (N-H2). */
  strictBudget?: boolean;
  allowPrivateForTests?: boolean;
  allowHttpForTests?: boolean;
  lookupForTests?: (hostname: string) => Promise<ResolvedDnsRecord[]>;
};

export function isPathInsideScanRoots(targetPath: string, allowedRoots: string[]): boolean {
  return isPathInsideRoots(targetPath, allowedRoots);
}

export const CORE_TOOLS = [
  {
    name: "keyweir_list_handles",
    description:
      "Lists Keyweir vault secret handle names, providers, masked fingerprints, and allowed hosts. NEVER returns raw secret values.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "keyweir_usage_status",
    description:
      "Shows global emergency kill-switch state and (if scoped to a grant) remaining request/budget quotas.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "keyweir_http_request",
    description:
      "Performs a scoped HTTP request using a Keyweir vault handle (`secret`). Credentials are injected on the request path and responses are scrubbed to catch accidental leaks (not deliberate exfiltration).",
    inputSchema: {
      type: "object",
      required: ["secret", "url"],
      properties: {
        secret: { type: "string", description: "Vault secret handle name, e.g. openai, github, meshy." },
        method: { type: "string", enum: ["GET", "POST", "PUT", "PATCH", "DELETE"], default: "GET" },
        url: { type: "string", description: "Target HTTPS URL allowed by the secret/grant allowlist." },
        headers: { type: "object", description: "Optional non-auth request headers." },
        body: { type: "string", description: "Optional request body string." },
      },
      additionalProperties: false,
    },
  },
  {
    name: "keyweir_scan_path",
    description:
      "Scans a local folder or file for accidentally exposed API keys/tokens. Returns ONLY masked fingerprints — never raw secret values.",
    inputSchema: {
      type: "object",
      required: ["targetPath"],
      properties: {
        targetPath: { type: "string", description: "Directory or file path to scan." },
        includeAiConfigs: {
          type: "boolean",
          description: "Also check known AI editor config files (Claude, Cursor, Gemini, etc.).",
          default: false,
        },
      },
      additionalProperties: false,
    },
  },
];

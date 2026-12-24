import readline from "node:readline";
import path from "node:path";
import type { KeyweirVault } from "../vault/store.js";
import type { AuditLogger } from "../vault/audit.js";
import { KEYWEIR_VERSION } from "../paths.js";
import { runScan } from "../scanner/scanner.js";
import { assertSafeUpstreamUrl, isHostAllowed } from "../security/netguard.js";
import { SecretScrubber } from "../security/scrub.js";
import { evaluateGrantPolicy, RateLimiter } from "../proxy/policy.js";
import { bridgeToolToMcpSchema } from "../bridge/manifest.js";
import type { BridgeRunner } from "../bridge/runner.js";

type JsonRpcRequest = {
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
  allowPrivateForTests?: boolean;
  allowHttpForTests?: boolean;
};

const CORE_TOOLS = [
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
      "Performs a zero-leak HTTP request using a Keyweir vault handle (`secret`). Real credentials are injected strictly in memory and scrubbed from all responses.",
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

export class KeyweirMcpServer {
  private readonly opts: KeyweirMcpOptions;
  private readonly rateLimiter = new RateLimiter();
  private readonly bridgeToolMap = new Map<string, BridgeRunner>();

  constructor(opts: KeyweirMcpOptions) {
    this.opts = opts;
    for (const runner of opts.bridges ?? []) {
      for (const tool of runner.getManifest().tools) {
        this.bridgeToolMap.set(tool.name, runner);
      }
    }
  }

  private getAllowedTools(): Array<{
    name: string;
    description: string;
    inputSchema: Record<string, unknown>;
  }> {
    const tools: Array<{
      name: string;
      description: string;
      inputSchema: Record<string, unknown>;
    }> = [...CORE_TOOLS];
    for (const runner of this.opts.bridges ?? []) {
      for (const tool of runner.getManifest().tools) {
        tools.push(bridgeToolToMcpSchema(tool));
      }
    }
    return tools;
  }

  async handleMessage(req: JsonRpcRequest): Promise<Record<string, unknown> | null> {
    const id = req.id ?? null;
    const method = req.method;

    // Notifications have no id and expect no reply.
    if (method?.startsWith("notifications/")) {
      return null;
    }

    if (method === "initialize") {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2024-11-05",
          capabilities: {
            tools: {},
          },
          serverInfo: {
            name: "keyweir",
            version: KEYWEIR_VERSION,
          },
        },
      };
    }

    if (method === "ping") {
      return { jsonrpc: "2.0", id, result: {} };
    }

    if (method === "tools/list") {
      return {
        jsonrpc: "2.0",
        id,
        result: { tools: this.getAllowedTools() },
      };
    }

    if (method === "tools/call") {
      const toolName = String(req.params?.name ?? "");
      const args = (req.params?.arguments ?? {}) as Record<string, unknown>;
      const result = await this.dispatchTool(toolName, args);
      return { jsonrpc: "2.0", id, result };
    }

    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${String(method)}` },
    };
  }

  private textResult(payload: unknown, isError = false) {
    return {
      isError,
      content: [
        {
          type: "text",
          text: typeof payload === "string" ? payload : JSON.stringify(payload, null, 2),
        },
      ],
    };
  }

  private async dispatchTool(name: string, args: Record<string, unknown>) {
    const grant = this.opts.grantNameOrId
      ? this.opts.vault.getGrant(this.opts.grantNameOrId) ?? null
      : null;

    if (name === "keyweir_list_handles") {
      const allowedSet = grant ? new Set(grant.allowedSecrets) : null;
      const list = this.opts.vault
        .listSecrets()
        .filter((s) => !allowedSet || allowedSet.has(s.name))
        .map((s) => ({
          handle: `kwref://${s.name}`,
          name: s.name,
          provider: s.provider,
          fingerprint: s.fingerprint,
          allowedHosts: s.allowedHosts,
          injectKind: s.inject.kind,
        }));
      this.opts.audit.log({
        kind: "mcp_call",
        grantId: grant?.id,
        grantName: grant?.name,
        detail: name,
      });
      return this.textResult({ handles: list });
    }

    if (name === "keyweir_usage_status") {
      const settings = this.opts.vault.getSettings();
      return this.textResult({
        killSwitch: settings.killSwitch,
        killSwitchReason: settings.killSwitchReason,
        grant: grant
          ? {
              name: grant.name,
              revoked: grant.revoked,
              expiresAt: grant.expiresAt,
              requestsUsed: grant.requestsUsed,
              maxRequestsTotal: grant.maxRequestsTotal,
              spendUsd: grant.spendUsd,
              maxBudgetUsd: grant.maxBudgetUsd,
              allowedSecrets: grant.allowedSecrets,
              allowedHosts: grant.allowedHosts,
            }
          : null,
      });
    }

    if (name === "keyweir_scan_path") {
      const targetPath = String(args.targetPath ?? ".");
      const report = runScan({
        targetDir: path.resolve(targetPath),
        includeAiConfigs: Boolean(args.includeAiConfigs),
      });
      this.opts.audit.log({
        kind: "scan",
        grantId: grant?.id,
        grantName: grant?.name,
        detail: `${targetPath} (${report.findings.length} findings)`,
      });
      return this.textResult(report);
    }

    if (name === "keyweir_http_request") {
      const secretName = String(args.secret ?? "").trim().toLowerCase();
      const method = String(args.method ?? "GET").toUpperCase();
      let targetUrl: URL;
      try {
        targetUrl = new URL(String(args.url ?? ""));
      } catch {
        return this.textResult({ error: "Invalid target URL." }, true);
      }

      if (grant) {
        const decision = evaluateGrantPolicy({
          settings: this.opts.vault.getSettings(),
          grant,
          secret: this.opts.vault.getSecret(secretName),
          secretName,
          targetHost: targetUrl.hostname.toLowerCase(),
          method,
          rateLimiter: this.rateLimiter,
        });
        if (!decision.allowed) {
          this.opts.audit.log({
            kind: "mcp_blocked",
            grantId: grant.id,
            grantName: grant.name,
            secretName,
            method,
            host: targetUrl.hostname,
            path: targetUrl.pathname,
            blockedReason: decision.reason,
          });
          return this.textResult({ error: decision.reason }, true);
        }
      } else {
        if (this.opts.vault.getSettings().killSwitch) {
          return this.textResult({ error: "Global emergency kill switch is active." }, true);
        }
        const secret = this.opts.vault.getSecret(secretName);
        if (!secret) {
          return this.textResult({ error: `Secret handle "${secretName}" not found.` }, true);
        }
        if (
          secret.allowedHosts.length === 0 ||
          !isHostAllowed(targetUrl.hostname, secret.allowedHosts)
        ) {
          return this.textResult(
            { error: `Host "${targetUrl.hostname}" is not allowed for "${secretName}".` },
            true
          );
        }
      }

      const secret = this.opts.vault.getSecret(secretName)!;
      try {
        await assertSafeUpstreamUrl(targetUrl, {
          allowPrivateForTests: this.opts.allowPrivateForTests,
          allowHttpForTests: this.opts.allowHttpForTests,
        });
      } catch (err) {
        return this.textResult(
          { error: err instanceof Error ? err.message : "Blocked by SSRF guard." },
          true
        );
      }

      const headers: Record<string, string> = {};
      if (args.headers && typeof args.headers === "object") {
        for (const [k, v] of Object.entries(args.headers as Record<string, unknown>)) {
          const lk = k.toLowerCase();
          if (lk === "authorization" || lk === "x-api-key" || lk === "host") continue;
          headers[lk] = String(v);
        }
      }
      switch (secret.inject.kind) {
        case "bearer":
          headers.authorization = `Bearer ${secret.value}`;
          break;
        case "header":
          headers[secret.inject.header.toLowerCase()] = `${secret.inject.prefix ?? ""}${secret.value}`;
          break;
        case "query":
          targetUrl.searchParams.set(secret.inject.param, secret.value);
          break;
        case "basic":
          headers.authorization = `Basic ${Buffer.from(`${secret.inject.username}:${secret.value}`).toString("base64")}`;
          break;
      }

      const startMs = Date.now();
      const scrubber = new SecretScrubber(this.opts.vault.getAllSecretsInternal());
      try {
        const res = await fetch(targetUrl, {
          method,
          headers,
          body: method !== "GET" && method !== "HEAD" && typeof args.body === "string" ? args.body : undefined,
          redirect: "manual",
        });
        const clean = scrubber.scrub(await res.text());
        if (grant) this.opts.vault.recordGrantUsage(grant.id, 1, 0);
        this.opts.audit.log({
          kind: "mcp_call",
          grantId: grant?.id,
          grantName: grant?.name,
          secretName,
          method,
          host: targetUrl.hostname,
          path: targetUrl.pathname,
          statusCode: res.status,
          latencyMs: Date.now() - startMs,
          redactionCount: clean.redactionCount || undefined,
          detail: name,
        });
        return this.textResult(
          {
            status: res.status,
            redactions: clean.redactionCount,
            body: clean.text,
          },
          !res.ok
        );
      } catch (err) {
        const cleanErr = scrubber.scrub(err instanceof Error ? err.message : "Request failed.");
        return this.textResult({ error: cleanErr.text }, true);
      }
    }

    const bridgeRunner = this.bridgeToolMap.get(name);
    if (bridgeRunner) {
      const res = await bridgeRunner.execute({
        toolName: name,
        args,
        vault: this.opts.vault,
        audit: this.opts.audit,
        grantNameOrId: this.opts.grantNameOrId,
        allowPrivateForTests: this.opts.allowPrivateForTests,
        allowHttpForTests: this.opts.allowHttpForTests,
      });
      return this.textResult(res, !res.ok && !res.needsConfirmation);
    }

    return this.textResult({ error: `Unknown tool: ${name}` }, true);
  }

  /**
   * Starts reading newline-delimited JSON-RPC 2.0 messages from stdin and replying on stdout.
   */
  serveStdio(): void {
    const rl = readline.createInterface({
      input: process.stdin,
      crlfDelay: Infinity,
      terminal: false,
    });
    rl.on("line", (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      void (async () => {
        try {
          const parsed = JSON.parse(trimmed) as JsonRpcRequest;
          const reply = await this.handleMessage(parsed);
          if (reply) {
            process.stdout.write(`${JSON.stringify(reply)}\n`);
          }
        } catch (err) {
          process.stdout.write(
            `${JSON.stringify({
              jsonrpc: "2.0",
              id: null,
              error: {
                code: -32700,
                message: err instanceof Error ? err.message : "Invalid JSON-RPC message.",
              },
            })}\n`
          );
        }
      })();
    });
  }
}

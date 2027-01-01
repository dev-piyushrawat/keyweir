import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  MAX_OPENAPI_SPEC_BYTES,
  bridgeFromOpenApi,
  validateBridgeManifest,
} from "./bridge/manifest.js";
import { BridgeRunner } from "./bridge/runner.js";
import { AuditLogger } from "./vault/audit.js";
import { KeyweirVault } from "./vault/store.js";
import { MAX_CLIENT_CONFIG_BYTES, syncClientConfig } from "./sync/clients.js";

const FAST_SCRYPT = { N: 16384, r: 8, p: 1, keyLen: 32 } as const;
const TEST_PASS = "phase4-audit-passphrase-12345";
const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const CLI_JS = path.join(THIS_DIR, "cli.js");

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function synthGhToken(tag: string): string {
  return ["ghp", `${tag}9mN2pQ5rS8tU1vW4xY7zA0bC3dE6fG9hJ`].join("_");
}

function synthOpenAiKey(tag: string): string {
  return ["sk", "proj", `${tag}K8mN2pQ5rS9tU3vW7xY1zA4bC`].join("-");
}

function baseSpec(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    openapi: "3.0.3",
    info: { title: "Valid Test API", description: "Phase 4 test spec" },
    servers: [{ url: "https://api.example.com" }],
    paths: {
      "/items": {
        get: { operationId: "listItems", summary: "List items" },
      },
    },
    ...overrides,
  };
}

describe("Audit Phase 4 Regressions: B-M2 (OpenAPI) & B-M3 (Client Sync)", () => {
  it("B-M2: rejects nonstandard ports, SSRF hosts/IPs, base query/fragment, bad info.title, and unsafe/undeclared placeholders", () => {
    const rejectCases: Array<[string, Record<string, unknown>, RegExp]> = [
      ["non-443 port", baseSpec({ servers: [{ url: "https://api.example.com:8443" }] }), /non-standard.*port/i],
      ["loopback IPv4", baseSpec({ servers: [{ url: "https://127.0.0.1" }] }), /private\/reserved IP/i],
      ["RFC1918 IPv4", baseSpec({ servers: [{ url: "https://10.0.0.5" }] }), /private\/reserved IP/i],
      ["metadata IPv4", baseSpec({ servers: [{ url: "https://169.254.169.254" }] }), /private\/reserved IP/i],
      ["loopback IPv6", baseSpec({ servers: [{ url: "https://[::1]" }] }), /private\/reserved IP/i],
      ["IPv4-mapped IPv6", baseSpec({ servers: [{ url: "https://[::ffff:127.0.0.1]" }] }), /private\/reserved IP/i],
      ["decimal loopback", baseSpec({ servers: [{ url: "https://2130706433" }] }), /private\/reserved IP/i],
      ["localhost hostname", baseSpec({ servers: [{ url: "https://localhost" }] }), /SSRF target hostname/i],
      ["dot-local hostname", baseSpec({ servers: [{ url: "https://printer.local" }] }), /SSRF target hostname/i],
      ["dot-internal hostname", baseSpec({ servers: [{ url: "https://meta.internal" }] }), /SSRF target hostname/i],
      ["base query string", baseSpec({ servers: [{ url: "https://api.example.com?k=1" }] }), /query string/i],
      ["trailing question mark", baseSpec({ servers: [{ url: "https://api.example.com?" }] }), /query string/i],
      ["base fragment", baseSpec({ servers: [{ url: "https://api.example.com#frag" }] }), /fragment/i],
      ["trailing hash", baseSpec({ servers: [{ url: "https://api.example.com#" }] }), /fragment/i],
      ["empty info.title", baseSpec({ info: { title: "" } }), /info\.title/i],
      ["whitespace info.title", baseSpec({ info: { title: "   " } }), /info\.title/i],
      ["non-string info.title", baseSpec({ info: { title: 42 } }), /info\.title/i],
      ["symbol-only info.title", baseSpec({ info: { title: "!!!" } }), /info\.title/i],
      ["missing info.title", baseSpec({ info: {} }), /info\.title/i],
      ["missing info object", baseSpec({ info: undefined }), /info\.title/i],
      ["undeclared path param", baseSpec({ paths: { "/items/{id}": { get: { operationId: "getItem" } } } }), /undeclared path parameter/i],
      ["proto placeholder", baseSpec({ paths: { "/items/{__proto__}": { get: { operationId: "getItem" } } } }), /unsafe OpenAPI path placeholder/i],
      ["bad placeholder chars", baseSpec({ paths: { "/items/{a;b}": { get: { operationId: "getItem" } } } }), /unsafe OpenAPI path placeholder/i],
      ["double template braces", baseSpec({ paths: { "/items/{{id}}": { get: { operationId: "getItem" } } } }), /template braces/i],
      ["unclosed brace", baseSpec({ paths: { "/items/{id": { get: { operationId: "getItem" } } } }), /unclosed/i],
      ["unmatched closing brace", baseSpec({ paths: { "/items/id}": { get: { operationId: "getItem" } } } }), /unmatched/i],
      ["route with query mark", baseSpec({ paths: { "/items?a=1": { get: { operationId: "getItem" } } } }), /unsafe OpenAPI route path/i],
      ["route with fragment", baseSpec({ paths: { "/items#top": { get: { operationId: "getItem" } } } }), /unsafe OpenAPI route path/i],
    ];

    for (const [label, spec, pattern] of rejectCases) {
      assert.throws(
        () => bridgeFromOpenApi(spec, { secretHandle: "meshy" }),
        pattern,
        `Expected rejection for "${label}"`
      );
    }

    // Explicit default port 443 IS accepted and passes validateBridgeManifest().
    const port443 = bridgeFromOpenApi(baseSpec({ servers: [{ url: "https://api.example.com:443/v1" }] }), {
      secretHandle: "meshy",
    });
    assert.equal(validateBridgeManifest(port443).tools.length, 1);
  });

  it("B-M2: handles path/query/header params, rejects cookie/unsupported/forbidden headers, and safely resolves local $ref only", async () => {
    // Supported path, query, safe header, path-level params, and chained local $ref.
    const spec = baseSpec({
      components: {
        parameters: {
          ItemId: { $ref: "#/components/parameters/ItemIdInner" },
          ItemIdInner: {
            name: "itemId",
            in: "path",
            required: true,
            schema: { $ref: "#/components/schemas/IdSchema" },
          },
          TraceHeader: {
            name: "X-Request-Id",
            in: "header",
            required: false,
            schema: { type: "string" },
          },
        },
        schemas: {
          IdSchema: { type: "string" },
        },
      },
      paths: {
        "/items/{itemId}": {
          parameters: [{ $ref: "#/components/parameters/ItemId" }],
          get: {
            operationId: "getItemWithTrace",
            parameters: [
              { name: "verbose", in: "query", schema: { type: "boolean" } },
              { $ref: "#/components/parameters/TraceHeader" },
            ],
          },
        },
      },
    });
    const manifest = bridgeFromOpenApi(spec, { secretHandle: "meshy" });
    const tool = manifest.tools[0]!;
    assert.equal(tool.name, "getitemwithtrace");
    assert.ok(tool.params.itemId && tool.params.verbose && tool.params["X-Request-Id"]);
    assert.equal(
      (tool.action as { headers?: Record<string, string> }).headers?.["X-Request-Id"],
      "{{X-Request-Id}}"
    );

    // Reject cookie, unsupported location, forbidden header param, case-duplicate headers, and remote/cyclic/malformed $ref.
    const badParamCases: Array<[string, Record<string, unknown>, RegExp]> = [
      [
        "cookie param",
        baseSpec({
          paths: { "/x": { get: { parameters: [{ name: "session", in: "cookie", schema: { type: "string" } }] } } },
        }),
        /cookie/i,
      ],
      [
        "unsupported location",
        baseSpec({
          paths: { "/x": { get: { parameters: [{ name: "body", in: "formData", schema: { type: "string" } }] } } },
        }),
        /unsupported OpenAPI parameter location/i,
      ],
      [
        "forbidden Authorization header",
        baseSpec({
          paths: { "/x": { get: { parameters: [{ name: "Authorization", in: "header", schema: { type: "string" } }] } } },
        }),
        /forbidden|not permitted|stripped/i,
      ],
      [
        "forbidden X-Keyweir header",
        baseSpec({
          paths: { "/x": { get: { parameters: [{ name: "X-Keyweir-Grant", in: "header", schema: { type: "string" } }] } } },
        }),
        /forbidden|not permitted|x-keyweir/i,
      ],
      [
        "duplicate param name across locations",
        baseSpec({
          paths: {
            "/x": {
              get: {
                parameters: [
                  { name: "ver", in: "query", schema: { type: "string" } },
                  { name: "Ver", in: "header", schema: { type: "string" } },
                ],
              },
            },
          },
        }),
        /duplicate OpenAPI parameter/i,
      ],
      [
        "remote https $ref",
        baseSpec({
          paths: { "/x": { get: { parameters: [{ $ref: "https://evil.example.com/param.json" }] } } },
        }),
        /only local JSON Pointer/i,
      ],
      [
        "file path $ref",
        baseSpec({
          paths: { "/x": { get: { parameters: [{ $ref: "./secret.json#/components/parameters/A" }] } } },
        }),
        /only local JSON Pointer/i,
      ],
      [
        "prototype segment $ref",
        baseSpec({
          paths: { "/x": { get: { parameters: [{ $ref: "#/__proto__/polluted" }] } } },
        }),
        /unsafe OpenAPI \$ref/i,
      ],
      [
        "cyclic $ref",
        baseSpec({
          components: {
            parameters: {
              A: { $ref: "#/components/parameters/B" },
              B: { $ref: "#/components/parameters/A" },
            },
          },
          paths: { "/x": { get: { parameters: [{ $ref: "#/components/parameters/A" }] } } },
        }),
        /cyclic/i,
      ],
      [
        "unresolvable $ref",
        baseSpec({
          paths: { "/x": { get: { parameters: [{ $ref: "#/components/parameters/Missing" }] } } },
        }),
        /unresolvable/i,
      ],
    ];
    for (const [label, s, pattern] of badParamCases) {
      assert.throws(
        () => bridgeFromOpenApi(s, { secretHandle: "meshy" }),
        pattern,
        `Expected rejection for "${label}"`
      );
    }

    // Verify BridgeRunner interpolates generated header param AND blocks CRLF injection in header values!
    const dir = makeTempDir("keyweir-bm2-hdr-");
    let receivedHeader = "";
    const server = http.createServer((req, res) => {
      receivedHeader = String(req.headers["x-request-id"] ?? "");
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as { port: number }).port;
    try {
      const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      const audit = new AuditLogger(dir);
      vault.setSecret({ name: "meshy", value: synthOpenAiKey("HdrTest"), allowedHosts: ["127.0.0.1"] }, TEST_PASS);
      const localManifest = {
        ...manifest,
        tools: [
          {
            ...tool,
            action: { ...tool.action, url: `http://127.0.0.1:${port}/items/{{itemId}}` },
          },
        ],
      };
      const runner = new BridgeRunner(localManifest, dir, { allowHttpForTests: true });
      const okRes = await runner.execute({
        toolName: tool.name,
        args: { itemId: "abc123", "X-Request-Id": "trace-42" },
        vault,
        audit,
        allowPrivateForTests: true,
        allowHttpForTests: true,
      });
      assert.equal(okRes.ok, true, okRes.error);
      assert.equal(receivedHeader, "trace-42");

      const crlfRes = await runner.execute({
        toolName: tool.name,
        args: { itemId: "abc123", "X-Request-Id": "bad\r\nX-Injected: yes" },
        vault,
        audit,
        allowPrivateForTests: true,
        allowHttpForTests: true,
      });
      assert.equal(crlfRes.ok, false);
      assert.match(crlfRes.error ?? "", /control characters|CRLF/i);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("B-M2: CLI from-openapi enforces MAX_OPENAPI_SPEC_BYTES boundary before parsing", () => {
    const dir = makeTempDir("keyweir-bm2-size-");
    try {
      const env = { ...process.env, KEYWEIR_HOME: dir, KEYWEIR_MASTER_KEY: TEST_PASS };
      const exactSpecPath = path.join(dir, "exact.json");
      const overSpecPath = path.join(dir, "over.json");
      const outExact = path.join(dir, "out-exact.json");
      const outOver = path.join(dir, "out-over.json");

      const baseJson = JSON.stringify(baseSpec());
      assert.equal(MAX_OPENAPI_SPEC_BYTES, 5 * 1024 * 1024);
      fs.writeFileSync(
        exactSpecPath,
        baseJson + " ".repeat(MAX_OPENAPI_SPEC_BYTES - Buffer.byteLength(baseJson, "utf8")),
        "utf8"
      );
      fs.writeFileSync(
        overSpecPath,
        baseJson + " ".repeat(MAX_OPENAPI_SPEC_BYTES - Buffer.byteLength(baseJson, "utf8") + 1),
        "utf8"
      );

      const okRes = spawnSync(
        process.execPath,
        [CLI_JS, "bridge", "from-openapi", exactSpecPath, "--secret", "meshy", "--out", outExact],
        { env, encoding: "utf8" }
      );
      assert.equal(okRes.status, 0, okRes.stderr);
      assert.equal(fs.existsSync(outExact), true);

      const overRes = spawnSync(
        process.execPath,
        [CLI_JS, "bridge", "from-openapi", overSpecPath, "--secret", "meshy", "--out", outOver],
        { env, encoding: "utf8" }
      );
      assert.equal(overRes.status, 1);
      assert.match(overRes.stderr, /exceeds maximum allowed size/i);
      assert.equal(fs.existsSync(outOver), false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("B-M3: enforces MAX_CLIENT_CONFIG_BYTES, blocks plaintext .bak backups, propagates --grant, preserves settings, and recovers atomically on failure", () => {
    const dir = makeTempDir("keyweir-bm3-");
    try {
      const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      const ghKey = synthGhToken("4kL9");
      const openaiKey = synthOpenAiKey("9mX2");

      // 1. Oversized config (> MAX_CLIENT_CONFIG_BYTES) fails safely without touching file or creating backup.
      const bigCfg = path.join(dir, "big-mcp.json");
      const bigRaw = JSON.stringify({ pad: "A".repeat(MAX_CLIENT_CONFIG_BYTES), mcpServers: {} });
      assert.ok(Buffer.byteLength(bigRaw, "utf8") > MAX_CLIENT_CONFIG_BYTES);
      fs.writeFileSync(bigCfg, bigRaw, "utf8");
      assert.throws(
        () =>
          syncClientConfig({
            clientLabel: "Cursor",
            configPath: bigCfg,
            serverKey: "mcpServers",
            vault,
            migratePlaintext: true,
            keyweirHome: dir,
          }),
        /exceeds maximum allowed size/i
      );
      assert.equal(fs.readFileSync(bigCfg, "utf8").length, bigRaw.length);

      // 2. Malformed JSON, non-object root, and non-object serverKey fail cleanly without writes.
      for (const badContent of ["{not-json", "[]", JSON.stringify({ mcpServers: "invalid" })]) {
        const badCfg = path.join(dir, "bad-mcp.json");
        fs.writeFileSync(badCfg, badContent, "utf8");
        assert.throws(
          () =>
            syncClientConfig({
              clientLabel: "Cursor",
              configPath: badCfg,
              serverKey: "mcpServers",
              vault,
              migratePlaintext: true,
              keyweirHome: dir,
            }),
          /malformed/i
        );
        assert.equal(fs.readFileSync(badCfg, "utf8"), badContent);
      }

      // 3. Plaintext secret present without vault (no --migrate): refuses unencrypted `.bak` and leaves config untouched!
      const plainCfg = path.join(dir, "plain-mcp.json");
      const plainOriginal = JSON.stringify(
        {
          theme: "dark",
          mcpServers: {
            gh: { command: "node", args: ["gh.js"], env: { GITHUB_TOKEN: ghKey } },
          },
        },
        null,
        2
      );
      fs.writeFileSync(plainCfg, plainOriginal, "utf8");

      // Dry-run does not throw, warns, and writes nothing.
      const dryRes = syncClientConfig({
        clientLabel: "Cursor",
        configPath: plainCfg,
        serverKey: "mcpServers",
        dryRun: true,
        keyweirHome: dir,
      });
      assert.match(dryRes.warning ?? "", /--migrate/i);
      assert.equal(fs.readFileSync(plainCfg, "utf8"), plainOriginal);

      // Non-dry-run without vault refuses unencrypted backup creation!
      assert.throws(
        () =>
          syncClientConfig({
            clientLabel: "Cursor",
            configPath: plainCfg,
            serverKey: "mcpServers",
            keyweirHome: dir,
          }),
        /unencrypted backup/i
      );
      assert.equal(fs.readFileSync(plainCfg, "utf8"), plainOriginal);
      const backupsDir = path.join(dir, "backups");
      assert.equal(fs.existsSync(backupsDir) ? fs.readdirSync(backupsDir).length : 0, 0);

      // 4. Migration with vault + grantName encrypts backup, uses proxy mode for redirectable provider,
      //    leaves unapproved non-redirectable sibling unchanged with a reason, and preserves unrelated settings/servers.
      vault.setSecret({ name: "oa_openai", value: openaiKey, provider: "openai" }, TEST_PASS);
      vault.setSecret({ name: "gh_github", value: ghKey, provider: "github" }, TEST_PASS);
      vault.createGrant({ name: "cursor-agent", allowedSecrets: ["oa_openai", "gh_github"] }, TEST_PASS);
      const migrateCfg = path.join(dir, "migrate-mcp.json");
      const customApiKey = ["custom", "api", "secret", "X7mK9pQ2rS5tU8vW1xY4zA"].join("_");
      const migrateOriginal = JSON.stringify(
        {
          theme: "midnight",
          unrelatedFlag: true,
          mcpServers: {
            untouched: { command: "python", args: ["plain-tool.py"] },
            oa: { command: "node", args: ["oa.js"], env: { OPENAI_API_KEY: openaiKey } },
            gh: { command: "node", args: ["gh.js"], env: { GITHUB_TOKEN: ghKey } },
            customsvc: { command: "node", args: ["svc.js"], env: { SERVICE_API_KEY: customApiKey } },
          },
        },
        null,
        2
      );
      fs.writeFileSync(migrateCfg, migrateOriginal, "utf8");

      const migRes = syncClientConfig({
        clientLabel: "Cursor",
        configPath: migrateCfg,
        serverKey: "mcpServers",
        vault,
        adminPassphrase: TEST_PASS,
        migratePlaintext: true,
        grantName: "cursor-agent",
        keyweirHome: dir,
      });
      assert.equal(migRes.backupEncrypted, true);
      assert.ok(migRes.backupPath && fs.existsSync(migRes.backupPath));
      assert.equal(fs.readFileSync(migRes.backupPath, "utf8").includes(openaiKey), false);
      assert.equal(fs.readFileSync(migRes.backupPath, "utf8").includes(ghKey), false);
      assert.equal(fs.readFileSync(migRes.backupPath, "utf8").includes(customApiKey), false);

      const updated = JSON.parse(fs.readFileSync(migrateCfg, "utf8")) as {
        theme: string;
        unrelatedFlag: boolean;
        mcpServers: {
          untouched: { command: string; args: string[] };
          oa: { command: string; args: string[]; env: { OPENAI_API_KEY: string } };
          gh: { command: string; args: string[]; env: { GITHUB_TOKEN: string } };
          customsvc: { command: string; args: string[]; env: { SERVICE_API_KEY: string } };
          keyweir: { command: string; args: string[] };
        };
      };
      assert.equal(updated.theme, "midnight");
      assert.equal(updated.unrelatedFlag, true);
      assert.deepEqual(updated.mcpServers.untouched, { command: "python", args: ["plain-tool.py"] });
      assert.equal(updated.mcpServers.oa.env.OPENAI_API_KEY, "kwref://oa_openai");
      assert.ok(updated.mcpServers.oa.args.includes("run"));
      assert.ok(updated.mcpServers.oa.args.includes("--grant"));
      assert.ok(updated.mcpServers.oa.args.includes("cursor-agent"));
      assert.ok(updated.mcpServers.oa.args.includes("OPENAI_API_KEY=oa_openai"));
      assert.equal(updated.mcpServers.oa.args.includes("--inject-raw"), false);
      // Unapproved non-redirectable servers stay unchanged with reasons reported.
      assert.equal(updated.mcpServers.gh.env.GITHUB_TOKEN, ghKey);
      assert.equal(updated.mcpServers.customsvc.env.SERVICE_API_KEY, customApiKey);
      assert.equal(migRes.skippedServers.length, 2);
      assert.ok(updated.mcpServers.keyweir.args.includes("--grant"));
      assert.ok(updated.mcpServers.keyweir.args.includes("cursor-agent"));

      // 5. Failure mid-migration (simulated vault write failure) leaves original client config completely untouched!
      const openaiKey2 = synthOpenAiKey("7kP4");
      const failCfg = path.join(dir, "fail-mcp.json");
      const failOriginal = JSON.stringify(
        {
          mcpServers: {
            oa2: { command: "node", args: ["oa2.js"], env: { OPENAI_API_KEY: openaiKey2 } },
          },
        },
        null,
        2
      );
      const origGetGrant = vault.getGrant.bind(vault);
      vault.getGrant = (name: string) =>
        name === "cursor-agent-2"
          ? {
              id: "gr_bm3_2",
              name: "cursor-agent-2",
              tokenHash: "0".repeat(64),
              tokenHint: "kw_ag_bm3",
              allowedSecrets: ["oa2_openai"],
              allowedHosts: [],
              allowedMethods: ["GET", "POST"],
              maxRequestsPerMinute: 60,
              maxRequestsTotal: 0,
              unlimitedRequests: true,
              maxBudgetUsd: 0,
              unlimitedBudget: true,
              expiresAt: null,
              revoked: false,
              requestsUsed: 0,
              spendUsd: 0,
              createdAt: new Date().toISOString(),
              lastUsedAt: null,
            }
          : origGetGrant(name);
      fs.writeFileSync(failCfg, failOriginal, "utf8");
      const origSetSecret = vault.setSecret.bind(vault);
      vault.setSecret = () => {
        throw new Error("Simulated vault write error");
      };
      try {
        assert.throws(
          () =>
            syncClientConfig({
              clientLabel: "Cursor",
              configPath: failCfg,
              serverKey: "mcpServers",
              vault,
              adminPassphrase: TEST_PASS,
              migratePlaintext: true,
              grantName: "cursor-agent-2",
              keyweirHome: dir,
            }),
          /left untouched/i
        );
      } finally {
        vault.setSecret = origSetSecret;
        vault.getGrant = origGetGrant;
      }
      assert.equal(fs.readFileSync(failCfg, "utf8"), failOriginal);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

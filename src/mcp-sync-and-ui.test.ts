import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { KeyweirVault } from "./vault/store.js";
import { AuditLogger } from "./vault/audit.js";
import {
  bridgeFromOpenApi,
  getBridgeTemplate,
  validateBridgeManifest,
} from "./bridge/manifest.js";
import { BridgeRunner } from "./bridge/runner.js";
import { KeyweirMcpServer } from "./mcp/server.js";
import { syncClientConfig } from "./sync/clients.js";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("Stage 3: Plugin Bridge, MCP Server & Client Sync", () => {
  it("validates bridge templates, blocks path traversal, prevents shell injection, and enforces confirmation gates", async () => {
    const dir = makeTempDir("keyweir-bridge-");
    try {
      const vault = KeyweirVault.init({
        home: dir,
        passphrase: "test-master-pass-123",
        scryptParams: { N: 16384, r: 8, p: 1, keyLen: 32 },
      });
      const secretVal = ["sk", "proj", "BRIDGE_SECRET_VALUE_9876543210abcdef12"].join("-");
      vault.setSecret({ name: "openai", value: secretVal }, "test-master-pass-123");
      const audit = new AuditLogger(dir);

      // Starter templates must all validate cleanly
      for (const tpl of ["blender-headless", "godot-cli", "rest-api", "script-runner"] as const) {
        assert.doesNotThrow(() => validateBridgeManifest(getBridgeTemplate(tpl)));
      }

      const workDir = path.join(dir, "work");
      fs.mkdirSync(workDir, { recursive: true });
      const scriptPath = path.join(workDir, "echo_arg.js");
      fs.writeFileSync(
        scriptPath,
        "console.log('ARG=' + process.argv[2]); console.log('KEY=' + process.env.OPENAI_API_KEY);",
        "utf8"
      );

      const runner = new BridgeRunner(
        validateBridgeManifest({
          version: 1,
          name: "test-bridge",
          description: "test",
          workspaceRoot: ".",
          tools: [
            {
              name: "run_echo",
              description: "Echoes literal argv safely",
              requireConfirm: true,
              params: {
                script: { type: "path", required: true, mustStayInside: true },
                note: { type: "string", required: true },
              },
              action: {
                kind: "command",
                executable: process.execPath,
                args: ["{{script}}", "{{note}}"],
                secretEnv: { OPENAI_API_KEY: "openai" },
              },
            },
          ],
        }),
        workDir
      );

      // 1) Path traversal blocked
      const trav = await runner.execute({
        toolName: "run_echo",
        args: { script: "../../etc/passwd", note: "hi" },
        vault,
        audit,
      });
      assert.equal(trav.ok, false);
      assert.match(String(trav.error), /escapes workspace sandbox/i);

      // 2) Create scoped grant for command bridge execution (proxy-token mode by default)
      const { grant: bridgeGrant } = vault.createGrant(
        { name: "bridge-test", allowedSecrets: ["openai"], allowedHosts: ["api.openai.com"] },
        "test-master-pass-123"
      );

      // Confirmation gate returns dry-run preview + token first
      const hostileArg = "hello; echo PWNED";
      const first = await runner.execute({
        toolName: "run_echo",
        args: { script: "echo_arg.js", note: hostileArg },
        vault,
        audit,
        grantNameOrId: bridgeGrant.id,
        returnConfirmToken: true,
      });
      assert.equal(first.needsConfirmation, true);
      assert.ok(first.confirmToken);

      // 3) Confirmed execution passes hostile string as literal argv (no shell!),
      //    passes only an ephemeral proxy token (never raw secret), and scrubs output
      const second = await runner.execute({
        toolName: "run_echo",
        args: {
          script: "echo_arg.js",
          note: hostileArg,
          __confirmToken: first.confirmToken,
        },
        vault,
        audit,
        grantNameOrId: bridgeGrant.id,
      });
      assert.equal(second.ok, true, second.error);
      const out = second.output as { stdout: string };
      assert.equal(out.stdout.includes(`ARG=${hostileArg}`), true);
      assert.equal(out.stdout.includes(secretVal), false);
      assert.equal(out.stdout.includes("[REDACTED:keyweir:keyweir_grant]"), true);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("converts OpenAPI 3.x specs into valid Keyweir bridge manifests", () => {
    const manifest = bridgeFromOpenApi(
      {
        openapi: "3.0.3",
        info: { title: "Game Asset API", description: "Generate 3D props" },
        servers: [{ url: "https://api.example.com/v1" }],
        paths: {
          "/assets/{assetId}": {
            get: {
              operationId: "getAsset",
              summary: "Fetch generated asset metadata",
              parameters: [
                { name: "assetId", in: "path", required: true, schema: { type: "string" } },
                { name: "format", in: "query", schema: { type: "string", enum: ["glb", "fbx"] } },
              ],
            },
            delete: {
              operationId: "deleteAsset",
              summary: "Delete an asset",
              parameters: [
                { name: "assetId", in: "path", required: true, schema: { type: "string" } },
              ],
            },
          },
        },
      },
      { secretHandle: "meshy" }
    );
    const validated = validateBridgeManifest(manifest);
    assert.equal(validated.tools.length, 2);
    assert.equal(validated.tools.find((t) => t.name === "deleteasset")?.requireConfirm, true);
  });

  it("serves JSON-RPC MCP initialize, tools/list, handle listing without leaking secrets, and sync migrates plaintext MCP configs", async () => {
    const dir = makeTempDir("keyweir-mcp-sync-");
    try {
      const vault = KeyweirVault.init({
        home: dir,
        passphrase: "test-master-pass-123",
        scryptParams: { N: 16384, r: 8, p: 1, keyLen: 32 },
      });
      const fakeKey = ["sk", "proj", "MCP_NEVER_EXPOSE_9876543210KlmNpQrSt"].join("-");
      vault.setSecret({ name: "openai", value: fakeKey }, "test-master-pass-123");
      const audit = new AuditLogger(dir);

      const mcp = new KeyweirMcpServer({ vault, audit });
      const initRes = await mcp.handleMessage({ jsonrpc: "2.0", id: 1, method: "initialize" });
      assert.equal((initRes?.result as { serverInfo: { name: string } }).serverInfo.name, "keyweir");

      const listRes = await mcp.handleMessage({ jsonrpc: "2.0", id: 2, method: "tools/list" });
      const tools = (listRes?.result as { tools: Array<{ name: string }> }).tools;
      assert.ok(tools.some((t) => t.name === "keyweir_http_request"));

      const handlesRes = await mcp.handleMessage({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "keyweir_list_handles", arguments: {} },
      });
      const serialized = JSON.stringify(handlesRes);
      assert.equal(serialized.includes("kwref://openai"), true);
      assert.equal(serialized.includes(fakeKey), false);

      // Client config sync leaves unapproved non-redirectable server unchanged without grant/approval,
      // and migrates it with explicit pinned raw-run approval + covering grant + encrypted backup
      // (reusing the matching vault handle imported earlier).
      const cfgPath = path.join(dir, "cursor-mcp.json");
      const leakedGh = ["ghp", "4kL9mN2pQ5rS8tU1vW4xY7zA0bC3dE6fG9hJ"].join("_");
      vault.setSecret({ name: "github", value: leakedGh, provider: "github" }, "test-master-pass-123");
      vault.createGrant({ name: "cursor-gh", allowedSecrets: ["github"] }, "test-master-pass-123");
      fs.writeFileSync(
        cfgPath,
        JSON.stringify(
          {
            mcpServers: {
              github: {
                command: "node",
                args: ["gh-mcp.js"],
                env: { GITHUB_TOKEN: leakedGh },
              },
            },
          },
          null,
          2
        ),
        "utf8"
      );

      const skippedRes = syncClientConfig({
        clientLabel: "Cursor",
        configPath: cfgPath,
        serverKey: "mcpServers",
        vault,
        adminPassphrase: "test-master-pass-123",
        migratePlaintext: true,
        grantName: "cursor-gh",
        keyweirHome: dir,
      });
      assert.equal(skippedRes.migratedSecrets.length, 0);
      assert.equal(skippedRes.skippedServers.length, 1);
      assert.match(skippedRes.skippedServers[0]!.reason, /base-URL redirection/i);
      assert.equal(fs.readFileSync(cfgPath, "utf8").includes(leakedGh), true);

      const syncRes = syncClientConfig({
        clientLabel: "Cursor",
        configPath: cfgPath,
        serverKey: "mcpServers",
        vault,
        adminPassphrase: "test-master-pass-123",
        migratePlaintext: true,
        approveRaw: true,
        grantName: "cursor-gh",
        keyweirHome: dir,
      });
      assert.equal(syncRes.migratedSecrets.length, 1);
      assert.equal(syncRes.rawApprovedServers.length, 1);
      assert.ok(syncRes.backupPath && fs.existsSync(syncRes.backupPath));
      const updated = fs.readFileSync(cfgPath, "utf8");
      assert.equal(updated.includes(leakedGh), false);
      assert.equal(updated.includes("kwref://github"), true);
      assert.equal(updated.includes("--inject-raw"), true);
      assert.equal(updated.includes('"keyweir"'), true);
      assert.equal(vault.getSecret("github")?.value, leakedGh);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

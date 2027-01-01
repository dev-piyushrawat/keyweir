import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { bridgeFromOpenApi, validateBridgeManifest } from "./bridge/manifest.js";
import { BridgeRunner } from "./bridge/runner.js";
import { KeyweirMcpServer } from "./mcp/server.js";
import { KeyweirVault } from "./vault/store.js";
import { AuditLogger } from "./vault/audit.js";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("Phase 2 Medium Security Regressions: M-3 & M-4", () => {
  it("M-3: issues single-use confirm tokens, rejects replay, and withholds tokens from MCP caller", async () => {
    const dir = makeTempDir("keyweir-m3-");
    try {
      const vault = KeyweirVault.init({
        home: dir,
        passphrase: "valid-master-pass-123",
        scryptParams: { N: 16384, r: 8, p: 1, keyLen: 32 },
      });
      const audit = new AuditLogger(dir);
      const runner = new BridgeRunner(
        validateBridgeManifest({
          version: 1,
          name: "m3-bridge",
          description: "test",
          workspaceRoot: ".",
          tools: [
            {
              name: "gated_ok",
              description: "gated",
              requireConfirm: true,
              params: { label: { type: "string", required: true } },
              action: {
                kind: "command",
                executable: process.execPath,
                args: ["-e", "console.log('RAN:' + process.argv[1])", "{{label}}"],
              },
            },
          ],
        }, { allowShellExecutable: true }),
        dir,
        { allowShellExecutable: true }
      );

      // 1) Programmatic dry-run issues random single-use token only when explicitly requested
      const dry = await runner.execute({
        toolName: "gated_ok",
        args: { label: "go" },
        vault,
        audit,
        returnConfirmToken: true,
      });
      assert.equal(dry.needsConfirmation, true);
      assert.ok(dry.confirmToken);

      // 2) First confirmed call succeeds
      const exec1 = await runner.execute({
        toolName: "gated_ok",
        args: { label: "go", __confirmToken: dry.confirmToken },
        vault,
        audit,
      });
      assert.equal(exec1.ok, true);

      // 3) Replaying the exact same token MUST fail (single-use!)
      const replay = await runner.execute({
        toolName: "gated_ok",
        args: { label: "go", __confirmToken: dry.confirmToken },
        vault,
        audit,
      });
      assert.equal(replay.ok, false);
      assert.equal(replay.needsConfirmation, true);

      // 4) Via MCP, confirmation token is NOT returned to the calling AI agent!
      const mcp = new KeyweirMcpServer({ vault, audit, bridges: [runner] });
      const mcpRes = await mcp.handleMessage({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "gated_ok", arguments: { label: "agent-try" } },
      });
      const payload = JSON.parse(
        (mcpRes?.result as { content: Array<{ text: string }> }).content[0]!.text
      ) as { needsConfirmation?: boolean; confirmToken?: string };
      assert.equal(payload.needsConfirmation, true);
      assert.equal(payload.confirmToken, undefined);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("M-4: blocks prototype pollution, HTTP OpenAPI URLs, shell interpreters, ReDoS regexes, leading-dash flags, URL traversal, and prototype arg keys", async () => {
    const dir = makeTempDir("keyweir-m4-");
    try {
      // 1) OpenAPI rejects http:// metadata URL
      assert.throws(
        () =>
          bridgeFromOpenApi(
            { paths: { "/x": { get: { summary: "ok" } } } },
            { secretHandle: "s", baseUrl: "http://169.254.169.254" }
          ),
        /HTTPS/i
      );

      // 2) OpenAPI rejects __proto__ parameter name without polluting Object.prototype
      assert.throws(
        () =>
          bridgeFromOpenApi(
            {
              paths: {
                "/x": {
                  get: { parameters: [{ name: "__proto__", in: "query", schema: { type: "string" } }] },
                },
              },
            },
            { secretHandle: "s", baseUrl: "https://api.example.com" }
          ),
        /unsafe OpenAPI parameter/i
      );
      assert.equal(({} as Record<string, unknown>).type, undefined);

      // 3) Manifest validator blocks shell interpreters, ReDoS regexes, forbidden headers, and bad secretEnv
      assert.throws(
        () =>
          validateBridgeManifest({
            version: 1,
            name: "bad-shell",
            description: "x",
            tools: [{ name: "sh_run", description: "x", params: {}, action: { kind: "command", executable: "powershell.exe", args: [] } }],
          }),
        /shell\/scripting/i
      );
      assert.throws(
        () =>
          validateBridgeManifest({
            version: 1,
            name: "bad-redos",
            description: "x",
            tools: [
              {
                name: "redos",
                description: "x",
                params: { s: { type: "string", pattern: "(a+)+$" } },
                action: { kind: "command", executable: "blender", args: ["{{s}}"] },
              },
            ],
          }),
        /unsafe or invalid regex/i
      );
      assert.throws(
        () =>
          validateBridgeManifest({
            version: 1,
            name: "bad-hdr",
            description: "x",
            tools: [
              {
                name: "hdr",
                description: "x",
                params: {},
                action: { kind: "http", method: "GET", url: "https://api.openai.com/v1/models", secret: "openai", headers: { Authorization: "Bearer evil" } },
              },
            ],
          }),
        /forbidden/i
      );
      assert.throws(
        () =>
          validateBridgeManifest({
            version: 1,
            name: "bad-env",
            description: "x",
            tools: [
              {
                name: "envt",
                description: "x",
                params: {},
                action: { kind: "command", executable: "blender", args: [], secretEnv: { KEYWEIR_MASTER_KEY: "openai" } },
              },
            ],
          }),
        /secretEnv/i
      );

      // 4) Runtime rejects leading-dash flag injection, prototype arg keys, and URL path traversal
      const vault = KeyweirVault.init({
        home: dir,
        passphrase: "valid-master-pass-123",
        scryptParams: { N: 16384, r: 8, p: 1, keyLen: 32 },
      });
      vault.setSecret({ name: "meshy", value: ["msy", "M4_TEST_SECRET_VALUE_1234567890"].join("_"), allowedHosts: ["api.meshy.ai"] }, "valid-master-pass-123");
      const audit = new AuditLogger(dir);

      const runner = new BridgeRunner(
        validateBridgeManifest({
          version: 1,
          name: "m4-run",
          description: "x",
          workspaceRoot: ".",
          tools: [
            {
              name: "echo_val",
              description: "x",
              params: { val: { type: "string", required: true } },
              action: { kind: "command", executable: "blender", args: ["{{val}}"] },
            },
            {
              name: "fetch_task",
              description: "x",
              params: { taskId: { type: "string", required: true } },
              action: { kind: "http", method: "GET", url: "https://api.meshy.ai/v2/tasks/{{taskId}}", secret: "meshy" },
            },
          ],
        }),
        dir
      );

      const dash = await runner.execute({ toolName: "echo_val", args: { val: "-e" }, vault, audit });
      assert.equal(dash.ok, false);
      assert.match(String(dash.error), /flag injection/i);

      const protoArg = await runner.execute({
        toolName: "echo_val",
        args: { val: "ok", constructor: "evil" },
        vault,
        audit,
      });
      assert.equal(protoArg.ok, false);
      assert.match(String(protoArg.error), /Unknown parameter/i);

      const urlTrav = await runner.execute({
        toolName: "fetch_task",
        args: { taskId: "../admin" },
        vault,
        audit,
      });
      assert.equal(urlTrav.ok, false);
      assert.match(String(urlTrav.error), /traversal/i);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

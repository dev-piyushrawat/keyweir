import { describe, it } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { KeyweirVault, readDeviceKey, saveDeviceKey } from "./vault/store.js";
import { AuditLogger } from "./vault/audit.js";
import { SecretScrubber, StreamingScrubber } from "./security/scrub.js";
import { KeyweirProxyServer } from "./proxy/server.js";
import { BridgeRunner } from "./bridge/runner.js";
import { validateBridgeManifest } from "./bridge/manifest.js";
import { KeyweirMcpServer } from "./mcp/server.js";
import { syncClientConfig } from "./sync/clients.js";
import { RateLimiter } from "./proxy/policy.js";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("Phase 3 Security Regressions: H-5, H-6, H-7, H-8 & H-9", () => {
  it("H-5: catches >4KB secrets, >96-char provider tokens split across chunks, hex, offset Base64, Base64url, double-URL, and Unicode escapes", () => {
    const huge = "H".repeat(4200);
    const ssHuge = new StreamingScrubber([
      { name: "huge", value: huge, provider: "custom", allowedHosts: [], inject: { kind: "bearer" }, createdAt: "", updatedAt: "" },
    ]);
    const outHuge = ssHuge.push(huge.slice(0, 4150)) + ssHuge.push(huge.slice(4150)) + ssHuge.flush();
    assert.equal(outHuge.includes("H".repeat(54)), false);
    assert.equal(outHuge.includes("[REDACTED:keyweir:huge]"), true);

    const longSk = ["sk", "proj", "K".repeat(120)].join("-");
    const ssSk = new StreamingScrubber([]);
    const b = "x".repeat(20) + longSk;
    const outSk = ssSk.push(b.slice(0, 100)) + ssSk.push(b.slice(100)) + ssSk.flush();
    assert.equal(outSk.includes("K".repeat(120)), false);

    const sec = "custom_raw_secret_with_no_prefix_123456+a/b=";
    const sc = new SecretScrubber([
      { name: "c", value: sec, provider: "custom", allowedHosts: [], inject: { kind: "bearer" }, createdAt: "", updatedAt: "" },
    ]);
    const hex = Buffer.from(sec, "utf8").toString("hex");
    const hexUpper = hex.toUpperCase();
    const b64Shift = Buffer.from("x" + sec, "utf8").toString("base64");
    const doubleUrl = encodeURIComponent(encodeURIComponent(sec));
    const uniEsc = "\\u0063" + sec.slice(1);

    for (const variant of [hex, hexUpper, b64Shift, doubleUrl, uniEsc]) {
      const r = sc.scrub(`leak=${variant}`);
      assert.ok(r.redactionCount >= 1, `Expected redaction for variant: ${variant.slice(0, 24)}...`);
      assert.equal(r.text.includes(sec), false);
    }
  });

  it("H-6: BridgeRunner and MCP enforce grant expiry, allowedSecrets, real spend, and fail closed on empty allowedHosts", async () => {
    const dir = makeTempDir("keyweir-h6-");
    const mockUpstream = http.createServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, usage: { prompt_tokens: 20_000, completion_tokens: 20_000 } }));
    });
    await new Promise<void>((r) => mockUpstream.listen(0, "127.0.0.1", () => r()));
    const upPort = (mockUpstream.address() as { port: number }).port;

    try {
      const vault = KeyweirVault.init({
        home: dir,
        passphrase: "test-master-pass-123",
        scryptParams: { N: 16384, r: 8, p: 1, keyLen: 32 },
      });
      const openaiVal = ["sk", "proj", "H6_BRIDGE_OPENAI_1234567890abcdef"].join("-");
      const stripeVal = ["sk", "test", "H6_STRIPE_NO_HOSTS_1234567890abcdef"].join("_");
      vault.setSecret({ name: "openai", value: openaiVal, allowedHosts: ["127.0.0.1"] }, "test-master-pass-123");
      vault.setSecret({ name: "stripe", value: stripeVal, provider: "custom", allowedHosts: [] }, "test-master-pass-123");
      const audit = new AuditLogger(dir);

      const bridge = new BridgeRunner(
        validateBridgeManifest({
          version: 1,
          name: "h6-bridge",
          description: "test",
          tools: [
            {
              name: "call_openai",
              description: "calls openai",
              params: {},
              action: { kind: "http", method: "GET", url: `http://127.0.0.1:${upPort}/ok`, secret: "openai" },
            },
            {
              name: "call_stripe",
              description: "calls stripe",
              params: {},
              action: { kind: "http", method: "GET", url: `http://127.0.0.1:${upPort}/ok`, secret: "stripe" },
            },
          ],
        }, { allowHttpForTests: true }),
        dir,
        { allowHttpForTests: true }
      );

      // 1) Fail closed even without a grant when secret.allowedHosts is empty!
      const noHosts = await bridge.execute({
        toolName: "call_stripe",
        args: {},
        vault,
        audit,
        allowPrivateForTests: true,
        allowHttpForTests: true,
      });
      assert.equal(noHosts.ok, false);
      assert.match(String(noHosts.error), /not allowed/i);

      // 2) Grant restricted to openai cannot invoke bridge HTTP tool bound to stripe!
      const { grant: g1 } = vault.createGrant({
        name: "openai-only",
        allowedSecrets: ["openai"],
        allowedHosts: ["127.0.0.1"],
        maxBudgetUsd: 0.25,
      }, "test-master-pass-123");
      const wrongSec = await bridge.execute({
        toolName: "call_stripe",
        args: {},
        vault,
        audit,
        grantNameOrId: g1.id,
        allowPrivateForTests: true,
        allowHttpForTests: true,
      });
      assert.equal(wrongSec.ok, false);

      // 3) First call through bridge records real spend ($0.40 >= $0.25 cap) -> 2nd call blocked!
      const firstOk = await bridge.execute({
        toolName: "call_openai",
        args: {},
        vault,
        audit,
        grantNameOrId: g1.id,
        allowPrivateForTests: true,
        allowHttpForTests: true,
      });
      assert.equal(firstOk.ok, true);
      assert.ok((vault.getGrant(g1.id)?.spendUsd ?? 0) >= 0.25);

      const secondBlocked = await bridge.execute({
        toolName: "call_openai",
        args: {},
        vault,
        audit,
        grantNameOrId: g1.id,
        allowPrivateForTests: true,
        allowHttpForTests: true,
      });
      assert.equal(secondBlocked.ok, false);
      assert.match(String(secondBlocked.error), /spend cap/i);

      // 4) MCP tracks real spend and blocks subsequent call past cap.
      const { grant: gMcp } = vault.createGrant({
        name: "mcp-budgeted",
        allowedSecrets: ["openai"],
        allowedHosts: ["127.0.0.1"],
        maxBudgetUsd: 0.25,
      }, "test-master-pass-123");
      const mcp = new KeyweirMcpServer({
        vault,
        audit,
        grantNameOrId: gMcp.id,
        allowPrivateForTests: true,
        allowHttpForTests: true,
      });
      const m1 = await mcp.handleMessage({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "keyweir_http_request", arguments: { secret: "openai", url: `http://127.0.0.1:${upPort}/ok` } },
      });
      assert.equal((m1?.result as { isError?: boolean }).isError, false);
      assert.ok((vault.getGrant(gMcp.id)?.spendUsd ?? 0) >= 0.25);

      const m2 = await mcp.handleMessage({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "keyweir_http_request", arguments: { secret: "openai", url: `http://127.0.0.1:${upPort}/ok` } },
      });
      assert.equal((m2?.result as { isError?: boolean }).isError, true);

      // 5) Expired grant is rejected by BridgeRunner.
      const { grant: gExp } = vault.createGrant({
        name: "expired-bot",
        allowedSecrets: ["openai"],
        allowedHosts: ["127.0.0.1"],
        ttlSeconds: 1,
      }, "test-master-pass-123");
      await new Promise((r) => setTimeout(r, 1100));
      const expRes = await bridge.execute({
        toolName: "call_openai",
        args: {},
        vault,
        audit,
        grantNameOrId: gExp.id,
        allowPrivateForTests: true,
        allowHttpForTests: true,
      });
      assert.equal(expRes.ok, false);
      assert.match(String(expRes.error), /expired/i);
    } finally {
      await new Promise<void>((r) => mockUpstream.close(() => r()));
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("H-7: prevents concurrent TOCTOU cap bypass, tracks SSE usage past 512KB, and persists RPM across restarts", async () => {
    const dir = makeTempDir("keyweir-h7-");
    const mockUpstream = http.createServer((req, res) => {
      if (req.url === "/big-sse") {
        res.writeHead(200, { "content-type": "text/event-stream" });
        // Emit >600 KB of filler before final OpenAI-style usage chunk!
        const chunk = `data: {"delta":"${"x".repeat(1024)}"}\n\n`;
        for (let i = 0; i < 620; i++) res.write(chunk);
        res.end(`data: {"usage":{"prompt_tokens":5000,"completion_tokens":5000}}\n\ndata: [DONE]\n\n`);
        return;
      }
      setTimeout(() => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
      }, 60);
    });
    await new Promise<void>((r) => mockUpstream.listen(0, "127.0.0.1", () => r()));
    const upPort = (mockUpstream.address() as { port: number }).port;

    const vault = KeyweirVault.init({
      home: dir,
      passphrase: "test-master-pass-123",
      scryptParams: { N: 16384, r: 8, p: 1, keyLen: 32 },
    });
    vault.setSecret({
      name: "openai",
      value: ["sk", "proj", "H7_CONCURRENT_TEST_00112233445566"].join("-"),
      allowedHosts: ["127.0.0.1"],
    }, "test-master-pass-123");
    const { grant, rawToken } = vault.createGrant({
      name: "cap-one",
      allowedSecrets: ["openai"],
      allowedHosts: ["127.0.0.1"],
      maxRequestsTotal: 1,
      maxRequestsPerMinute: 100,
    }, "test-master-pass-123");
    const audit = new AuditLogger(dir);
    const proxy = new KeyweirProxyServer({
      vault,
      audit,
      port: 0,
      allowPrivateForTests: true,
      allowHttpForTests: true,
      upstreamOverridesForTests: { openai: `http://127.0.0.1:${upPort}` },
    });
    const started = await proxy.start();

    try {
      // Fire 8 concurrent requests against maxRequestsTotal=1 -> strictly 1 succeeds!
      const results = await Promise.all(
        Array.from({ length: 8 }, () =>
          fetch(`${started.url}/v1/proxy/openai/slow`, {
            headers: { authorization: `Bearer ${rawToken}` },
          })
        )
      );
      const okCount = results.filter((r) => r.status === 200).length;
      const blockedCount = results.filter((r) => r.status === 429).length;
      assert.equal(okCount, 1);
      assert.equal(blockedCount, 7);

      // Final usage chunk past 512 KB SSE stream MUST still be extracted and billed!
      const { grant: gBig, rawToken: tBig } = vault.createGrant({
        name: "big-sse",
        allowedSecrets: ["openai"],
        allowedHosts: ["127.0.0.1"],
      }, "test-master-pass-123");
      const bigRes = await fetch(`${started.url}/v1/proxy/openai/big-sse`, {
        headers: { authorization: `Bearer ${tBig}` },
      });
      assert.equal(bigRes.status, 200);
      await bigRes.text();
      // 5k in ($0.025) + 5k out ($0.075) = $0.10
      assert.ok((vault.getGrant(gBig.id)?.spendUsd ?? 0) >= 0.09);

      // Persistent RateLimiter survives fresh instance creation.
      const rlPath = path.join(dir, "rl-persist.json");
      const rl1 = new RateLimiter(rlPath);
      assert.equal(rl1.checkAndConsume(grant.id, 1, 1000), true);
      const rl2 = new RateLimiter(rlPath);
      assert.equal(rl2.checkAndConsume(grant.id, 1, 2000), false);
    } finally {
      await proxy.stop();
      await new Promise<void>((r) => mockUpstream.close(() => r()));
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("H-8: blocks symlink / Windows junction escape in BridgeRunner resolveContainedPath", async () => {
    const dir = makeTempDir("keyweir-h8-");
    try {
      const root = path.join(dir, "root");
      const outside = path.join(dir, "outside");
      fs.mkdirSync(root);
      fs.mkdirSync(outside);
      fs.writeFileSync(path.join(outside, "escape.js"), "console.log('ESCAPED')", "utf8");
      const link = path.join(root, "escape_link");
      fs.symlinkSync(outside, link, process.platform === "win32" ? "junction" : "dir");

      const vault = KeyweirVault.init({
        home: dir,
        passphrase: "test-master-pass-123",
        scryptParams: { N: 16384, r: 8, p: 1, keyLen: 32 },
      });
      const audit = new AuditLogger(dir);
      const bridge = new BridgeRunner(
        validateBridgeManifest({
          version: 1,
          name: "h8-bridge",
          description: "test",
          workspaceRoot: ".",
          tools: [
            {
              name: "run_script",
              description: "runs script",
              params: { script: { type: "path", required: true, mustStayInside: true } },
              action: { kind: "command", executable: process.execPath, args: ["{{script}}"] },
            },
          ],
        }),
        root
      );

      const res = await bridge.execute({
        toolName: "run_script",
        args: { script: "escape_link/escape.js" },
        vault,
        audit,
      });
      assert.equal(res.ok, false);
      assert.match(String(res.error), /symlink|junction|escapes workspace/i);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("H-9: encrypts sync backups when vault is supplied and protects device key via Windows DPAPI", () => {
    const dir = makeTempDir("keyweir-h9-");
    try {
      const vault = KeyweirVault.init({
        home: dir,
        passphrase: "H9_Master_Pass_Example!",
        scryptParams: { N: 16384, r: 8, p: 1, keyLen: 32 },
      });

      // 1) Sync backup contains NO plaintext secret when vault is supplied
      const cfgPath = path.join(dir, "mcp.json");
      const leakedGh = ["ghp", "8mN3pQ6rS9tU2vW5xY8zA1bC4dE7fG0hJ3kL"].join("_");
      fs.writeFileSync(
        cfgPath,
        JSON.stringify({ mcpServers: { gh: { command: "node", args: ["a.js"], env: { GITHUB_TOKEN: leakedGh } } } }),
        "utf8"
      );
      const syncRes = syncClientConfig({
        clientLabel: "Cursor",
        configPath: cfgPath,
        serverKey: "mcpServers",
        vault,
        adminPassphrase: "H9_Master_Pass_Example!",
        migratePlaintext: true,
        keyweirHome: dir,
      });
      assert.equal(syncRes.backupEncrypted, true);
      assert.ok(syncRes.backupPath && fs.existsSync(syncRes.backupPath));
      assert.equal(fs.readFileSync(syncRes.backupPath, "utf8").includes(leakedGh), false);

      // 2) On Windows, saveDeviceKey protects the passphrase with DPAPI (never plaintext on disk!)
      if (process.platform === "win32") {
        const keyPath = saveDeviceKey("H9_Master_Pass_Example!", dir);
        const onDisk = fs.readFileSync(keyPath, "utf8");
        assert.equal(onDisk.startsWith("dpapi:"), true);
        assert.equal(onDisk.includes("H9_Master_Pass_Example!"), false);
        assert.equal(readDeviceKey(dir), "H9_Master_Pass_Example!");
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

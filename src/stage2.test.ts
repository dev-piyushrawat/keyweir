import { describe, it } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { KeyweirVault } from "./vault/store.js";
import { AuditLogger } from "./vault/audit.js";
import { KeyweirProxyServer } from "./proxy/server.js";
import { runWithVault } from "./runner/exec.js";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("Stage 2: Zero-Leak HTTP Proxy & Subprocess Runner", () => {
  it("injects real key upstream, scrubs echoed secrets, tracks token spend, and enforces budget/allowlist/kill-switch", async () => {
    const dir = makeTempDir("keyweir-proxy-");
    const realSecret = ["sk", "proj", "REAL_UPSTREAM_KEY_7890_ZyXwVuTsRqPoNm"].join("-");
    let lastUpstreamAuth = "";

    const mockUpstream = http.createServer((req, res) => {
      lastUpstreamAuth = String(req.headers.authorization ?? "");
      if (req.url === "/v1/echo") {
        // Deliberately echoes Authorization header back to test proxy scrubbing!
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            leakedHeader: lastUpstreamAuth,
            usage: { prompt_tokens: 10_000, completion_tokens: 10_000 },
          })
        );
        return;
      }
      if (req.url === "/v1/sse") {
        res.writeHead(200, { "content-type": "text/event-stream" });
        // Split real secret across two SSE chunks!
        res.write(`data: {"chunk":"${realSecret.slice(0, 15)}`);
        setTimeout(() => {
          res.write(`${realSecret.slice(15)}"}\n\n`);
          res.end(`data: {"usage":{"prompt_tokens":100,"completion_tokens":50}}\n\ndata: [DONE]\n\n`);
        }, 15);
        return;
      }
      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "not found" }));
    });

    await new Promise<void>((r) => mockUpstream.listen(0, "127.0.0.1", () => r()));
    const upstreamAddr = mockUpstream.address();
    const upstreamPort = typeof upstreamAddr === "object" && upstreamAddr ? upstreamAddr.port : 0;

    const vault = KeyweirVault.init({
      home: dir,
      passphrase: "test-passphrase-123",
      scryptParams: { N: 16384, r: 8, p: 1, keyLen: 32 },
    });
    vault.setSecret({
      name: "openai",
      value: realSecret,
      allowedHosts: ["127.0.0.1", "api.openai.com"],
    }, "test-passphrase-123");
    const { grant, rawToken } = vault.createGrant({
      name: "agent-alpha",
      allowedSecrets: ["openai"],
      allowedHosts: ["127.0.0.1"],
      maxBudgetUsd: 0.15, // First request uses 10k in ($0.05) + 10k out ($0.15) = $0.20 -> trips cap!
      maxRequestsPerMinute: 10,
    }, "test-passphrase-123");

    const audit = new AuditLogger(dir);
    const proxy = new KeyweirProxyServer({
      vault,
      audit,
      port: 0,
      allowPrivateForTests: true,
      allowHttpForTests: true,
      upstreamOverridesForTests: { openai: `http://127.0.0.1:${upstreamPort}` },
    });
    const started = await proxy.start();

    try {
      // 1) Normal proxy request succeeds, injects real key upstream, scrubs response
      const res1 = await fetch(`${started.url}/v1/proxy/openai/v1/echo`, {
        method: "POST",
        headers: { authorization: `Bearer ${rawToken}`, "content-type": "application/json" },
        body: JSON.stringify({ hello: "world" }),
      });
      assert.equal(res1.status, 200);
      assert.equal(lastUpstreamAuth, `Bearer ${realSecret}`);
      const text1 = await res1.text();
      assert.equal(text1.includes(realSecret), false);
      assert.equal(text1.includes("[REDACTED:keyweir:openai]"), true);

      // 2) Budget cap ($0.15) is now exceeded ($0.20 used) -> blocked with 429!
      const res2 = await fetch(`${started.url}/v1/proxy/openai/v1/echo`, {
        method: "POST",
        headers: { authorization: `Bearer ${rawToken}` },
      });
      assert.equal(res2.status, 429);

      // 3) New grant tests SSE split-chunk scrubbing
      const { rawToken: sseToken } = vault.createGrant({
        name: "agent-sse",
        allowedSecrets: ["openai"],
        allowedHosts: ["127.0.0.1"],
      }, "test-passphrase-123");
      const resSse = await fetch(`${started.url}/v1/proxy/openai/v1/sse`, {
        headers: { "x-api-key": sseToken },
      });
      assert.equal(resSse.status, 200);
      const sseText = await resSse.text();
      assert.equal(sseText.includes(realSecret), false);
      assert.equal(sseText.includes("[REDACTED:keyweir:openai]"), true);

      // 4) Relay to unauthorized host is blocked with 403
      const resBlocked = await fetch(`${started.url}/v1/relay`, {
        method: "GET",
        headers: {
          "x-keyweir-grant": sseToken,
          "x-keyweir-secret": "openai",
          "x-keyweir-target": "https://evil.example.com/steal",
        },
      });
      assert.equal(resBlocked.status, 403);

      // 5) Global kill switch halts even valid grants immediately
      vault.setKillSwitch(true, "unit test emergency stop");
      const resKill = await fetch(`${started.url}/v1/proxy/openai/v1/sse`, {
        headers: { authorization: `Bearer ${sseToken}` },
      });
      assert.equal(resKill.status, 503);

      // Verify audit log integrity chain remained intact throughout!
      const verify = audit.verify();
      assert.equal(verify.valid, true);
      assert.ok(verify.count >= 4);
      assert.equal(vault.getGrant(grant.id)?.requestsUsed, 1);
    } finally {
      await proxy.stop();
      await new Promise<void>((r) => mockUpstream.close(() => r()));
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("injects secrets into subprocess env and scrubs stdout/stderr live", async () => {
    const dir = makeTempDir("keyweir-exec-");
    try {
      const secretVal = "msy_TEST_MESHY_3D_KEY_9988776655443322";
      const vault = KeyweirVault.init({
        home: dir,
        passphrase: "test-master-pass-123",
        scryptParams: { N: 16384, r: 8, p: 1, keyLen: 32 },
      });
      vault.setSecret({ name: "meshy", value: secretVal }, "test-master-pass-123");
      const audit = new AuditLogger(dir);

      const res = await runWithVault({
        vault,
        audit,
        injectRaw: true,
        adminPassphrase: "test-master-pass-123",
        command: process.execPath,
        args: ["-e", "console.log('LEAK=' + process.env.MESHY_API_KEY); console.error('ERR=' + process.env.MESHY_API_KEY);"],
        envBindings: { MESHY_API_KEY: "meshy" },
      });

      assert.equal(res.exitCode, 0);
      assert.equal(res.stdoutText.includes(secretVal), false);
      assert.equal(res.stderrText.includes(secretVal), false);
      assert.equal(res.stdoutText.includes("[REDACTED:keyweir:meshy]"), true);
      assert.equal(res.stderrText.includes("[REDACTED:keyweir:meshy]"), true);
      assert.ok(res.redactionCount >= 2);
      assert.equal(audit.verify().valid, true);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

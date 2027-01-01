import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import net from "node:net";
import zlib from "node:zlib";
import { spawn } from "node:child_process";
import { pathToFileURL } from "node:url";
import { KeyweirVault, validateGrantRecord } from "./vault/store.js";
import { AuditLogger } from "./vault/audit.js";
import { decryptVault } from "./vault/crypto.js";
import { estimateRequestCostUsd } from "./vault/providers.js";
import {
  QuotaLedger,
  RateLimiter,
  computeConservativePreflightUsd,
  evaluateGrantPolicy,
} from "./proxy/policy.js";
import {
  StreamingUsageExtractor,
  extractUsageFromObject,
  extractUsageFromText,
} from "./proxy/usage.js";
import { KeyweirProxyServer } from "./proxy/server.js";
import { KeyweirMcpServer } from "./mcp/server.js";
import { KeyweirUiServer } from "./ui/server.js";
import { BridgeRunner } from "./bridge/runner.js";
import { validateBridgeManifest } from "./bridge/manifest.js";
import { readAndInspectPinnedResponse } from "./security/http-response.js";
import { pinnedHttpRequest } from "./security/pinned-http.js";
import { scanText } from "./scanner/scanner.js";
import { syncClientConfig } from "./sync/clients.js";

const FAST_SCRYPT = { N: 16384, r: 8, p: 1, keyLen: 32 };
const TEST_PASS = "nh-regression-passphrase-123";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeMockServer(
  handler: http.RequestListener
): Promise<{ port: number; close: () => Promise<void> }> {
  return new Promise((resolve) => {
    const srv = http.createServer(handler);
    srv.listen(0, "127.0.0.1", () => {
      const port = (srv.address() as { port: number }).port;
      resolve({
        port,
        close: () => new Promise<void>((r) => srv.close(() => r())),
      });
    });
  });
}

describe("High Security Regressions: N-H1 through N-H5", () => {
  it("N-H3: rejects NaN, Infinity, -Infinity, negative, null, string, and malformed numeric usage/grant state", async () => {
    const dir = makeTempDir("keyweir-nh3-");
    try {
      const vault = KeyweirVault.init({
        home: dir,
        passphrase: TEST_PASS,
        scryptParams: FAST_SCRYPT,
      });
      const openaiVal = ["sk", "proj", "NH3_NUMERIC_TEST_001122334455"].join("-");
      vault.setSecret({
        name: "openai",
        value: openaiVal,
        allowedHosts: ["api.openai.com"],
      }, TEST_PASS);

      // Usage extractor rejects NaN, Infinity, -Infinity, negative, float, null, string, nested invalid.
      for (const bad of [NaN, Infinity, -Infinity, -1, -100, 1.5, null, "100", {}]) {
        const res = extractUsageFromObject({ usage: { prompt_tokens: bad, completion_tokens: 5 } });
        assert.equal(res.invalid, true, `Expected invalid for prompt_tokens=${String(bad)}`);
        assert.equal(res.found, false);
        assert.equal(res.inputTokens, 0);
      }
      const nestedInvalid = extractUsageFromObject({
        message: { usage: { input_tokens: -5, output_tokens: 10 } },
      });
      assert.equal(nestedInvalid.invalid, true);

      const textNeg = extractUsageFromText('{"usage":{"prompt_tokens":-100,"completion_tokens":20}}');
      assert.equal(textNeg.invalid, true);
      assert.equal(textNeg.found, false);

      const sse = new StreamingUsageExtractor();
      sse.push('data: {"usage":{"prompt_tokens":-1,"completion_tokens":5}}\n\n');
      sse.push('data: {"usage":{"prompt_tokens":100,"completion_tokens":50}}\n\n');
      assert.equal(sse.finish().invalid, true);

      // Cost estimation rejects non-finite / negative token counts and pricing.
      assert.throws(() => estimateRequestCostUsd("openai", NaN, 10));
      assert.throws(() => estimateRequestCostUsd("openai", Infinity, 10));
      assert.throws(() => estimateRequestCostUsd("openai", -5, 10));
      assert.throws(() =>
        estimateRequestCostUsd("openai", 10, 10, {
          inputPerMillionUsd: -1,
          outputPerMillionUsd: 1,
        })
      );

      // Grant creation rejects invalid limits instead of clamping to 0 (unlimited).
      for (const badLimit of [NaN, Infinity, -Infinity, -1, -10, null, "5" as unknown as number]) {
        assert.throws(() =>
          vault.createGrant({
            name: "bad-budget",
            allowedSecrets: ["openai"],
            maxBudgetUsd: badLimit as unknown as number,
          }, TEST_PASS)
        );
        assert.throws(() =>
          vault.createGrant({
            name: "bad-rpm",
            allowedSecrets: ["openai"],
            maxRequestsPerMinute: badLimit as unknown as number,
          }, TEST_PASS)
        );
        assert.throws(() =>
          vault.createGrant({
            name: "bad-total",
            allowedSecrets: ["openai"],
            maxRequestsTotal: badLimit as unknown as number,
          }, TEST_PASS)
        );
      }
      for (const badTtl of [0, -10, NaN, Infinity, "10" as unknown as number]) {
        assert.throws(() =>
          vault.createGrant({
            name: "bad-ttl",
            allowedSecrets: ["openai"],
            ttlSeconds: badTtl,
          }, TEST_PASS)
        );
      }

      // Explicit zero cap DENIES requests; explicit "unlimited" ALLOWS requests.
      const gZeroBudget = vault.createGrant({
        name: "zero-budget",
        allowedSecrets: ["openai"],
        maxBudgetUsd: 0,
      }, TEST_PASS);
      const gZeroRpm = vault.createGrant({
        name: "zero-rpm",
        allowedSecrets: ["openai"],
        maxRequestsPerMinute: 0,
      }, TEST_PASS);
      const gZeroTotal = vault.createGrant({
        name: "zero-total",
        allowedSecrets: ["openai"],
        maxRequestsTotal: 0,
      }, TEST_PASS);
      const gUnlim = vault.createGrant({
        name: "explicit-unlim",
        allowedSecrets: ["openai"],
        maxBudgetUsd: "unlimited",
        maxRequestsPerMinute: "unlimited",
        maxRequestsTotal: "unlimited",
      }, TEST_PASS);
      const rl = new RateLimiter();
      for (const g of [gZeroBudget.grant, gZeroRpm.grant, gZeroTotal.grant]) {
        const d = evaluateGrantPolicy({
          settings: vault.getSettings(),
          grant: g,
          secret: vault.getSecret("openai"),
          secretName: "openai",
          targetHost: "api.openai.com",
          method: "POST",
          rateLimiter: rl,
        });
        assert.equal(d.allowed, false, `Zero-cap grant ${g.name} must deny requests`);
        assert.equal(d.status, 429);
      }
      assert.equal(
        evaluateGrantPolicy({
          settings: vault.getSettings(),
          grant: gUnlim.grant,
          secret: vault.getSecret("openai"),
          secretName: "openai",
          targetHost: "api.openai.com",
          method: "POST",
          rateLimiter: rl,
        }).allowed,
        true
      );

      // recordGrantUsage rejects NaN, Infinity, negative, and non-integer deltas.
      const gValid = vault.createGrant({
        name: "valid-cap",
        allowedSecrets: ["openai"],
        maxBudgetUsd: 0.05,
      }, TEST_PASS);
      assert.throws(() => vault.recordGrantUsage(gValid.grant.id, 1, NaN));
      assert.throws(() => vault.recordGrantUsage(gValid.grant.id, 1, Infinity));
      assert.throws(() => vault.recordGrantUsage(gValid.grant.id, 1, -50));
      assert.throws(() => vault.recordGrantUsage(gValid.grant.id, 1.5, 0.01));
      assert.equal(vault.getGrant(gValid.grant.id)?.spendUsd, 0);

      // JSON round-trip with coerced null budget fails validation and policy evaluation.
      const tamperedGrant = JSON.parse(
        JSON.stringify({ ...gValid.grant, spendUsd: NaN })
      ) as typeof gValid.grant;
      assert.throws(() => validateGrantRecord(tamperedGrant));
      const dTampered = evaluateGrantPolicy({
        settings: vault.getSettings(),
        grant: tamperedGrant,
        secret: vault.getSecret("openai"),
        secretName: "openai",
        targetHost: "api.openai.com",
        method: "POST",
        rateLimiter: rl,
      });
      assert.equal(dTampered.allowed, false);
      assert.equal(dTampered.status, 403);

      // Corrupt ratelimit.json fails closed instead of resetting limits (N-M7 overlap).
      const rlPath = path.join(dir, "ratelimit-bad.json");
      const rlDisk = new RateLimiter(rlPath);
      assert.equal(rlDisk.checkAndConsume("g1", 1), true);
      assert.equal(rlDisk.checkAndConsume("g1", 1), false);
      fs.writeFileSync(rlPath, "{corrupt", "utf8");
      assert.throws(() => rlDisk.checkAndConsume("g1", 1), /corrupted rate limit/i);

      // Non-string kdf.salt throws clean format error (N-L7 overlap).
      const env = JSON.parse(fs.readFileSync(vault.vaultPath, "utf8"));
      assert.throws(
        () => decryptVault({ ...env, kdf: { ...env.kdf, salt: 12345 } }, TEST_PASS),
        /field types/i
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("N-H2: enforces atomic cross-process reservations across Proxy, MCP, Bridge, unknown pricing, invalid usage, and dead leases", async () => {
    const dir = makeTempDir("keyweir-nh2-");
    const mock = await makeMockServer((req, res) => {
      if (req.url === "/bad-usage") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ usage: { prompt_tokens: -100, completion_tokens: -50 } }));
        return;
      }
      setTimeout(() => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true, usage: { prompt_tokens: 10_000, completion_tokens: 10_000 } }));
      }, 80);
    });

    const vault = KeyweirVault.init({
      home: dir,
      passphrase: TEST_PASS,
      scryptParams: FAST_SCRYPT,
    });
    const audit = new AuditLogger(dir);
    vault.setSecret({
      name: "openai",
      value: ["sk", "proj", "NH2_ATOMIC_OPENAI_001122334455"].join("-"),
      allowedHosts: ["127.0.0.1"],
    }, TEST_PASS);
    vault.setSecret({
      name: "customsvc",
      value: "cust_nh2_secret_112233445566",
      provider: "custom",
      allowedHosts: ["127.0.0.1"],
    }, TEST_PASS);

    // Non-LLM / unknown pricing reserve must never be free.
    assert.ok(computeConservativePreflightUsd({ provider: "custom" }) >= 0.05);
    assert.ok(computeConservativePreflightUsd({ provider: "meshy" }) >= 0.05);
    assert.ok(computeConservativePreflightUsd({ provider: "openai" }) >= 0.005);

    const gLlm = vault.createGrant({
      name: "llm-cap",
      allowedSecrets: ["openai"],
      allowedHosts: ["127.0.0.1"],
      maxBudgetUsd: 0.01,
    }, TEST_PASS);
    const gCust = vault.createGrant({
      name: "cust-cap",
      allowedSecrets: ["customsvc"],
      allowedHosts: ["127.0.0.1"],
      maxBudgetUsd: 0.01,
    }, TEST_PASS);
    const gStrict = vault.createGrant({
      name: "strict-cap",
      allowedSecrets: ["openai"],
      allowedHosts: ["127.0.0.1"],
      maxBudgetUsd: 0.01,
    }, TEST_PASS);
    const gBadUsage = vault.createGrant({
      name: "bad-usage",
      allowedSecrets: ["openai"],
      allowedHosts: ["127.0.0.1"],
      maxBudgetUsd: 1.0,
    }, TEST_PASS);

    const proxy = new KeyweirProxyServer({
      vault,
      audit,
      port: 0,
      allowPrivateForTests: true,
      allowHttpForTests: true,
      upstreamOverridesForTests: {
        openai: `http://127.0.0.1:${mock.port}`,
        customsvc: `http://127.0.0.1:${mock.port}`,
      },
    });
    const strictProxy = new KeyweirProxyServer({
      vault,
      audit,
      port: 0,
      strictBudget: true,
      allowPrivateForTests: true,
      allowHttpForTests: true,
      upstreamOverridesForTests: {
        openai: `http://127.0.0.1:${mock.port}`,
      },
    });
    const pStart = await proxy.start();
    const sStart = await strictProxy.start();

    try {
      // 1) P03: 10 concurrent requests against $0.01 cap -> strictly 1 allowed, 9 return 429!
      const llmRes = await Promise.all(
        Array.from({ length: 10 }, () =>
          fetch(`${pStart.url}/v1/proxy/openai/chat`, {
            headers: { authorization: `Bearer ${gLlm.rawToken}` },
          })
        )
      );
      assert.equal(llmRes.filter((r) => r.status === 200).length, 1);
      assert.equal(llmRes.filter((r) => r.status === 429).length, 9);

      const custRes = await Promise.all(
        Array.from({ length: 10 }, () =>
          fetch(`${pStart.url}/v1/proxy/customsvc/api`, {
            headers: { authorization: `Bearer ${gCust.rawToken}` },
          })
        )
      );
      assert.equal(custRes.filter((r) => r.status === 200).length, 1);
      assert.equal(custRes.filter((r) => r.status === 429).length, 9);

      // 2) strictBudget=true fails closed immediately when conservative reserve > remaining budget.
      const strictResp = await fetch(`${sStart.url}/v1/proxy/openai/chat`, {
        headers: { authorization: `Bearer ${gStrict.rawToken}` },
      });
      assert.equal(strictResp.status, 429);

      // 3) Invalid upstream usage fails closed by charging the conservative reservedUsd (never 0/NaN).
      const badUsageResp = await fetch(`${pStart.url}/v1/proxy/openai/bad-usage`, {
        headers: { authorization: `Bearer ${gBadUsage.rawToken}` },
      });
      assert.equal(badUsageResp.status, 200);
      assert.ok((vault.getGrant(gBadUsage.grant.id)?.spendUsd ?? 0) >= 0.005);

      // 4) Cross-process atomic enforcement: 16 concurrent acquisitions across 4 independent child processes
      // against maxRequestsTotal=3 -> strictly 3 succeed!
      const gCross = vault.createGrant({
        name: "cross-proc",
        allowedSecrets: ["openai"],
        allowedHosts: ["127.0.0.1"],
        maxRequestsTotal: 3,
      }, TEST_PASS);
      const distRoot = path.resolve("dist");
      const storeUrl = pathToFileURL(path.join(distRoot, "vault/store.js")).href;
      const policyUrl = pathToFileURL(path.join(distRoot, "proxy/policy.js")).href;
      const worker = `
        import { KeyweirVault } from ${JSON.stringify(storeUrl)};
        import { QuotaLedger, RateLimiter } from ${JSON.stringify(policyUrl)};
        import path from "node:path";
        const home = ${JSON.stringify(dir)};
        const v = KeyweirVault.open({ home, passphrase: ${JSON.stringify(TEST_PASS)} });
        const rl = new RateLimiter(path.join(home, "ratelimit.json"));
        const ql = new QuotaLedger(path.join(home, "quotas.json"));
        let ok = 0;
        let denied = 0;
        for (let i = 0; i < 4; i++) {
          const acq = ql.tryAcquire({
            vault: v,
            grantId: ${JSON.stringify(gCross.grant.id)},
            secretName: "openai",
            targetHost: "127.0.0.1",
            method: "POST",
            rateLimiter: rl,
            preflightUsd: 0,
          });
          if (acq.allowed) {
            ok++;
            await new Promise((r) => setTimeout(r, 40));
            acq.reservation.commit(1, 0.01);
          } else {
            denied++;
          }
        }
        console.log(JSON.stringify({ ok, denied }));
      `;
      const workerOuts = await Promise.all(
        Array.from(
          { length: 4 },
          () =>
            new Promise<{ ok: number; denied: number }>((resolve, reject) => {
              const child = spawn(process.execPath, ["--input-type=module", "-e", worker], {
                stdio: ["ignore", "pipe", "pipe"],
              });
              let out = "";
              let err = "";
              child.stdout.on("data", (d) => (out += d.toString()));
              child.stderr.on("data", (d) => (err += d.toString()));
              child.once("close", (code) => {
                if (code !== 0) reject(new Error(`Worker exited ${code}: ${err}`));
                else resolve(JSON.parse(out.trim()) as { ok: number; denied: number });
              });
            })
        )
      );
      assert.equal(
        workerOuts.reduce((sum, w) => sum + w.ok, 0),
        3
      );
      assert.equal(
        workerOuts.reduce((sum, w) => sum + w.denied, 0),
        13
      );

      // 5) Shared enforcement across Bridge command action + MCP using same grant & ledger.
      const gShared = vault.createGrant({
        name: "shared-cmd-mcp",
        allowedSecrets: ["openai"],
        allowedHosts: ["127.0.0.1"],
        maxRequestsTotal: 1,
        maxRequestsPerMinute: 10,
      }, TEST_PASS);
      const runner = new BridgeRunner(
        validateBridgeManifest({
          version: 1,
          name: "nh2-cmd",
          description: "x",
          workspaceRoot: ".",
          tools: [
            {
              name: "tool_cmd",
              description: "x",
              params: {},
              action: { kind: "command", executable: process.execPath, args: ["-e", "console.log('ok')"] },
            },
          ],
        }, { allowShellExecutable: true }),
        dir,
        { allowShellExecutable: true }
      );
      const cmdOk = await runner.execute({
        toolName: "tool_cmd",
        args: {},
        vault,
        audit,
        grantNameOrId: gShared.grant.id,
      });
      assert.equal(cmdOk.ok, true);
      const mcp = new KeyweirMcpServer({
        vault,
        audit,
        grantNameOrId: gShared.grant.id,
        allowPrivateForTests: true,
        allowHttpForTests: true,
      });
      const mcpBlocked = await mcp.handleMessage({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "keyweir_http_request",
          arguments: { secret: "openai", url: `http://127.0.0.1:${mock.port}/chat` },
        },
      });
      assert.equal((mcpBlocked?.result as { isError?: boolean }).isError, true);

      // 6) Dead-PID reservation lease is automatically reaped; corrupt quotas.json fails closed.
      const quotaPath = path.join(dir, "quotas.json");
      const ledger = new QuotaLedger(quotaPath);
      const gReap = vault.createGrant({
        name: "reap-me",
        allowedSecrets: ["openai"],
        allowedHosts: ["127.0.0.1"],
        maxRequestsTotal: 1,
      }, TEST_PASS);
      fs.writeFileSync(
        quotaPath,
        JSON.stringify({
          version: 1,
          reservations: [
            {
              id: "dead_lease",
              grantId: gReap.grant.id,
              requests: 1,
              spendUsd: 0.5,
              pid: 99999999,
              createdAt: Date.now() - 1000,
              expiresAt: Date.now() + 60_000,
            },
          ],
        }),
        "utf8"
      );
      const reaped = ledger.tryAcquire({
        vault,
        grantId: gReap.grant.id,
        secretName: "openai",
        targetHost: "127.0.0.1",
        method: "POST",
        rateLimiter: new RateLimiter(path.join(dir, "ratelimit.json")),
        preflightUsd: 0,
      });
      assert.equal(reaped.allowed, true);
      if (reaped.allowed) reaped.reservation.release();
      assert.equal(ledger.getActiveTotals(gReap.grant.id).requests, 0);

      fs.writeFileSync(quotaPath, "{CORRUPT_JSON", "utf8");
      assert.throws(() =>
        ledger.tryAcquire({
          vault,
          grantId: gReap.grant.id,
          secretName: "openai",
          targetHost: "127.0.0.1",
          method: "POST",
          rateLimiter: new RateLimiter(path.join(dir, "ratelimit.json")),
          preflightUsd: 0,
        }),
        /corrupted quota ledger/i
      );
    } finally {
      await proxy.stop();
      await strictProxy.stop();
      await mock.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("N-H4: destroys upstream and releases quota reservation on client disconnect before headers, mid-stream, and during backpressure", async () => {
    const dir = makeTempDir("keyweir-nh4-");
    let beforeHeadersClosed = false;
    let streamClosed = false;
    let drainClosed = false;

    const mock = await makeMockServer((req, res) => {
      if (req.url === "/slow-headers") {
        const timer = setTimeout(() => {
          if (!res.destroyed) {
            res.writeHead(200);
            res.end("late");
          }
        }, 5000);
        res.once("close", () => {
          clearTimeout(timer);
          if (!res.writableEnded) beforeHeadersClosed = true;
        });
        return;
      }
      res.writeHead(200, { "content-type": "text/plain" });
      const chunk = "X".repeat(64 * 1024);
      const timer = setInterval(() => {
        if (res.destroyed) {
          clearInterval(timer);
          return;
        }
        res.write(chunk);
      }, 2);
      res.once("close", () => {
        clearInterval(timer);
        if (req.url === "/stream") streamClosed = true;
        if (req.url === "/drain") drainClosed = true;
      });
    });

    const vault = KeyweirVault.init({
      home: dir,
      passphrase: TEST_PASS,
      scryptParams: FAST_SCRYPT,
    });
    const audit = new AuditLogger(dir);
    vault.setSecret({
      name: "openai",
      value: ["sk", "proj", "NH4_ABORT_SECRET_001122334455"].join("-"),
      allowedHosts: ["127.0.0.1"],
    }, TEST_PASS);
    const { grant, rawToken } = vault.createGrant({
      name: "abort-bot",
      allowedSecrets: ["openai"],
      allowedHosts: ["127.0.0.1"],
      maxRequestsTotal: 5,
    }, TEST_PASS);
    const proxy = new KeyweirProxyServer({
      vault,
      audit,
      port: 0,
      allowPrivateForTests: true,
      allowHttpForTests: true,
      upstreamOverridesForTests: { openai: `http://127.0.0.1:${mock.port}` },
    });
    const started = await proxy.start();
    const ledger = new QuotaLedger(path.join(dir, "quotas.json"));

    const abortRawSocket = (urlPath: string, waitForData: boolean, pauseBeforeDestroy: boolean) =>
      new Promise<void>((resolve) => {
        const sock = net.createConnection({ host: "127.0.0.1", port: started.port }, () => {
          sock.write(
            `GET ${urlPath} HTTP/1.1\r\nHost: 127.0.0.1:${started.port}\r\nAuthorization: Bearer ${rawToken}\r\nConnection: close\r\n\r\n`
          );
          if (!waitForData) {
            setTimeout(() => {
              sock.destroy();
              resolve();
            }, 60);
          }
        });
        if (waitForData) {
          sock.once("data", () => {
            if (pauseBeforeDestroy) sock.pause();
            setTimeout(() => {
              sock.destroy();
              resolve();
            }, 80);
          });
        }
      });

    try {
      await abortRawSocket("/v1/proxy/openai/slow-headers", false, false);
      await abortRawSocket("/v1/proxy/openai/stream", true, false);
      await abortRawSocket("/v1/proxy/openai/drain", true, true);
      // Poll up to 3s because Windows durable WAL commits run System32 icacls synchronously.
      const deadline = Date.now() + 3000;
      while (
        Date.now() < deadline &&
        (!beforeHeadersClosed ||
          !streamClosed ||
          !drainClosed ||
          ledger.getActiveTotals(grant.id).requests !== 0)
      ) {
        await new Promise((r) => setTimeout(r, 25));
      }

      assert.equal(beforeHeadersClosed, true, "Upstream slow-headers request must be aborted");
      assert.equal(streamClosed, true, "Upstream streaming response must be destroyed");
      assert.equal(drainClosed, true, "Upstream paused/backpressure response must be destroyed");
      assert.equal(ledger.getActiveTotals(grant.id).requests, 0);
      assert.equal(ledger.getActiveTotals(grant.id).spendUsd, 0);
    } finally {
      await proxy.stop();
      await mock.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("N-H1: enforces shared gzip/deflate/br decompression, split chunks, corrupt-fail-closed, bombs, unsupported encodings, and clean binary pass-through across Proxy, MCP, and Bridge", async () => {
    const dir = makeTempDir("keyweir-nh1-");
    const secretVal = ["sk", "proj", "NH1_COMPRESSED_SECRET_0011223344"].join("-");
    const cleanGlb = Buffer.from([0x67, 0x6c, 0x54, 0x46, 0x02, 0x00, 0x00, 0x00]);
    const bombPayload = zlib.gzipSync(Buffer.alloc(1024 * 1024, 0x41));

    const mock = await makeMockServer((req, res) => {
      const jsonSecret = Buffer.from(JSON.stringify({ leak: secretVal }));
      if (req.url === "/gz-split") {
        const gz = zlib.gzipSync(jsonSecret);
        res.writeHead(200, { "content-type": "application/json", "content-encoding": "gzip" });
        const mid = Math.floor(gz.byteLength / 2);
        res.write(gz.subarray(0, mid));
        setTimeout(() => res.end(gz.subarray(mid)), 15);
        return;
      }
      if (req.url === "/deflate") {
        res.writeHead(200, { "content-type": "application/json", "content-encoding": "deflate" });
        res.end(zlib.deflateSync(jsonSecret));
        return;
      }
      if (req.url === "/br") {
        res.writeHead(200, { "content-type": "application/json", "content-encoding": "br" });
        res.end(zlib.brotliCompressSync(jsonSecret));
        return;
      }
      if (req.url === "/bad-gz") {
        res.writeHead(200, { "content-type": "application/json", "content-encoding": "gzip" });
        res.end(Buffer.from("not-valid-gzip-" + secretVal));
        return;
      }
      if (req.url === "/double-gz") {
        res.writeHead(200, { "content-type": "application/json", "content-encoding": "gzip, gzip" });
        res.end(zlib.gzipSync(zlib.gzipSync(jsonSecret)));
        return;
      }
      if (req.url === "/zstd") {
        res.writeHead(200, { "content-type": "application/json", "content-encoding": "zstd" });
        res.end(jsonSecret);
        return;
      }
      if (req.url === "/bomb") {
        res.writeHead(200, { "content-type": "text/plain", "content-encoding": "gzip" });
        res.end(bombPayload);
        return;
      }
      if (req.url === "/bin-gz-clean") {
        res.writeHead(200, { "content-type": "application/octet-stream", "content-encoding": "gzip" });
        res.end(zlib.gzipSync(cleanGlb));
        return;
      }
      if (req.url === "/bin-gz-leak") {
        res.writeHead(200, { "content-type": "application/octet-stream", "content-encoding": "gzip" });
        res.end(zlib.gzipSync(Buffer.concat([cleanGlb, Buffer.from(secretVal)])));
        return;
      }
      if (req.url === "/redir") {
        res.writeHead(302, { location: `https://evil.example/?leak=${secretVal}` });
        res.end();
        return;
      }
      res.writeHead(200);
      res.end("ok");
    });

    const vault = KeyweirVault.init({
      home: dir,
      passphrase: TEST_PASS,
      scryptParams: FAST_SCRYPT,
    });
    const audit = new AuditLogger(dir);
    vault.setSecret({ name: "openai", value: secretVal, allowedHosts: ["127.0.0.1"] }, TEST_PASS);
    const { rawToken } = vault.createGrant({
      name: "nh1-bot",
      allowedSecrets: ["openai"],
      allowedHosts: ["127.0.0.1"],
    }, TEST_PASS);
    const proxy = new KeyweirProxyServer({
      vault,
      audit,
      port: 0,
      allowPrivateForTests: true,
      allowHttpForTests: true,
      upstreamOverridesForTests: { openai: `http://127.0.0.1:${mock.port}` },
    });
    const mcp = new KeyweirMcpServer({
      vault,
      audit,
      maxResponseBytes: 4096,
      allowPrivateForTests: true,
      allowHttpForTests: true,
    });
    const bridge = new BridgeRunner(
      validateBridgeManifest(
        {
          version: 1,
          name: "nh1-bridge",
          description: "x",
          tools: [
            "/gz-split",
            "/deflate",
            "/br",
            "/bad-gz",
            "/double-gz",
            "/zstd",
            "/bin-gz-clean",
            "/bin-gz-leak",
          ].map((p) => ({
            name: `call_${p.slice(1).replace(/-/g, "_")}`,
            description: p,
            params: {},
            action: {
              kind: "http" as const,
              method: "GET" as const,
              url: `http://127.0.0.1:${mock.port}${p}`,
              secret: "openai",
            },
          })),
        },
        { allowHttpForTests: true }
      ),
      dir,
      { allowHttpForTests: true }
    );
    const pStart = await proxy.start();

    try {
      // Proxy checks (including corrupt gzip returning 502 instead of 200 OK empty body + 302 Location scrub).
      for (const route of ["/gz-split", "/deflate", "/br"]) {
        const r = await fetch(`${pStart.url}/v1/proxy/openai${route}`, {
          headers: { authorization: `Bearer ${rawToken}` },
        });
        assert.equal(r.status, 200, route);
        const txt = await r.text();
        assert.equal(txt.includes(secretVal), false, route);
        assert.equal(txt.includes("[REDACTED:keyweir:openai]"), true, route);
      }
      for (const route of ["/bad-gz", "/double-gz", "/zstd", "/bin-gz-leak"]) {
        const r = await fetch(`${pStart.url}/v1/proxy/openai${route}`, {
          headers: { authorization: `Bearer ${rawToken}` },
        });
        assert.equal(r.status, 502, `Expected 502 for ${route}`);
        assert.equal((await r.text()).includes(secretVal), false, route);
      }
      const pBinClean = await fetch(`${pStart.url}/v1/proxy/openai/bin-gz-clean`, {
        headers: { authorization: `Bearer ${rawToken}` },
      });
      assert.equal(pBinClean.status, 200);
      assert.deepEqual(Buffer.from(await pBinClean.arrayBuffer()), cleanGlb);

      const pRedir = await fetch(`${pStart.url}/v1/proxy/openai/redir`, {
        headers: { authorization: `Bearer ${rawToken}` },
        redirect: "manual",
      });
      assert.equal(pRedir.status, 302);
      assert.equal((pRedir.headers.get("location") ?? "").includes(secretVal), false);

      // MCP checks (compressed secrets scrubbed, corrupt/unsupported/bomb fail closed, binary clean passes).
      for (const route of ["/gz-split", "/deflate", "/br"]) {
        const m = await mcp.handleMessage({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: {
            name: "keyweir_http_request",
            arguments: { secret: "openai", url: `http://127.0.0.1:${mock.port}${route}` },
          },
        });
        const resObj = m?.result as { isError?: boolean; content: Array<{ text: string }> };
        assert.equal(resObj.isError, false, route);
        const parsed = JSON.parse(resObj.content[0]!.text) as { body: string; redactions: number };
        assert.equal(parsed.body.includes(secretVal), false, route);
        assert.equal(parsed.body.includes("[REDACTED:keyweir:openai]"), true, route);
        assert.ok(parsed.redactions >= 1, route);
      }
      for (const route of ["/bad-gz", "/double-gz", "/zstd", "/bomb", "/bin-gz-leak"]) {
        const m = await mcp.handleMessage({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: {
            name: "keyweir_http_request",
            arguments: { secret: "openai", url: `http://127.0.0.1:${mock.port}${route}` },
          },
        });
        const serialized = JSON.stringify(m);
        assert.equal((m?.result as { isError?: boolean }).isError, true, route);
        assert.equal(serialized.includes(secretVal), false, route);
      }
      const mClean = await mcp.handleMessage({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "keyweir_http_request",
          arguments: { secret: "openai", url: `http://127.0.0.1:${mock.port}/bin-gz-clean` },
        },
      });
      const mCleanBody = JSON.parse(
        (mClean?.result as { content: Array<{ text: string }> }).content[0]!.text
      ) as { bodyBase64: string; encoding: string };
      assert.equal(mCleanBody.encoding, "base64");
      assert.deepEqual(Buffer.from(mCleanBody.bodyBase64, "base64"), cleanGlb);

      // Bridge checks.
      for (const tool of ["call_gz_split", "call_deflate", "call_br"]) {
        const b = await bridge.execute({
          toolName: tool,
          args: {},
          vault,
          audit,
          allowPrivateForTests: true,
          allowHttpForTests: true,
        });
        assert.equal(b.ok, true, tool);
        assert.equal(JSON.stringify(b).includes(secretVal), false, tool);
        assert.equal(JSON.stringify(b).includes("[REDACTED:keyweir:openai]"), true, tool);
      }
      for (const tool of ["call_bad_gz", "call_double_gz", "call_zstd", "call_bin_gz_leak"]) {
        const b = await bridge.execute({
          toolName: tool,
          args: {},
          vault,
          audit,
          allowPrivateForTests: true,
          allowHttpForTests: true,
        });
        assert.equal(b.ok, false, tool);
        assert.equal(JSON.stringify(b).includes(secretVal), false, tool);
      }
      const bClean = await bridge.execute({
        toolName: "call_bin_gz_clean",
        args: {},
        vault,
        audit,
        allowPrivateForTests: true,
        allowHttpForTests: true,
      });
      assert.equal(bClean.ok, true);
      const bData = (bClean.output as { body: { encoding: string; data: string } }).body;
      assert.equal(bData.encoding, "base64");
      assert.deepEqual(Buffer.from(bData.data, "base64"), cleanGlb);

      // Direct shared helper bomb test with tight decompressed limit.
      const bombResp = await pinnedHttpRequest({
        targetUrl: new URL(`http://127.0.0.1:${mock.port}/bomb`),
        validated: { hostname: "127.0.0.1", pinnedAddress: "127.0.0.1", family: 4 },
        method: "GET",
        headers: {},
      });
      await assert.rejects(
        () =>
          readAndInspectPinnedResponse({
            res: bombResp,
            secrets: [],
            maxCompressedBytes: 1024 * 1024,
            maxDecompressedBytes: 4096,
          }),
        /exceeded limit/i
      );
    } finally {
      await proxy.stop();
      await mock.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("N-H5: scans adversarial 10KB-200KB near-match lines in linear time without missing trailing real secrets", () => {
    const timings: Record<number, number> = {};
    for (const size of [10_000, 20_000, 40_000, 200_000]) {
      const line = `OPENAI_API_KEY="${"a".repeat(size)}!`;
      const t0 = performance.now();
      const hits = scanText(line, "adv.env", "workspace");
      timings[size] = performance.now() - t0;
      assert.equal(hits.length, 0);
    }
    // 200 KB near-match must complete rapidly (previously ~48,670 ms).
    assert.ok(
      timings[200_000]! < 500,
      `Expected <500ms on 200KB near-match, got ${timings[200_000]!.toFixed(2)}ms`
    );

    // Legitimate secret placed AFTER a 200 KB near-match on the same line MUST still be found.
    const trailingVal = ["Ab9", "xQ2", "mK7", "pL4", "zR8", "wN5", "vC1", "yT6"].join("");
    const mixedLine = `OPENAI_API_KEY="${"a".repeat(200_000)}!", MY_CUSTOM_SECRET_KEY="${trailingVal}"`;
    const tMixed = performance.now();
    const mixedHits = scanText(mixedLine, "mixed.env", "workspace");
    assert.ok(performance.now() - tMixed < 500);
    assert.equal(mixedHits.length, 1);
    assert.equal(mixedHits[0]?.ruleId, "generic-secret-assignment");

    // Legitimate dotenv & provider detections remain intact while placeholders stay ignored.
    const fakeGh = ["ghp", "9kL2mN5pQ8rS1tU4vW7xY0zA3bC6dE9fG2hJ"].join("_");
    const sample = [
      `CUSTOM_APP_API_TOKEN=${trailingVal}`,
      `GITHUB_TOKEN="${fakeGh}"`,
      `FAKE_API_KEY="your_api_key_placeholder_example"`,
      `OPENAI_API_KEY=[REDACTED:keyweir:openai]`,
    ].join("\n");
    const hits = scanText(sample, ".env", "workspace");
    assert.ok(hits.some((h) => h.ruleId === "dotenv-secret-assignment"));
    assert.ok(hits.some((h) => h.provider === "github"));
    assert.equal(hits.some((h) => h.rawValue.includes("placeholder")), false);
  });

  it("Promoted probes (P18/P21/P22/P24/P26): session expiry, mixed DNS pinning, proto-key sync, and multi-process vault safety", async () => {
    const dir = makeTempDir("keyweir-promoted-");
    const mock = await makeMockServer((req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ remoteAddress: req.socket.remoteAddress, host: req.headers.host }));
    });
    try {
      const vault = KeyweirVault.init({
        home: dir,
        passphrase: TEST_PASS,
        scryptParams: FAST_SCRYPT,
      });
      const audit = new AuditLogger(dir);

      // P18: UI sessionTtlMs expiry enforced.
      const ui = new KeyweirUiServer({ vault, audit, port: 0, sessionTtlMs: 120 });
      const uStart = await ui.start();
      const uiTok = ui.getSessionToken();
      try {
        await new Promise((r) => setTimeout(r, 180));
        const expRes = await fetch(`${uStart.baseUrl}/api/overview`, {
          headers: { "x-keyweir-session": uiTok },
        });
        assert.equal(expRes.status, 401);
      } finally {
        await ui.stop();
      }

      // P21 & P24: Mixed public+private DNS returns 403; pinnedHttpRequest connects strictly to pinned IP.
      vault.setSecret({
        name: "rebind",
        value: "p21_secret_value_11223344",
        allowedHosts: ["rebind.example.test"],
      }, TEST_PASS);
      const { rawToken } = vault.createGrant({
        name: "rebind-g",
        allowedSecrets: ["rebind"],
        allowedHosts: ["rebind.example.test"],
      }, TEST_PASS);
      let lookupCalls = 0;
      const proxy = new KeyweirProxyServer({
        vault,
        audit,
        port: 0,
        allowHttpForTests: true,
        allowRelayCustomPortsForTests: true,
        lookupForTests: async () => {
          lookupCalls++;
          return [
            { address: "93.184.216.34", family: 4 },
            { address: "127.0.0.1", family: 4 },
          ];
        },
      });
      const pStart = await proxy.start();
      try {
        const rr = await fetch(`${pStart.url}/v1/relay`, {
          headers: {
            "x-keyweir-grant": rawToken,
            "x-keyweir-secret": "rebind",
            "x-keyweir-target": `http://rebind.example.test:${mock.port}/steal`,
          },
        });
        assert.equal(rr.status, 403);
        assert.equal(lookupCalls, 1);
      } finally {
        await proxy.stop();
      }
      const pinRes = await pinnedHttpRequest({
        targetUrl: new URL(`http://fake.rebind.invalid:${mock.port}/p`),
        validated: { hostname: "fake.rebind.invalid", pinnedAddress: "127.0.0.1", family: 4 },
        method: "GET",
        headers: {},
      });
      const pinChunks: Buffer[] = [];
      for await (const c of pinRes) pinChunks.push(c as Buffer);
      const pinBody = JSON.parse(Buffer.concat(pinChunks).toString("utf8")) as {
        remoteAddress: string;
        host: string;
      };
      assert.equal(pinBody.remoteAddress, "127.0.0.1");
      assert.equal(pinBody.host, `fake.rebind.invalid:${mock.port}`);

      // P22: syncClientConfig with __proto__ server key does not pollute Object.prototype.
      const cfgPath = path.join(dir, "mcp.json");
      const fakeOpenAi = ["sk", "proj", "A".repeat(28)].join("-");
      fs.writeFileSync(
        cfgPath,
        `{"mcpServers":{"__proto__":{"command":"node","env":{"OPENAI_API_KEY":"${fakeOpenAi}"}}}}`,
        "utf8"
      );
      syncClientConfig({
        clientLabel: "Test",
        configPath: cfgPath,
        serverKey: "mcpServers",
        dryRun: true,
        keyweirHome: dir,
      });
      assert.equal(({} as Record<string, unknown>).command, undefined);

      // P26: 4 independent processes incrementing the same grant lose zero updates.
      const { grant: gStress } = vault.createGrant({
        name: "stress",
        allowedSecrets: ["rebind"],
        allowedHosts: ["rebind.example.test"],
      }, TEST_PASS);
      const storeUrl = pathToFileURL(path.resolve("dist/vault/store.js")).href;
      const wCode = `
        import { KeyweirVault } from ${JSON.stringify(storeUrl)};
        const v = KeyweirVault.open({ home: ${JSON.stringify(dir)}, passphrase: ${JSON.stringify(TEST_PASS)} });
        for (let i = 0; i < 5; i++) v.recordGrantUsage(${JSON.stringify(gStress.id)}, 1, 0.01);
      `;
      await Promise.all(
        Array.from(
          { length: 4 },
          () =>
            new Promise<void>((resolve, reject) => {
              const child = spawn(process.execPath, ["--input-type=module", "-e", wCode], {
                stdio: ["ignore", "pipe", "pipe"],
              });
              let err = "";
              child.stderr.on("data", (d) => (err += d.toString()));
              child.once("close", (code) =>
                code === 0 ? resolve() : reject(new Error(err || `exit ${code}`))
              );
            })
        )
      );
      assert.equal(vault.getGrant(gStress.id)?.requestsUsed, 20);
      assert.equal(vault.getGrant(gStress.id)?.spendUsd, 0.2);
    } finally {
      await mock.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

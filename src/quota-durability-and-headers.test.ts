import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { pathToFileURL } from "node:url";
import { KeyweirVault } from "./vault/store.js";
import { AuditLogger } from "./vault/audit.js";
import { QuotaLedger, RateLimiter } from "./proxy/policy.js";
import { KeyweirProxyServer } from "./proxy/server.js";
import { KeyweirMcpServer } from "./mcp/server.js";
import { BridgeRunner } from "./bridge/runner.js";
import { validateBridgeManifest } from "./bridge/manifest.js";
import {
  applyValidatedSecretInjection,
  assertNoConflictingRawHeaders,
  assertValidInjectHeaderName,
  sanitizeOutboundHeaders,
  validateManifestActionHeaders,
} from "./security/http-headers.js";
import { withFileLock } from "./vault/lock.js";
import {
  BinarySecretDetector,
  MAX_STREAM_TAIL,
  StreamingScrubber,
} from "./security/scrub.js";
import { runScan } from "./scanner/scanner.js";
import type { AuditEvent, SecretEntry } from "./types.js";

const TEST_PASS = "phase2-regression-passphrase-12345";
const FAST_SCRYPT = { N: 16384, r: 8, p: 1, keyLen: 32 };

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeMockServer(
  handler: http.RequestListener
): Promise<{ port: number; close: () => Promise<void> }> {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address() as { port: number };
      resolve({
        port: addr.port,
        close: () => new Promise<void>((res) => server.close(() => res())),
      });
    });
  });
}

function readAuditEvents(dir: string): AuditEvent[] {
  const logPath = path.join(dir, "audit.jsonl");
  if (!fs.existsSync(logPath)) return [];
  return fs
    .readFileSync(logPath, "utf8")
    .trim()
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line) as AuditEvent);
}

function makeSecretEntry(name: string, value: string): SecretEntry {
  return {
    name,
    value,
    provider: "custom",
    allowedHosts: ["api.example.test"],
    inject: { kind: "bearer" },
    createdAt: "2026-01-01T00:00:00.000Z",
    updatedAt: "2026-01-01T00:00:00.000Z",
  };
}

describe("Phase 2 Security Remediations: FA-M1, FA-M3, FA-M4, FA-M5, FA-M6, FA-M7 & FA-M8", () => {
  it("FA-M1: preserves pending_commit lease across write failures, expiry/dead PID, idempotent retry, and cross-process reconciliation", () => {
    const dir = makeTempDir("keyweir-fam1-");
    try {
      const vault = KeyweirVault.init({
        home: dir,
        passphrase: TEST_PASS,
        scryptParams: FAST_SCRYPT,
      });
      vault.setSecret({
        name: "openai",
        value: ["sk", "proj", "FAM1_DURABLE_TEST_001122334455"].join("-"),
        allowedHosts: ["api.openai.com"],
      }, TEST_PASS);
      const { grant } = vault.createGrant({
        name: "durable-bot",
        allowedSecrets: ["openai"],
        allowedHosts: ["api.openai.com"],
        maxRequestsTotal: 5,
        maxBudgetUsd: 1.0,
      }, TEST_PASS);

      const quotaPath = path.join(dir, "quotas.json");
      const ratePath = path.join(dir, "ratelimit.json");
      const ledger = new QuotaLedger(quotaPath);
      const limiter = new RateLimiter(ratePath);

      const acq = ledger.tryAcquire({
        vault,
        grantId: grant.id,
        secretName: "openai",
        targetHost: "api.openai.com",
        method: "POST",
        rateLimiter: limiter,
        preflightUsd: 0.25,
      });
      assert.equal(acq.allowed, true);
      if (!acq.allowed) return;

      // Inject vault write failure during commit().
      const origRecord = vault.recordGrantUsage.bind(vault);
      let failOnce = true;
      vault.recordGrantUsage = (...args: Parameters<KeyweirVault["recordGrantUsage"]>) => {
        if (failOnce) {
          failOnce = false;
          throw new Error("Simulated disk write failure");
        }
        return origRecord(...args);
      };

      assert.throws(() => acq.reservation.commit(1, 0.12), /Simulated disk write failure/);

      // Lease MUST stay durably marked pending_commit with exact committed delta (never dropped!).
      const rawAfterFail = JSON.parse(fs.readFileSync(quotaPath, "utf8")) as {
        version: number;
        reservations: Array<{
          id: string;
          status?: string;
          pid: number;
          expiresAt: number;
          requests: number;
          spendUsd: number;
          pendingRequests?: number;
          pendingSpendUsd?: number;
        }>;
      };
      assert.equal(rawAfterFail.reservations.length, 1);
      const pending = rawAfterFail.reservations[0]!;
      assert.equal(pending.id, acq.reservation.id);
      assert.equal(pending.status, "pending_commit");
      assert.equal(pending.pendingRequests, 1);
      assert.equal(pending.pendingSpendUsd, 0.12);

      // release() MUST refuse to delete a pending_commit lease.
      acq.reservation.release();
      assert.equal(ledger.getActiveTotals(grant.id).requests, 1);
      assert.equal(ledger.getActiveTotals(grant.id).spendUsd, 0.12);

      // Simulate dead PID + expired timestamp: pending_commit MUST still be retained until reconciled!
      pending.pid = 999_999;
      pending.expiresAt = 1;
      fs.writeFileSync(quotaPath, JSON.stringify(rawAfterFail), "utf8");
      assert.equal(ledger.getActiveTotals(grant.id).requests, 1);
      assert.equal(ledger.getActiveTotals(grant.id).spendUsd, 0.12);

      // Idempotent retry commits exactly once and removes the lease.
      acq.reservation.commit(1, 0.12);
      acq.reservation.commit(1, 0.12);
      assert.equal(ledger.getActiveTotals(grant.id).requests, 0);
      assert.equal(vault.getGrant(grant.id)!.requestsUsed, 1);
      assert.equal(vault.getGrant(grant.id)!.spendUsd, 0.12);

      // Cross-process reconciliation: simulate crash AFTER vault.recordGrantUsage succeeded
      // but BEFORE quotas.json removed the pending_commit lease -> ZERO double-charge!
      const alreadyCommittedId = pending.id;
      rawAfterFail.reservations[0]!.status = "pending_commit";
      rawAfterFail.reservations[0]!.pid = 999_999;
      rawAfterFail.reservations[0]!.expiresAt = 1;
      fs.writeFileSync(quotaPath, JSON.stringify(rawAfterFail), "utf8");

      const childCode = `
        import { KeyweirVault } from ${JSON.stringify(pathToFileURL(path.resolve("dist/vault/store.js")).href)};
        import { QuotaLedger, RateLimiter } from ${JSON.stringify(pathToFileURL(path.resolve("dist/proxy/policy.js")).href)};
        const vault = KeyweirVault.open({ home: ${JSON.stringify(dir)}, passphrase: ${JSON.stringify(TEST_PASS)} });
        const ledger = new QuotaLedger(${JSON.stringify(quotaPath)});
        const limiter = new RateLimiter(${JSON.stringify(ratePath)});
        const res = ledger.tryAcquire({
          vault,
          grantId: ${JSON.stringify(grant.id)},
          secretName: "openai",
          targetHost: "api.openai.com",
          method: "POST",
          rateLimiter: limiter,
          preflightUsd: 0.05,
        });
        if (!res.allowed) process.exit(2);
        res.reservation.release();
      `;
      const child = spawnSync(process.execPath, ["--input-type=module", "-e", childCode], {
        encoding: "utf8",
      });
      assert.equal(child.status, 0, child.stderr || child.stdout);

      const gFinal = vault.getGrant(grant.id)!;
      assert.equal(gFinal.requestsUsed, 1, "Reconciling an already-committed leaseId must not double-charge");
      assert.equal(gFinal.spendUsd, 0.12, "Spend must not double-charge across process restart");
      assert.ok(gFinal.committedReservationIds?.includes(alreadyCommittedId));
      assert.equal(ledger.getActiveTotals(grant.id).requests, 0);

      // Even if a pending_commit lease hits disk corruption via concurrent write error,
      // reconciliation keeps failing closed without silently dropping the lease.
      const beforeFail = ledger.tryAcquire({
        vault,
        grantId: grant.id,
        secretName: "openai",
        targetHost: "api.openai.com",
        method: "POST",
        rateLimiter: limiter,
        preflightUsd: 0.05,
      });
      assert.equal(beforeFail.allowed, true);
      if (!beforeFail.allowed) return;
      vault.recordGrantUsage = () => {
        throw new Error("Persistent vault I/O failure");
      };
      assert.throws(() => beforeFail.reservation.commit(1, 0.09), /Persistent vault I\/O failure/);
      assert.throws(() => ledger.reconcilePendingCommits(vault), /Persistent vault I\/O failure/);
      assert.equal(ledger.getActiveTotals(grant.id).spendUsd, 0.09);
      vault.recordGrantUsage = origRecord;
      ledger.reconcilePendingCommits(vault);
      assert.equal(vault.getGrant(grant.id)!.requestsUsed, 2);
      assert.equal(vault.getGrant(grant.id)!.spendUsd, 0.21);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("FA-M3: charges conservative fallback spend (with costSource) on post-dispatch failures and $0 on ECONNREFUSED across Proxy, MCP, and Bridge", async () => {
    const dir = makeTempDir("keyweir-fam3-");
    const secretVal = ["sk", "proj", "FAM3_BILLING_SECRET_0011223344"].join("-");
    const mock = await makeMockServer((req, res) => {
      if (req.url === "/corrupt-gzip") {
        res.writeHead(200, { "content-type": "application/json", "content-encoding": "gzip" });
        res.end(Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0xff, 0xff, 0xde, 0xad]));
        return;
      }
      if (req.url === "/bad-encoding") {
        res.writeHead(200, { "content-type": "text/plain", "content-encoding": "zstd" });
        res.end("uninspected");
        return;
      }
      if (req.url === "/binary-leak") {
        res.writeHead(200, { "content-type": "application/octet-stream" });
        res.end(Buffer.concat([Buffer.from([0x00, 0x01, 0x02]), Buffer.from(secretVal, "utf8")]));
        return;
      }
      if (req.url === "/abort-post") {
        setTimeout(() => {
          if (!res.destroyed) {
            res.writeHead(200, { "content-type": "application/json" });
            res.end(JSON.stringify({ ok: true }));
          }
        }, 400);
        return;
      }
      if (req.url === "/confirmed") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true, usage: { prompt_tokens: 100, completion_tokens: 50 } }));
        return;
      }
      if (req.url === "/no-usage") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      res.writeHead(404);
      res.end("not found");
    });

    // Reserve and immediately release a closed port for deterministic ECONNREFUSED.
    const deadSrv = net.createServer();
    await new Promise<void>((r) => deadSrv.listen(0, "127.0.0.1", r));
    const deadPort = (deadSrv.address() as { port: number }).port;
    await new Promise<void>((r) => deadSrv.close(() => r()));

    const vault = KeyweirVault.init({
      home: dir,
      passphrase: TEST_PASS,
      scryptParams: FAST_SCRYPT,
    });
    const audit = new AuditLogger(dir);
    vault.setSecret({
      name: "openai",
      value: secretVal,
      allowedHosts: ["127.0.0.1"],
    }, TEST_PASS);
    const { grant, rawToken } = vault.createGrant({
      name: "billing-bot",
      allowedSecrets: ["openai"],
      allowedHosts: ["127.0.0.1"],
      maxRequestsTotal: 20,
      maxBudgetUsd: 5.0,
    }, TEST_PASS);
    const deadGrant = vault.createGrant({
      name: "dead-bot",
      allowedSecrets: ["openai"],
      allowedHosts: ["127.0.0.1"],
      maxRequestsTotal: 5,
      maxBudgetUsd: 5.0,
    }, TEST_PASS);

    const proxy = new KeyweirProxyServer({
      vault,
      audit,
      port: 0,
      allowPrivateForTests: true,
      allowHttpForTests: true,
      upstreamOverridesForTests: { openai: `http://127.0.0.1:${mock.port}` },
    });
    const deadProxy = new KeyweirProxyServer({
      vault,
      audit,
      port: 0,
      allowPrivateForTests: true,
      allowHttpForTests: true,
      upstreamOverridesForTests: { openai: `http://127.0.0.1:${deadPort}` },
    });
    const started = await proxy.start();
    const deadStarted = await deadProxy.start();

    try {
      // 1) Proxy: corrupt gzip, unsupported encoding, binary leak MUST charge > 0 fallback spend.
      const rCorrupt = await fetch(`http://127.0.0.1:${started.port}/v1/proxy/openai/corrupt-gzip`, {
        method: "POST",
        headers: { authorization: `Bearer ${rawToken}` },
      });
      assert.equal(rCorrupt.status, 502);
      const afterCorrupt = vault.getGrant(grant.id)!.spendUsd;
      assert.ok(afterCorrupt > 0, `Corrupt gzip must not charge $0 (got ${afterCorrupt})`);

      const rEnc = await fetch(`http://127.0.0.1:${started.port}/v1/proxy/openai/bad-encoding`, {
        method: "POST",
        headers: { authorization: `Bearer ${rawToken}` },
      });
      assert.equal(rEnc.status, 502);
      const afterEnc = vault.getGrant(grant.id)!.spendUsd;
      assert.ok(afterEnc > afterCorrupt, "Unsupported encoding must charge conservative fallback spend");

      const rBin = await fetch(`http://127.0.0.1:${started.port}/v1/proxy/openai/binary-leak`, {
        method: "POST",
        headers: { authorization: `Bearer ${rawToken}` },
      });
      assert.equal(rBin.status, 502);
      const afterBin = vault.getGrant(grant.id)!.spendUsd;
      assert.ok(afterBin > afterEnc, "Blocked binary leak must charge conservative fallback spend");

      // 2) Proxy: abort POST before headers -> must still charge > 0 fallback spend.
      await new Promise<void>((resolve) => {
        const sock = net.createConnection({ host: "127.0.0.1", port: started.port }, () => {
          sock.write(
            `POST /v1/proxy/openai/abort-post HTTP/1.1\r\nHost: 127.0.0.1:${started.port}\r\nAuthorization: Bearer ${rawToken}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}`
          );
          setTimeout(() => {
            sock.destroy();
            resolve();
          }, 80);
        });
      });
      const deadline = Date.now() + 2000;
      while (Date.now() < deadline && vault.getGrant(grant.id)!.requestsUsed < 4) {
        await new Promise((r) => setTimeout(r, 25));
      }
      const afterAbort = vault.getGrant(grant.id)!.spendUsd;
      assert.ok(afterAbort > afterBin, "Aborted POST after dispatch must charge conservative fallback spend");

      // 3) Proxy: confirmed usage vs estimated baseline.
      const rConf = await fetch(`http://127.0.0.1:${started.port}/v1/proxy/openai/confirmed`, {
        method: "POST",
        headers: { authorization: `Bearer ${rawToken}`, "content-type": "application/json" },
        body: JSON.stringify({ model: "gpt-4o-mini" }),
      });
      assert.equal(rConf.status, 200);
      const rNoUse = await fetch(`http://127.0.0.1:${started.port}/v1/proxy/openai/no-usage`, {
        method: "POST",
        headers: { authorization: `Bearer ${rawToken}` },
      });
      assert.equal(rNoUse.status, 200);

      // 4) Proxy: pre-connect ECONNREFUSED charges $0.00 (still 1 request attempt).
      const rDead = await fetch(`http://127.0.0.1:${deadStarted.port}/v1/proxy/openai/confirmed`, {
        method: "POST",
        headers: { authorization: `Bearer ${deadGrant.rawToken}` },
      });
      assert.equal(rDead.status, 502);
      assert.equal(vault.getGrant(deadGrant.grant.id)!.requestsUsed, 1);
      assert.equal(vault.getGrant(deadGrant.grant.id)!.spendUsd, 0);

      // 5) MCP: corrupt gzip charges conservative fallback spend.
      const mcp = new KeyweirMcpServer({
        vault,
        audit,
        grantNameOrId: grant.id,
        allowPrivateForTests: true,
        allowHttpForTests: true,
      });
      const beforeMcp = vault.getGrant(grant.id)!.spendUsd;
      const mcpRes = await mcp.handleMessage({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "keyweir_http_request",
          arguments: {
            secret: "openai",
            method: "POST",
            url: `http://127.0.0.1:${mock.port}/corrupt-gzip`,
          },
        },
      });
      assert.equal((mcpRes?.result as { isError?: boolean }).isError, true);
      const afterMcp = vault.getGrant(grant.id)!.spendUsd;
      assert.ok(afterMcp > beforeMcp, "MCP corrupt gzip must charge fallback spend");

      // 6) Bridge: corrupt gzip charges conservative fallback spend.
      const runner = new BridgeRunner({
        version: 1,
        name: "fam3-bridge",
        description: "test",
        category: "custom",
        tools: [
          {
            name: "corrupt",
            description: "hits corrupt gzip",
            params: {},
            action: {
              kind: "http",
              method: "POST",
              url: `http://127.0.0.1:${mock.port}/corrupt-gzip`,
              secret: "openai",
            },
          },
        ],
      }, dir, { allowHttpForTests: true });
      const bRes = await runner.execute({
        toolName: "corrupt",
        args: {},
        vault,
        audit,
        grantNameOrId: grant.id,
        allowPrivateForTests: true,
        allowHttpForTests: true,
      });
      assert.equal(bRes.ok, false);
      const afterBridge = vault.getGrant(grant.id)!.spendUsd;
      assert.ok(afterBridge > afterMcp, "Bridge corrupt gzip must charge fallback spend");

      // Audit events must distinguish confirmed, estimated, and fallback cost sources.
      const events = readAuditEvents(dir);
      assert.ok(events.some((e) => e.costSource === "confirmed"), "Expected confirmed costSource");
      assert.ok(events.some((e) => e.costSource === "estimated"), "Expected estimated costSource");
      assert.ok(events.some((e) => e.costSource === "fallback"), "Expected fallback costSource");
    } finally {
      await proxy.stop();
      await deadProxy.stop();
      await mock.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("FA-M5: enforces request, RPM, expiry, and spend quotas on Bridge command tools even with empty allowedSecrets and unset secretEnv", async () => {
    const dir = makeTempDir("keyweir-fam5-");
    const ws = path.join(dir, "ws");
    fs.mkdirSync(ws, { recursive: true });
    fs.writeFileSync(path.join(ws, "ok.js"), "console.log('cmd-ran');\n", "utf8");
    fs.writeFileSync(path.join(ws, "fail.js"), "process.exit(3);\n", "utf8");

    const vault = KeyweirVault.init({
      home: dir,
      passphrase: TEST_PASS,
      scryptParams: FAST_SCRYPT,
    });
    const audit = new AuditLogger(dir);

    // Create a temp secret, bind grants to it, then delete it so every grant has
    // allowedSecrets: [] via the real vault lifecycle (exact FA-M5 trigger!).
    vault.setSecret({
      name: "temp_secret",
      value: ["sk", "proj", "FAM5_TEMP_SECRET_9z8y7x6w5v4u"].join("-"),
      allowedHosts: ["api.openai.com"],
    }, TEST_PASS);
    const gReq = vault.createGrant({
      name: "cmd-req-cap",
      allowedSecrets: ["temp_secret"],
      allowedHosts: ["api.openai.com"],
      maxRequestsTotal: 1,
      maxBudgetUsd: 1.0,
    }, TEST_PASS);
    const gZeroBudget = vault.createGrant({
      name: "cmd-zero-budget",
      allowedSecrets: ["temp_secret"],
      allowedHosts: ["api.openai.com"],
      maxRequestsTotal: 5,
      maxBudgetUsd: 0,
    }, TEST_PASS);
    const gRevoked = vault.createGrant({
      name: "cmd-revoked",
      allowedSecrets: ["temp_secret"],
      allowedHosts: ["api.openai.com"],
      maxRequestsTotal: 5,
      maxBudgetUsd: 1.0,
      ttlSeconds: 60,
    }, TEST_PASS);
    const gRpm = vault.createGrant({
      name: "cmd-rpm",
      allowedSecrets: ["temp_secret"],
      allowedHosts: ["api.openai.com"],
      maxRequestsTotal: 10,
      maxRequestsPerMinute: 1,
      maxBudgetUsd: 1.0,
    }, TEST_PASS);
    const gFail = vault.createGrant({
      name: "cmd-fail-settle",
      allowedSecrets: ["temp_secret"],
      allowedHosts: ["api.openai.com"],
      maxRequestsTotal: 1,
      maxBudgetUsd: 1.0,
    }, TEST_PASS);
    const gExpired = vault.createGrant({
      name: "cmd-expired",
      allowedSecrets: ["temp_secret"],
      allowedHosts: ["api.openai.com"],
      maxRequestsTotal: 5,
      maxBudgetUsd: 1.0,
      ttlSeconds: 60,
    }, TEST_PASS);
    vault.deleteSecret("temp_secret", TEST_PASS);
    assert.deepEqual(vault.getGrant(gReq.grant.id)!.allowedSecrets, []);

    const runner = new BridgeRunner({
      version: 1,
      name: "fam5-cmd",
      description: "command quota test",
      category: "custom",
      workspaceRoot: ws,
      tools: [
        {
          name: "run_script",
          description: "runs ok script",
          params: {
            script: { type: "path", required: true, mustStayInside: true },
          },
          action: {
            kind: "command",
            executable: "node",
            args: ["{{script}}"],
          },
        },
      ],
    }, ws, { allowedExecutables: [process.execPath, "node"] });

    try {
      // Request cap = 1 (no secrets configured!)
      const first = await runner.execute({
        toolName: "run_script",
        args: { script: "ok.js" },
        vault,
        audit,
        grantNameOrId: gReq.grant.id,
      });
      assert.equal(first.ok, true, first.error);
      const second = await runner.execute({
        toolName: "run_script",
        args: { script: "ok.js" },
        vault,
        audit,
        grantNameOrId: gReq.grant.id,
      });
      assert.equal(second.ok, false);
      assert.match(second.error ?? "", /total request cap/i);
      assert.equal(vault.getGrant(gReq.grant.id)!.requestsUsed, 1);

      // Zero spend cap must block command execution.
      const zero = await runner.execute({
        toolName: "run_script",
        args: { script: "ok.js" },
        vault,
        audit,
        grantNameOrId: gZeroBudget.grant.id,
      });
      assert.equal(zero.ok, false);
      assert.match(zero.error ?? "", /zero spend cap/i);

      // Persistent RPM cap = 1 blocks 2nd call within 60s.
      const rpm1 = await runner.execute({
        toolName: "run_script",
        args: { script: "ok.js" },
        vault,
        audit,
        grantNameOrId: gRpm.grant.id,
      });
      assert.equal(rpm1.ok, true);
      const rpm2 = await runner.execute({
        toolName: "run_script",
        args: { script: "ok.js" },
        vault,
        audit,
        grantNameOrId: gRpm.grant.id,
      });
      assert.equal(rpm2.ok, false);
      assert.match(rpm2.error ?? "", /rate limit/i);

      // Failed command settles request count and leaves zero active reservations.
      const failed = await runner.execute({
        toolName: "run_script",
        args: { script: "fail.js" },
        vault,
        audit,
        grantNameOrId: gFail.grant.id,
      });
      assert.equal(failed.ok, false);
      assert.equal(vault.getGrant(gFail.grant.id)!.requestsUsed, 1);
      assert.equal(new QuotaLedger(path.join(dir, "quotas.json")).getActiveTotals(gFail.grant.id).requests, 0);

      // Revoked grant blocks command execution even with no secrets.
      vault.revokeGrant(gRevoked.grant.id);
      const revoked = await runner.execute({
        toolName: "run_script",
        args: { script: "ok.js" },
        vault,
        audit,
        grantNameOrId: gRevoked.grant.id,
      });
      assert.equal(revoked.ok, false);
      assert.match(revoked.error ?? "", /revoked/i);

      // Expired grant blocks command execution via persistent QuotaLedger timestamp check (no secrets).
      const expLedger = new QuotaLedger(path.join(dir, "quotas.json"));
      const expCheck = expLedger.tryAcquire({
        vault,
        grantId: gExpired.grant.id,
        secretName: "command",
        targetHost: "command",
        method: "POST",
        rateLimiter: new RateLimiter(path.join(dir, "ratelimit.json")),
        preflightUsd: 0,
        skipHostCheck: true,
        skipSecretCheck: true,
        nowMs: Date.now() + 5 * 60_000,
      });
      assert.equal(expCheck.allowed, false);
      if (!expCheck.allowed) {
        assert.match(expCheck.reason, /expired/i);
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("FA-M4 & FA-M8: enforces shared HTTP header validation, stripping, conflict rejection, and grant-token protection across Proxy, MCP, and Bridge", async () => {
    // 1) Direct unit tests of shared validator.
    assert.throws(() => sanitizeOutboundHeaders({ "Bad Name": "v" }));
    assert.throws(() => sanitizeOutboundHeaders({ "x-ok": "a\r\nInjected: 1" }));
    assert.throws(() => sanitizeOutboundHeaders({ "x-ok": "a\x00b" }));
    assert.throws(() =>
      sanitizeOutboundHeaders({ "X-App": "1", "x-app": "2" }, { rejectCaseDuplicates: true })
    );
    assert.throws(() =>
      sanitizeOutboundHeaders({ "X-Keyweir-Grant": "evil" }, { rejectForbidden: true })
    );
    assert.throws(() =>
      sanitizeOutboundHeaders({ Expect: "100-continue" }, { rejectForbidden: true })
    );
    assert.throws(() =>
      sanitizeOutboundHeaders({ Forwarded: "for=1.2.3.4" }, { rejectForbidden: true })
    );
    assert.throws(() =>
      sanitizeOutboundHeaders({ "X-Forwarded-For": "1.2.3.4" }, { rejectForbidden: true })
    );
    assert.throws(() =>
      assertNoConflictingRawHeaders(["Content-Length", "10", "content-length", "20"])
    );
    assert.throws(() =>
      assertNoConflictingRawHeaders(["Host", "127.0.0.1:80", "host", "127.0.0.1:80"])
    );
    assert.throws(() =>
      assertNoConflictingRawHeaders(["X-Keyweir-Target", "https://a.test", "x-keyweir-target", "https://b.test"])
    );
    assert.throws(() =>
      validateManifestActionHeaders({ "x-foo": "1", "X-FOO": "2" }, "t")
    );
    assert.throws(() =>
      validateManifestActionHeaders({ "accept-encoding": "gzip" }, "t")
    );
    assert.throws(() =>
      applyValidatedSecretInjection({}, new URL("https://api.example.test"), {
        ...makeSecretEntry("bad", "ok_val"),
        inject: { kind: "header", header: "X-Keyweir-Grant" },
      })
    );
    assert.throws(() =>
      applyValidatedSecretInjection({}, new URL("https://api.example.test"), makeSecretEntry("crlf", "val\r\nX: 1"))
    );

    const dir = makeTempDir("keyweir-fam48-");
    let seenHeaders: http.IncomingHttpHeaders = {};
    const mock = await makeMockServer((req, res) => {
      seenHeaders = req.headers;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });
    const vault = KeyweirVault.init({
      home: dir,
      passphrase: TEST_PASS,
      scryptParams: FAST_SCRYPT,
    });
    const audit = new AuditLogger(dir);
    vault.setSecret({
      name: "openai",
      value: ["sk", "proj", "FAM48_HEADER_SECRET_0011223344"].join("-"),
      allowedHosts: ["127.0.0.1"],
    }, TEST_PASS);
    const { grant, rawToken } = vault.createGrant({
      name: "hdr-bot",
      allowedSecrets: ["openai"],
      allowedHosts: ["127.0.0.1"],
      maxRequestsTotal: 20,
      maxBudgetUsd: 5.0,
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

    try {
      // 2) Proxy: strips hop-by-hop/forwarding/x-keyweir-*/raw+URL+b64 grant-echo while keeping safe headers.
      const b64Grant = Buffer.from(rawToken, "utf8").toString("base64").replace(/=+$/, "");
      const urlGrant = encodeURIComponent(rawToken);
      const rOk = await fetch(`http://127.0.0.1:${started.port}/v1/proxy/openai/echo`, {
        method: "GET",
        headers: {
          authorization: `Bearer ${rawToken}`,
          accept: "application/json",
          "x-request-id": "req-123",
          "accept-encoding": "gzip",
          forwarded: "for=9.9.9.9",
          via: "1.1 proxy",
          origin: "https://evil.example",
          referer: "https://evil.example/page",
          "x-forwarded-for": "1.2.3.4",
          "x-keyweir-custom": "leak",
          "x-echo-raw": rawToken,
          "x-echo-url": urlGrant,
          "x-echo-b64": b64Grant,
        },
      });
      assert.equal(rOk.status, 200);
      assert.equal(seenHeaders["x-request-id"], "req-123");
      assert.equal(seenHeaders["accept"], "application/json");
      assert.equal(seenHeaders["accept-encoding"], "identity");
      for (const h of [
        "forwarded",
        "via",
        "origin",
        "referer",
        "x-forwarded-for",
        "x-keyweir-custom",
        "x-echo-raw",
        "x-echo-url",
        "x-echo-b64",
      ]) {
        assert.equal(seenHeaders[h], undefined, `Proxy must strip ${h}`);
      }

      // 3) Proxy: conflicting raw Content-Length / Host returns 400.
      const rawResp = await new Promise<string>((resolve) => {
        const sock = net.createConnection({ host: "127.0.0.1", port: started.port }, () => {
          sock.write(
            `POST /v1/proxy/openai/echo HTTP/1.1\r\nHost: 127.0.0.1:${started.port}\r\nContent-Length: 2\r\nContent-Length: 4\r\nConnection: close\r\n\r\n{}`
          );
        });
        let data = "";
        sock.on("data", (d) => (data += d.toString("utf8")));
        sock.on("end", () => resolve(data));
      });
      assert.match(rawResp, /^HTTP\/1\.1 400 /);

      // 4) MCP: rejects forbidden headers, CRLF, case duplicates, and non-object headers BEFORE consuming quota.
      const mcp = new KeyweirMcpServer({
        vault,
        audit,
        grantNameOrId: grant.id,
        allowPrivateForTests: true,
        allowHttpForTests: true,
      });
      const usedBefore = vault.getGrant(grant.id)!.requestsUsed;
      for (const badHeaders of [
        { "X-Keyweir-Grant": "evil" },
        { Authorization: "Bearer spoof" },
        { "X-Ok": "a\r\nb" },
        { "X-Dup": "1", "x-dup": "2" },
        ["not-an-object"],
      ]) {
        const res = await mcp.handleMessage({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: {
            name: "keyweir_http_request",
            arguments: {
              secret: "openai",
              method: "GET",
              url: `http://127.0.0.1:${mock.port}/echo`,
              headers: badHeaders,
            },
          },
        });
        assert.equal((res?.result as { isError?: boolean }).isError, true);
      }
      assert.equal(vault.getGrant(grant.id)!.requestsUsed, usedBefore, "Invalid MCP headers must not consume quota");

      const mcpOk = await mcp.handleMessage({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "keyweir_http_request",
          arguments: {
            secret: "openai",
            method: "GET",
            url: `http://127.0.0.1:${mock.port}/echo`,
            headers: { "X-Request-Id": "mcp-ok", "Accept-Encoding": "br" },
          },
        },
      });
      assert.equal((mcpOk?.result as { isError?: boolean }).isError, false);
      assert.equal(seenHeaders["x-request-id"], "mcp-ok");
      assert.equal(seenHeaders["accept-encoding"], "identity");

      // 5) Bridge manifest & runtime reject forbidden headers and mutated post-construction headers.
      assert.throws(() =>
        validateBridgeManifest({
          version: 1,
          name: "bad-hdr-bridge",
          description: "d",
          category: "custom",
          tools: [
            {
              name: "bad_tool",
              description: "d",
              params: {},
              action: {
                kind: "http",
                method: "GET",
                url: "https://api.openai.com/v1/models",
                secret: "openai",
                headers: { "X-Keyweir-Grant": "evil" },
              },
            },
          ],
        })
      );
      const validManifest = validateBridgeManifest({
        version: 1,
        name: "mut-hdr-bridge",
        description: "d",
        category: "custom",
        tools: [
          {
            name: "echo_tool",
            description: "d",
            params: {},
            action: {
              kind: "http",
              method: "GET",
              url: `http://127.0.0.1:${mock.port}/echo`,
              secret: "openai",
              headers: { "X-Request-Id": "bridge-ok" },
            },
          },
        ],
      }, { allowHttpForTests: true });
      const bRunner = new BridgeRunner(validManifest, dir, { allowHttpForTests: true });
      const bOk = await bRunner.execute({
        toolName: "echo_tool",
        args: {},
        vault,
        audit,
        grantNameOrId: grant.id,
        allowPrivateForTests: true,
        allowHttpForTests: true,
      });
      assert.equal(bOk.ok, true);
      assert.equal(seenHeaders["x-request-id"], "bridge-ok");
      assert.equal(seenHeaders["accept-encoding"], "identity");

      // Simulate post-construction header mutation -> runtime validator must still reject.
      (validManifest.tools[0]!.action as { headers?: Record<string, string> }).headers = {
        "X-Evil": "1\r\nInjected: 2",
      };
      const bMut = await bRunner.execute({
        toolName: "echo_tool",
        args: {},
        vault,
        audit,
        grantNameOrId: grant.id,
        allowPrivateForTests: true,
        allowHttpForTests: true,
      });
      assert.equal(bMut.ok, false);
      assert.match(bMut.error ?? "", /control characters/i);
    } finally {
      await proxy.stop();
      await mock.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("FA-M6: suppresses 64KB, 64KB+1, 128KB, and 192KB custom secrets across arbitrary chunk boundaries with zero prefix leakage", () => {
    const makeBigSecret = (size: number, tag: string) => {
      const head = `${tag}_START_`;
      const mid = ["sk", "proj", "EMBEDDED_MARKER_0123456789abcdef"].join("-");
      const tail = `_END_${tag}`;
      const fillLen = size - head.length - mid.length - tail.length;
      return head + mid + "Z".repeat(fillLen) + tail;
    };

    for (const [size, chunkSize] of [
      [MAX_STREAM_TAIL, 4096],
      [MAX_STREAM_TAIL + 1, 1024],
      [128 * 1024, 4096],
      [128 * 1024, 65537],
      [192 * 1024, 32768],
    ] as Array<[number, number]>) {
      const big = makeBigSecret(size, `S${size}`);
      const sc = new StreamingScrubber([makeSecretEntry(`big_${size}`, big)]);
      const input = `BEFORE_OK:${big}:AFTER_OK`;
      let out = "";
      for (let i = 0; i < input.length; i += chunkSize) {
        out += sc.push(input.slice(i, i + chunkSize));
      }
      out += sc.flush();

      assert.ok(out.includes("BEFORE_OK:"), `Lost prefix text for size=${size}`);
      assert.ok(out.includes(":AFTER_OK"), `Lost trailing text for size=${size}, chunk=${chunkSize}`);
      assert.ok(!out.includes(`S${size}_START_`), `Prefix of ${size}-byte secret leaked (chunk=${chunkSize})`);
      assert.ok(!out.includes(`_END_S${size}`), `Tail of ${size}-byte secret leaked (chunk=${chunkSize})`);
      assert.ok(out.includes("[REDACTED:keyweir:"), `Expected redaction marker for size=${size}`);
      assert.ok(!out.includes("Z".repeat(100)), `Body of ${size}-byte secret leaked`);

      // Binary detector must also abort BEFORE emitting byte 0 of an oversized binary secret.
      const binDet = new BinarySecretDetector([makeSecretEntry(`bin_${size}`, big)]);
      const rawBin = Buffer.concat([
        Buffer.from([0x00, 0x02, 0x03, 0x04]),
        Buffer.from(big, "utf8"),
        Buffer.from([0x05, 0x06]),
      ]);
      let blocked = false;
      for (let i = 0; i < rawBin.byteLength; i += chunkSize) {
        const res = binDet.push(rawBin.subarray(i, i + chunkSize));
        if (res === null) {
          blocked = true;
          break;
        }
      }
      if (!blocked && binDet.flush() === null) blocked = true;
      assert.equal(blocked, true, `BinarySecretDetector must block ${size}-byte secret`);
    }
  });

  it("FA-M7: enforces maxBytes across workspace walk, direct single-file target, and AI configs; decodes UTF-16LE/BE .env files safely", () => {
    const dir = makeTempDir("keyweir-fam7-");
    const ws = path.join(dir, "ws");
    fs.mkdirSync(ws, { recursive: true });
    const fakeKey = ["sk", "proj", "FAM7UTF16KEY9a8b7c6d5e4f3g2h1j0k"].join("-");
    try {
      // 1) Oversized file in workspace walk MUST be skipped and counted.
      fs.writeFileSync(path.join(ws, "huge.txt"), "A".repeat(4096) + fakeKey, "utf8");
      const smallPath = path.join(ws, "small.env");
      fs.writeFileSync(smallPath, `OPENAI_API_KEY=${fakeKey}\n`, "utf8");

      const walkReport = runScan({
        targetDir: ws,
        maxBytes: 1024,
        allowedRoots: [ws],
      });
      assert.equal(walkReport.skippedOversized, 1);
      assert.equal(walkReport.findings.length, 1);
      assert.equal(walkReport.findings[0]!.file, fs.realpathSync(smallPath));

      // 2) Direct single-file oversized target MUST also be skipped and counted.
      const hugeFile = path.join(ws, "huge.txt");
      const directReport = runScan({
        targetDir: hugeFile,
        maxBytes: 1024,
        allowedRoots: [ws],
      });
      assert.equal(directReport.filesScanned, 0);
      assert.equal(directReport.skippedOversized, 1);
      assert.equal(directReport.findings.length, 0);

      // 3) Invalid maxBytes rejected fail-closed.
      assert.throws(() => runScan({ targetDir: ws, maxBytes: 0 }), /maxBytes/i);
      assert.throws(() => runScan({ targetDir: ws, maxBytes: -1 }), /maxBytes/i);

      // 4) UTF-16LE with BOM .env file MUST be decoded and detected.
      const utf16leDir = path.join(dir, "u16le");
      fs.mkdirSync(utf16leDir, { recursive: true });
      const leContent = `OPENAI_API_KEY=${fakeKey}\r\n`;
      const leBuf = Buffer.concat([
        Buffer.from([0xff, 0xfe]),
        Buffer.from(leContent, "utf16le"),
      ]);
      fs.writeFileSync(path.join(utf16leDir, ".env"), leBuf);
      const leReport = runScan({ targetDir: utf16leDir, allowedRoots: [utf16leDir] });
      assert.equal(leReport.filesScanned, 1);
      assert.ok(leReport.findings.length >= 1, "Must detect secret in UTF-16LE BOM .env");

      // 5) BOM-less UTF-16LE ASCII .env file MUST be decoded and detected.
      const u16noBomDir = path.join(dir, "u16nobom");
      fs.mkdirSync(u16noBomDir, { recursive: true });
      fs.writeFileSync(path.join(u16noBomDir, ".env"), Buffer.from(leContent, "utf16le"));
      const noBomReport = runScan({ targetDir: u16noBomDir, allowedRoots: [u16noBomDir] });
      assert.equal(noBomReport.filesScanned, 1);
      assert.ok(noBomReport.findings.length >= 1, "Must detect secret in BOM-less UTF-16LE .env");

      // 6) UTF-16BE with BOM .env file MUST be decoded and detected.
      const u16beDir = path.join(dir, "u16be");
      fs.mkdirSync(u16beDir, { recursive: true });
      const bePayload = Buffer.from(leContent, "utf16le");
      bePayload.swap16();
      fs.writeFileSync(path.join(u16beDir, ".env"), Buffer.concat([Buffer.from([0xfe, 0xff]), bePayload]));
      const beReport = runScan({ targetDir: u16beDir, allowedRoots: [u16beDir] });
      assert.equal(beReport.filesScanned, 1);
      assert.ok(beReport.findings.length >= 1, "Must detect secret in UTF-16BE BOM .env");

      // 7) UTF-32 BOM file MUST be skipped safely without crashing or misdecoding.
      const u32Dir = path.join(dir, "u32");
      fs.mkdirSync(u32Dir, { recursive: true });
      fs.writeFileSync(path.join(u32Dir, "skip.env"), Buffer.from([0xff, 0xfe, 0x00, 0x00, 0x41, 0x00, 0x00, 0x00]));
      const u32Report = runScan({ targetDir: u32Dir, allowedRoots: [u32Dir] });
      assert.equal(u32Report.filesScanned, 0);

      // 8) includeAiConfigs honors allowedScanRoots + maxBytes (via HOME/APPDATA isolation in child process).
      const fakeHome = path.join(dir, "fakehome");
      const claudeCfg = path.join(fakeHome, ".claude.json");
      fs.mkdirSync(fakeHome, { recursive: true });
      fs.writeFileSync(claudeCfg, JSON.stringify({ key: "X".repeat(2048) + fakeKey }), "utf8");
      const cfgChild = spawnSync(
        process.execPath,
        [
          "--input-type=module",
          "-e",
          `import { runScan } from ${JSON.stringify(pathToFileURL(path.resolve("dist/scanner/scanner.js")).href)};
           const r = runScan({ includeAiConfigs: true, allowedRoots: [${JSON.stringify(fakeHome)}], maxBytes: 512 });
           console.log(JSON.stringify(r));`,
        ],
        {
          encoding: "utf8",
          env: { ...process.env, HOME: fakeHome, USERPROFILE: fakeHome, APPDATA: path.join(fakeHome, "AppData", "Roaming") },
        }
      );
      assert.equal(cfgChild.status, 0, cfgChild.stderr);
      const aiReport = JSON.parse(cfgChild.stdout.trim()) as { aiConfigsScanned: number; skippedOversized?: number; findings: unknown[] };
      assert.equal(aiReport.aiConfigsScanned, 0);
      assert.equal(aiReport.skippedOversized, 1);
      assert.equal(aiReport.findings.length, 0);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("Release blockers: FA-M6 3 leaks, FA-M4/M8 header gaps, FA-M1 dup/ENOSPC, FA-M3 zero-usage, FA-M5 timeout cap & Windows EPERM lock retry", async () => {
    // 1) FA-M6: shared 64 KB prefix tail leak
    const sharedPrefix = "SH_" + "M".repeat(MAX_STREAM_TAIL - 3);
    const secA = sharedPrefix + "_TAIL_ALPHA_SECRET_VALUE_999999";
    const secB = sharedPrefix + "_TAIL_BRAVO_SECRET_VALUE_888888";
    const scShared = new StreamingScrubber([
      makeSecretEntry("alpha", secA),
      makeSecretEntry("bravo", secB),
    ]);
    const inpShared = `PRE:${secB}:POST`;
    let outShared = "";
    for (let i = 0; i < inpShared.length; i += 4096) {
      outShared += scShared.push(inpShared.slice(i, i + 4096));
    }
    outShared += scShared.flush();
    assert.ok(!outShared.includes("BRAVO_SECRET_VALUE"), `Shared prefix leaked tail: ${outShared.slice(0, 120)}`);
    assert.ok(outShared.includes(":POST"));

    // 2) FA-M6: embedded known-key regex + punctuation inside 128 KB secret split before 64 KB
    const embMid = ["sk", "proj", "EMBED_PUNCT_9a8b7c6d5e4f3g2h"].join("-") + "!";
    const embSec = "EMB_" + embMid + "R".repeat(128 * 1024 - 4 - embMid.length);
    const scEmb = new StreamingScrubber([makeSecretEntry("emb_punct", embSec)]);
    let outEmb = scEmb.push(embSec.slice(0, 16384));
    outEmb += scEmb.push(embSec.slice(16384));
    outEmb += scEmb.flush();
    assert.ok(!outEmb.includes("R".repeat(100)), "Embedded-punct oversized secret leaked body");
    assert.ok(outEmb.includes("[REDACTED:keyweir:emb_punct]"));

    // 3) FA-M6: oversized MIME-wrapped Base64 in StreamingScrubber & BinarySecretDetector
    const rawBig = "MW_" + "X".repeat(96 * 1024);
    const b64Wrapped = Buffer.from(rawBig, "utf8").toString("base64").replace(/(.{76})/g, "$1\n");
    const scMime = new StreamingScrubber([makeSecretEntry("mime_big", rawBig)]);
    let outMime = "";
    for (let i = 0; i < b64Wrapped.length; i += 8192) {
      outMime += scMime.push(b64Wrapped.slice(i, i + 8192));
    }
    outMime += scMime.flush();
    assert.ok(!outMime.includes(b64Wrapped.slice(0, 40)), "Oversized MIME-wrapped Base64 leaked prefix");
    assert.ok(outMime.includes("[REDACTED:keyweir:mime_big]"));

    const binMime = new BinarySecretDetector([makeSecretEntry("bmime", rawBig)]);
    const mimeBuf = Buffer.from(b64Wrapped, "utf8");
    let mimeBlocked = false;
    for (let i = 0; i < mimeBuf.byteLength; i += 8192) {
      if (binMime.push(mimeBuf.subarray(i, i + 8192)) === null) {
        mimeBlocked = true;
        break;
      }
    }
    if (!mimeBlocked && binMime.flush() === null) mimeBlocked = true;
    assert.equal(mimeBlocked, true, "BinarySecretDetector must block oversized MIME-wrapped Base64");

    // 4) FA-M4 / FA-M8: identity inject headers, Basic colon, non-string reject, Connection-nominated hop
    for (const h of ["X-Real-IP", "CF-Connecting-IP", "True-Client-IP", "X-Client-IP"]) {
      assert.throws(() => assertValidInjectHeaderName(h), /forbidden/i);
    }
    assert.throws(
      () =>
        applyValidatedSecretInjection({}, new URL("https://api.example.test"), {
          ...makeSecretEntry("b", "pw"),
          inject: { kind: "basic", username: "admin:extra" },
        }),
      /must not contain ':'/i
    );
    assert.throws(
      () => sanitizeOutboundHeaders({ "x-num": 123 }, { rejectNonString: true }),
      /must be a string/i
    );

    const dir = makeTempDir("keyweir-relblock-");
    let seen: http.IncomingHttpHeaders = {};
    const mock = await makeMockServer((req, res) => {
      seen = req.headers;
      if (req.url === "/zero-usage") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true, usage: { prompt_tokens: 0, completion_tokens: 0 } }));
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });
    const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
    const audit = new AuditLogger(dir);
    vault.setSecret({
      name: "openai",
      value: ["sk", "proj", "RELBLOCK_9z8y7x6w5v4u3t2s"].join("-"),
      allowedHosts: ["127.0.0.1"],
    }, TEST_PASS);
    const { grant, rawToken } = vault.createGrant({
      name: "rel-bot",
      allowedSecrets: ["openai"],
      allowedHosts: ["127.0.0.1"],
      maxRequestsTotal: 20,
      maxBudgetUsd: 5.0,
    }, TEST_PASS);
    const proxy = new KeyweirProxyServer({
      vault,
      audit,
      port: 0,
      allowPrivateForTests: true,
      allowHttpForTests: true,
      upstreamOverridesForTests: { openai: `http://127.0.0.1:${mock.port}` },
    });
    const st = await proxy.start();

    try {
      // Connection-nominated hop header & hex grant token echo stripped on Proxy.
      // Use http.request (not fetch/undici) because Fetch drops the forbidden `Connection` header client-side.
      const hexGrant = Buffer.from(rawToken, "utf8").toString("hex");
      const hopStatus = await new Promise<number>((resolve, reject) => {
        const req = http.request(
          {
            host: "127.0.0.1",
            port: st.port,
            path: "/v1/proxy/openai/ok",
            method: "GET",
            headers: {
              authorization: `Bearer ${rawToken}`,
              connection: "x-secret-hop",
              "x-secret-hop": "strip-me",
              "x-hex": hexGrant,
              "x-keep": "yes",
            },
          },
          (resp) => {
            resp.resume();
            resp.on("end", () => resolve(resp.statusCode ?? 0));
          }
        );
        req.on("error", reject);
        req.end();
      });
      assert.equal(hopStatus, 200);
      assert.equal(seen["x-secret-hop"], undefined);
      assert.equal(seen["x-hex"], undefined);
      assert.equal(seen["x-keep"], "yes");

      // 5) FA-M3: 200 OK zero-token usage charges fallback spend across Proxy, MCP, and Bridge.
      const beforeProxyZero = vault.getGrant(grant.id)!.spendUsd;
      await fetch(`http://127.0.0.1:${st.port}/v1/proxy/openai/zero-usage`, {
        method: "POST",
        headers: { authorization: `Bearer ${rawToken}` },
      });
      const afterProxyZero = vault.getGrant(grant.id)!.spendUsd;
      assert.ok(afterProxyZero > beforeProxyZero, "Proxy must charge fallback on 200 zero-token usage");

      const mcp = new KeyweirMcpServer({
        vault,
        audit,
        grantNameOrId: grant.id,
        allowPrivateForTests: true,
        allowHttpForTests: true,
      });
      await mcp.handleMessage({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "keyweir_http_request",
          arguments: { secret: "openai", method: "POST", url: `http://127.0.0.1:${mock.port}/zero-usage` },
        },
      });
      const afterMcpZero = vault.getGrant(grant.id)!.spendUsd;
      assert.ok(afterMcpZero > afterProxyZero, "MCP must charge fallback on 200 zero-token usage");

      const br = new BridgeRunner(
        {
          version: 1,
          name: "rel-bridge",
          description: "d",
          category: "custom",
          tools: [
            {
              name: "zero_u",
              description: "d",
              params: {},
              action: { kind: "http", method: "POST", url: `http://127.0.0.1:${mock.port}/zero-usage`, secret: "openai" },
            },
          ],
        },
        dir,
        { allowHttpForTests: true }
      );
      await br.execute({
        toolName: "zero_u",
        args: {},
        vault,
        audit,
        grantNameOrId: grant.id,
        allowPrivateForTests: true,
        allowHttpForTests: true,
      });
      const afterBrZero = vault.getGrant(grant.id)!.spendUsd;
      assert.ok(afterBrZero > afterMcpZero, "Bridge must charge fallback on 200 zero-token usage");

      // 6) FA-M1: duplicate reservation ids rejected fail-closed; ENOSPC on markPendingCommit falls back to vault.
      const qPath = path.join(dir, "quotas.json");
      const rPath = path.join(dir, "ratelimit.json");
      const ledger = new QuotaLedger(qPath);
      const acq = ledger.tryAcquire({
        vault,
        grantId: grant.id,
        secretName: "openai",
        targetHost: "127.0.0.1",
        method: "POST",
        rateLimiter: new RateLimiter(rPath),
        preflightUsd: 0.1,
      });
      assert.equal(acq.allowed, true);
      if (acq.allowed) {
        const beforeFallback = vault.getGrant(grant.id)!.requestsUsed;
        const origRename = fs.renameSync;
        let failQuotasOnce = true;
        fs.renameSync = (...args: Parameters<typeof fs.renameSync>) => {
          if (failQuotasOnce && String(args[1]).endsWith("quotas.json")) {
            failQuotasOnce = false;
            throw Object.assign(new Error("ENOSPC"), { code: "ENOSPC" });
          }
          return origRename(...args);
        };
        try {
          acq.reservation.commit(1, 0.07);
          acq.reservation.commit(1, 0.07);
        } finally {
          fs.renameSync = origRename;
        }
        assert.equal(vault.getGrant(grant.id)!.requestsUsed, beforeFallback + 1);
        assert.equal(ledger.getActiveTotals(grant.id).requests, 0);
      }

      fs.writeFileSync(
        qPath,
        JSON.stringify({
          version: 1,
          reservations: [
            { id: "dup_1", grantId: grant.id, requests: 1, spendUsd: 0.1, pid: process.pid, createdAt: 1, expiresAt: Date.now() + 60000 },
            { id: "dup_1", grantId: grant.id, requests: 1, spendUsd: 0.2, pid: process.pid, createdAt: 1, expiresAt: Date.now() + 60000 },
          ],
        }),
        "utf8"
      );
      assert.throws(() => ledger.getActiveTotals(grant.id), /duplicate reservation id/i);

      // 7) FA-M5: timeoutMs bounds enforced in validateBridgeManifest
      assert.throws(() =>
        validateBridgeManifest({
          version: 1,
          name: "bad-to",
          description: "d",
          category: "custom",
          tools: [
            {
              name: "too_long",
              description: "d",
              params: { script: { type: "path", required: true, mustStayInside: true } },
              action: { kind: "command", executable: "node", args: ["{{script}}"], timeoutMs: 600_001 },
            },
          ],
        })
      );
      assert.throws(() =>
        validateBridgeManifest({
          version: 1,
          name: "bad-to0",
          description: "d",
          category: "custom",
          tools: [
            {
              name: "zero_to",
              description: "d",
              params: { script: { type: "path", required: true, mustStayInside: true } },
              action: { kind: "command", executable: "node", args: ["{{script}}"], timeoutMs: 0 },
            },
          ],
        })
      );

      // 8) Windows transient EPERM retry in withFileLock (platform-gated)
      if (process.platform === "win32") {
        const lp = path.join(dir, "eperm.lock");
        const origOpen = fs.openSync;
        let injected = true;
        fs.openSync = ((...args: Parameters<typeof fs.openSync>) => {
          if (injected && String(args[0]) === lp && args[1] === "wx") {
            injected = false;
            throw Object.assign(new Error("EPERM transient"), { code: "EPERM" });
          }
          return origOpen(...args);
        }) as typeof fs.openSync;
        try {
          const out = withFileLock(lp, () => "acquired-after-eperm", { timeoutMs: 2000 });
          assert.equal(out, "acquired-after-eperm");
          assert.equal(injected, false);
        } finally {
          fs.openSync = origOpen;
        }
      }
    } finally {
      await proxy.stop();
      await mock.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("FA-M1 durable dispatched state: blocks dispatch on write failure, survives dual ENOSPC + crash/expiry, and resists >1024-entry ring eviction", async () => {
    const dir = makeTempDir("keyweir-fam1-disp-");
    let upstreamHits = 0;
    const mock = await makeMockServer((_req, res) => {
      upstreamHits += 1;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });
    const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
    const audit = new AuditLogger(dir);
    vault.setSecret({
      name: "openai",
      value: ["sk", "proj", "FAM1DISP_9q8w7e6r5t4y3u2i"].join("-"),
      allowedHosts: ["127.0.0.1"],
    }, TEST_PASS);
    const { grant, rawToken } = vault.createGrant({
      name: "disp-bot",
      allowedSecrets: ["openai"],
      allowedHosts: ["127.0.0.1"],
      maxRequestsTotal: 50,
      maxBudgetUsd: 50.0,
    }, TEST_PASS);
    const qPath = path.join(dir, "quotas.json");
    const rPath = path.join(dir, "ratelimit.json");
    const ledger = new QuotaLedger(qPath);
    const limiter = new RateLimiter(rPath);

    const proxy = new KeyweirProxyServer({
      vault,
      audit,
      port: 0,
      allowPrivateForTests: true,
      allowHttpForTests: true,
      upstreamOverridesForTests: { openai: `http://127.0.0.1:${mock.port}` },
    });
    const st = await proxy.start();

    try {
      // 1) If markDispatched() fails to persist, Proxy MUST block upstream (0 hits!).
      const origRename = fs.renameSync;
      let blockDispatchWrite = true;
      let quotasWriteCount = 0;
      fs.renameSync = (...args: Parameters<typeof fs.renameSync>) => {
        if (blockDispatchWrite && String(args[1]).endsWith("quotas.json")) {
          quotasWriteCount += 1;
          // Call 1 = tryAcquire creating "active"; call 2 = markDispatched().
          if (quotasWriteCount === 2) {
            throw Object.assign(new Error("ENOSPC"), { code: "ENOSPC" });
          }
        }
        return origRename(...args);
      };
      let rBlocked: Response;
      try {
        rBlocked = await fetch(`http://127.0.0.1:${st.port}/v1/proxy/openai/blocked`, {
          method: "POST",
          headers: { authorization: `Bearer ${rawToken}` },
        });
      } finally {
        blockDispatchWrite = false;
        fs.renameSync = origRename;
      }
      assert.equal(rBlocked.status, 503);
      assert.equal(upstreamHits, 0, "Upstream must never be called if dispatched state cannot be persisted");
      assert.equal(ledger.getActiveTotals(grant.id).requests, 0);

      // 2) Crash immediately after markDispatched() in child process; lease MUST NOT be reaped on dead PID/expiry.
      const crashChild = spawnSync(
        process.execPath,
        [
          "--input-type=module",
          "-e",
          `import { KeyweirVault } from ${JSON.stringify(pathToFileURL(path.resolve("dist/vault/store.js")).href)};
           import { QuotaLedger, RateLimiter } from ${JSON.stringify(pathToFileURL(path.resolve("dist/proxy/policy.js")).href)};
           const v = KeyweirVault.open({ home: ${JSON.stringify(dir)}, passphrase: ${JSON.stringify(TEST_PASS)} });
           const l = new QuotaLedger(${JSON.stringify(qPath)});
           const acq = l.tryAcquire({ vault: v, grantId: ${JSON.stringify(grant.id)}, secretName: "openai", targetHost: "127.0.0.1", method: "POST", rateLimiter: new RateLimiter(${JSON.stringify(rPath)}), preflightUsd: 0.25 });
           if (!acq.allowed) process.exit(2);
           acq.reservation.markDispatched();
           process.exit(98);`,
        ],
        { encoding: "utf8" }
      );
      assert.equal(crashChild.status, 98, crashChild.stderr);
      const rawCrash = JSON.parse(fs.readFileSync(qPath, "utf8")) as {
        reservations: Array<{ id: string; status?: string; pid: number; expiresAt: number }>;
      };
      assert.equal(rawCrash.reservations.length, 1);
      assert.equal(rawCrash.reservations[0]!.status, "dispatched");
      // Force dead PID + expired timestamp -> getActiveTotals STILL retains it (never reaped!).
      rawCrash.reservations[0]!.pid = 999_999;
      rawCrash.reservations[0]!.expiresAt = 1;
      fs.writeFileSync(qPath, JSON.stringify(rawCrash), "utf8");
      assert.equal(ledger.getActiveTotals(grant.id).requests, 1);
      assert.equal(ledger.getActiveTotals(grant.id).spendUsd, 0.25);

      ledger.reconcilePendingCommits(vault);
      assert.equal(vault.getGrant(grant.id)!.requestsUsed, 1);
      assert.equal(vault.getGrant(grant.id)!.spendUsd, 0.25);
      assert.equal(ledger.getActiveTotals(grant.id).requests, 0);

      // 3) Dual ENOSPC: BOTH quotas.json and vault.enc.json fail during commit() after markDispatched().
      const acqDual = ledger.tryAcquire({
        vault,
        grantId: grant.id,
        secretName: "openai",
        targetHost: "127.0.0.1",
        method: "POST",
        rateLimiter: limiter,
        preflightUsd: 0.3,
        leaseMs: 50,
      });
      assert.equal(acqDual.allowed, true);
      if (!acqDual.allowed) return;
      acqDual.reservation.markDispatched();
      // release() MUST refuse to delete a dispatched reservation.
      acqDual.reservation.release();
      assert.equal(ledger.getActiveTotals(grant.id).requests, 1);

      fs.renameSync = (...args: Parameters<typeof fs.renameSync>) => {
        const dst = String(args[1]);
        if (dst.endsWith("quotas.json") || dst.endsWith("vault.enc.json")) {
          throw Object.assign(new Error("ENOSPC"), { code: "ENOSPC" });
        }
        return origRename(...args);
      };
      try {
        assert.throws(() => acqDual.reservation.commit(1, 0.18), /ENOSPC/);
      } finally {
        fs.renameSync = origRename;
      }

      // Wait past lease expiry -> dispatched entry STILL exists and reconciles conservatively once storage recovers.
      await new Promise((r) => setTimeout(r, 80));
      assert.equal(ledger.getActiveTotals(grant.id).requests, 1);
      assert.equal(ledger.getActiveTotals(grant.id).spendUsd, 0.3);
      ledger.reconcilePendingCommits(vault);
      assert.equal(vault.getGrant(grant.id)!.requestsUsed, 2);
      assert.equal(vault.getGrant(grant.id)!.spendUsd, 0.55);
      assert.equal(ledger.getActiveTotals(grant.id).requests, 0);

      // 4) Non-evictable pin survives >1024 direct recordGrantUsage() calls while unresolved lease stays in quotas.json.
      const acqPin = ledger.tryAcquire({
        vault,
        grantId: grant.id,
        secretName: "openai",
        targetHost: "127.0.0.1",
        method: "POST",
        rateLimiter: limiter,
        preflightUsd: 0.15,
      });
      assert.equal(acqPin.allowed, true);
      if (!acqPin.allowed) return;
      acqPin.reservation.markDispatched();
      // Simulate vault write completing with pinUntilCleared BEFORE quotas.json cleanup.
      vault.recordGrantUsage(grant.id, 1, 0.11, {
        leaseId: acqPin.reservation.id,
        pinUntilCleared: true,
      });
      assert.ok(vault.getGrant(grant.id)!.pinnedReservationIds?.includes(acqPin.reservation.id));
      // Rotate the entire 1024-entry ring via unrelated direct calls.
      for (let i = 0; i < 1100; i++) {
        vault.recordGrantUsage(grant.id, 0, 0, { leaseId: `ring_${i}` });
      }
      assert.equal(
        vault.getGrant(grant.id)!.committedReservationIds?.includes(acqPin.reservation.id) ?? false,
        false
      );
      assert.ok(vault.getGrant(grant.id)!.pinnedReservationIds?.includes(acqPin.reservation.id));
      // Mark lease expired and reconcile -> ZERO double-charge, entry removed, pin cleared!
      const rawPin = JSON.parse(fs.readFileSync(qPath, "utf8")) as {
        reservations: Array<{ expiresAt: number; pid: number }>;
      };
      rawPin.reservations[0]!.expiresAt = 1;
      rawPin.reservations[0]!.pid = 999_999;
      fs.writeFileSync(qPath, JSON.stringify(rawPin), "utf8");
      const reqBeforePinRec = vault.getGrant(grant.id)!.requestsUsed;
      const spendBeforePinRec = vault.getGrant(grant.id)!.spendUsd;
      ledger.reconcilePendingCommits(vault);
      assert.equal(vault.getGrant(grant.id)!.requestsUsed, reqBeforePinRec);
      assert.equal(vault.getGrant(grant.id)!.spendUsd, spendBeforePinRec);
      assert.equal(ledger.getActiveTotals(grant.id).requests, 0);
      assert.equal(
        vault.getGrant(grant.id)!.pinnedReservationIds?.includes(acqPin.reservation.id) ?? false,
        false
      );
    } finally {
      await proxy.stop();
      await mock.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

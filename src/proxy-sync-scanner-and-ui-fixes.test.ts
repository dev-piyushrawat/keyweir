import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { KeyweirVault } from "./vault/store.js";
import { AuditLogger } from "./vault/audit.js";
import { KeyweirProxyServer } from "./proxy/server.js";
import { scanText } from "./scanner/scanner.js";
import { syncClientConfig } from "./sync/clients.js";
import { renderDashboardHtml } from "./ui/dashboard.js";
import { SafeResponseBodyInspector } from "./security/http-response.js";

const FAST_SCRYPT = { N: 16384, r: 8, p: 1, keyLen: 32 } as const;
const TEST_PASS = "task5-fixes-passphrase-12345";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("Task 5 Review Fixes: R-3 through R-9, R-12 & R-13", () => {
  it("R-3: rolls back prior vault writes on partial multi-secret migration failure", () => {
    const dir = makeTempDir("kw-r3-");
    try {
      const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      // Stub getGrant to simulate a grant pre-authorizing the two new handles while
      // testing multi-secret rollback when the second vault.setSecret() throws.
      vault.getGrant = (name: string) =>
        name === "r3-grant"
          ? {
              id: "gr_r3",
              name: "r3-grant",
              tokenHash: "0".repeat(64),
              tokenHint: "kw_ag_r3",
              allowedSecrets: ["a_openai", "b_anthropic"],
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
          : undefined;
      const origSet = vault.setSecret.bind(vault);
      let calls = 0;
      vault.setSecret = (opts, pass) => {
        calls++;
        if (calls === 2) throw new Error("Simulated write failure on second secret");
        return origSet(opts, pass);
      };
      const cfg = path.join(dir, "mcp.json");
      fs.writeFileSync(
        cfg,
        JSON.stringify({
          mcpServers: {
            a: { command: "node", args: [], env: { OPENAI_API_KEY: ["sk", "proj", "R3AAA1234567890abcdefghijklmno"].join("-") } },
            b: { command: "node", args: [], env: { ANTHROPIC_API_KEY: ["sk", "ant", "api03", "R3BBB1234567890abcdefghijklmno"].join("-") } },
          },
        }),
        "utf8"
      );
      assert.throws(() =>
        syncClientConfig({
          clientLabel: "Test",
          configPath: cfg,
          serverKey: "mcpServers",
          vault,
          adminPassphrase: TEST_PASS,
          migratePlaintext: true,
          grantName: "r3-grant",
          keyweirHome: dir,
        })
      );
      assert.equal(vault.listSecrets().length, 0, "Vault must not retain partially written secrets after failed migration");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("R-4: does not double-wrap node dist/cli.js run invocations during sync", () => {
    const dir = makeTempDir("kw-r4-");
    try {
      const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      const cfg = path.join(dir, "mcp.json");
      const cliJs = path.resolve("dist/cli.js");
      fs.writeFileSync(
        cfg,
        JSON.stringify({
          mcpServers: {
            svc: {
              command: process.execPath,
              args: [cliJs, "run", "--grant", "g1", "--", "echo", "hi"],
              env: { OPENAI_API_KEY: ["sk", "proj", "R4AAA1234567890abcdefghijklmno"].join("-") },
            },
          },
        }),
        "utf8"
      );
      syncClientConfig({
        clientLabel: "Test",
        configPath: cfg,
        serverKey: "mcpServers",
        vault,
        adminPassphrase: TEST_PASS,
        migratePlaintext: true,
        grantName: "g1",
        keyweirHome: dir,
      });
      const updated = JSON.parse(fs.readFileSync(cfg, "utf8")) as { mcpServers: { svc: { args: string[] } } };
      const runOccurrences = updated.mcpServers.svc.args.filter((a) => a === "run").length;
      assert.equal(runOccurrences, 1, `Expected single wrap, got args: ${JSON.stringify(updated.mcpServers.svc.args)}`);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("R-5 & R-6: detects kw_ag_ grant tokens and unquoted export VAR= secrets", () => {
    const fakeGrant = "kw_ag_" + "AbCdEfGhIjKlMnOpQrStUvWxYz012345";
    const gHits = scanText(`KEYWEIR_GRANT_TOKEN=${fakeGrant}`, "test.env", "workspace");
    assert.ok(gHits.length >= 1, "Expected scanner to detect kw_ag_ grant token");
    assert.equal(gHits[0]!.ruleId, "keyweir-grant-token");

    const eHits = scanText("export MY_CUSTOM_API_KEY=synth1234567890abcdef1234", "setup.sh", "workspace");
    assert.ok(eHits.length >= 1, "Expected scanner to detect unquoted export VAR= secret");
  });

  it("R-7: does not let unauthenticated callers enumerate secret handles on /v1/proxy/<name>/", async () => {
    const dir = makeTempDir("kw-r7-");
    try {
      const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      vault.setSecret({ name: "openai", value: ["sk", "proj", "R7AAA1234567890abcdefghijklmno"].join("-"), allowedHosts: ["api.openai.com"] }, TEST_PASS);
      const audit = new AuditLogger(dir);
      const proxy = new KeyweirProxyServer({ vault, audit, port: 0 });
      const info = await proxy.start();
      const { rawToken } = vault.createGrant({ name: "r11-g", allowedSecrets: ["openai"], allowedHosts: ["api.openai.com"] }, TEST_PASS);
      try {
        const get = (p: string) =>
          new Promise<number>((resolve, reject) => {
            http.get(info.url + p, (r) => {
              r.resume();
              resolve(r.statusCode ?? 0);
            }).on("error", reject);
          });
        const sExists = await get("/v1/proxy/openai/v1/models");
        const sMissing = await get("/v1/proxy/doesnotexist/v1/models");
        const sQueryTok = await get(`/v1/proxy/openai/v1/models?key=${encodeURIComponent(rawToken)}`);
        assert.equal(sExists, 401);
        assert.equal(sMissing, 401, "Missing handle must return 401 too when unauthenticated (no handle enumeration)");
        assert.equal(sQueryTok, 401, "Query-string grant tokens (?key=kw_ag_...) must be rejected (R-11)");
      } finally {
        await proxy.stop();
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("R-8 & R-9: dashboard prevents duplicate listeners/intervals on re-unlock, defaults grants to finite limits, and keeps rawToken out of data-value", () => {
    const html = renderDashboardHtml("nonce123");
    assert.equal(/function saveManualToken\s*\([^)]*\)\s*\{[^}]*\bboot\s*\(/.test(html), false, "saveManualToken must not call boot() repeatedly");
    assert.equal(html.includes("if (eventsBound) return;"), true, "bindStaticEvents must be idempotent");
    assert.equal(html.includes("if (pollTimer === null)"), true, "polling interval must be started once");
    assert.equal(html.includes('data-action="copy" data-value="\' + esc(res.rawToken)'), false, "rawToken must not be stored in data-value DOM attribute");
    assert.equal(html.includes('rpmRaw === "" ? "unlimited"'), false, "Blank RPM must not default silently to unlimited");
    assert.equal(html.includes('budgetRaw === "" ? "unlimited"'), false, "Blank budget must not default silently to unlimited");
    assert.equal(html.includes('ttlRaw === "" ? null'), false, "Blank TTL must not default silently to no expiry");
  });

  it("R-12 & R-13: streaming UTF-8 inspector preserves split multi-byte characters cleanly", () => {
    const inspector = new SafeResponseBodyInspector("text/plain; charset=utf-8", []);
    const euro = Buffer.from("hello € world", "utf8"); // € is 0xe2 0x82 0xac
    const splitAt = euro.indexOf(0x82);
    const p1 = inspector.push(euro.subarray(0, splitAt));
    const p2 = inspector.push(euro.subarray(splitAt));
    const p3 = inspector.flush();
    assert.equal(p1.kind, "emit");
    assert.equal(p2.kind, "emit");
    assert.equal(p3.kind, "emit");
    const out = Buffer.concat([
      p1.kind === "emit" ? p1.data : Buffer.alloc(0),
      p2.kind === "emit" ? p2.data : Buffer.alloc(0),
      p3.kind === "emit" ? p3.data : Buffer.alloc(0),
    ]).toString("utf8");
    assert.equal(out, "hello € world");
  });
});

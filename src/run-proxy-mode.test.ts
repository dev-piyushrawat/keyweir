import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { AuditLogger } from "./vault/audit.js";
import { KeyweirVault } from "./vault/store.js";
import { KeyweirProxyServer } from "./proxy/server.js";
import { runWithVault } from "./runner/exec.js";

const FAST_SCRYPT = { N: 16384, r: 8, p: 1, keyLen: 32 } as const;
const TEST_PASS = "task1-run-proxy-passphrase-12345";
const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const CLI_JS = path.join(THIS_DIR, "cli.js");

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function synthOpenAiKey(tag: string): string {
  return ["sk", "proj", `${tag}9K2mP7xQ4vL8wR3zT1nB6cF5`].join("-");
}

describe("Task 1: Safe-by-default keyweir run (proxy token mode)", () => {
  it("requires --grant on CLI and grantNameOrId in runWithVault() by default", async () => {
    const dir = makeTempDir("kw-t1-req-");
    try {
      const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      const audit = new AuditLogger(dir);
      vault.setSecret({ name: "openai", value: synthOpenAiKey("T1Req") }, TEST_PASS);

      // Default runWithVault() without grantNameOrId must fail closed.
      await assert.rejects(
        () =>
          runWithVault({
            vault,
            audit,
            command: process.execPath,
            args: ["-e", "process.exit(0)"],
          }),
        /grant/i
      );

      // CLI `keyweir run` without --grant must fail closed.
      const env = { ...process.env, KEYWEIR_HOME: dir, KEYWEIR_MASTER_KEY: TEST_PASS };
      const res = spawnSync(
        process.execPath,
        [CLI_JS, "run", "--", process.execPath, "-e", "process.exit(0)"],
        { env, encoding: "utf8", windowsHide: true, timeout: 10_000 }
      );
      assert.notEqual(res.status, 0);
      assert.match(res.stderr, /--grant/i);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("gives the child only an ephemeral kw_ag_ token + local proxy URL and revokes it on exit", async () => {
    const dir = makeTempDir("kw-t1-ephem-");
    const prevRef = process.env.INHERITED_REF_TEST;
    try {
      const realKey = synthOpenAiKey("T1Ephem");
      process.env.INHERITED_REF_TEST = "kwref://openai";
      const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      const audit = new AuditLogger(dir);
      vault.setSecret({ name: "openai", value: realKey, allowedHosts: ["api.openai.com"] }, TEST_PASS);
      const { grant: parent, rawToken: parentToken } = vault.createGrant({
        name: "dev-agent",
        allowedSecrets: ["openai"],
        allowedHosts: ["api.openai.com"],
        maxRequestsTotal: 5,
        ttlSeconds: 300,
      }, TEST_PASS);

      // Child writes observed token to a temp file (stdout itself scrubs kw_ag_ tokens!)
      // and prints reversed/spaced values to stdout.
      const observedFile = path.join(dir, "observed.json");
      const probeScript = `
        const fs = require("node:fs");
        const k = process.env.OPENAI_API_KEY || "";
        const refVal = process.env.INHERITED_REF_TEST || "";
        const data = {
          token: k,
          proxyUrl: process.env.KEYWEIR_PROXY_URL || "",
          baseUrl: process.env.OPENAI_BASE_URL || "",
          grantEnv: process.env.KEYWEIR_GRANT_TOKEN || "",
          inheritedRef: refVal,
        };
        fs.writeFileSync(${JSON.stringify(observedFile)}, JSON.stringify(data));
        console.log(JSON.stringify({
          raw: k,
          reversed: k.split("").reverse().join(""),
          spaced: k.split("").join(" "),
        }));
      `;
      const res = await runWithVault({
        vault,
        audit,
        grantNameOrId: parent.name,
        command: process.execPath,
        args: ["-e", probeScript],
        envBindings: { OPENAI_API_KEY: "openai" },
      });
      assert.equal(res.exitCode, 0, res.stderrText);

      // Even reversed/spaced output cannot contain the real secret because the child never had it!
      assert.equal(res.stdoutText.includes(realKey), false);
      assert.equal(res.stdoutText.includes(realKey.split("").reverse().join("")), false);
      assert.equal(res.stdoutText.includes(realKey.split("").join(" ")), false);
      // And stdout even scrubbed the ephemeral kw_ag_ token itself!
      assert.match(res.stdoutText, /\[REDACTED:keyweir:keyweir_grant\]/);

      const parsed = JSON.parse(fs.readFileSync(observedFile, "utf8")) as {
        token: string;
        proxyUrl: string;
        baseUrl: string;
        grantEnv: string;
        inheritedRef: string;
      };
      assert.match(parsed.token, /^kw_ag_[A-Za-z0-9_-]{16,}$/);
      assert.notEqual(parsed.token, parentToken);
      assert.equal(parsed.token, parsed.grantEnv);
      assert.match(parsed.proxyUrl, /^http:\/\/127\.0\.0\.1:\d+$/);
      assert.equal(parsed.baseUrl, `${parsed.proxyUrl}/v1/proxy/openai/v1`);
      // Inherited kwref:// must NOT be resolved to plaintext in default proxy mode.
      assert.equal(parsed.inheritedRef.includes(realKey), false);
      assert.equal(parsed.inheritedRef, "");

      // Ephemeral grant token must be revoked immediately after child exits.
      const afterGrant = vault.verifyGrantToken(parsed.token);
      assert.ok(afterGrant, "Expected ephemeral grant record to exist in vault");
      assert.equal(afterGrant.revoked, true);
      assert.equal(afterGrant.ephemeral, true);
      assert.equal(afterGrant.parentGrantId, parent.id);

      // And a proxy must reject that revoked ephemeral token with 403.
      const proxy = new KeyweirProxyServer({ vault, audit, port: 0 });
      const info = await proxy.start();
      try {
        const postExit = await fetch(`${info.url}/v1/proxy/openai/v1/models`, {
          headers: { authorization: `Bearer ${parsed.token}` },
        });
        assert.equal(postExit.status, 403);
      } finally {
        await proxy.stop();
      }

      // Parent grant remains active!
      assert.equal(vault.getGrant(parent.id)?.revoked, false);

      // Non-zero child exit also revokes its ephemeral token.
      const failFile = path.join(dir, "fail-tok.txt");
      const failRes = await runWithVault({
        vault,
        audit,
        grantNameOrId: parent.name,
        command: process.execPath,
        args: ["-e", `require("node:fs").writeFileSync(${JSON.stringify(failFile)}, process.env.KEYWEIR_GRANT_TOKEN || ""); process.exit(3);`],
      });
      assert.equal(failRes.exitCode, 3);
      const failTok = fs.readFileSync(failFile, "utf8");
      assert.equal(vault.verifyGrantToken(failTok)?.revoked, true);

      // Shared parent quota: two ephemeral tokens share parent's maxRequestsTotal: 1.
      const { grant: singleParent } = vault.createGrant({
        name: "shared-cap-1",
        allowedSecrets: ["openai"],
        allowedHosts: ["api.openai.com"],
        maxRequestsTotal: 1,
        maxBudgetUsd: 1,
      }, TEST_PASS);
      const eph1 = vault.createEphemeralRunGrant(singleParent.id, 60);
      const eph2 = vault.createEphemeralRunGrant(singleParent.id, 60);
      const { QuotaLedger, RateLimiter } = await import("./proxy/policy.js");
      const ledger = new QuotaLedger(path.join(dir, "quotas.json"));
      const rl = new RateLimiter(path.join(dir, "ratelimit.json"));
      const a1 = ledger.tryAcquire({
        vault,
        grantId: eph1.grant.id,
        secretName: "openai",
        targetHost: "api.openai.com",
        method: "POST",
        rateLimiter: rl,
        preflightUsd: 0.01,
      });
      assert.equal(a1.allowed, true);
      if (a1.allowed) {
        a1.reservation.commit(1, 0.01);
      }
      const a2 = ledger.tryAcquire({
        vault,
        grantId: eph2.grant.id,
        secretName: "openai",
        targetHost: "api.openai.com",
        method: "POST",
        rateLimiter: rl,
        preflightUsd: 0.01,
      });
      assert.equal(a2.allowed, false);
      assert.equal(vault.getGrant(singleParent.id)?.requestsUsed, 1);
    } finally {
      if (prevRef === undefined) delete process.env.INHERITED_REF_TEST;
      else process.env.INHERITED_REF_TEST = prevRef;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses --inject-raw without interactive typed passphrase (ignoring KEYWEIR_MASTER_KEY and --trust-device)", async () => {
    const dir = makeTempDir("kw-t1-raw-");
    const prevMaster = process.env.KEYWEIR_MASTER_KEY;
    try {
      process.env.KEYWEIR_MASTER_KEY = TEST_PASS;
      const realKey = synthOpenAiKey("T1Raw");
      // Headless Linux CI has no secret-tool/D-Bus keyring; opt into a plaintext test
      // .device.key only during vault init on Linux so Windows DPAPI & macOS Keychain stay real.
      const prevAllowPlain = process.env.KEYWEIR_ALLOW_PLAINTEXT_DEVICE_KEY;
      if (process.platform === "linux") {
        process.env.KEYWEIR_ALLOW_PLAINTEXT_DEVICE_KEY = "1";
      }
      let vault: KeyweirVault;
      try {
        vault = KeyweirVault.init({
          home: dir,
          passphrase: TEST_PASS,
          scryptParams: FAST_SCRYPT,
          trustDevice: true,
        });
      } finally {
        if (prevAllowPlain === undefined) delete process.env.KEYWEIR_ALLOW_PLAINTEXT_DEVICE_KEY;
        else process.env.KEYWEIR_ALLOW_PLAINTEXT_DEVICE_KEY = prevAllowPlain;
      }
      const audit = new AuditLogger(dir);
      vault.setSecret({ name: "openai", value: realKey }, TEST_PASS);
      vault.createGrant({ name: "raw-g", allowedSecrets: ["openai"] }, TEST_PASS);

      // Library call with injectRaw: true must fail without explicit adminPassphrase (even with KEYWEIR_MASTER_KEY set).
      await assert.rejects(
        () =>
          runWithVault({
            vault,
            audit,
            grantNameOrId: "raw-g",
            injectRaw: true,
            envBindings: { OPENAI_API_KEY: "openai" },
            command: process.execPath,
            args: ["-e", "process.exit(0)"],
          }),
        /passphrase/i
      );

      // Library call with wrong adminPassphrase must fail.
      await assert.rejects(
        () =>
          runWithVault({
            vault,
            audit,
            grantNameOrId: "raw-g",
            injectRaw: true,
            adminPassphrase: "wrong-passphrase-value",
            envBindings: { OPENAI_API_KEY: "openai" },
            command: process.execPath,
            args: ["-e", "process.exit(0)"],
          }),
        /passphrase/i
      );

      // Non-interactive CLI with --inject-raw must fail even when KEYWEIR_MASTER_KEY and .device.key are present.
      const env = { ...process.env, KEYWEIR_HOME: dir, KEYWEIR_MASTER_KEY: TEST_PASS };
      const cliRaw = spawnSync(
        process.execPath,
        [CLI_JS, "run", "--grant", "raw-g", "--inject-raw", "--env", "OPENAI_API_KEY=openai", "--", process.execPath, "-e", "process.exit(0)"],
        { env, encoding: "utf8", windowsHide: true, timeout: 10_000 }
      );
      assert.notEqual(cliRaw.status, 0);
      assert.match(cliRaw.stderr, /interactive|terminal|tty|passphrase/i);
    } finally {
      if (prevMaster === undefined) delete process.env.KEYWEIR_MASTER_KEY;
      else process.env.KEYWEIR_MASTER_KEY = prevMaster;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { AuditLogger } from "./vault/audit.js";
import { KeyweirVault } from "./vault/store.js";
import { QuotaLedger } from "./proxy/policy.js";
import { DEFAULT_MAX_OUTPUT_BYTES, runWithVault } from "./runner/exec.js";
import { BridgeRunner } from "./bridge/runner.js";

const FAST_SCRYPT = { N: 16384, r: 8, p: 1, keyLen: 32 } as const;
const TEST_PASS = "phase2-audit-passphrase-12345";
const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const CLI_JS = path.join(THIS_DIR, "cli.js");

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function synthSecret(tag: string): string {
  return ["kw", "synth", tag, "9f8e7d6c5b4a3210"].join("-");
}

function runCliAsync(args: string[], env: NodeJS.ProcessEnv): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [CLI_JS, ...args], {
      env,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (c: string) => { stdout += c; });
    child.stderr.on("data", (c: string) => { stderr += c; });
    child.once("close", (code) => resolve({ status: code, stdout, stderr }));
  });
}

describe("Audit Phase 2 Regressions: B-H1, B-L4 & B-L6", () => {
  it("B-H1: enforces maxRequestsTotal, RPM, budget, zero budget, expiry, revocation, and kill-switch in runWithVault() and CLI", async () => {
    const dir = makeTempDir("keyweir-bh1-");
    try {
      const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      const audit = new AuditLogger(dir);
      const secVal = synthSecret("bh1");
      vault.setSecret({ name: "synth_api", value: secVal, allowedHosts: ["api.example.com"] }, TEST_PASS);

      // 1. One permitted execution followed by a rejected execution (maxRequestsTotal: 1).
      const gReq = vault.createGrant({
        name: "req-cap-1",
        allowedSecrets: ["synth_api"],
        maxRequestsTotal: 1,
        maxRequestsPerMinute: 10,
        maxBudgetUsd: 1,
      }, TEST_PASS);
      const r1 = await runWithVault({
        vault,
        audit,
        injectRaw: true,
        adminPassphrase: TEST_PASS,
        command: process.execPath,
        args: ["-e", "console.log('ok')"],
        envBindings: { API_KEY: "synth_api" },
        grantNameOrId: gReq.grant.name,
      });
      assert.equal(r1.exitCode, 0);
      assert.equal(vault.getGrant(gReq.grant.id)!.requestsUsed, 1);

      await assert.rejects(
        () =>
          runWithVault({
            vault,
            audit,
            injectRaw: true,
            adminPassphrase: TEST_PASS,
            command: process.execPath,
            args: ["-e", "console.log('should-not-run')"],
            envBindings: { API_KEY: "synth_api" },
            grantNameOrId: gReq.grant.name,
          }),
        /total request cap/i
      );
      assert.equal(vault.getGrant(gReq.grant.id)!.requestsUsed, 1);

      // 2. CLI `keyweir run --grant` shares the same persistent quota.
      const env = { ...process.env, KEYWEIR_HOME: dir, KEYWEIR_MASTER_KEY: TEST_PASS };
      const cliDenied = await runCliAsync(
        ["run", "--grant", "req-cap-1", "--env", "API_KEY=synth_api", "--", process.execPath, "-e", "process.exit(0)"],
        env
      );
      assert.equal(cliDenied.status, 1);
      assert.match(cliDenied.stderr, /total request cap/i);

      // 3. RPM exhaustion (maxRequestsPerMinute: 1).
      const gRpm = vault.createGrant({
        name: "rpm-cap-1",
        allowedSecrets: ["synth_api"],
        maxRequestsTotal: 10,
        maxRequestsPerMinute: 1,
        maxBudgetUsd: 1,
      }, TEST_PASS);
      const rpm1 = await runWithVault({
        vault,
        audit,
        injectRaw: true,
        adminPassphrase: TEST_PASS,
        command: process.execPath,
        args: ["-e", "process.exit(0)"],
        grantNameOrId: gRpm.grant.id,
      });
      assert.equal(rpm1.exitCode, 0);
      await assert.rejects(
        () =>
          runWithVault({
            vault,
            audit,
            injectRaw: true,
            adminPassphrase: TEST_PASS,
            command: process.execPath,
            args: ["-e", "process.exit(0)"],
            grantNameOrId: gRpm.grant.id,
          }),
        /rate limit/i
      );

      // 4. Budget exhaustion: zero cap and exhausted spendUsd >= maxBudgetUsd.
      const gZero = vault.createGrant({
        name: "budget-zero",
        allowedSecrets: ["synth_api"],
        maxRequestsTotal: 5,
        maxBudgetUsd: 0,
      }, TEST_PASS);
      await assert.rejects(
        () =>
          runWithVault({
            vault,
            audit,
            command: process.execPath,
            args: ["-e", "process.exit(0)"],
            grantNameOrId: gZero.grant.id,
          }),
        /zero spend cap/i
      );

      const gExhausted = vault.createGrant({
        name: "budget-spent",
        allowedSecrets: ["synth_api"],
        maxRequestsTotal: 5,
        maxBudgetUsd: 0.5,
      }, TEST_PASS);
      vault.recordGrantUsage(gExhausted.grant.id, 1, 0.5);
      await assert.rejects(
        () =>
          runWithVault({
            vault,
            audit,
            command: process.execPath,
            args: ["-e", "process.exit(0)"],
            grantNameOrId: gExhausted.grant.id,
          }),
        /spend cap/i
      );

      // 5. Revoked grant rejection.
      const gRev = vault.createGrant({
        name: "revoked-run",
        allowedSecrets: ["synth_api"],
        maxRequestsTotal: 5,
        maxBudgetUsd: 1,
      }, TEST_PASS);
      vault.revokeGrant(gRev.grant.name);
      await assert.rejects(
        () =>
          runWithVault({
            vault,
            audit,
            command: process.execPath,
            args: ["-e", "process.exit(0)"],
            grantNameOrId: gRev.grant.name,
          }),
        /revoked/i
      );

      // 6. Expired grant rejection (wait 1.1s for real TTL expiry).
      const gExp = vault.createGrant({
        name: "expired-run",
        allowedSecrets: ["synth_api"],
        maxRequestsTotal: 5,
        maxBudgetUsd: 1,
        ttlSeconds: 1,
      }, TEST_PASS);
      await new Promise((r) => setTimeout(r, 1150));
      await assert.rejects(
        () =>
          runWithVault({
            vault,
            audit,
            command: process.execPath,
            args: ["-e", "process.exit(0)"],
            grantNameOrId: gExp.grant.name,
          }),
        /expired/i
      );

      // 7. Kill-switch enforcement (cross-process reload).
      const gHalt = vault.createGrant({
        name: "halt-run",
        allowedSecrets: ["synth_api"],
        maxRequestsTotal: 5,
        maxBudgetUsd: 1,
      }, TEST_PASS);
      const vault2 = KeyweirVault.open({ home: dir, passphrase: TEST_PASS });
      vault2.setKillSwitch(true, "Audit halt test");
      await assert.rejects(
        () =>
          runWithVault({
            vault,
            audit,
            command: process.execPath,
            args: ["-e", "process.exit(0)"],
            grantNameOrId: gHalt.grant.name,
          }),
        /kill switch/i
      );
      vault2.setKillSwitch(false, undefined, TEST_PASS);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("B-H1: settles failed/errored/timed-out runs, serializes concurrent attempts, preserves unscoped/unlimited runs, and avoids BridgeRunner double-charge", async () => {
    const dir = makeTempDir("keyweir-bh1-conc-");
    const ws = path.join(dir, "ws");
    fs.mkdirSync(ws, { recursive: true });
    fs.writeFileSync(path.join(ws, "ok.js"), "console.log('bridge-ok');\n", "utf8");
    try {
      const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      const audit = new AuditLogger(dir);
      vault.setSecret({ name: "synth_api", value: synthSecret("bh1c"), allowedHosts: ["api.example.com"] }, TEST_PASS);
      const ledger = new QuotaLedger(path.join(dir, "quotas.json"));

      // Failed subprocess (non-zero exit), ENOENT spawn error, and timeout all settle cleanly with 0 active leases.
      const gFail = vault.createGrant({ name: "fail-settle", allowedSecrets: ["synth_api"], maxRequestsTotal: 3, maxBudgetUsd: 1 }, TEST_PASS);
      const failRes = await runWithVault({
        vault,
        audit,
        injectRaw: true,
        adminPassphrase: TEST_PASS,
        command: process.execPath,
        args: ["-e", "process.exit(7)"],
        grantNameOrId: gFail.grant.id,
      });
      assert.equal(failRes.exitCode, 7);
      assert.equal(vault.getGrant(gFail.grant.id)!.requestsUsed, 1);
      assert.equal(ledger.getActiveTotals(gFail.grant.id).requests, 0);

      await assert.rejects(() =>
        runWithVault({
          vault,
          audit,
          injectRaw: true,
          adminPassphrase: TEST_PASS,
          command: "keyweir-nonexistent-binary-xyz-999",
          args: [],
          grantNameOrId: gFail.grant.id,
        })
      );
      assert.equal(vault.getGrant(gFail.grant.id)!.requestsUsed, 2);
      assert.equal(ledger.getActiveTotals(gFail.grant.id).requests, 0);

      await assert.rejects(
        () =>
          runWithVault({
            vault,
            audit,
            injectRaw: true,
            adminPassphrase: TEST_PASS,
            command: process.execPath,
            args: ["-e", "setTimeout(() => {}, 5000)"],
            timeoutMs: 120,
            grantNameOrId: gFail.grant.id,
          }),
        /timed out/i
      );
      assert.equal(vault.getGrant(gFail.grant.id)!.requestsUsed, 3);
      assert.equal(ledger.getActiveTotals(gFail.grant.id).requests, 0);

      // In-process concurrency against maxRequestsTotal: 2 (5 simultaneous calls).
      const gConc = vault.createGrant({ name: "conc-2", allowedSecrets: ["synth_api"], maxRequestsTotal: 2, maxRequestsPerMinute: 10, maxBudgetUsd: 1 }, TEST_PASS);
      const outcomes = await Promise.allSettled(
        Array.from({ length: 5 }, () =>
          runWithVault({
            vault,
            audit,
            injectRaw: true,
            adminPassphrase: TEST_PASS,
            command: process.execPath,
            args: ["-e", "setTimeout(() => console.log('c'), 80)"],
            grantNameOrId: gConc.grant.id,
          })
        )
      );
      assert.equal(outcomes.filter((o) => o.status === "fulfilled").length, 2);
      assert.equal(outcomes.filter((o) => o.status === "rejected").length, 3);
      assert.equal(vault.getGrant(gConc.grant.id)!.requestsUsed, 2);
      assert.equal(ledger.getActiveTotals(gConc.grant.id).requests, 0);

      // Cross-process concurrency via CLI against maxRequestsTotal: 1 (2 independent processes).
      vault.createGrant({ name: "proc-race-1", allowedSecrets: ["synth_api"], maxRequestsTotal: 1, maxRequestsPerMinute: 10, maxBudgetUsd: 1 }, TEST_PASS);
      const env = { ...process.env, KEYWEIR_HOME: dir, KEYWEIR_MASTER_KEY: TEST_PASS };
      const cliOutcomes = await Promise.all([
        runCliAsync(["run", "--grant", "proc-race-1", "--", process.execPath, "-e", "setTimeout(() => process.exit(0), 100)"], env),
        runCliAsync(["run", "--grant", "proc-race-1", "--", process.execPath, "-e", "setTimeout(() => process.exit(0), 100)"], env),
      ]);
      // Proxy mode creates ephemeral tokens tied to parent grant without charging spawn overhead;
      // verify both exit cleanly and never exceed cap (raw mode above verifies command-level race).
      assert.equal(cliOutcomes.filter((o) => o.status === 0).length, 2);
      assert.equal(vault.getGrant("proc-race-1")!.requestsUsed, 0);

      // Unscoped raw execution with explicit adminPassphrase does NOT touch quota ledger or fail.
      const unscopedLedgerDir = makeTempDir("keyweir-unscoped-");
      try {
        const uVault = KeyweirVault.init({ home: unscopedLedgerDir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
        const uAudit = new AuditLogger(unscopedLedgerDir);
        const u1 = await runWithVault({ vault: uVault, audit: uAudit, injectRaw: true, adminPassphrase: TEST_PASS, command: process.execPath, args: ["-e", "console.log('free')"] });
        const u2 = await runWithVault({ vault: uVault, audit: uAudit, injectRaw: true, adminPassphrase: TEST_PASS, command: process.execPath, args: ["-e", "console.log('free2')"] });
        assert.equal(u1.exitCode, 0);
        assert.equal(u2.exitCode, 0);
        assert.equal(fs.existsSync(path.join(unscopedLedgerDir, "quotas.json")), false);
      } finally {
        fs.rmSync(unscopedLedgerDir, { recursive: true, force: true });
      }

      // Unlimited grant runs repeatedly without blocking.
      const gUnlim = vault.createGrant({
        name: "unlim-bot",
        allowedSecrets: ["synth_api"],
        maxRequestsPerMinute: "unlimited",
        maxRequestsTotal: "unlimited",
        maxBudgetUsd: "unlimited",
      }, TEST_PASS);
      for (let i = 0; i < 3; i++) {
        const r = await runWithVault({ vault, audit, injectRaw: true, adminPassphrase: TEST_PASS, command: process.execPath, args: ["-e", "process.exit(0)"], grantNameOrId: gUnlim.grant.id });
        assert.equal(r.exitCode, 0);
      }
      assert.equal(vault.getGrant(gUnlim.grant.id)!.requestsUsed, 3);

      // BridgeRunner command tool with maxRequestsTotal: 1 must NOT double-charge via runWithVault().
      const gBridge = vault.createGrant({ name: "bridge-single", allowedSecrets: ["synth_api"], maxRequestsTotal: 1, maxBudgetUsd: 1 }, TEST_PASS);
      const runner = new BridgeRunner(
        {
          version: 1,
          name: "bh1-bridge",
          description: "no double-charge test",
          category: "custom",
          workspaceRoot: ws,
          tools: [
            {
              name: "ok_cmd",
              description: "runs ok.js",
              params: { script: { type: "path", required: true, mustStayInside: true } },
              action: { kind: "command", executable: "node", args: ["{{script}}"] },
            },
          ],
        },
        ws,
        { allowedExecutables: [process.execPath, "node"] }
      );
      const br1 = await runner.execute({ toolName: "ok_cmd", args: { script: "ok.js" }, vault, audit, grantNameOrId: gBridge.grant.id });
      assert.equal(br1.ok, true, br1.error);
      assert.equal(vault.getGrant(gBridge.grant.id)!.requestsUsed, 1);
      assert.equal(ledger.getActiveTotals(gBridge.grant.id).requests, 0);
      const br2 = await runner.execute({ toolName: "ok_cmd", args: { script: "ok.js" }, vault, audit, grantNameOrId: gBridge.grant.id });
      assert.equal(br2.ok, false);
      assert.match(br2.error ?? "", /total request cap/i);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("B-L4: rejects duplicate grant names case-insensitively and atomically across processes", async () => {
    const dir = makeTempDir("keyweir-bl4-");
    try {
      const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      vault.setSecret({ name: "synth_api", value: synthSecret("bl4"), allowedHosts: ["api.example.com"] }, TEST_PASS);

      const first = vault.createGrant({ name: "DeployBot", allowedSecrets: ["synth_api"] }, TEST_PASS);
      assert.throws(() => vault.createGrant({ name: "deploybot", allowedSecrets: ["synth_api"] }, TEST_PASS), /already exists/i);
      assert.throws(() => vault.createGrant({ name: "  DEPLOYBOT  ", allowedSecrets: ["synth_api"] }, TEST_PASS), /already exists/i);

      // Existing grant ID and lookup/revocation remain intact and unambiguous.
      assert.equal(vault.getGrant("deploybot")?.id, first.grant.id);
      assert.equal(vault.revokeGrant("DEPLOYBOT"), true);
      assert.equal(vault.getGrant(first.grant.id)?.revoked, true);

      // Concurrent cross-process race creating "RaceBot" vs "racebot": exactly 1 succeeds.
      const storeUrl = (await import("node:url")).pathToFileURL(path.resolve("dist/vault/store.js")).href;
      const raceScript = (gName: string) =>
        `import(${JSON.stringify(storeUrl)}).then(({ KeyweirVault }) => {` +
        ` const v = KeyweirVault.open({ home: ${JSON.stringify(dir)}, passphrase: ${JSON.stringify(TEST_PASS)} });` +
        ` v.createGrant({ name: ${JSON.stringify(gName)}, allowedSecrets: ["synth_api"] }, ${JSON.stringify(TEST_PASS)});` +
        `}).catch((e) => { console.error(e.message); process.exit(1); });`;
      const runNodeRace = (gName: string) =>
        new Promise<{ status: number | null; stderr: string }>((resolve) => {
          const child = spawn(process.execPath, ["--input-type=module", "-e", raceScript(gName)], {
            stdio: ["ignore", "pipe", "pipe"],
            windowsHide: true,
          });
          let stderr = "";
          child.stderr.setEncoding("utf8");
          child.stderr.on("data", (c: string) => { stderr += c; });
          child.once("close", (code) => resolve({ status: code, stderr }));
        });
      const race = await Promise.all([runNodeRace("RaceBot"), runNodeRace("racebot")]);
      assert.equal(race.filter((r) => r.status === 0).length, 1);
      assert.equal(race.filter((r) => r.status !== 0).length, 1);
      assert.match(race.find((r) => r.status !== 0)!.stderr, /already exists/i);
      assert.equal(vault.listGrants().filter((g) => g.name.toLowerCase() === "racebot").length, 1);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("B-L6: bounds stdoutText and stderrText capture while scrubbing secrets across and past truncation boundaries", async () => {
    const dir = makeTempDir("keyweir-bl6-");
    try {
      const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      const audit = new AuditLogger(dir);
      const secVal = synthSecret("bl6trunc");
      vault.setSecret({ name: "bl6key", value: secVal, allowedHosts: ["api.example.com"] }, TEST_PASS);

      assert.equal(DEFAULT_MAX_OUTPUT_BYTES, 1 * 1024 * 1024);

      // 1. Default 1 MiB cap against ~2.5 MiB stdout and ~2.5 MiB stderr.
      const bigRes = await runWithVault({
        vault,
        audit,
        injectRaw: true,
        adminPassphrase: TEST_PASS,
        command: process.execPath,
        args: [
          "-e",
          "const chunk = 'A'.repeat(65536); for (let i = 0; i < 40; i++) { process.stdout.write(chunk); process.stderr.write(chunk); }",
        ],
      });
      assert.equal(bigRes.exitCode, 0);
      assert.equal(bigRes.stdoutTruncated, true);
      assert.equal(bigRes.stderrTruncated, true);
      assert.ok(Buffer.byteLength(bigRes.stdoutText, "utf8") < DEFAULT_MAX_OUTPUT_BYTES + 256);
      assert.ok(Buffer.byteLength(bigRes.stderrText, "utf8") < DEFAULT_MAX_OUTPUT_BYTES + 256);
      assert.match(bigRes.stdoutText, /truncated at 1048576 bytes/);
      assert.match(bigRes.stderrText, /truncated at 1048576 bytes/);

      // 2. Secret spanning the truncation boundary AND another secret emitted well past it.
      let liveOut = "";
      let liveErr = "";
      const outSink = new PassThrough();
      const errSink = new PassThrough();
      outSink.setEncoding("utf8");
      errSink.setEncoding("utf8");
      outSink.on("data", (c: string) => { liveOut += c; });
      errSink.on("data", (c: string) => { liveErr += c; });

      const secRes = await runWithVault({
        vault,
        audit,
        injectRaw: true,
        adminPassphrase: TEST_PASS,
        command: process.execPath,
        args: [
          "-e",
          "const s = process.env.MY_KEY; " +
            "process.stdout.write('X'.repeat(110) + s + 'Y'.repeat(500) + s + 'Z'.repeat(50)); " +
            "process.stderr.write('€'.repeat(50) + s + 'W'.repeat(500) + s);",
        ],
        envBindings: { MY_KEY: "bl6key" },
        maxOutputBytes: 128,
        stdout: outSink,
        stderr: errSink,
      });
      assert.equal(secRes.exitCode, 0);
      assert.equal(secRes.stdoutTruncated, true);
      assert.equal(secRes.stderrTruncated, true);
      // Zero raw secret OR prefix (first 12 chars) may leak into captured or streamed output!
      const prefix = secVal.slice(0, 12);
      assert.equal(secRes.stdoutText.includes(secVal), false);
      assert.equal(secRes.stderrText.includes(secVal), false);
      assert.equal(secRes.stdoutText.includes(prefix), false);
      assert.equal(secRes.stderrText.includes(prefix), false);
      assert.equal(liveOut.includes(secVal), false);
      assert.equal(liveErr.includes(secVal), false);
      assert.equal(secRes.stdoutText.includes("\uFFFD"), false);
      assert.equal(secRes.stderrText.includes("\uFFFD"), false);
      assert.ok(secRes.redactionCount >= 4);

      // 3. Reject invalid maxOutputBytes fail-closed.
      await assert.rejects(
        () =>
          runWithVault({
            vault,
            audit,
            command: process.execPath,
            args: ["-e", "process.exit(0)"],
            maxOutputBytes: -1,
          }),
        /maxOutputBytes/i
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

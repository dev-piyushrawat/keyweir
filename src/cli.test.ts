import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { AuditLogger } from "./vault/audit.js";
import { KeyweirVault } from "./vault/store.js";
import { runWithVault } from "./runner/exec.js";

const FAST_SCRYPT = { N: 16384, r: 8, p: 1, keyLen: 32 } as const;
const TEST_PASS = "phase3-cli-passphrase-12345";
const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const CLI_JS = path.join(THIS_DIR, "cli.js");
const SAMPLE_OPENAPI = path.resolve(THIS_DIR, "..", "examples", "sample-openapi.json");

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function synthSecret(tag: string): string {
  return ["kw", "synth", tag, "7a6b5c4d3e2f1098"].join("-");
}

function runCli(
  args: string[],
  env: NodeJS.ProcessEnv,
  options?: { input?: string; timeout?: number }
) {
  return spawnSync(process.execPath, [CLI_JS, ...args], {
    env,
    input: options?.input,
    encoding: "utf8",
    timeout: options?.timeout ?? 15_000,
    windowsHide: true,
  });
}

describe("Audit Phase 3: allowedMethods Contract & CLI Hardening (B-M1, B-L1, B-L2, B-L3)", () => {
  it("keeps GET-only grants fail-closed against runWithVault() subprocess execution", async () => {
    const dir = makeTempDir("keyweir-methods-");
    try {
      const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      const audit = new AuditLogger(dir);
      vault.setSecret({ name: "synth_api", value: synthSecret("ro"), allowedHosts: ["api.example.com"] }, TEST_PASS);

      const roGrant = vault.createGrant({
        name: "http-get-only",
        allowedSecrets: ["synth_api"],
        allowedMethods: ["GET"],
        maxRequestsTotal: 5,
        maxBudgetUsd: 1,
      }, TEST_PASS);
      await assert.rejects(
        () =>
          runWithVault({
            vault,
            audit,
            injectRaw: true,
            adminPassphrase: TEST_PASS,
            command: process.execPath,
            args: ["-e", "process.exit(0)"],
            grantNameOrId: roGrant.grant.id,
          }),
        /method "POST" is not allowed/i
      );
      assert.equal(vault.getGrant(roGrant.grant.id)!.requestsUsed, 0);

      const postGrant = vault.createGrant({
        name: "http-post-ok",
        allowedSecrets: ["synth_api"],
        allowedMethods: ["POST"],
        maxRequestsTotal: 5,
        maxBudgetUsd: 1,
      }, TEST_PASS);
      const res = await runWithVault({
        vault,
        audit,
        injectRaw: true,
        adminPassphrase: TEST_PASS,
        command: process.execPath,
        args: ["-e", "process.exit(0)"],
        grantNameOrId: postGrant.grant.id,
      });
      assert.equal(res.exitCode, 0);
      assert.equal(vault.getGrant(postGrant.grant.id)!.requestsUsed, 1);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("B-M1: rejects unknown, missing, empty, duplicate, and malformed flags/ports while preserving valid syntax", () => {
    const dir = makeTempDir("keyweir-bm1-");
    try {
      const env = { ...process.env, KEYWEIR_HOME: dir, KEYWEIR_MASTER_KEY: TEST_PASS };
      const secA = synthSecret("enva");
      const secB = synthSecret("envb");

      // Valid help/version syntax.
      assert.equal(runCli(["--version"], env).status, 0);
      assert.equal(runCli(["-v"], env).status, 0);
      assert.equal(runCli(["--help"], env).status, 0);
      assert.equal(runCli(["-h"], env).status, 0);
      assert.equal(runCli(["grant", "create", "--help"], env).status, 0);
      assert.equal(runCli(["bridge", "init", "--help"], env).status, 0);
      assert.equal(runCli(["--bogus"], env).status, 1);
      assert.equal(runCli(["-x"], env).status, 1);
      assert.equal(runCli(["init", "--force=true"], env).status, 1);

      // Initialize vault and two synthetic secrets via library API (CLI set/grant create now require TTY passphrase).
      const initVault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      initVault.setSecret({ name: "sec_a", value: secA, allowedHosts: ["api.example.com"] }, TEST_PASS);
      initVault.setSecret({ name: "sec_b", value: secB, allowedHosts: ["api.example.com"] }, TEST_PASS);

      // Invalid grant flags must fail closed during CLI arg parsing without creating any grant.
      const badGrantCases: Array<[string[], RegExp]> = [
        [["grant", "create", "bad1", "--secrets", "sec_a", "--ttll", "1h"], /unknown flag/i],
        [["grant", "create", "bad2", "--secrets", "sec_a", "--bdget", "1"], /unknown flag/i],
        [["grant", "create", "bad3", "--secrets", "sec_a", "--ttl"], /requires a value/i],
        [["grant", "create", "bad4", "--secrets", "sec_a", "--ttl="], /must not be empty/i],
        [["grant", "create", "bad5", "--secrets", "sec_a", "--ttl", ""], /must not be empty/i],
        [["grant", "create", "bad6", "--secrets", "sec_a", "--ttl", "--rpm", "5"], /requires a value/i],
        [["grant", "create", "bad7", "--secrets", "sec_a", "--ttl", "0s"], /positive duration/i],
        [["grant", "create", "bad8", "--secrets", "sec_a", "--ttl", "-1h"], /invalid --ttl/i],
        [["grant", "create", "bad9", "--secrets", "sec_a", "--rpm="], /must not be empty/i],
        [["grant", "create", "bad10", "--secrets", "sec_a", "--rpm", ""], /must not be empty/i],
        [["grant", "create", "bad11", "--secrets", "sec_a", "--rpm", "1.5"], /integer/i],
        [["grant", "create", "bad12", "--secrets", "sec_a", "--rpm", "-5"], /invalid --rpm/i],
        [["grant", "create", "bad13", "--secrets", "sec_a", "--budget="], /must not be empty/i],
        [["grant", "create", "bad14", "--secrets", "sec_a", "--budget", "1e2"], /invalid --budget/i],
        [["grant", "create", "bad15", "--secrets", "sec_a", "--max-requests="], /must not be empty/i],
        [["grant", "create", "bad16", "--secrets", "sec_a", "--max-requests", "2.5"], /integer/i],
        [["grant", "create", "bad17", "--secrets", "sec_a", "--hosts", " , "], /non-empty entry/i],
        [["grant", "create", "bad18", "--secrets", "sec_a", "--rpm", "1", "--rpm", "2"], /duplicate flag/i],
      ];
      for (const [args, pattern] of badGrantCases) {
        const res = runCli(args, env);
        assert.equal(res.status, 1, `Expected failure for ${args.join(" ")}`);
        assert.match(res.stderr, pattern, `Unexpected stderr for ${args.join(" ")}: ${res.stderr}`);
      }

      // Non-interactive `grant create` must fail closed even with valid flags and KEYWEIR_MASTER_KEY.
      const nonTtyCreate = runCli(
        ["grant", "create", "zero-ok", "--secrets", "sec_a", "--rpm", "0", "--budget", "0", "--max-requests", "0", "--ttl", "30m"],
        env
      );
      assert.equal(nonTtyCreate.status, 1);
      assert.match(nonTtyCreate.stderr, /interactive|tty|passphrase/i);

      // Seed grants via library API with explicit passphrase and verify strict limit semantics.
      initVault.createGrant(
        { name: "zero-ok", allowedSecrets: ["sec_a"], maxRequestsPerMinute: 0, maxBudgetUsd: 0, maxRequestsTotal: 0, ttlSeconds: 1800 },
        TEST_PASS
      );
      initVault.createGrant(
        { name: "unlim-ok", allowedSecrets: ["sec_a", "sec_b"], maxRequestsPerMinute: "unlimited", maxBudgetUsd: 2.5, maxRequestsTotal: "unlimited", ttlSeconds: 86400 },
        TEST_PASS
      );

      const vault = KeyweirVault.open({ home: dir, passphrase: TEST_PASS });
      assert.equal(vault.listGrants().length, 2);
      const gZero = vault.getGrant("zero-ok")!;
      assert.equal(gZero.maxRequestsPerMinute, 0);
      assert.equal(gZero.unlimitedRpm, false);
      assert.equal(gZero.maxRequestsTotal, 0);
      assert.equal(gZero.unlimitedRequests, false);
      assert.equal(gZero.maxBudgetUsd, 0);
      assert.equal(gZero.unlimitedBudget, false);
      assert.ok(gZero.expiresAt !== null);

      const gUnlim = vault.getGrant("unlim-ok")!;
      assert.equal(gUnlim.unlimitedRpm, true);
      assert.equal(gUnlim.unlimitedRequests, true);
      assert.equal(gUnlim.maxBudgetUsd, 2.5);
      assert.equal(gUnlim.unlimitedBudget, false);

      // Invalid ports must fail fast (exit 1, never hang/bind listener).
      const badPortCases: string[][] = [
        ["proxy", "--port"],
        ["proxy", "--port="],
        ["proxy", "--port", "abc"],
        ["proxy", "--port", "0"],
        ["proxy", "--port", "65536"],
        ["proxy", "--port", "-1"],
        ["proxy", "--port", "4747.5"],
        ["proxy", "--port", "1e3"],
        ["ui", "--proxy-port", "0"],
        ["ui", "--port", "70000"],
        ["ui", "--proxy-port"],
      ];
      for (const args of badPortCases) {
        const res = runCli(args, env, { timeout: 3000 });
        assert.equal(res.status, 1, `Expected fast exit 1 for ${args.join(" ")} (got status=${res.status}, signal=${res.signal})`);
        assert.match(res.stderr, /requires a value|must not be empty|between 1 and 65535/i, res.stderr);
      }

      // Repeatable --env and comma-separated --env bind ephemeral proxy tokens (never raw keys) in default mode.
      const repEnv = runCli(
        [
          "run",
          "--grant",
          "unlim-ok",
          "--env",
          "VAR_A=sec_a",
          "--env",
          "VAR_B=kwref://sec_b",
          "--",
          process.execPath,
          "-e",
          "console.log(JSON.stringify({ aPrefix: (process.env.VAR_A||'').slice(0,6), bPrefix: (process.env.VAR_B||'').slice(0,6), hasProxy: !!process.env.KEYWEIR_PROXY_URL }))",
        ],
        env
      );
      assert.equal(repEnv.status, 0, repEnv.stderr);
      assert.equal(repEnv.stdout.includes(secA), false);
      assert.equal(repEnv.stdout.includes(secB), false);
      assert.match(repEnv.stdout, /"aPrefix":"kw_ag_"/);
      assert.match(repEnv.stdout, /"bPrefix":"kw_ag_"/);
      assert.match(repEnv.stdout, /"hasProxy":true/);

      // Malformed --env assignments must fail closed.
      const badEnvCases: string[][] = [
        ["run", "--grant", "unlim-ok", "--env", "BAD", "--", process.execPath, "-e", "process.exit(0)"],
        ["run", "--grant", "unlim-ok", "--env", "VAR_A=", "--", process.execPath, "-e", "process.exit(0)"],
        ["run", "--grant", "unlim-ok", "--env", "1BAD=sec_a", "--", process.execPath, "-e", "process.exit(0)"],
        ["run", "--grant", "unlim-ok", "--env", "VAR_A=sec_a,", "--", process.execPath, "-e", "process.exit(0)"],
        ["run", "--grant", "unlim-ok", "--env=", "--", process.execPath, "-e", "process.exit(0)"],
      ];
      for (const args of badEnvCases) {
        const res = runCli(args, env);
        assert.equal(res.status, 1, `Expected failure for ${args.join(" ")}`);
        assert.match(res.stderr, /--env/i, res.stderr);
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("B-L1: grant list --json never exposes tokenHash field or digest", () => {
    const dir = makeTempDir("keyweir-bl1-");
    try {
      const env = { ...process.env, KEYWEIR_HOME: dir, KEYWEIR_MASTER_KEY: TEST_PASS };
      const vBl1 = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      vBl1.setSecret({ name: "synth_api", value: synthSecret("bl1"), allowedHosts: ["api.example.com"] }, TEST_PASS);
      vBl1.createGrant({ name: "list-bot", allowedSecrets: ["synth_api"] }, TEST_PASS);

      const vault = KeyweirVault.open({ home: dir, passphrase: TEST_PASS });
      const storedHash = vault.getGrant("list-bot")!.tokenHash;
      assert.ok(storedHash.length === 64);

      const res = runCli(["grant", "list", "--json"], env);
      assert.equal(res.status, 0, res.stderr);
      assert.equal(res.stdout.includes("tokenHash"), false);
      assert.equal(res.stdout.includes(storedHash), false);
      const parsed = JSON.parse(res.stdout) as Array<Record<string, unknown>>;
      assert.equal(parsed.length, 1);
      assert.equal("tokenHash" in parsed[0]!, false);
      assert.equal(parsed[0]!.name, "list-bot");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("B-L2: audit verify prints res.note and distinguishes missing files from an intact log", () => {
    const dir = makeTempDir("keyweir-bl2-");
    try {
      const env = { ...process.env, KEYWEIR_HOME: dir, KEYWEIR_MASTER_KEY: TEST_PASS };

      // 1. Missing both audit.jsonl and .audit.anchor must NOT print INTACT and MUST print Note.
      const emptyRes = runCli(["audit", "verify"], env);
      assert.equal(emptyRes.status, 0, emptyRes.stderr);
      assert.equal(emptyRes.stdout.includes("INTACT:"), false);
      assert.match(emptyRes.stdout, /NO AUDIT LOG:/);
      assert.match(emptyRes.stdout, /Note:.*No audit log or anchor file is present/i);

      // 2. Non-empty intact log prints INTACT plus Note about local key locality.
      assert.equal(runCli(["init"], env).status, 0);
      const intactRes = runCli(["audit", "verify"], env);
      assert.equal(intactRes.status, 0, intactRes.stderr);
      assert.match(intactRes.stdout, /INTACT: HMAC audit chain verified across 1 event\(s\)\./);
      assert.match(intactRes.stdout, /Note:.*external immutable store/i);

      // 3. Deleted audit.jsonl while .audit.anchor remains -> exit 1 TAMPERED.
      const logPath = path.join(dir, "audit.jsonl");
      const anchorPath = path.join(dir, ".audit.anchor");
      const savedLog = fs.readFileSync(logPath);
      fs.unlinkSync(logPath);
      const missingLogRes = runCli(["audit", "verify"], env);
      assert.equal(missingLogRes.status, 1);
      assert.match(missingLogRes.stderr, /TAMPERED:.*deleted/i);

      // 4. Restore log, delete .audit.anchor -> exit 1 TAMPERED.
      fs.writeFileSync(logPath, savedLog);
      fs.unlinkSync(anchorPath);
      const missingAnchorRes = runCli(["audit", "verify"], env);
      assert.equal(missingAnchorRes.status, 1);
      assert.match(missingAnchorRes.stderr, /TAMPERED:.*anchor/i);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("B-L3: bridge init and bridge from-openapi refuse silent overwrites without --force", () => {
    const dir = makeTempDir("keyweir-bl3-");
    try {
      const env = { ...process.env, KEYWEIR_HOME: dir, KEYWEIR_MASTER_KEY: TEST_PASS };
      const initOut = path.join(dir, "blender.bridge.json");
      const apiOut = path.join(dir, "api.bridge.json");

      // Invalid template rejected.
      const badTpl = runCli(["bridge", "init", "--template", "nonexistent", "--out", initOut], env);
      assert.equal(badTpl.status, 1);
      assert.match(badTpl.stderr, /unknown bridge template/i);

      // Missing output path succeeds.
      const initNew = runCli(["bridge", "init", "--template", "blender-headless", "--out", initOut], env);
      assert.equal(initNew.status, 0, initNew.stderr);
      assert.equal(fs.existsSync(initOut), true);

      // Existing file refused without --force and marker preserved.
      const marker = '{"marker":"keep-me"}\n';
      fs.writeFileSync(initOut, marker, "utf8");
      const initRefused = runCli(["bridge", "init", "--template", "godot-cli", "--out", initOut], env);
      assert.equal(initRefused.status, 1);
      assert.match(initRefused.stderr, /already exists.*--force/i);
      assert.equal(fs.readFileSync(initOut, "utf8"), marker);

      // --force explicitly overwrites.
      const initForce = runCli(["bridge", "init", "--template", "godot-cli", "--out", initOut, "--force"], env);
      assert.equal(initForce.status, 0, initForce.stderr);
      assert.match(fs.readFileSync(initOut, "utf8"), /godot-gamedev-bridge/);

      // Same contract for bridge from-openapi.
      const apiNew = runCli(["bridge", "from-openapi", SAMPLE_OPENAPI, "--secret", "meshy", "--out", apiOut], env);
      assert.equal(apiNew.status, 0, apiNew.stderr);
      assert.equal(fs.existsSync(apiOut), true);

      fs.writeFileSync(apiOut, marker, "utf8");
      const apiRefused = runCli(["bridge", "from-openapi", SAMPLE_OPENAPI, "--secret", "meshy", "--out", apiOut], env);
      assert.equal(apiRefused.status, 1);
      assert.match(apiRefused.stderr, /already exists.*--force/i);
      assert.equal(fs.readFileSync(apiOut, "utf8"), marker);

      const apiForce = runCli(["bridge", "from-openapi", SAMPLE_OPENAPI, "--secret", "meshy", "--out", apiOut, "--force"], env);
      assert.equal(apiForce.status, 0, apiForce.stderr);
      assert.equal(fs.readFileSync(apiOut, "utf8").includes("keep-me"), false);
      assert.match(fs.readFileSync(apiOut, "utf8"), /createTextTo3d/i);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

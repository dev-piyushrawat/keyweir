import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { AuditLogger } from "./vault/audit.js";
import { KeyweirVault, normalizeHandleName } from "./vault/store.js";
import { BridgeRunner } from "./bridge/runner.js";
import type { BridgeManifest } from "./bridge/manifest.js";
import { runWithVault } from "./runner/exec.js";
import { matchesKnownSecretPattern, scrubErrorText } from "./security/scrub.js";

const FAST_SCRYPT = { N: 16384, r: 8, p: 1, keyLen: 32 } as const;
const TEST_PASS = "phase-a-remediation-pass-12345";
const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const CLI_JS = path.join(THIS_DIR, "cli.js");

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function synthOpenAiKey(tag: string): string {
  return ["sk", "proj", `${tag}9K2mP7xQ4vL8wR3zT1nB6cF5`].join("-");
}

function synthGoogleKey(tag: string): string {
  return ["AIza", `${tag}9K2mP7xQ4vL8wR3zT1nB6cF5jH0dY12`].join("");
}

describe("v0.2.0 Phase A Regressions: EXT-6, EXT-7 & EXT-1d", () => {
  it("EXT-6: resolves bare executables from non-cwd PATH even without allowedExecutables and supports CLI --allowed-executables", async () => {
    const dir = makeTempDir("keyweir-ext6-");
    try {
      const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      const audit = new AuditLogger(dir);
      const ws = path.join(dir, "ws");
      fs.mkdirSync(ws, { recursive: true });

      // Drop a harmless bare executable strictly inside cwd (not on PATH).
      const fakeName = process.platform === "win32" ? "kw_phasea_cwd_only" : "kw_phasea_cwd_only";
      if (process.platform === "win32") {
        const sysRoot = process.env.SystemRoot || process.env.WINDIR || "C:\\Windows";
        fs.copyFileSync(
          path.join(sysRoot, "System32", "whoami.exe"),
          path.join(ws, `${fakeName}.exe`)
        );
      } else {
        const p = path.join(ws, fakeName);
        fs.writeFileSync(p, "#!/bin/sh\necho hi\n", { mode: 0o755 });
      }

      const manifest: BridgeManifest = {
        version: 1,
        name: "ext6-test",
        description: "Test bare executable non-cwd resolution",
        workspaceRoot: ".",
        tools: [
          {
            name: "run_cwd_only",
            description: "Attempts to run a bare binary located solely inside cwd.",
            params: {},
            action: { kind: "command", executable: fakeName, args: [] },
          },
        ],
      };

      // Construct BridgeRunner with NO validateOptions (same as default CLI `mcp --bridge`).
      const runner = new BridgeRunner(manifest, ws);
      const res = await runner.execute({ toolName: "run_cwd_only", args: {}, vault, audit });
      assert.equal(res.ok, false);
      assert.match(res.error ?? "", /non-cwd PATH/i);

      // Verify CLI `keyweir mcp --bridge ... --allowed-executables` blocks unapproved manifests,
      // and after approval enforces the executable allowlist.
      const manifestPath = path.join(dir, "ext6.bridge.json");
      fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
      const { approveBridgeFile } = await import("./bridge/approvals.js");
      approveBridgeFile({ filePath: manifestPath, kind: "manifest", vault, adminPassphrase: TEST_PASS, home: dir });
      const grant = vault.createGrant({
        name: "ext6-g",
        allowedSecrets: [vault.setSecret({ name: "dummy", value: synthOpenAiKey("Ext6D") }, TEST_PASS).name],
      }, TEST_PASS);
      const env = { ...process.env, KEYWEIR_HOME: dir, KEYWEIR_MASTER_KEY: TEST_PASS };
      const cliRes = spawnSync(
        process.execPath,
        [CLI_JS, "mcp", "--grant", grant.grant.name, "--bridge", manifestPath, "--allowed-executables", "blender"],
        { env, encoding: "utf8", input: "", timeout: 10_000, windowsHide: true }
      );
      assert.notEqual(cliRes.status, 0);
      assert.match(cliRes.stderr ?? "", /not allowed|allowedExecutables|not authorized/i);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("EXT-7: rejects secret-shaped handle names, redacts CLI error echoes, and scrubs error messages", async () => {
    const dir = makeTempDir("keyweir-ext7-");
    try {
      const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      const audit = new AuditLogger(dir);
      const sk = synthOpenAiKey("Ext7");
      const gkey = synthGoogleKey("Ext7");
      const customSecret = "CustomNonPatternVaultToken_987654321!";
      vault.setSecret({ name: "custom_tok", value: customSecret }, TEST_PASS);

      assert.equal(matchesKnownSecretPattern(sk), true);
      assert.equal(matchesKnownSecretPattern(gkey), true);
      assert.equal(matchesKnownSecretPattern("openai"), false);

      // Handle validation catches both mixed-case and uppercase-prefix keys before lowercasing.
      for (const bad of [sk, `kwref://${sk}`, gkey]) {
        assert.throws(
          () => normalizeHandleName(bad),
          (err: unknown) => {
            const msg = err instanceof Error ? err.message : String(err);
            return msg.includes("redacted") && !msg.includes(sk) && !msg.includes(gkey);
          }
        );
      }

      // runWithVault rejects secret-shaped envBinding handles without echoing raw or lowercased value.
      await assert.rejects(
        () =>
          runWithVault({
            vault,
            audit,
            injectRaw: true,
            adminPassphrase: TEST_PASS,
            command: process.execPath,
            args: ["-e", "process.exit(0)"],
            envBindings: { API_KEY: sk },
          }),
        (err: unknown) => {
          const msg = err instanceof Error ? err.message : String(err);
          return msg.includes("redacted") && !msg.toLowerCase().includes(sk.toLowerCase());
        }
      );

      // CLI `run --env`, `grant revoke`, and `set` must never echo or persist secret-shaped handle names.
      const env = { ...process.env, KEYWEIR_HOME: dir, KEYWEIR_MASTER_KEY: TEST_PASS };
      const rRun = spawnSync(
        process.execPath,
        [CLI_JS, "run", "--grant", "ext7-dummy", "--env", `API_KEY=${sk}`, "--", process.execPath, "-e", "0"],
        { env, encoding: "utf8", windowsHide: true }
      );
      assert.notEqual(rRun.status, 0);
      assert.equal((rRun.stderr ?? "").toLowerCase().includes(sk.toLowerCase()), false);

      const rRevoke = spawnSync(process.execPath, [CLI_JS, "grant", "revoke", sk], {
        env,
        encoding: "utf8",
        windowsHide: true,
      });
      assert.notEqual(rRevoke.status, 0);
      assert.equal((rRevoke.stderr ?? "").includes(sk), false);

      const rSet = spawnSync(process.execPath, [CLI_JS, "set", sk, "--value-stdin"], {
        env,
        input: "placeholder-value-1234",
        encoding: "utf8",
        windowsHide: true,
      });
      assert.notEqual(rSet.status, 0);
      assert.equal((rSet.stderr ?? "").toLowerCase().includes(sk.toLowerCase()), false);
      assert.equal(vault.listSecrets().length, 1);

      // scrubErrorText scrubs live vault secrets, known patterns, and survives throwing providers.
      const scrubbedLive = scrubErrorText(
        new Error(`Boom: ${customSecret} and ${sk}`),
        () => vault.getAllSecretsInternal()
      );
      assert.equal(scrubbedLive.includes(customSecret), false);
      assert.equal(scrubbedLive.includes(sk), false);

      const scrubbedThrowing = scrubErrorText(new Error(`Leak: ${sk}`), () => {
        throw new Error("vault unavailable");
      });
      assert.equal(scrubbedThrowing.includes(sk), false);
      assert.match(scrubbedThrowing, /REDACTED/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("EXT-1d: terminates child process tree (grandchild processes) on timeout", async () => {
    const dir = makeTempDir("keyweir-ext1d-");
    try {
      const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      const audit = new AuditLogger(dir);
      const pidFile = path.join(dir, "grandchild.pid");
      const beatFile = path.join(dir, "heartbeat.log");

      const parentCode =
        `const { spawn } = require('node:child_process');` +
        `const fs = require('node:fs');` +
        `const gcCode = "const fs=require('node:fs');fs.writeFileSync(" + JSON.stringify(${JSON.stringify(pidFile)}) + ",String(process.pid));setInterval(()=>fs.appendFileSync(" + JSON.stringify(${JSON.stringify(beatFile)}) + ",'x'),50);";` +
        `const gc = spawn(process.execPath, ['-e', gcCode], { stdio: 'ignore' });` +
        `setInterval(() => {}, 1000);`;

      await assert.rejects(
        () =>
          runWithVault({
            vault,
            audit,
            injectRaw: true,
            adminPassphrase: TEST_PASS,
            command: process.execPath,
            args: ["-e", parentCode],
            timeoutMs: 600,
          }),
        /timed out/i
      );

      assert.equal(fs.existsSync(pidFile), true, "Expected grandchild PID file to be written before timeout");
      const gcPid = Number.parseInt(fs.readFileSync(pidFile, "utf8").trim(), 10);
      assert.ok(Number.isInteger(gcPid) && gcPid > 0);

      // Give OS a brief beat to finish reaping the killed process, then confirm dead + heartbeat stopped.
      await new Promise((r) => setTimeout(r, 150));
      let alive = true;
      try {
        process.kill(gcPid, 0);
      } catch {
        alive = false;
      }
      assert.equal(alive, false, `Expected grandchild PID ${gcPid} to be terminated after timeout`);

      const sizeAfterKill = fs.existsSync(beatFile) ? fs.statSync(beatFile).size : 0;
      await new Promise((r) => setTimeout(r, 250));
      const sizeLater = fs.existsSync(beatFile) ? fs.statSync(beatFile).size : 0;
      assert.equal(sizeLater, sizeAfterKill, "Expected grandchild heartbeat to stop advancing after timeout");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

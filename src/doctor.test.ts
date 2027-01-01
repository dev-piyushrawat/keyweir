import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { KeyweirVault, saveDeviceKey } from "./vault/store.js";
import { AuditLogger } from "./vault/audit.js";
import { KeyweirProxyServer } from "./proxy/server.js";

const FAST_SCRYPT = { N: 16384, r: 8, p: 1, keyLen: 32 } as const;
const TEST_PASS = "task3-doctor-passphrase-12345";
const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const CLI_JS = path.join(THIS_DIR, "cli.js");

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("Task 3: doctor command and separate-user proxy isolation", () => {
  it("warns when KEYWEIR_MASTER_KEY is set or trusted-device unlock (.device.key) is enabled", () => {
    const dir = makeTempDir("kw-t3-doc-");
    try {
      KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      const audit = new AuditLogger(dir);
      audit.log({ kind: "vault_op", detail: "init" });

      // 1. Clean environment without KEYWEIR_MASTER_KEY and without .device.key.
      const cleanEnv: NodeJS.ProcessEnv = { ...process.env, KEYWEIR_HOME: dir };
      delete cleanEnv.KEYWEIR_MASTER_KEY;
      const cleanRes = spawnSync(process.execPath, [CLI_JS, "doctor", "--json"], {
        env: cleanEnv,
        encoding: "utf8",
        windowsHide: true,
        timeout: 10_000,
      });
      assert.equal(cleanRes.status, 0, cleanRes.stderr);
      const cleanReport = JSON.parse(cleanRes.stdout) as {
        checks: Array<{ id: string; status: string; message: string }>;
      };
      assert.equal(cleanReport.checks.find((c) => c.id === "env-master-key")?.status, "ok");
      assert.equal(cleanReport.checks.find((c) => c.id === "device-key")?.status, "ok");

      // 2. KEYWEIR_MASTER_KEY set -> warning!
      const envWarnRes = spawnSync(process.execPath, [CLI_JS, "doctor", "--json"], {
        env: { ...cleanEnv, KEYWEIR_MASTER_KEY: TEST_PASS },
        encoding: "utf8",
        windowsHide: true,
        timeout: 10_000,
      });
      assert.equal(envWarnRes.status, 0, envWarnRes.stderr);
      assert.equal(envWarnRes.stdout.includes(TEST_PASS), false, "doctor must NEVER print passphrase value");
      const envReport = JSON.parse(envWarnRes.stdout) as {
        checks: Array<{ id: string; status: string; message: string }>;
      };
      assert.equal(envReport.checks.find((c) => c.id === "env-master-key")?.status, "warn");

      // 3. Trusted-device key (.device.key) enabled -> warning!
      try {
        saveDeviceKey(TEST_PASS, dir);
      } catch (err) {
        // Headless Linux CI lacks D-Bus/secret-tool; write a non-plaintext keyring
        // marker with mode 0600 so doctor's warn branch is still verified.
        if (process.platform === "linux" && err instanceof Error && /No OS keyring/i.test(err.message)) {
          fs.writeFileSync(path.join(dir, ".device.key"), "keychain:keyweir-vault-000000000000", {
            encoding: "utf8",
            mode: 0o600,
          });
        } else {
          throw err;
        }
      }
      const dkRes = spawnSync(process.execPath, [CLI_JS, "doctor", "--json"], {
        env: cleanEnv,
        encoding: "utf8",
        windowsHide: true,
        timeout: 10_000,
      });
      assert.equal(dkRes.status, 0, dkRes.stderr);
      const dkReport = JSON.parse(dkRes.stdout) as {
        checks: Array<{ id: string; status: string; message: string }>;
      };
      assert.equal(dkReport.checks.find((c) => c.id === "device-key")?.status, "warn");

      // 4. Plaintext legacy .device.key -> high-severity fail/warn!
      fs.writeFileSync(path.join(dir, ".device.key"), "plain:legacy-secret-pass-999", "utf8");
      const plainRes = spawnSync(process.execPath, [CLI_JS, "doctor", "--json"], {
        env: cleanEnv,
        encoding: "utf8",
        windowsHide: true,
        timeout: 10_000,
      });
      assert.notEqual(plainRes.status, 0);
      assert.equal(plainRes.stdout.includes("legacy-secret-pass-999"), false);
      const plainReport = JSON.parse(plainRes.stdout) as {
        checks: Array<{ id: string; status: string; message: string }>;
      };
      assert.equal(plainReport.checks.find((c) => c.id === "device-key")?.status, "fail");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("allows an isolated agent process with no KEYWEIR_HOME to use the loopback proxy using only a scoped grant token", async () => {
    const dir = makeTempDir("kw-t3-iso-");
    const agentDir = makeTempDir("kw-t3-agent-");
    const http = await import("node:http");
    const mockUpstream = http.createServer((req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ seenAuthPrefix: String(req.headers.authorization ?? "").slice(0, 10) }));
    });
    await new Promise<void>((r) => mockUpstream.listen(0, "127.0.0.1", () => r()));
    const upPort = (mockUpstream.address() as { port: number }).port;
    try {
      const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      const audit = new AuditLogger(dir);
      const realKey = ["sk", "proj", "IsoAgentSecret_9988776655443322"].join("-");
      vault.setSecret({ name: "openai", value: realKey, allowedHosts: ["127.0.0.1"] }, TEST_PASS);
      const { rawToken } = vault.createGrant(
        { name: "isolated-agent", allowedSecrets: ["openai"], allowedHosts: ["127.0.0.1"], maxRequestsTotal: 2 },
        TEST_PASS
      );
      const proxy = new KeyweirProxyServer({
        vault,
        audit,
        port: 0,
        allowPrivateForTests: true,
        allowHttpForTests: true,
        upstreamOverridesForTests: { openai: `http://127.0.0.1:${upPort}` },
      });
      const info = await proxy.start();
      try {
        // Spawn an agent process in a separate directory with NO KEYWEIR_HOME and NO KEYWEIR_MASTER_KEY.
        const agentEnv: NodeJS.ProcessEnv = {
          PATH: process.env.PATH,
          SystemRoot: process.env.SystemRoot,
          TEMP: process.env.TEMP,
          TMP: process.env.TMP,
          OPENAI_BASE_URL: `${info.url}/v1/proxy/openai/v1`,
          OPENAI_API_KEY: rawToken,
        };
        const agentRes = await new Promise<{ status: number | null; stdout: string; stderr: string }>((resolve) => {
          const child = spawn(
            process.execPath,
            [
              "-e",
              `fetch(process.env.OPENAI_BASE_URL + "/models", { headers: { authorization: "Bearer " + process.env.OPENAI_API_KEY } }).then(async r => { console.log(JSON.stringify({ status: r.status, body: await r.text() })); }).catch(e => { console.error(e); process.exit(1); });`,
            ],
            { cwd: agentDir, env: agentEnv, stdio: ["ignore", "pipe", "pipe"], windowsHide: true }
          );
          let stdout = "";
          let stderr = "";
          child.stdout.setEncoding("utf8");
          child.stderr.setEncoding("utf8");
          child.stdout.on("data", (c: string) => { stdout += c; });
          child.stderr.on("data", (c: string) => { stderr += c; });
          child.once("close", (code) => resolve({ status: code, stdout, stderr }));
        });
        assert.equal(agentRes.status, 0, agentRes.stderr);
        const parsed = JSON.parse(agentRes.stdout.trim()) as { status: number; body: string };
        assert.equal(parsed.status, 200);
        assert.equal(parsed.body.includes(realKey), false);
        assert.equal(parsed.body.includes("Bearer sk-"), true);
      } finally {
        await proxy.stop();
      }
    } finally {
      await new Promise<void>((r) => mockUpstream.close(() => r()));
      fs.rmSync(dir, { recursive: true, force: true });
      fs.rmSync(agentDir, { recursive: true, force: true });
    }
  });
});

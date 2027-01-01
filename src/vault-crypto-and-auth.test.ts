import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import { KeyweirVault } from "./vault/store.js";
import { AuditLogger } from "./vault/audit.js";
import { runWithVault } from "./runner/exec.js";
import { KeyweirProxyServer } from "./proxy/server.js";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("Phase 1 Security Regressions: C-1 & C-2", () => {
  it("C-1: strips KEYWEIR_MASTER_KEY, KEYWEIR_HOME, and unrelated secrets from subprocess env", async () => {
    const dir = makeTempDir("keyweir-c1-");
    const prevMaster = process.env.KEYWEIR_MASTER_KEY;
    const prevHome = process.env.KEYWEIR_HOME;
    const prevOther = process.env.UNRELATED_API_KEY;
    try {
      process.env.KEYWEIR_MASTER_KEY = "SuperSecretMasterPassphrase_C1";
      process.env.KEYWEIR_HOME = dir;
      process.env.UNRELATED_API_KEY = ["unrelated", "parent", "val", "c1"].join("_");

      const vault = KeyweirVault.init({
        home: dir,
        passphrase: process.env.KEYWEIR_MASTER_KEY,
        scryptParams: { N: 16384, r: 8, p: 1, keyLen: 32 },
      });
      const openaiVal = ["sk", "proj", "C1_ALLOWED_OPENAI_9988776655443322"].join("-");
      vault.setSecret({ name: "openai", value: openaiVal }, process.env.KEYWEIR_MASTER_KEY);
      vault.createGrant({ name: "limited", allowedSecrets: ["openai"] }, process.env.KEYWEIR_MASTER_KEY);
      const audit = new AuditLogger(dir);

      const res = await runWithVault({
        vault,
        audit,
        grantNameOrId: "limited",
        injectRaw: true,
        adminPassphrase: process.env.KEYWEIR_MASTER_KEY,
        command: process.execPath,
        args: [
          "-e",
          "console.log(JSON.stringify({ master: process.env.KEYWEIR_MASTER_KEY ?? null, home: process.env.KEYWEIR_HOME ?? null, other: process.env.UNRELATED_API_KEY ?? null, bound: !!process.env.OPENAI_API_KEY }))",
        ],
        envBindings: { OPENAI_API_KEY: "openai" },
      });
      assert.equal(res.exitCode, 0);
      const parsed = JSON.parse(res.stdoutText.trim()) as {
        master: string | null;
        home: string | null;
        other: string | null;
        bound: boolean;
      };
      assert.equal(parsed.master, null);
      assert.equal(parsed.home, null);
      assert.equal(parsed.other, null);
      assert.equal(parsed.bound, true);

      // Even if explicitly placed in extraEnv, KEYWEIR_MASTER_KEY is still refused.
      await assert.rejects(() =>
        runWithVault({
          vault,
          audit,
          injectRaw: true,
          adminPassphrase: process.env.KEYWEIR_MASTER_KEY,
          command: process.execPath,
          args: ["-e", "console.log(1)"],
          envBindings: { KEYWEIR_MASTER_KEY: "openai" },
        })
      );
    } finally {
      if (prevMaster === undefined) delete process.env.KEYWEIR_MASTER_KEY;
      else process.env.KEYWEIR_MASTER_KEY = prevMaster;
      if (prevHome === undefined) delete process.env.KEYWEIR_HOME;
      else process.env.KEYWEIR_HOME = prevHome;
      if (prevOther === undefined) delete process.env.UNRELATED_API_KEY;
      else process.env.UNRELATED_API_KEY = prevOther;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("C-2: reloads external halt/revocation immediately and preserves updates across dual KeyweirVault instances", async () => {
    const dir = makeTempDir("keyweir-c2-");
    const mockUpstream = http.createServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((r) => mockUpstream.listen(0, "127.0.0.1", () => r()));
    const port = (mockUpstream.address() as { port: number }).port;

    try {
      const vaultA = KeyweirVault.init({
        home: dir,
        passphrase: "test-master-pass-123",
        scryptParams: { N: 16384, r: 8, p: 1, keyLen: 32 },
      });
      const apiVal = ["sk", "proj", "C2_SYNC_TEST_SECRET_1122334455667788"].join("-");
      vaultA.setSecret({
        name: "openai",
        value: apiVal,
        allowedHosts: ["127.0.0.1"],
      }, "test-master-pass-123");
      const { grant, rawToken } = vaultA.createGrant({
        name: "worker",
        allowedSecrets: ["openai"],
        allowedHosts: ["127.0.0.1"],
      }, "test-master-pass-123");
      const audit = new AuditLogger(dir);

      const proxy = new KeyweirProxyServer({
        vault: vaultA,
        audit,
        port: 0,
        allowPrivateForTests: true,
        allowHttpForTests: true,
        upstreamOverridesForTests: { openai: `http://127.0.0.1:${port}` },
      });
      const started = await proxy.start();

      try {
        // Open independent second vault instance simulating another CLI process.
        const vaultB = KeyweirVault.open({ home: dir, passphrase: "test-master-pass-123" });

        // First request succeeds.
        const ok1 = await fetch(`${started.url}/v1/proxy/openai/v1/test`, {
          headers: { authorization: `Bearer ${rawToken}` },
        });
        assert.equal(ok1.status, 200);

        // Process B revokes the grant -> running proxy (holding vaultA) must block immediately!
        assert.equal(vaultB.revokeGrant(grant.id), true);
        const blockedRevoke = await fetch(`${started.url}/v1/proxy/openai/v1/test`, {
          headers: { authorization: `Bearer ${rawToken}` },
        });
        assert.equal(blockedRevoke.status, 403);

        // Process A writing unrelated usage must NOT erase B's revocation.
        vaultA.recordGrantUsage(grant.id, 0, 0.01);
        assert.equal(vaultB.getGrant(grant.id)?.revoked, true);

        // Mint second grant on B, verify A accepts it, then halt from B -> A returns 503 immediately!
        const { rawToken: token2 } = vaultB.createGrant({
          name: "worker-2",
          allowedSecrets: ["openai"],
          allowedHosts: ["127.0.0.1"],
        }, "test-master-pass-123");
        const ok2 = await fetch(`${started.url}/v1/proxy/openai/v1/test`, {
          headers: { authorization: `Bearer ${token2}` },
        });
        assert.equal(ok2.status, 200);

        vaultB.setKillSwitch(true, "external CLI halt");
        const halted = await fetch(`${started.url}/v1/proxy/openai/v1/test`, {
          headers: { authorization: `Bearer ${token2}` },
        });
        assert.equal(halted.status, 503);
      } finally {
        await proxy.stop();
      }
    } finally {
      await new Promise<void>((r) => mockUpstream.close(() => r()));
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

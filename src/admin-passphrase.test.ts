import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { AuditLogger } from "./vault/audit.js";
import { KeyweirVault } from "./vault/store.js";
import { KeyweirUiServer } from "./ui/server.js";
import { KeyweirMcpServer } from "./mcp/server.js";
import { syncClientConfig } from "./sync/clients.js";

const FAST_SCRYPT = { N: 16384, r: 8, p: 1, keyLen: 32 } as const;
const TEST_PASS = "task2-admin-passphrase-12345";
const WRONG_PASS = "wrong-admin-passphrase-99999";
const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const CLI_JS = path.join(THIS_DIR, "cli.js");

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function synthKey(tag: string): string {
  return ["sk", "proj", `${tag}9K2mP7xQ4vL8wR3zT1nB6cF5`].join("-");
}

describe("Task 2: Passphrase protection for widening actions", () => {
  it("library exports require valid adminPassphrase for widening actions while keeping halt & revoke easy", () => {
    const dir = makeTempDir("kw-t2-lib-");
    const prevMaster = process.env.KEYWEIR_MASTER_KEY;
    try {
      process.env.KEYWEIR_MASTER_KEY = TEST_PASS;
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

      // Every widening/destructive method must fail without the explicit valid passphrase.
      assert.throws(() => (vault as unknown as { setSecret: (o: unknown) => void }).setSecret({ name: "openai", value: synthKey("T2a") }), /passphrase/i);
      assert.throws(() => (vault as unknown as { setSecret: (o: unknown, p?: string) => void }).setSecret({ name: "openai", value: synthKey("T2a") }, WRONG_PASS), /passphrase/i);

      vault.setSecret({ name: "openai", value: synthKey("T2a") }, TEST_PASS);

      assert.throws(() => (vault as unknown as { createGrant: (o: unknown) => void }).createGrant({ name: "g1", allowedSecrets: ["openai"] }), /passphrase/i);
      assert.throws(() => (vault as unknown as { createGrant: (o: unknown, p?: string) => void }).createGrant({ name: "g1", allowedSecrets: ["openai"] }, WRONG_PASS), /passphrase/i);

      const { grant } = vault.createGrant({ name: "g1", allowedSecrets: ["openai"] }, TEST_PASS);

      // Halt must stay easy (no passphrase required).
      vault.setKillSwitch(true, "emergency halt");
      assert.equal(vault.getSettings().killSwitch, true);

      // Resume requires valid passphrase.
      assert.throws(() => vault.setKillSwitch(false), /passphrase/i);
      assert.throws(() => vault.setKillSwitch(false, undefined, WRONG_PASS), /passphrase/i);
      assert.equal(vault.getSettings().killSwitch, true);
      vault.setKillSwitch(false, undefined, TEST_PASS);
      assert.equal(vault.getSettings().killSwitch, false);

      // Revoke must stay easy (no passphrase required).
      assert.equal(vault.revokeGrant(grant.id), true);
      assert.equal(vault.getGrant(grant.id)?.revoked, true);

      // Delete grant / delete secret / rotate passphrase require valid passphrase.
      assert.throws(() => (vault as unknown as { deleteGrant: (id: string) => void }).deleteGrant(grant.id), /passphrase/i);
      assert.throws(() => (vault as unknown as { deleteSecret: (n: string) => void }).deleteSecret("openai"), /passphrase/i);
      assert.throws(() => (vault as unknown as { rotateMasterPassphrase: (n: string) => void }).rotateMasterPassphrase("new-passphrase-123456"), /passphrase/i);

      assert.equal(vault.deleteGrant(grant.id, TEST_PASS), true);
      assert.equal(vault.deleteSecret("openai", TEST_PASS), true);
      vault.rotateMasterPassphrase("new-passphrase-123456", false, TEST_PASS);
      assert.equal(vault.verifyPassphrase("new-passphrase-123456"), true);

      // syncClientConfig migration writing secrets must fail without adminPassphrase (even with a covering grant).
      const cfg = path.join(dir, "claude.json");
      fs.writeFileSync(cfg, JSON.stringify({
        mcpServers: {
          s: { command: "node", args: [], env: { OPENAI_API_KEY: synthKey("T2Sync") } },
        },
      }));
      const origGetGrant = vault.getGrant.bind(vault);
      vault.getGrant = (name: string) =>
        name === "t2-sync-grant"
          ? {
              id: "gr_t2_sync",
              name: "t2-sync-grant",
              tokenHash: "0".repeat(64),
              tokenHint: "kw_ag_t2",
              allowedSecrets: ["s_openai"],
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
          : origGetGrant(name);
      try {
        assert.throws(
          () => syncClientConfig({ clientLabel: "Test", configPath: cfg, serverKey: "mcpServers", vault, migratePlaintext: true, grantName: "t2-sync-grant", keyweirHome: dir }),
          /passphrase/i
        );
      } finally {
        vault.getGrant = origGetGrant;
      }
    } finally {
      if (prevMaster === undefined) delete process.env.KEYWEIR_MASTER_KEY;
      else process.env.KEYWEIR_MASTER_KEY = prevMaster;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("CLI rejects widening commands without interactive TTY passphrase even with KEYWEIR_MASTER_KEY and .device.key", () => {
    const dir = makeTempDir("kw-t2-cli-");
    try {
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
      vault.setSecret({ name: "openai", value: synthKey("T2Cli") }, TEST_PASS);
      vault.createGrant({ name: "g-cli", allowedSecrets: ["openai"] }, TEST_PASS);

      const env = { ...process.env, KEYWEIR_HOME: dir, KEYWEIR_MASTER_KEY: TEST_PASS };
      const blockedCmds: Array<[string[], string?]> = [
        [["set", "second", "--value-stdin"], `${synthKey("T2Sec")}\n`],
        [["rm", "openai"], undefined],
        [["grant", "create", "evil", "--secrets", "openai"], undefined],
        [["resume"], undefined],
      ];
      for (const [args, input] of blockedCmds) {
        const res = spawnSync(process.execPath, [CLI_JS, ...args], {
          env,
          input,
          encoding: "utf8",
          windowsHide: true,
          timeout: 10_000,
        });
        assert.notEqual(res.status, 0, `Expected ${args.join(" ")} to fail without TTY passphrase`);
        assert.match(res.stderr, /interactive|tty|passphrase/i, res.stderr);
      }

      // Halt and grant revoke still succeed non-interactively!
      const haltRes = spawnSync(process.execPath, [CLI_JS, "halt", "--reason", "test"], {
        env,
        encoding: "utf8",
        windowsHide: true,
        timeout: 10_000,
      });
      assert.equal(haltRes.status, 0, haltRes.stderr);
      assert.equal(vault.getSettings().killSwitch, true);

      const revRes = spawnSync(process.execPath, [CLI_JS, "grant", "revoke", "g-cli"], {
        env,
        encoding: "utf8",
        windowsHide: true,
        timeout: 10_000,
      });
      assert.equal(revRes.status, 0, revRes.stderr);
      assert.equal(vault.getGrant("g-cli")?.revoked, true);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("dashboard API requires adminPassphrase for widening routes while keeping halt & revoke frictionless", async () => {
    const dir = makeTempDir("kw-t2-ui-");
    try {
      const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      const audit = new AuditLogger(dir);
      vault.setSecret({ name: "openai", value: synthKey("T2Ui") }, TEST_PASS);
      const { grant } = vault.createGrant({ name: "g-ui", allowedSecrets: ["openai"] }, TEST_PASS);

      const ui = new KeyweirUiServer({ vault, audit, port: 0, allowedScanRoots: [dir] });
      const info = await ui.start();
      const hdrs = { "content-type": "application/json", "x-keyweir-session": ui.getSessionToken() };
      try {
        // Without adminPassphrase, all widening routes must return 403.
        assert.equal((await fetch(`${info.baseUrl}/api/secrets`, { method: "POST", headers: hdrs, body: JSON.stringify({ name: "s2", value: synthKey("T2Ui2") }) })).status, 403);
        assert.equal((await fetch(`${info.baseUrl}/api/secrets/openai`, { method: "DELETE", headers: hdrs })).status, 403);
        assert.equal((await fetch(`${info.baseUrl}/api/grants`, { method: "POST", headers: hdrs, body: JSON.stringify({ name: "g2", allowedSecrets: ["openai"] }) })).status, 403);
        assert.equal((await fetch(`${info.baseUrl}/api/grants/${grant.id}`, { method: "DELETE", headers: hdrs })).status, 403);

        // Halt works with session token alone.
        assert.equal((await fetch(`${info.baseUrl}/api/kill-switch`, { method: "POST", headers: hdrs, body: JSON.stringify({ enabled: true }) })).status, 200);
        // Resume without adminPassphrase fails with 403; with right passphrase succeeds.
        assert.equal((await fetch(`${info.baseUrl}/api/kill-switch`, { method: "POST", headers: hdrs, body: JSON.stringify({ enabled: false }) })).status, 403);
        assert.equal((await fetch(`${info.baseUrl}/api/kill-switch`, { method: "POST", headers: hdrs, body: JSON.stringify({ enabled: false, adminPassphrase: TEST_PASS }) })).status, 200);

        // Revoke works with session token alone.
        assert.equal((await fetch(`${info.baseUrl}/api/grants/${grant.id}/revoke`, { method: "POST", headers: hdrs })).status, 200);

        // With valid adminPassphrase, widening routes succeed.
        assert.equal((await fetch(`${info.baseUrl}/api/secrets`, { method: "POST", headers: hdrs, body: JSON.stringify({ name: "s2", value: synthKey("T2Ui2"), adminPassphrase: TEST_PASS }) })).status, 201);
        assert.equal((await fetch(`${info.baseUrl}/api/secrets/s2`, { method: "DELETE", headers: { ...hdrs, "x-keyweir-admin-passphrase": TEST_PASS } })).status, 200);
      } finally {
        await ui.stop();
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("MCP server exposes zero widening or admin tools", async () => {
    const dir = makeTempDir("kw-t2-mcp-");
    try {
      const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      const audit = new AuditLogger(dir);
      const mcp = new KeyweirMcpServer({ vault, audit, allowedScanRoots: [dir] });
      const list = await mcp.handleMessage({ jsonrpc: "2.0", id: 1, method: "tools/list" }) as {
        result: { tools: Array<{ name: string }> };
      };
      const names = list.result.tools.map((t) => t.name);
      assert.deepEqual(names.sort(), [
        "keyweir_http_request",
        "keyweir_list_handles",
        "keyweir_scan_path",
        "keyweir_usage_status",
      ]);
      for (const forbidden of ["keyweir_set_secret", "keyweir_delete_secret", "keyweir_create_grant", "keyweir_resume", "keyweir_sync"]) {
        const res = await mcp.handleMessage({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: forbidden, arguments: {} } }) as {
          result: { isError?: boolean };
        };
        assert.equal(res.result.isError, true);
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

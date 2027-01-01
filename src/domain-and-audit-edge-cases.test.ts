import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import * as publicApi from "./index.js";
import {
  KeyweirVault,
  isDeviceKeyPlaintext,
  normalizeHandleName,
  readDeviceKey,
} from "./vault/store.js";
import { encryptVault } from "./vault/crypto.js";
import { AuditLogger } from "./vault/audit.js";
import { BridgeRunner } from "./bridge/runner.js";
import type { BridgeManifest } from "./bridge/manifest.js";
import {
  assertValidHostPattern,
  hostMatchesPattern,
  isValidHostPattern,
} from "./security/netguard.js";
import { syncClientConfig } from "./sync/clients.js";
import { getDeviceKeyPath, getVaultPath } from "./paths.js";

const FAST_SCRYPT = { N: 16384, r: 8, p: 1, keyLen: 32 };
const TEST_PASS = "nl-regression-passphrase-123";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function syntheticOpenAiKey(suffix: string): string {
  return ["sk-", "proj-", "Kw9mQp7zRv", suffix, "8xTn4Lp2Wc9Yd6Hj3Kf5"].join("");
}

function captureStderr(fn: () => Promise<void> | void): Promise<string> {
  const original = process.stderr.write.bind(process.stderr);
  const chunks: string[] = [];
  process.stderr.write = ((chunk: string | Uint8Array) => {
    chunks.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"));
    return true;
  }) as typeof process.stderr.write;
  return Promise.resolve()
    .then(fn)
    .then(
      () => {
        process.stderr.write = original;
        return chunks.join("");
      },
      (err) => {
        process.stderr.write = original;
        throw err;
      }
    );
}

describe("Low & Release-Readiness Security Regressions: N-L1, N-L4, N-L5, N-L6, N-L8, N-L9, N-L11 & N-L12", () => {
  it("N-L1 (P01): rejects prototype-related handle and grant keys across vault APIs and disk reload", () => {
    const home = makeTempDir("keyweir-nl1-");
    try {
      const vault = KeyweirVault.init({
        home,
        passphrase: TEST_PASS,
        scryptParams: FAST_SCRYPT,
      });

      const forbidden = [
        "__proto__",
        "constructor",
        "prototype",
        "toString",
        "valueOf",
        "toLocaleString",
        "hasOwnProperty",
        "isPrototypeOf",
        "propertyIsEnumerable",
      ];

      for (const name of forbidden) {
        assert.throws(() => normalizeHandleName(name), /reserved prototype/i, name);
        assert.throws(
          () => vault.setSecret({ name, value: syntheticOpenAiKey("Proto") }, TEST_PASS),
          /reserved prototype/i,
          `setSecret(${name})`
        );
        assert.throws(() => vault.getSecret(name), /reserved prototype/i, `getSecret(${name})`);
        assert.throws(() => vault.deleteSecret(name, TEST_PASS), /reserved prototype/i, `deleteSecret(${name})`);
        assert.throws(
          () => vault.createGrant({ name: "bad", allowedSecrets: [name] }, TEST_PASS),
          /reserved prototype/i,
          `createGrant(${name})`
        );
      }

      // Prototype lookups on grants map must not return Object.prototype methods.
      assert.equal(vault.getGrant("constructor"), undefined);
      assert.equal(vault.getGrant("toString"), undefined);
      assert.equal(vault.revokeGrant("constructor"), false);
      assert.equal(vault.deleteGrant("toString", TEST_PASS), false);

      // Poisoned encrypted vault file containing a reserved secret key must fail closed on open().
      const poisonedSecretData = {
        vaultId: vault.getVaultId(),
        secrets: JSON.parse('{"constructor":{"name":"constructor","value":"x","provider":"custom","allowedHosts":["example.com"],"inject":{"kind":"bearer"},"createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z"}}'),
        grants: {},
        settings: { killSwitch: false, defaultProxyPort: 4747, defaultUiPort: 4748 },
      };
      fs.writeFileSync(
        getVaultPath(home),
        JSON.stringify(encryptVault(poisonedSecretData, TEST_PASS, FAST_SCRYPT)),
        "utf8"
      );
      assert.throws(
        () => KeyweirVault.open({ home, passphrase: TEST_PASS }),
        /reserved prototype/i
      );

      // Poisoned encrypted vault file containing a reserved grant key must fail closed on open().
      const poisonedGrantData = {
        vaultId: vault.getVaultId(),
        secrets: {},
        grants: JSON.parse('{"__proto__":{"id":"__proto__","name":"evil","tokenHash":"abc","tokenHint":"x","allowedSecrets":[],"allowedHosts":[],"allowedMethods":["GET"],"maxRequestsPerMinute":1,"unlimitedRpm":false,"maxRequestsTotal":1,"unlimitedRequests":false,"maxBudgetUsd":1,"unlimitedBudget":false,"expiresAt":null,"revoked":false,"requestsUsed":0,"spendUsd":0,"createdAt":"2026-01-01T00:00:00Z","lastUsedAt":null}}'),
        settings: { killSwitch: false, defaultProxyPort: 4747, defaultUiPort: 4748 },
      };
      fs.writeFileSync(
        getVaultPath(home),
        JSON.stringify(encryptVault(poisonedGrantData, TEST_PASS, FAST_SCRYPT)),
        "utf8"
      );
      assert.throws(
        () => KeyweirVault.open({ home, passphrase: TEST_PASS }),
        /reserved prototype/i
      );
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  });

  it("N-L4 (P19): scrubs expanded query keys, catches anchor/dual deletion, avoids quadratic tail reads, and formats CLI output cleanly", () => {
    const home = makeTempDir("keyweir-nl4-");
    try {
      const logger = new AuditLogger(home);
      const ev = logger.log({
        kind: "proxy_request",
        detail:
          "https://example.com/api?password=pw_sentinel_1&auth=auth_sentinel_2&sig=sig_sentinel_3&signature=signature_sentinel_4&client_secret=client_sentinel_5&bearer=bearer_sentinel_6&x-amz-signature=amzsig_sentinel_7&token%3durlencTok123&safe=visible",
        path: "/v1/x?apikey=apikey_sentinel_8&x-amz-security-token=amzsec_sentinel_9&sas=sas_sentinel_10&ok=1",
      });

      const disk = fs.readFileSync(logger.logPath, "utf8");
      for (const secret of [
        "pw_sentinel_1",
        "auth_sentinel_2",
        "sig_sentinel_3",
        "signature_sentinel_4",
        "client_sentinel_5",
        "bearer_sentinel_6",
        "amzsig_sentinel_7",
        "urlencTok123",
        "apikey_sentinel_8",
        "amzsec_sentinel_9",
        "sas_sentinel_10",
      ]) {
        assert.equal(ev.detail?.includes(secret) ?? false, false, `detail leaked ${secret}`);
        assert.equal(ev.path?.includes(secret) ?? false, false, `path leaked ${secret}`);
        assert.equal(disk.includes(secret), false, `audit.jsonl leaked ${secret}`);
      }
      assert.match(ev.detail ?? "", /safe=visible/);
      assert.match(ev.path ?? "", /ok=1/);

      // Anchor deletion while log is non-empty must fail closed in both verify() and log().
      const anchorPath = path.join(home, ".audit.anchor");
      const savedAnchor = fs.readFileSync(anchorPath, "utf8");
      fs.unlinkSync(anchorPath);
      const missingAnchorRes = logger.verify();
      assert.equal(missingAnchorRes.valid, false);
      assert.equal(missingAnchorRes.brokenAtLine, undefined);
      assert.throws(() => logger.log({ kind: "vault_op", detail: "after anchor delete" }), /anchor/i);

      // CLI `audit verify` must not print "at line undefined".
      const cliVerify = spawnSync(process.execPath, [path.resolve("dist/cli.js"), "audit", "verify"], {
        env: { ...process.env, KEYWEIR_HOME: home },
        encoding: "utf8",
      });
      assert.equal(cliVerify.status, 1);
      assert.match(cliVerify.stderr, /TAMPERED:/);
      assert.equal(cliVerify.stderr.includes("undefined"), false, cliVerify.stderr);

      // Restore anchor, then delete BOTH log and anchor -> active logger detects dual deletion!
      fs.writeFileSync(anchorPath, savedAnchor, "utf8");
      assert.equal(logger.verify().valid, true);
      fs.unlinkSync(logger.logPath);
      fs.unlinkSync(anchorPath);
      const activeDualDel = logger.verify();
      assert.equal(activeDualDel.valid, false);
      assert.match(activeDualDel.reason ?? "", /deleted/i);

      // Fresh logger instance with both files absent reports valid: true with explicit caveat note.
      const freshLogger = new AuditLogger(home);
      const freshRes = freshLogger.verify();
      assert.equal(freshRes.valid, true);
      assert.equal(freshRes.count, 0);
      assert.match(freshRes.note ?? "", /both files may have been deleted/i);

      // Bounded tail reads: append 50 padded events (~200 KB total) and verify last 10 do not scale quadratically.
      const pad = "x".repeat(4096);
      const t0 = performance.now();
      for (let i = 0; i < 10; i++) {
        freshLogger.log({ kind: "vault_op", detail: `ev-${i}-${pad}` });
      }
      const first10Ms = performance.now() - t0;
      for (let i = 10; i < 40; i++) {
        freshLogger.log({ kind: "vault_op", detail: `ev-${i}-${pad}` });
      }
      const t1 = performance.now();
      for (let i = 40; i < 50; i++) {
        freshLogger.log({ kind: "vault_op", detail: `ev-${i}-${pad}` });
      }
      const last10Ms = performance.now() - t1;
      assert.equal(freshLogger.verify().count, 50);
      assert.equal(freshLogger.verify().valid, true);
      assert.ok(
        last10Ms <= Math.max(first10Ms * 4, 250),
        `Expected O(1) tail reads; first10=${first10Ms.toFixed(1)}ms, last10=${last10Ms.toFixed(1)}ms`
      );
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  });

  it("N-L5 (P25): authorizes before minting confirm tokens, defaults to out-of-band stderr, and caps pending confirmations at 100", async () => {
    const dir = makeTempDir("keyweir-nl5-");
    const home = path.join(dir, "home");
    const workspace = path.join(dir, "ws");
    fs.mkdirSync(workspace, { recursive: true });
    const scriptPath = path.join(workspace, "noop.mjs");
    fs.writeFileSync(scriptPath, 'console.log("ok:" + process.argv[2]);\n', "utf8");

    try {
      const vault = KeyweirVault.init({
        home,
        passphrase: TEST_PASS,
        scryptParams: FAST_SCRYPT,
      });
      const audit = new AuditLogger(home);
      vault.setSecret({
        name: "openai",
        value: syntheticOpenAiKey("Nl5"),
        provider: "openai",
        allowedHosts: ["api.openai.com"],
      }, TEST_PASS);
      vault.setSecret({
        name: "anthropic",
        value: ["sk-ant-", "api03-", "KeyweirTestNl5", "0123456789abcdef"].join(""),
        provider: "anthropic",
        allowedHosts: ["api.anthropic.com"],
      }, TEST_PASS);
      const { grant } = vault.createGrant({
        name: "limited",
        allowedSecrets: ["anthropic"],
        allowedHosts: ["api.anthropic.com"],
      }, TEST_PASS);

      const manifest: BridgeManifest = {
        version: 1,
        name: "nl5-test",
        description: "N-L5 confirmation token regression manifest",
        workspaceRoot: workspace,
        tools: [
          {
            name: "http_confirm",
            description: "HTTP call requiring confirmation",
            requireConfirm: true,
            params: {},
            action: {
              kind: "http",
              method: "GET",
              url: "https://api.openai.com/v1/models",
              secret: "openai",
            },
          },
          {
            name: "cmd_confirm",
            description: "Command requiring confirmation",
            requireConfirm: true,
            params: {
              script: { type: "path", required: true },
              id: { type: "string", required: true },
            },
            action: {
              kind: "command",
              executable: process.execPath,
              args: ["{{script}}", "{{id}}"],
            },
          },
        ],
      };

      const runner = new BridgeRunner(manifest, workspace);

      // Unauthorized HTTP request must fail BEFORE confirmation token creation or stderr output.
      let unauthRes: Awaited<ReturnType<BridgeRunner["execute"]>> | undefined;
      const unauthErr = await captureStderr(async () => {
        unauthRes = await runner.execute({
          toolName: "http_confirm",
          args: {},
          vault,
          audit,
          grantNameOrId: grant.id,
        });
      });
      assert.equal(unauthRes?.ok, false);
      assert.equal(unauthRes?.needsConfirmation, undefined);
      assert.equal(unauthRes?.confirmToken, undefined);
      assert.equal(unauthErr, "", "Unauthorized call must not print confirm token to stderr");

      // Default execute() without returnConfirmToken keeps token out-of-band on stderr.
      let defaultRes: Awaited<ReturnType<BridgeRunner["execute"]>> | undefined;
      const tokens: string[] = [];
      for (let i = 0; i < 105; i++) {
        const stderr = await captureStderr(async () => {
          defaultRes = await runner.execute({
            toolName: "cmd_confirm",
            args: { script: "noop.mjs", id: String(i) },
            vault,
            audit,
          });
        });
        assert.equal(defaultRes?.ok, false);
        assert.equal(defaultRes?.needsConfirmation, true);
        assert.equal(defaultRes?.confirmToken, undefined, "Default must not return inline token");
        const m = stderr.match(/One-time confirm token: (\S+)/);
        assert.ok(m, `Expected out-of-band confirm token on stderr for call ${i}`);
        tokens.push(m![1]!);
      }

      // Oldest 5 tokens (e.g. 0) must be evicted by MAX_PENDING_CONFIRMATIONS=100.
      let evictedRes: Awaited<ReturnType<BridgeRunner["execute"]>> | undefined;
      await captureStderr(async () => {
        evictedRes = await runner.execute({
          toolName: "cmd_confirm",
          args: { script: "noop.mjs", id: "0", __confirmToken: tokens[0] },
          vault,
          audit,
        });
      });
      assert.equal(evictedRes?.ok, false);
      assert.equal(evictedRes?.needsConfirmation, true, "Oldest token must have been evicted");

      // Newest token (104) must succeed once, then fail on replay.
      const okRes = await runner.execute({
        toolName: "cmd_confirm",
        args: { script: "noop.mjs", id: "104", __confirmToken: tokens[104] },
        vault,
        audit,
      });
      assert.equal(okRes.ok, true);
      assert.match(String((okRes.output as { stdout?: string })?.stdout ?? ""), /ok:104/);

      let replayRes: Awaited<ReturnType<BridgeRunner["execute"]>> | undefined;
      await captureStderr(async () => {
        replayRes = await runner.execute({
          toolName: "cmd_confirm",
          args: { script: "noop.mjs", id: "104", __confirmToken: tokens[104] },
          vault,
          audit,
        });
      });
      assert.equal(replayRes?.ok, false);
      assert.equal(replayRes?.needsConfirmation, true, "Confirm token must be single-use");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("N-L6 (P22): rejects public/hosting/IP-like wildcards and enforces strict subdomain-only matching", () => {
    for (const bad of [
      "*",
      "*.",
      "*.com",
      "*.co.uk",
      "*.com.au",
      "*.github.io",
      "*.amazonaws.com",
      "*.s3.amazonaws.com",
      "*.vercel.app",
      "*.168.1",
      "*.127.0.0.1",
      "*.*.openai.com",
      "*.api.openai.com/v1",
    ]) {
      assert.equal(isValidHostPattern(bad), false, `Expected invalid pattern: ${bad}`);
      assert.throws(() => assertValidHostPattern(bad), /Invalid or overly broad/i, bad);
    }

    assert.equal(isValidHostPattern("*.api.openai.com"), true);
    assert.equal(isValidHostPattern("*.anthropic.com"), true);
    // Strict subdomain matching: apex must NOT match wildcard.
    assert.equal(hostMatchesPattern("api.openai.com", "*.api.openai.com"), false);
    assert.equal(hostMatchesPattern("anthropic.com", "*.anthropic.com"), false);
    assert.equal(hostMatchesPattern("eu.api.openai.com", "*.api.openai.com"), true);
    assert.equal(hostMatchesPattern("eu.api.anthropic.com", "*.anthropic.com"), true);
  });

  it("N-L8 (P20): detects and warns on both plain: and legacy unprefixed .device.key files", async () => {
    const home = makeTempDir("keyweir-nl8-");
    try {
      const dkPath = getDeviceKeyPath(home);

      fs.writeFileSync(dkPath, "plain:legacy-test-passphrase-1", "utf8");
      assert.equal(isDeviceKeyPlaintext(home), true);
      const plainWarn = await captureStderr(() => {
        assert.equal(readDeviceKey(home), "legacy-test-passphrase-1");
      });
      assert.match(plainWarn, /plaintext/i);

      fs.writeFileSync(dkPath, "legacy-unprefixed-passphrase-2", "utf8");
      assert.equal(isDeviceKeyPlaintext(home), true);
      const legacyWarn = await captureStderr(() => {
        assert.equal(readDeviceKey(home), "legacy-unprefixed-passphrase-2");
      });
      assert.match(legacyWarn, /legacy.*plaintext|plaintext/i);

      fs.writeFileSync(dkPath, "dpapi:AQAAANCMnd8BFdERjHoAwE", "utf8");
      assert.equal(isDeviceKeyPlaintext(home), false);
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  });

  it("N-L9: handles handle collisions and duplicate fingerprints safely during scan --migrate and syncClientConfig", async () => {
    const dir = makeTempDir("keyweir-nl9-");
    const home = path.join(dir, "home");
    const ws = path.join(dir, "ws");
    fs.mkdirSync(ws, { recursive: true });
    try {
      const vault = KeyweirVault.init({
        home,
        passphrase: TEST_PASS,
        scryptParams: FAST_SCRYPT,
      });

      const keyA = syntheticOpenAiKey("CollisionA");
      const keyB = syntheticOpenAiKey("CollisionB");
      const envContent = [
        `OPENAI_API_KEY=${keyA}`,
        `OPENAI_API_KEY=${keyA}`, // duplicate
        `OPENAI_API_KEY=${keyB}`, // collision on suggestedHandle "openai"
      ].join("\n");
      fs.writeFileSync(path.join(ws, ".env"), envContent, "utf8");

      // Non-interactive CLI `scan --migrate` must refuse to mutate vault without typed TTY passphrase.
      const scanBlocked = spawnSync(
        process.execPath,
        [path.resolve("dist/cli.js"), "scan", ws, "--migrate"],
        {
          env: { ...process.env, KEYWEIR_HOME: home, KEYWEIR_MASTER_KEY: TEST_PASS },
          encoding: "utf8",
        }
      );
      assert.notEqual(scanBlocked.status, 0);
      assert.match(scanBlocked.stderr, /interactive|tty|passphrase/i);

      // Verify handle-collision and duplicate-fingerprint preservation via resolveUniqueHandle + vault.setSecret.
      const { resolveUniqueHandle } = await import("./sync/clients.js");
      const { secretFingerprint } = await import("./vault/crypto.js");
      const existingByName = new Map(vault.listSecrets().map((s) => [s.name, s.fingerprint]));
      let migrated = 0;
      let skippedDuplicates = 0;
      let renamedCollisions = 0;
      for (const val of [keyA, keyA, keyB]) {
        const fp = secretFingerprint(val);
        const resolved = resolveUniqueHandle("openai", fp, (h) => existingByName.get(h));
        if (resolved.status === "duplicate") {
          skippedDuplicates++;
          continue;
        }
        if (resolved.status === "renamed") renamedCollisions++;
        vault.setSecret({ name: resolved.handle, value: val, provider: "openai" }, TEST_PASS);
        existingByName.set(resolved.handle, fp);
        migrated++;
      }
      assert.equal(migrated, 2);
      assert.equal(skippedDuplicates, 1);
      assert.equal(renamedCollisions, 1);

      vault.reload();
      const secrets = vault.listSecrets();
      assert.equal(secrets.length, 2);
      assert.equal(vault.getSecret("openai")?.value, keyA, "Original handle must not be overwritten");
      assert.ok(secrets.some((s) => s.name.startsWith("openai_") && vault.getSecret(s.name)?.value === keyB));

      // syncClientConfig must also rename collisions instead of overwriting existing secret values.
      const keyC = syntheticOpenAiKey("CollisionC");
      const cfgPath = path.join(dir, "mcp.json");
      fs.writeFileSync(
        cfgPath,
        JSON.stringify({
          mcpServers: {
            helper: {
              command: "npx",
              args: ["some-server"],
              env: {
                OPENAI_API_KEY: keyC,
              },
            },
          },
        }),
        "utf8"
      );
      // Pre-seed baseHandle "helper_openai" with keyA so keyC collides.
      vault.setSecret({ name: "helper_openai", value: keyA, provider: "openai" }, TEST_PASS);
      const expectedRenamed = `helper_openai_${secretFingerprint(keyC).slice(0, 6)}`;
      const origGetGrant = vault.getGrant.bind(vault);
      vault.getGrant = (name: string) =>
        name === "nl9-grant"
          ? {
              id: "gr_nl9",
              name: "nl9-grant",
              tokenHash: "0".repeat(64),
              tokenHint: "kw_ag_nl9",
              allowedSecrets: [expectedRenamed],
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

      let syncRes;
      try {
        syncRes = syncClientConfig({
          clientLabel: "TestClient",
          configPath: cfgPath,
          serverKey: "mcpServers",
          vault,
          adminPassphrase: TEST_PASS,
          migratePlaintext: true,
          grantName: "nl9-grant",
          keyweirHome: home,
        });
      } finally {
        vault.getGrant = origGetGrant;
      }
      assert.equal(syncRes.migratedSecrets.length, 1);
      assert.equal(vault.getSecret("helper_openai")?.value, keyA, "sync must preserve existing secret");
      const migratedHandle = syncRes.migratedSecrets[0]!.handle;
      assert.ok(migratedHandle.startsWith("helper_openai_"), migratedHandle);
      assert.equal(vault.getSecret(migratedHandle)?.value, keyC);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("N-L11: pins GitHub Actions in CI workflow to full 40-hex commit SHAs with least-privilege permissions", () => {
    const ciPath = path.resolve(".github/workflows/ci.yml");
    const ci = fs.readFileSync(ciPath, "utf8");
    assert.match(ci, /permissions:\s*\r?\n\s*contents:\s*read/);
    const usesMatches = [...ci.matchAll(/uses:\s*([^\s]+)/g)].map((m) => m[1]!);
    assert.ok(usesMatches.length >= 2, "Expected at least checkout and setup-node actions");
    for (const ref of usesMatches) {
      assert.match(
        ref,
        /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+@[0-9a-f]{40}$/,
        `GitHub Action is not pinned to a full 40-hex SHA: ${ref}`
      );
    }
  });

  it("N-L12: narrows public API barrel to exclude runScanInternal and verifies repository metadata", () => {
    const exportedKeys = Object.keys(publicApi);
    assert.ok(exportedKeys.includes("runScan"));
    assert.ok(exportedKeys.includes("KeyweirVault"));
    assert.equal(
      exportedKeys.includes("runScanInternal"),
      false,
      "Internal raw-value scanner must not be re-exported from public barrel"
    );

    const pkg = JSON.parse(fs.readFileSync(path.resolve("package.json"), "utf8")) as {
      repository?: { url?: string };
      bugs?: { url?: string };
      homepage?: string;
      author?: { name?: string; url?: string };
      dependencies?: Record<string, string>;
    };
    assert.equal(pkg.repository?.url, "git+https://github.com/dev-piyushrawat/keyweir.git");
    assert.equal(pkg.bugs?.url, "https://github.com/dev-piyushrawat/keyweir/issues");
    assert.equal(pkg.homepage, "https://github.com/dev-piyushrawat/keyweir#readme");
    assert.equal(pkg.author?.name, "dev-piyushrawat");
    assert.equal(pkg.author?.url, "https://github.com/dev-piyushrawat");
    assert.equal(Object.keys(pkg.dependencies ?? {}).length, 0, "Expected zero runtime dependencies");
  });
});

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { KeyweirVault } from "./vault/store.js";
import { encryptVault, decryptVault, maskSecret, timingSafeEqualStr } from "./vault/crypto.js";
import { AuditLogger } from "./vault/audit.js";
import { SecretScrubber, StreamingScrubber } from "./security/scrub.js";
import { runScan, scanText } from "./scanner/scanner.js";
import { hostMatchesPattern, isPrivateOrReservedIp } from "./security/netguard.js";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("Stage 1: Vault Crypto & Storage", () => {
  it("encrypts and decrypts vault payloads with AES-256-GCM and rejects wrong passphrase or tampering", () => {
    const dir = makeTempDir("keyweir-vault-");
    try {
      const vault = KeyweirVault.init({
        home: dir,
        passphrase: "correct-horse-battery-staple",
        scryptParams: { N: 16384, r: 8, p: 1, keyLen: 32 },
      });
      const testOpenAi = ["sk", "proj", "TestSecretValueForUnitTesting1234567890"].join("-");
      vault.setSecret({
        name: "openai",
        value: testOpenAi,
      }, "correct-horse-battery-staple");
      // Raw vault file on disk must never contain plaintext secret or handle name
      const disk = fs.readFileSync(vault.vaultPath, "utf8");
      assert.equal(disk.includes("TestSecretValueForUnitTesting"), false);
      assert.equal(disk.includes('"openai"'), false);

      // Reopen with correct passphrase
      const reopened = KeyweirVault.open({
        home: dir,
        passphrase: "correct-horse-battery-staple",
      });
      assert.equal(reopened.listSecrets().length, 1);
      assert.equal(reopened.listSecrets()[0]?.name, "openai");
      assert.equal(
        reopened.getSecret("openai")?.value,
        testOpenAi
      );

      // Wrong passphrase fails closed
      assert.throws(() =>
        KeyweirVault.open({ home: dir, passphrase: "wrong-passphrase" })
      );

      // Tampering with ciphertext fails GCM auth check
      const env = JSON.parse(disk);
      const buf = Buffer.from(env.ciphertext, "base64");
      buf[0] = buf[0]! ^ 0xff;
      env.ciphertext = buf.toString("base64");
      assert.throws(() => decryptVault(env, "correct-horse-battery-staple"));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("masks secrets safely and supports constant-time comparison", () => {
    assert.equal(maskSecret("sk-proj-abcdef123456"), "sk-p…3456");
    assert.equal(maskSecret("abcd"), "••••");
    assert.equal(timingSafeEqualStr("abc", "abc"), true);
    assert.equal(timingSafeEqualStr("abc", "abd"), false);
    assert.equal(timingSafeEqualStr("short", "much-longer-string"), false);
  });

  it("creates and verifies grants without storing raw tokens", () => {
    const dir = makeTempDir("keyweir-grant-");
    try {
      const vault = KeyweirVault.init({
        home: dir,
        passphrase: "test-master-pass-123",
        scryptParams: { N: 16384, r: 8, p: 1, keyLen: 32 },
      });
      vault.setSecret({ name: "github", value: "ghp_ExampleSyntheticTokenValue0000000000000000" }, "test-master-pass-123");
      const { grant, rawToken } = vault.createGrant({
        name: "ci-agent",
        allowedSecrets: ["github"],
        maxBudgetUsd: 2.5,
      }, "test-master-pass-123");
      assert.equal(rawToken.startsWith("kw_ag_"), true);
      assert.equal(grant.tokenHash.includes(rawToken), false);
      assert.equal(vault.verifyGrantToken(rawToken)?.id, grant.id);
      assert.equal(vault.verifyGrantToken("kw_ag_invalid"), null);

      // Re-encrypt roundtrip preserves grants
      const env = encryptVault(
        {
          vaultId: "v1",
          secrets: {},
          grants: { [grant.id]: grant },
          settings: vault.getSettings(),
        },
        "test-master-pass-234",
        { N: 16384, r: 8, p: 1, keyLen: 32 }
      );
      const dec = decryptVault(env, "test-master-pass-234");
      assert.equal(dec.grants[grant.id]?.name, "ci-agent");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("Stage 1: Secret Scrubber & Leak Scanner", () => {
  it("scrubs raw, URL-encoded, and base64-encoded secrets even across split stream chunks", () => {
    const secretVal = "SUPER_SECRET_TOKEN_987654321+abc=";
    const secrets = [
      {
        name: "meshy",
        value: secretVal,
        provider: "meshy",
        allowedHosts: ["api.meshy.ai"],
        inject: { kind: "bearer" as const },
        createdAt: "",
        updatedAt: "",
      },
    ];
    const scrubber = new SecretScrubber(secrets);
    const b64 = Buffer.from(secretVal, "utf8").toString("base64").replace(/=+$/, "");
    const input = `raw=${secretVal} url=${encodeURIComponent(secretVal)} b64=${b64}`;
    const res = scrubber.scrub(input);
    assert.equal(res.text.includes(secretVal), false);
    assert.equal(res.text.includes(encodeURIComponent(secretVal)), false);
    assert.equal(res.text.includes(b64), false);
    assert.ok(res.redactionCount >= 3);

    // Split secret directly across two chunks
    const stream = new StreamingScrubber(secrets);
    const out1 = stream.push("prefix_" + secretVal.slice(0, 12));
    const out2 = stream.push(secretVal.slice(12) + "_suffix_" + "x".repeat(200));
    const out3 = stream.flush();
    const combined = out1 + out2 + out3;
    assert.equal(combined.includes(secretVal), false);
    assert.equal(combined.includes("[REDACTED:keyweir:meshy]"), true);
  });

  it("detects leaked keys while skipping placeholders and never returning raw values in public reports", () => {
    const dir = makeTempDir("keyweir-scan-");
    try {
      const fakeOpenAi = "sk-proj-" + "K9mP2xQ7vL4wR8zT1nB6cF3jH5dY0sA9eG2u";
      const fakeGh = "ghp_" + "9kL2mN5pQ8rS1tU4vW7xY0zA3bC6dE9fG2hJ";
      const dotenv = [
        `OPENAI_API_KEY=${fakeOpenAi}`,
        `GITHUB_TOKEN=${fakeGh}`,
        `SAFE_PLACEHOLDER=your_api_key_here_example`,
        `HANDLE_REF=kwref://openai`,
      ].join("\n");
      fs.writeFileSync(path.join(dir, ".env"), dotenv, "utf8");
      const report = runScan({ targetDir: dir, includeAiConfigs: false });
      assert.equal(report.findings.length, 2);
      const serialized = JSON.stringify(report);
      assert.equal(serialized.includes(fakeOpenAi), false);
      assert.equal(serialized.includes(fakeGh), false);
      assert.ok(report.summary.critical >= 2);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("does not flag redacted output from scanText itself", () => {
    const hits = scanText("OPENAI_API_KEY=[REDACTED:keyweir:openai]\n", "test.env", "workspace");
    assert.equal(hits.length, 0);
  });
});

describe("Stage 1: Audit Log Integrity Chain & Netguard", () => {
  it("detects audit log tampering via HMAC chain verification", () => {
    const dir = makeTempDir("keyweir-audit-");
    try {
      const audit = new AuditLogger(dir);
      audit.log({ kind: "vault_op", detail: "added openai" });
      audit.log({ kind: "grant_op", detail: "created claude-code" });
      assert.equal(audit.verify().valid, true);
      assert.equal(audit.verify().count, 2);

      // Tamper with first entry
      const content = fs.readFileSync(audit.logPath, "utf8");
      fs.writeFileSync(audit.logPath, content.replace("added openai", "tampered"), "utf8");
      const check = audit.verify();
      assert.equal(check.valid, false);
      assert.equal(check.brokenAtLine, 1);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("blocks private/metadata IPs and matches host allowlist wildcards accurately", () => {
    assert.equal(isPrivateOrReservedIp("127.0.0.1"), true);
    assert.equal(isPrivateOrReservedIp("169.254.169.254"), true);
    assert.equal(isPrivateOrReservedIp("10.0.0.5"), true);
    assert.equal(isPrivateOrReservedIp("192.168.1.1"), true);
    assert.equal(isPrivateOrReservedIp("::1"), true);
    assert.equal(isPrivateOrReservedIp("::ffff:127.0.0.1"), true);
    assert.equal(isPrivateOrReservedIp("8.8.8.8"), false);
    assert.equal(hostMatchesPattern("api.openai.com", "api.openai.com"), true);
    assert.equal(hostMatchesPattern("evil.openai.com.attacker.io", "*.openai.com"), false);
    assert.equal(hostMatchesPattern("eu.api.anthropic.com", "*.anthropic.com"), true);
  });
});

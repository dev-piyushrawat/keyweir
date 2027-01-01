import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import {
  atomicWriteFile,
  decryptVault,
  encryptVault,
  resolveWindowsUserPrincipal,
  validateScryptParams,
} from "./vault/crypto.js";
import { KeyweirVault, normalizeHandleName } from "./vault/store.js";
import { AuditLogger } from "./vault/audit.js";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("Phase 1 Medium Security Regressions: M-1, M-2, M-6, M-7 & M-8", () => {
  it("M-1: rejects downgraded, non-power-of-2, wrong keyLen, and excessive-memory scrypt parameters", () => {
    const dir = makeTempDir("keyweir-m1-");
    try {
      const vault = KeyweirVault.init({
        home: dir,
        passphrase: "valid-master-pass-123",
        scryptParams: { N: 16384, r: 8, p: 1, keyLen: 32 },
      });
      const env = JSON.parse(fs.readFileSync(vault.vaultPath, "utf8"));

      assert.throws(() => validateScryptParams({ N: 2, r: 1, p: 1, keyLen: 32 }), /N=2/);
      assert.throws(() => validateScryptParams({ N: 20000, r: 8, p: 1, keyLen: 32 }), /power of 2/);
      assert.throws(() => validateScryptParams({ N: 16384, r: 8, p: 1, keyLen: 16 }), /keyLen=16/);
      assert.throws(() => validateScryptParams({ N: 1048576, r: 32, p: 1, keyLen: 32 }), /memory/);

      // Tampering envelope KDF parameters downwards fails closed before decryption.
      const downgraded = { ...env, kdf: { ...env.kdf, N: 1024 } };
      assert.throws(() => decryptVault(downgraded, "valid-master-pass-123"), /N=1024/);

      const badMem = { ...env, kdf: { ...env.kdf, N: 1048576, r: 16 } };
      assert.throws(() => decryptVault(badMem, "valid-master-pass-123"), /memory/);

      assert.throws(
        () =>
          encryptVault(
            {
              vaultId: "v1",
              secrets: {},
              grants: {},
              settings: { killSwitch: false, defaultProxyPort: 4747, defaultUiPort: 4748 },
            },
            "valid-master-pass-123",
            { N: 64, r: 8, p: 1, keyLen: 32 }
          ),
        /N=64/
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("M-2: enforces 64-hex audit keys, scrubs fields, detects deletion/truncation, and fails on corrupt tail", () => {
    const dir = makeTempDir("keyweir-m2-");
    try {
      const audit = new AuditLogger(dir);
      const customSecret = ["my", "audit", "secret", "value", "998877"].join("_");
      audit.setSecretProvider(() => [
        {
          name: "svc",
          value: customSecret,
          provider: "custom",
          allowedHosts: [],
          inject: { kind: "bearer" },
          createdAt: "",
          updatedAt: "",
        },
      ]);

      const ev = audit.log({
        kind: "proxy_blocked",
        path: `/v1/test?api_key=leakquery123&x=1`,
        detail: `error echoed ${customSecret}`,
      });
      assert.equal(ev.detail?.includes(customSecret), false);
      assert.equal(ev.path?.includes("leakquery123"), false);

      // Corrupting audit tail throws instead of silently resetting to GENESIS_HASH.
      fs.appendFileSync(audit.logPath, "{corrupt-json\n", "utf8");
      assert.throws(() => audit.log({ kind: "vault_op", detail: "after corrupt" }), /corrupted/i);
      assert.equal(audit.verify().valid, false);

      // Truncating entire audit log is caught by anchor check.
      fs.writeFileSync(audit.logPath, "", "utf8");
      const truncCheck = audit.verify();
      assert.equal(truncCheck.valid, false);
      assert.match(String(truncCheck.reason), /truncation|rollback/i);

      // Deleting entire audit log is caught by anchor check.
      fs.unlinkSync(audit.logPath);
      const delCheck = audit.verify();
      assert.equal(delCheck.valid, false);
      assert.match(String(delCheck.reason), /deleted/i);

      // Short (16-byte / 32-hex-char) audit key is rejected!
      const badDir = makeTempDir("keyweir-m2-badkey-");
      try {
        fs.writeFileSync(path.join(badDir, ".audit.key"), "a".repeat(32), "utf8");
        assert.throws(() => new AuditLogger(badDir), /64 hex characters/i);
      } finally {
        fs.rmSync(badDir, { recursive: true, force: true });
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("M-6: tightens ACLs via absolute System32 icacls + SID on Windows before writing sensitive content", () => {
    const dir = makeTempDir("keyweir-m6-");
    try {
      const target = path.join(dir, "secret.dat");
      atomicWriteFile(target, "synthetic-content");
      assert.equal(fs.existsSync(target), true);
      if (process.platform === "win32") {
        const principal = resolveWindowsUserPrincipal();
        assert.ok(principal && principal.startsWith("*S-1-"), `Expected SID, got ${String(principal)}`);
        const icaclsExe = path.join(
          process.env.SystemRoot || "C:\\Windows",
          "System32",
          "icacls.exe"
        );
        const acl = execFileSync(icaclsExe, [target], { encoding: "utf8" });
        assert.equal(acl.includes("(F)"), true);
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("M-7: rejects short master passphrases (<12 chars) on init and rotation", () => {
    const dir = makeTempDir("keyweir-m7-");
    try {
      assert.throws(
        () => KeyweirVault.init({ home: dir, passphrase: "short" }),
        /at least 12 characters/i
      );
      const vault = KeyweirVault.init({
        home: dir,
        passphrase: "long-enough-master-pass-123",
        scryptParams: { N: 16384, r: 8, p: 1, keyLen: 32 },
      });
      assert.throws(() => vault.rotateMasterPassphrase("tiny", false, "long-enough-master-pass-123"), /at least 12 characters/i);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("M-8: rejects invalid handle characters instead of silently colliding my/key with my_key", () => {
    assert.equal(normalizeHandleName("kwref://openai"), "openai");
    assert.equal(normalizeHandleName("my_key"), "my_key");
    assert.throws(() => normalizeHandleName("my/key"), /invalid secret handle/i);
    assert.throws(() => normalizeHandleName("my key"), /invalid secret handle/i);
    assert.throws(() => normalizeHandleName("_leading"), /invalid secret handle/i);
  });
});

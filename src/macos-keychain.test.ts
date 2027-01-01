import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  buildMacOsSecurityAddCommand,
  readDeviceKey,
  saveDeviceKey,
} from "./vault/device-key.js";

describe("macOS Keychain stdin command handling", () => {
  it("encodes passphrases as hex for security -i without quoting or -w exposure", () => {
    const tricky = 'fake "quoted" \'single\' \\slash\\ $HOME !bang ;semi\nnext';
    const cmd = buildMacOsSecurityAddCommand("keyweir-vault-0123456789ab", tricky);
    const expectedHex = Buffer.from(tricky, "utf8").toString("hex");
    assert.equal(cmd, `add-generic-password -U -s keyweir-vault-0123456789ab -a master -X ${expectedHex}\n`);
    assert.equal(cmd.includes(" -w "), false);
    assert.equal(cmd.includes("quoted"), false);
    assert.equal(cmd.includes("$HOME"), false);

    assert.equal(
      buildMacOsSecurityAddCommand("keyweir-vault-0123456789ab", ""),
      'add-generic-password -U -s keyweir-vault-0123456789ab -a master -w ""\n'
    );
    assert.throws(
      () => buildMacOsSecurityAddCommand("bad service;name", "fake-pass"),
      /Invalid macOS Keychain service name/i
    );
    assert.throws(
      () => buildMacOsSecurityAddCommand("keyweir-vault-0123456789ab", "a".repeat(1901)),
      /exceeds macOS Keychain stdin limit/i
    );
  });

  if (process.platform === "darwin") {
    it("round-trips fake passphrases with spaces and quotes via macOS security -i stdin", () => {
      const cases = [
        "fake-macos-keychain-pass-12345",
        'fake "quoted" \'single\' \\slash\\ $HOME !bang ;semi #hash',
        "  fake leading and trailing spaces  ",
      ];
      for (const fakePass of cases) {
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), "kw-macos-kc-"));
        let service: string | null = null;
        try {
          const keyPath = saveDeviceKey(fakePass, dir);
          const onDisk = fs.readFileSync(keyPath, "utf8").trim();
          assert.equal(onDisk.startsWith("keychain:"), true, `Expected keychain: prefix, got ${onDisk}`);
          assert.equal(onDisk.includes(fakePass), false);
          service = onDisk.slice("keychain:".length);
          assert.equal(readDeviceKey(dir), fakePass);
        } finally {
          if (service) {
            try {
              execFileSync(
                "/usr/bin/security",
                ["delete-generic-password", "-s", service, "-a", "master"],
                { stdio: "ignore", timeout: 5000 }
              );
            } catch {
              // ignore cleanup failure if item was never stored
            }
          }
          fs.rmSync(dir, { recursive: true, force: true });
        }
      }

      // Verify -U updates an existing item for the same vault home.
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "kw-macos-kc-upd-"));
      let service: string | null = null;
      try {
        const keyPath = saveDeviceKey("first-fake-pass", dir);
        service = fs.readFileSync(keyPath, "utf8").trim().slice("keychain:".length);
        assert.equal(readDeviceKey(dir), "first-fake-pass");
        saveDeviceKey('second "updated" fake pass', dir);
        assert.equal(readDeviceKey(dir), 'second "updated" fake pass');
      } finally {
        if (service) {
          try {
            execFileSync(
              "/usr/bin/security",
              ["delete-generic-password", "-s", service, "-a", "master"],
              { stdio: "ignore", timeout: 5000 }
            );
          } catch {
            // ignore cleanup failure
          }
        }
        fs.rmSync(dir, { recursive: true, force: true });
      }
    });
  }
});

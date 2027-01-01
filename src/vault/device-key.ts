import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { getDeviceKeyPath, getKeyweirHome } from "../paths.js";
import { atomicWriteFile, sha256Hex, tightenPermissions } from "./crypto.js";

const DPAPI_PREFIX = "dpapi:";
const KEYCHAIN_PREFIX = "keychain:";
const PLAINTEXT_DEVICE_PREFIX = "plain:";

function getWindowsPowerShellPath(): string {
  const sysRoot = process.env.SystemRoot || process.env.WINDIR || "C:\\Windows";
  return path.join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
}

function dpapiProtect(plaintext: string): string {
  const psPath = getWindowsPowerShellPath();
  const script =
    "Add-Type -AssemblyName System.Security;" +
    "$s = [Console]::In.ReadToEnd();" +
    "$b = [System.Text.Encoding]::UTF8.GetBytes($s);" +
    "$e = [System.Security.Cryptography.ProtectedData]::Protect($b, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser);" +
    "[Console]::Out.Write([Convert]::ToBase64String($e))";
  return execFileSync(psPath, ["-NoProfile", "-NonInteractive", "-Command", script], {
    input: plaintext,
    encoding: "utf8",
    stdio: ["pipe", "pipe", "pipe"],
    timeout: 8000,
    windowsHide: true,
  }).trim();
}

function dpapiUnprotect(b64: string): string {
  const psPath = getWindowsPowerShellPath();
  const script =
    "Add-Type -AssemblyName System.Security;" +
    "$s = [Console]::In.ReadToEnd().Trim();" +
    "$e = [Convert]::FromBase64String($s);" +
    "$b = [System.Security.Cryptography.ProtectedData]::Unprotect($e, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser);" +
    "[Console]::Out.Write([System.Text.Encoding]::UTF8.GetString($b))";
  return execFileSync(psPath, ["-NoProfile", "-NonInteractive", "-Command", script], {
    input: b64,
    encoding: "utf8",
    stdio: ["pipe", "pipe", "pipe"],
    timeout: 8000,
    windowsHide: true,
  });
}

function keychainServiceName(home: string): string {
  return `keyweir-vault-${sha256Hex(path.resolve(home)).slice(0, 12)}`;
}

/**
 * Stores the `--trust-device` unlock secret using OS-backed protection (H-9):
 * - Windows: DPAPI (`ProtectedData::Protect`, `CurrentUser`) via stdin (never CLI args).
 * - macOS: Keychain (`security add-generic-password`).
 * - Linux: `secret-tool store` when available.
 * If no OS keyring is available, fails closed unless `KEYWEIR_ALLOW_PLAINTEXT_DEVICE_KEY=1`.
 */
export function saveDeviceKey(passphrase: string, home = getKeyweirHome()): string {
  const deviceKeyPath = getDeviceKeyPath(home);

  if (process.platform === "win32") {
    const protectedB64 = dpapiProtect(passphrase);
    atomicWriteFile(deviceKeyPath, `${DPAPI_PREFIX}${protectedB64}`);
    tightenPermissions(deviceKeyPath, false);
    return deviceKeyPath;
  }

  if (process.platform === "darwin") {
    const service = keychainServiceName(home);
    try {
      execFileSync(
        "/usr/bin/security",
        ["add-generic-password", "-U", "-s", service, "-a", "master", "-w", passphrase],
        { stdio: "ignore", timeout: 5000 }
      );
      atomicWriteFile(deviceKeyPath, `${KEYCHAIN_PREFIX}${service}`);
      tightenPermissions(deviceKeyPath, false);
      return deviceKeyPath;
    } catch {
      // fall through to explicit policy gate below
    }
  } else if (process.platform === "linux") {
    const service = keychainServiceName(home);
    try {
      execFileSync(
        "secret-tool",
        ["store", "--label=Keyweir Master Key", "service", service, "account", "master"],
        { input: passphrase, stdio: ["pipe", "ignore", "ignore"], timeout: 5000 }
      );
      atomicWriteFile(deviceKeyPath, `${KEYCHAIN_PREFIX}${service}`);
      tightenPermissions(deviceKeyPath, false);
      return deviceKeyPath;
    } catch {
      // fall through to explicit policy gate below
    }
  }

  if (process.env.KEYWEIR_ALLOW_PLAINTEXT_DEVICE_KEY === "1") {
    atomicWriteFile(deviceKeyPath, `${PLAINTEXT_DEVICE_PREFIX}${passphrase}`);
    tightenPermissions(deviceKeyPath, false);
    return deviceKeyPath;
  }

  throw new Error(
    "No OS keyring (DPAPI / macOS Keychain / Linux secret-tool) available for --trust-device. Omit --trust-device (use passphrase/KEYWEIR_MASTER_KEY) or set KEYWEIR_ALLOW_PLAINTEXT_DEVICE_KEY=1 to explicitly accept a plaintext device key."
  );
}

/**
 * Returns true if the stored `.device.key` file holds an unencrypted plaintext
 * passphrase (`plain:` prefix or legacy pre-H-9 format — N-L8).
 */
export function isDeviceKeyPlaintext(home = getKeyweirHome()): boolean {
  const deviceKeyPath = getDeviceKeyPath(home);
  if (!fs.existsSync(deviceKeyPath)) return false;
  const raw = fs.readFileSync(deviceKeyPath, "utf8").trim();
  if (!raw) return false;
  return !raw.startsWith(DPAPI_PREFIX) && !raw.startsWith(KEYCHAIN_PREFIX);
}

export function readDeviceKey(home = getKeyweirHome()): string | null {
  const deviceKeyPath = getDeviceKeyPath(home);
  if (!fs.existsSync(deviceKeyPath)) return null;
  const raw = fs.readFileSync(deviceKeyPath, "utf8").trim();
  if (!raw) return null;

  if (raw.startsWith(DPAPI_PREFIX)) {
    return dpapiUnprotect(raw.slice(DPAPI_PREFIX.length));
  }
  if (raw.startsWith(KEYCHAIN_PREFIX)) {
    const service = raw.slice(KEYCHAIN_PREFIX.length).trim();
    if (process.platform === "darwin") {
      return execFileSync(
        "/usr/bin/security",
        ["find-generic-password", "-s", service, "-a", "master", "-w"],
        { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 5000 }
      ).trim();
    }
    if (process.platform === "linux") {
      return execFileSync("secret-tool", ["lookup", "service", service, "account", "master"], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        timeout: 5000,
      }).trim();
    }
    throw new Error("Keychain-protected device key cannot be read on this OS.");
  }
  if (raw.startsWith(PLAINTEXT_DEVICE_PREFIX)) {
    process.stderr.write(
      `[keyweir] Warning: "${deviceKeyPath}" stores a plaintext device key (plain:). Re-initialize with an OS keyring or omit --trust-device and use KEYWEIR_MASTER_KEY.\n`
    );
    return raw.slice(PLAINTEXT_DEVICE_PREFIX.length);
  }
  // Legacy fallback for pre-H-9 plaintext device keys — warn loudly (N-L8).
  process.stderr.write(
    `[keyweir] Warning: "${deviceKeyPath}" uses a legacy unencrypted plaintext device key format. Migrate with \`keyweir init --trust-device --force\` (OS keyring) or remove the file and use KEYWEIR_MASTER_KEY.\n`
  );
  return raw;
}

export function resolvePassphrase(explicit?: string, home = getKeyweirHome()): string | null {
  if (explicit && explicit.length > 0) return explicit;
  const fromEnv = process.env.KEYWEIR_MASTER_KEY?.trim();
  if (fromEnv && fromEnv.length > 0) return fromEnv;
  return readDeviceKey(home);
}

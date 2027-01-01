import fs from "node:fs";
import path from "node:path";
import {
  getAuditKeyPath,
  getAuditLogPath,
  getBackupsDir,
  getDeviceKeyPath,
  getKeyweirHome,
  getVaultPath,
} from "../paths.js";
import { AuditLogger } from "../vault/audit.js";
import { isDeviceKeyPlaintext, vaultExists } from "../vault/store.js";
import { detectClients } from "../sync/clients.js";

export type DoctorStatus = "ok" | "warn" | "fail";

export type DoctorCheck = {
  id: string;
  status: DoctorStatus;
  message: string;
  remediation?: string;
};

export type DoctorReport = {
  home: string;
  platform: NodeJS.Platform;
  overall: DoctorStatus;
  checks: DoctorCheck[];
};

/**
 * Runs read-only local security hygiene checks without printing any secret values,
 * passphrases, or grant tokens.
 */
export function runDoctor(
  home = getKeyweirHome(),
  options?: { allowedClientRoots?: string[] }
): DoctorReport {
  const checks: DoctorCheck[] = [];
  const vaultPath = getVaultPath(home);

  if (vaultExists(home)) {
    checks.push({
      id: "vault-exists",
      status: "ok",
      message: `Encrypted vault found at ${vaultPath}.`,
    });
  } else {
    checks.push({
      id: "vault-exists",
      status: "warn",
      message: `No vault found at ${vaultPath}.`,
      remediation: "Run `keyweir init` to create an encrypted vault.",
    });
  }

  const hasEnvKey = Boolean(process.env.KEYWEIR_MASTER_KEY?.trim());
  if (hasEnvKey) {
    checks.push({
      id: "env-master-key",
      status: "warn",
      message: "KEYWEIR_MASTER_KEY is set in the environment. Same-user processes may be able to read it (ignored for --inject-raw and widening actions, but still unlocks read/proxy commands).",
      remediation: "Unset KEYWEIR_MASTER_KEY after use, or run the vault and proxy under a separate OS user.",
    });
  } else {
    checks.push({
      id: "env-master-key",
      status: "ok",
      message: "KEYWEIR_MASTER_KEY is not set in the current environment.",
    });
  }

  const dkPath = getDeviceKeyPath(home);
  if (fs.existsSync(dkPath)) {
    if (isDeviceKeyPlaintext(home)) {
      checks.push({
        id: "device-key",
        status: "fail",
        message: `Plaintext device unlock key detected at ${dkPath}. Anyone who can read this file can unlock the vault.`,
        remediation: "Delete `.device.key` immediately and rotate your master passphrase, or re-initialize with an OS keyring.",
      });
    } else {
      checks.push({
        id: "device-key",
        status: "warn",
        message: `Trusted-device unlock (--trust-device) is enabled at ${dkPath}. Same-user processes can unlock the vault non-interactively (still blocked from --inject-raw and widening actions).`,
        remediation: "Remove `.device.key` if you want a passphrase prompt on every unlock, or run the vault under a separate OS user.",
      });
    }
  } else {
    checks.push({
      id: "device-key",
      status: "ok",
      message: "Trusted-device unlock (.device.key) is not enabled.",
    });
  }

  if (process.platform === "win32") {
    checks.push({
      id: "permissions",
      status: "ok",
      message: "Windows ACL hardening relies on icacls for the current user SID (not re-audited automatically by doctor).",
      remediation: "Verify with `icacls <KEYWEIR_HOME>` that only your vault OS account has access.",
    });
  } else {
    const targets = [
      home,
      vaultPath,
      getAuditLogPath(home),
      getAuditKeyPath(home),
      dkPath,
      getBackupsDir(home),
    ];
    const loose: string[] = [];
    for (const t of targets) {
      if (!fs.existsSync(t)) continue;
      try {
        const mode = fs.statSync(t).mode & 0o777;
        if ((mode & 0o077) !== 0) {
          loose.push(`${path.basename(t)} (0${mode.toString(8)})`);
        }
      } catch {
        loose.push(`${path.basename(t)} (unreadable)`);
      }
    }
    if (loose.length > 0) {
      checks.push({
        id: "permissions",
        status: "fail",
        message: `Overly permissive group/other access on: ${loose.join(", ")}.`,
        remediation: "Run `chmod 700` on KEYWEIR_HOME and `backups/`, and `chmod 600` on vault/key/audit files.",
      });
    } else {
      checks.push({
        id: "permissions",
        status: "ok",
        message: "POSIX file permissions on existing vault files restrict group/other access.",
      });
    }
  }

  if (fs.existsSync(getAuditLogPath(home)) || fs.existsSync(path.join(home, ".audit.anchor"))) {
    try {
      const audit = new AuditLogger(home);
      const v = audit.verify();
      if (v.valid) {
        checks.push({
          id: "audit-chain",
          status: "ok",
          message: `Audit HMAC chain verified (${v.count} event(s)).`,
        });
      } else {
        checks.push({
          id: "audit-chain",
          status: "fail",
          message: `Audit chain verification failed${v.brokenAtLine ? ` at line ${v.brokenAtLine}` : ""}: ${v.reason ?? "tampering detected"}.`,
          remediation: "Inspect the audit log immediately and rotate exposed credentials if tampered.",
        });
      }
    } catch (err) {
      checks.push({
        id: "audit-chain",
        status: "fail",
        message: `Audit verification error: ${err instanceof Error ? err.message : "unknown error"}.`,
      });
    }
  } else {
    checks.push({
      id: "audit-chain",
      status: "ok",
      message: "No audit log created yet.",
    });
  }

  const quotasPath = path.join(home, "quotas.json");
  if (fs.existsSync(quotasPath)) {
    try {
      const raw = JSON.parse(fs.readFileSync(quotasPath, "utf8")) as {
        reservations?: Array<{ status?: string }>;
      };
      const stuck = (raw.reservations ?? []).filter(
        (r) => r.status === "dispatched" || r.status === "pending_commit"
      ).length;
      if (stuck > 0) {
        checks.push({
          id: "quotas-pending",
          status: "warn",
          message: `${stuck} unsettled dispatched/pending_commit quota reservation(s) found in quotas.json.`,
          remediation: "Run a proxy request or restart `keyweir proxy` so QuotaLedger reconciles them into the vault.",
        });
      } else {
        checks.push({
          id: "quotas-pending",
          status: "ok",
          message: "No stuck quota reservations in quotas.json.",
        });
      }
    } catch {
      checks.push({
        id: "quotas-pending",
        status: "fail",
        message: `quotas.json at ${quotasPath} is corrupted or unreadable.`,
        remediation: "Do not delete quotas.json while requests are active; inspect and restore from backup.",
      });
    }
  } else {
    checks.push({
      id: "quotas-pending",
      status: "ok",
      message: "No active quota ledger file yet.",
    });
  }

  const clientsWithLegacy = detectClients(
    options?.allowedClientRoots ? { allowedRoots: options.allowedClientRoots } : undefined
  ).filter((c) => c.exists && c.legacyRunCount > 0);
  if (clientsWithLegacy.length > 0) {
    const summary = clientsWithLegacy
      .map((c) => `${c.label} (${c.legacyRunCount})`)
      .join(", ");
    checks.push({
      id: "legacy-run-entries",
      status: "warn",
      message: `Found old \`keyweir run\` MCP entries without \`--grant\` in: ${summary}. They fail to start in v0.2.0.`,
      remediation:
        "Run `keyweir sync --dry-run` to list each entry. Add `--grant <grant> --env VAR=<handle>` before `--` for proxy-redirectable providers. Servers that need the real key cannot run non-interactively with `--inject-raw` (which always requires a typed passphrase); restore their original command or run them manually in an interactive terminal.",
    });
  } else {
    checks.push({
      id: "legacy-run-entries",
      status: "ok",
      message: "No legacy `keyweir run` entries missing `--grant` detected in AI client configs.",
    });
  }

  const overall: DoctorStatus = checks.some((c) => c.status === "fail")
    ? "fail"
    : checks.some((c) => c.status === "warn")
      ? "warn"
      : "ok";

  return {
    home,
    platform: process.platform,
    overall,
    checks,
  };
}

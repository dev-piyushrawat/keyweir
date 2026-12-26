import os from "node:os";
import path from "node:path";

/**
 * Returns the Keyweir home directory (`KEYWEIR_HOME` override or `~/.keyweir`).
 */
export function getKeyweirHome(): string {
  const override = process.env.KEYWEIR_HOME?.trim();
  if (override) {
    return path.resolve(override);
  }
  return path.join(os.homedir(), ".keyweir");
}

export function getVaultPath(home = getKeyweirHome()): string {
  return path.join(home, "vault.enc.json");
}

export function getAuditLogPath(home = getKeyweirHome()): string {
  return path.join(home, "audit.jsonl");
}

export function getBackupsDir(home = getKeyweirHome()): string {
  return path.join(home, "backups");
}

export function getDeviceKeyPath(home = getKeyweirHome()): string {
  return path.join(home, ".device.key");
}

export function getAuditKeyPath(home = getKeyweirHome()): string {
  return path.join(home, ".audit.key");
}

export function getBridgesDir(home = getKeyweirHome()): string {
  return path.join(home, "bridges");
}

export const KEYWEIR_VERSION = "0.1.1";
export const HANDLE_PREFIX = "kwref://";
export const GRANT_TOKEN_PREFIX = "kw_ag_";
export const DEFAULT_PROXY_PORT = 4747;
export const DEFAULT_UI_PORT = 4748;

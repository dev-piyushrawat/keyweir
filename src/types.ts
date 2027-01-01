export type SecretEntry = {
  /** Logical handle name, e.g. "openai", "github_token", "meshy" */
  name: string;
  /** Plaintext secret value (only present in decrypted in-memory VaultData) */
  value: string;
  /** Optional provider hint, e.g. "openai", "anthropic", "gemini", "github", "custom" */
  provider: string;
  /** Optional allowed upstream hostnames (strictly enforced by proxy if non-empty) */
  allowedHosts: string[];
  /** Default auth injection style for this secret */
  inject: AuthInjection;
  /** Optional note describing what this key is for */
  note?: string;
  /** Optional custom pricing per 1M input/output tokens (USD) */
  pricing?: TokenPricing;
  createdAt: string;
  updatedAt: string;
};

export type AuthInjection =
  | { kind: "bearer" }
  | { kind: "header"; header: string; prefix?: string }
  | { kind: "query"; param: string }
  | { kind: "basic"; username: string };

export type TokenPricing = {
  inputPerMillionUsd: number;
  outputPerMillionUsd: number;
};

export type AgentGrant = {
  id: string;
  name: string;
  /** SHA-256 hex digest of the bearer token `kw_ag_...` */
  tokenHash: string;
  /** Masked prefix for UI identification, e.g. "kw_ag_9f3a…" */
  tokenHint: string;
  /** Secret handle names this grant may use (never "*") unless explicitly allowed */
  allowedSecrets: string[];
  /** Host allowlist patterns, e.g. ["api.openai.com", "*.anthropic.com"] */
  allowedHosts: string[];
  /** Allowed HTTP methods, e.g. ["GET", "POST"] */
  allowedMethods: string[];
  /** Requests per 60-second sliding window (0 = deny all unless `unlimitedRpm` is true) */
  maxRequestsPerMinute: number;
  /** Explicit flag indicating unlimited RPM (never inferred from 0/null/invalid input) */
  unlimitedRpm?: boolean;
  /** Total request ceiling for this grant (0 = deny all unless `unlimitedRequests` is true) */
  maxRequestsTotal: number;
  /** Explicit flag indicating unlimited total requests */
  unlimitedRequests?: boolean;
  /** Total conservative estimated USD budget ceiling (0 = deny all unless `unlimitedBudget` is true) */
  maxBudgetUsd: number;
  /** Explicit flag indicating unlimited estimated USD budget */
  unlimitedBudget?: boolean;
  /** ISO-8601 expiry timestamp, or null for no expiry */
  expiresAt: string | null;
  revoked: boolean;
  /** Cumulative counters persisted across restarts */
  requestsUsed: number;
  spendUsd: number;
  /** Optional list of bridge tool names allowed via MCP */
  allowedBridgeTools?: string[];
  /** Set when this grant is a short-lived child token spawned for `keyweir run` (auto-revoked on exit). */
  ephemeral?: boolean;
  /** Parent grant ID whose scope, revocation, expiry, and quotas govern this ephemeral token. */
  parentGrantId?: string;
  /** Bounded ring of recently committed QuotaLedger reservation IDs for idempotency (FA-M1). */
  committedReservationIds?: string[];
  /** Non-evictable IDs pinned strictly while an unresolved reservation still exists in quotas.json (FA-M1). */
  pinnedReservationIds?: string[];
  createdAt: string;
  lastUsedAt: string | null;
};

export type VaultSettings = {
  killSwitch: boolean;
  killSwitchReason?: string;
  killSwitchAt?: string;
  defaultProxyPort: number;
  defaultUiPort: number;
};

export type RawRunApproval = {
  id: string;
  /** SHA-256 hex digest pinning exact command, args array, and envKey->handle bindings. */
  digest: string;
  command: string;
  args: string[];
  /** Canonical envKey -> normalized vault handle map authorized to receive plaintext keys. */
  envBindings: Record<string, string>;
  /** Sorted unique vault handle names covered by this approval. */
  handles: string[];
  approvedAt: string;
};

export type VaultData = {
  vaultId: string;
  secrets: Record<string, SecretEntry>;
  grants: Record<string, AgentGrant>;
  settings: VaultSettings;
  /** Explicit passphrase-authorized raw-key run approvals (encrypted inside vault.enc.json). */
  rawRunApprovals?: Record<string, RawRunApproval>;
};

export type EncryptedVaultEnvelope = {
  format: "keyweir-vault";
  version: 1;
  vaultId: string;
  kdf: {
    algorithm: "scrypt";
    salt: string;
    N: number;
    r: number;
    p: number;
    keyLen: number;
  };
  cipher: {
    algorithm: "aes-256-gcm";
    iv: string;
    tag: string;
  };
  ciphertext: string;
  updatedAt: string;
};

export type MaskedSecret = Omit<SecretEntry, "value"> & {
  fingerprint: string;
  length: number;
};

export type AuditEvent = {
  id: string;
  timestamp: string;
  kind:
    | "proxy_request"
    | "proxy_blocked"
    | "exec_run"
    | "exec_blocked"
    | "mcp_call"
    | "mcp_blocked"
    | "vault_op"
    | "grant_op"
    | "kill_switch"
    | "scan"
    | "sync"
    | "bridge_call";
  grantId?: string;
  grantName?: string;
  secretName?: string;
  method?: string;
  host?: string;
  path?: string;
  statusCode?: number;
  latencyMs?: number;
  inputTokens?: number;
  outputTokens?: number;
  estimatedCostUsd?: number;
  /** Distinguishes confirmed provider token usage from conservative estimates/fallbacks (FA-M3). */
  costSource?: "confirmed" | "estimated" | "fallback";
  redactionCount?: number;
  blockedReason?: string;
  detail?: string;
  prevHash: string;
  hash: string;
};

export type LeakSeverity = "critical" | "high" | "medium" | "low";

export type LeakFinding = {
  id: string;
  file: string;
  line: number;
  column: number;
  provider: string;
  ruleId: string;
  severity: LeakSeverity;
  variableName?: string;
  maskedMatch: string;
  fingerprint: string;
  entropy: number;
  source: "workspace" | "ai-config";
  suggestedHandle: string;
};

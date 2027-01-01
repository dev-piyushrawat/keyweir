// Explicit curated public API surface (N-L12): omits `runScanInternal` (raw leak hits)
// and internal-only helpers from the root package barrel.
export * from "./types.js";
export {
  KEYWEIR_VERSION,
  HANDLE_PREFIX,
  GRANT_TOKEN_PREFIX,
  DEFAULT_PROXY_PORT,
  DEFAULT_UI_PORT,
  getKeyweirHome,
  getVaultPath,
  getAuditLogPath,
  getBackupsDir,
  getDeviceKeyPath,
  getAuditKeyPath,
  getBridgesDir,
} from "./paths.js";
export {
  DEFAULT_SCRYPT_PARAMS,
  MIN_SCRYPT_N,
  MAX_SCRYPT_N,
  MAX_SCRYPT_MEMORY_BYTES,
  MIN_PASSPHRASE_LENGTH,
  type ScryptParams,
  validateScryptParams,
  maskSecret,
  secretFingerprint,
  encryptVault,
  decryptVault,
  timingSafeEqualStr,
  zeroBuffer,
} from "./vault/crypto.js";
export {
  PROVIDERS,
  inferProvider,
  estimateRequestCostUsd,
  type ProviderSpec,
} from "./vault/providers.js";
export {
  KeyweirVault,
  computeRawRunDigest,
  normalizeHandleName,
  validateGrantRecord,
  assertNonNegativeFiniteNumber,
  isDeviceKeyPlaintext,
  vaultExists,
  toMaskedSecret,
  type AddSecretOptions,
  type CreateGrantOptions,
  type GrantLimitInput,
} from "./vault/store.js";
export { AuditLogger, type AuditAnchor } from "./vault/audit.js";
export {
  SecretScrubber,
  StreamingScrubber,
  BinarySecretDetector,
  type ScrubResult,
} from "./security/scrub.js";
export {
  assertSafeUpstreamUrl,
  isPrivateOrReservedIp,
  isValidHostPattern,
  assertValidHostPattern,
  hostMatchesPattern,
  isHostAllowed,
  checkLocalHostHeader,
  type AssertSafeUpstreamOptions,
  type ValidatedUpstreamTarget,
  type ResolvedDnsRecord,
} from "./security/netguard.js";
export {
  runScan,
  scanText,
  isPathInsideRoots,
  shannonEntropy,
  type ScanOptions,
  type ScanReport,
} from "./scanner/scanner.js";
export {
  QuotaLedger,
  QuotaReservations,
  RateLimiter,
  evaluateGrantPolicy,
  computeConservativePreflightUsd,
  computeFallbackCostUsd,
  type PolicyDecision,
  type AcquireQuotaResult,
  type QuotaReservationHandle,
} from "./proxy/policy.js";
export {
  StreamingUsageExtractor,
  extractUsageFromObject,
  extractUsageFromText,
  type ExtractedUsage,
} from "./proxy/usage.js";
export { KeyweirProxyServer, type ProxyServerOptions } from "./proxy/server.js";
export {
  runWithVault,
  buildSanitizedChildEnv,
  DEFAULT_MAX_OUTPUT_BYTES,
  type ExecWithVaultOptions,
  type ExecWithVaultResult,
} from "./runner/exec.js";
export {
  MAX_OPENAPI_SPEC_BYTES,
  validateBridgeManifest,
  normalizeExecutableName,
  bridgeFromOpenApi,
  bridgeToolToMcpSchema,
  getBridgeTemplate,
  type BridgeManifest,
  type BridgeToolSpec,
  type BridgeTemplateName,
  type ValidateManifestOptions,
} from "./bridge/manifest.js";
export { BridgeRunner, loadBridgeManifest, type BridgeExecutionResult } from "./bridge/runner.js";
export {
  MAX_MCP_LINE_BYTES,
  MAX_MCP_CONCURRENT_REQUESTS,
  MAX_MCP_PENDING_REQUESTS,
  KeyweirMcpServer,
  type KeyweirMcpOptions,
  type McpStdioOptions,
} from "./mcp/server.js";
export {
  MAX_CLIENT_CONFIG_BYTES,
  detectClients,
  findLegacyKeyweirRunEntries,
  syncClientConfig,
  resolveUniqueHandle,
  resolveKeyweirCommand,
  type ClientId,
  type DetectedClient,
  type SyncClientResult,
  type SyncSkippedServer,
  type SyncRawApprovedServer,
  type LegacyRunEntry,
  type DetectClientsOptions,
} from "./sync/clients.js";
export { KeyweirUiServer, type UiServerOptions } from "./ui/server.js";

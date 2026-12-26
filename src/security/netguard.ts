import dns from "node:dns/promises";
import net from "node:net";

const HOST_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD_LABEL_RE = /^[a-z]{2,63}$/;

// Static list of common multi-label public suffixes and multi-tenant hosting suffixes
// (zero runtime deps; see SECURITY.md for limitation note — N-L6).
const MULTI_LABEL_PUBLIC_SUFFIXES = new Set([
  "co.uk",
  "org.uk",
  "gov.uk",
  "ac.uk",
  "me.uk",
  "net.uk",
  "com.au",
  "net.au",
  "org.au",
  "edu.au",
  "gov.au",
  "co.jp",
  "ne.jp",
  "or.jp",
  "ac.jp",
  "go.jp",
  "co.nz",
  "net.nz",
  "org.nz",
  "com.br",
  "org.br",
  "net.br",
  "co.in",
  "net.in",
  "org.in",
  "com.cn",
  "net.cn",
  "org.cn",
  "co.za",
  "com.mx",
  "com.sg",
  "co.kr",
  "com.tw",
  "com.tr",
  "com.ar",
  "co.id",
  "com.hk",
  "co.il",
  "eu.org",
  "github.io",
  "gitlab.io",
  "pages.dev",
  "vercel.app",
  "netlify.app",
  "herokuapp.com",
  "cloudfront.net",
  "amazonaws.com",
  "s3.amazonaws.com",
  "azurewebsites.net",
  "appspot.com",
  "workers.dev",
  "r2.dev",
]);

/**
 * Validates that a host allowlist pattern is explicit and cannot authorize
 * arbitrary destinations (blocks `"*"`, bare wildcards, single-label TLDs like `"*.com"`,
 * common multi-label public/hosting suffixes like `"*.co.uk"`, and IP-like suffixes
 * like `"*.168.1"` — L-6, N-L6).
 */
export function isValidHostPattern(pattern: string): boolean {
  const pat = pattern.trim().toLowerCase().replace(/\.$/, "");
  if (!pat || /\s/.test(pat) || pat.includes("/")) return false;
  if (pat === "*" || pat === "*.") return false;
  if (pat.startsWith("*.")) {
    const suffix = pat.slice(2);
    if (!suffix || suffix.includes("*") || !suffix.includes(".")) return false;
    if (MULTI_LABEL_PUBLIC_SUFFIXES.has(suffix)) return false;
    const labels = suffix.split(".");
    if (labels.length < 2) return false;
    if (!labels.every((label) => HOST_LABEL_RE.test(label))) return false;
    // Reject IP-like / numeric TLD suffixes (e.g. "*.168.1", "*.0.0.1").
    if (!TLD_LABEL_RE.test(labels[labels.length - 1]!)) return false;
    return true;
  }
  return !pat.includes("*");
}

export function assertValidHostPattern(pattern: string): string {
  const pat = pattern.trim().toLowerCase().replace(/\.$/, "");
  if (!isValidHostPattern(pat)) {
    throw new Error(
      `Invalid or overly broad allowedHosts pattern "${pattern}". Wildcards "*", single/public suffixes (e.g. "*.com", "*.co.uk"), and numeric suffixes (e.g. "*.168.1") are forbidden; specify an exact host (e.g. "api.openai.com") or specific subdomain wildcard (e.g. "*.anthropic.com").`
    );
  }
  return pat;
}

/**
 * Checks whether a hostname matches a grant/secret host allowlist pattern.
 * Supports exact matches ("api.openai.com") and strict subdomain wildcards
 * ("*.anthropic.com" matches "eu.api.anthropic.com", NOT apex "anthropic.com" — L-6, N-L6).
 */
export function hostMatchesPattern(hostname: string, pattern: string): boolean {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  const pat = pattern.toLowerCase().replace(/\.$/, "");
  if (!host || !isValidHostPattern(pat)) return false;
  if (pat.startsWith("*.")) {
    const suffix = pat.slice(2);
    return host.length > suffix.length + 1 && host.endsWith(`.${suffix}`);
  }
  return host === pat;
}

export function isHostAllowed(hostname: string, allowlist: string[]): boolean {
  if (!allowlist || allowlist.length === 0) return false;
  return allowlist.some((p) => hostMatchesPattern(hostname, p));
}

function ipv4ToInt(ip: string): number {
  const parts = ip.split(".").map((n) => Number.parseInt(n, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return -1;
  }
  return (((parts[0]! << 24) >>> 0) + (parts[1]! << 16) + (parts[2]! << 8) + parts[3]!) >>> 0;
}

function intToIpv4(num: number): string {
  return [
    (num >>> 24) & 0xff,
    (num >>> 16) & 0xff,
    (num >>> 8) & 0xff,
    num & 0xff,
  ].join(".");
}

function inCidr4(ip: string, base: string, prefix: number): boolean {
  const ipNum = ipv4ToInt(ip);
  const baseNum = ipv4ToInt(base);
  if (ipNum < 0 || baseNum < 0) return false;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (ipNum & mask) === (baseNum & mask);
}

/**
 * Expands any valid IPv6 literal (including compressed `::`, expanded, and
 * embedded dotted-quad IPv4 suffixes such as `::ffff:127.0.0.1` or
 * `64:ff9b::169.254.169.254`) into a canonical 128-bit BigInt.
 */
export function parseIpv6ToBigInt(rawIp: string): bigint | null {
  let ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, "");
  const zoneIdx = ip.indexOf("%");
  if (zoneIdx !== -1) {
    ip = ip.slice(0, zoneIdx);
  }
  if (!ip || !net.isIPv6(ip)) {
    return null;
  }

  // Handle trailing dotted-quad IPv4 suffix by converting it to two 16-bit hex groups.
  const lastColon = ip.lastIndexOf(":");
  if (lastColon !== -1 && ip.slice(lastColon + 1).includes(".")) {
    const ipv4Part = ip.slice(lastColon + 1);
    const v4Num = ipv4ToInt(ipv4Part);
    if (v4Num < 0) return null;
    const hi = ((v4Num >>> 16) & 0xffff).toString(16);
    const lo = (v4Num & 0xffff).toString(16);
    ip = `${ip.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = ip.split("::");
  if (halves.length > 2) return null;

  let groups: string[];
  if (halves.length === 2) {
    const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
    const right = halves[1] ? halves[1].split(":").filter(Boolean) : [];
    const missing = 8 - left.length - right.length;
    if (missing < 0) return null;
    groups = [...left, ...Array<string>(missing).fill("0"), ...right];
  } else {
    groups = ip.split(":");
  }

  if (groups.length !== 8) return null;
  let value = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    value = (value << 16n) | BigInt(Number.parseInt(g, 16));
  }
  return value;
}

function inCidr6(ip: bigint, baseStr: string, prefix: number): boolean {
  const base = parseIpv6ToBigInt(baseStr);
  if (base === null) return false;
  if (prefix <= 0) return true;
  const shift = BigInt(128 - prefix);
  return (ip >> shift) === (base >> shift);
}

function isPrivateIpv4(ip: string): boolean {
  return (
    inCidr4(ip, "0.0.0.0", 8) || // "this host on this network"
    inCidr4(ip, "10.0.0.0", 8) || // RFC 1918
    inCidr4(ip, "100.64.0.0", 10) || // CGNAT RFC 6598
    inCidr4(ip, "127.0.0.0", 8) || // loopback
    inCidr4(ip, "169.254.0.0", 16) || // link-local / cloud metadata
    inCidr4(ip, "172.16.0.0", 12) || // RFC 1918
    inCidr4(ip, "192.0.0.0", 24) || // IETF protocol assignments
    inCidr4(ip, "192.0.2.0", 24) || // TEST-NET-1
    inCidr4(ip, "192.168.0.0", 16) || // RFC 1918
    inCidr4(ip, "198.18.0.0", 15) || // benchmarking
    inCidr4(ip, "198.51.100.0", 24) || // TEST-NET-2
    inCidr4(ip, "203.0.113.0", 24) || // TEST-NET-3
    inCidr4(ip, "224.0.0.0", 4) || // multicast
    inCidr4(ip, "240.0.0.0", 4) || // reserved
    inCidr4(ip, "255.255.255.255", 32) // limited broadcast
  );
}

/**
 * Rejects loopback, RFC1918 private, link-local, metadata, multicast,
 * documentation, benchmarking, IPv4-mapped/translated, NAT64, 6to4, Teredo,
 * and reserved IPv4/IPv6 addresses (H-1).
 */
export function isPrivateOrReservedIp(rawIp: string): boolean {
  const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (ip.includes("%")) {
    // Any zone-scoped IP is inherently non-global / link-local.
    return true;
  }

  if (net.isIPv4(ip)) {
    return isPrivateIpv4(ip);
  }

  const v6 = parseIpv6ToBigInt(ip);
  if (v6 !== null) {
    if (inCidr6(v6, "::", 128)) return true; // unspecified
    if (inCidr6(v6, "::1", 128)) return true; // loopback
    if (inCidr6(v6, "::", 96)) return true; // deprecated IPv4-compatible IPv6
    if (inCidr6(v6, "::ffff:0:0", 96)) {
      // IPv4-mapped IPv6 (both dotted and hex form, e.g. ::ffff:7f00:0001)
      const mappedV4 = intToIpv4(Number(v6 & 0xffffffffn));
      return isPrivateIpv4(mappedV4);
    }
    if (inCidr6(v6, "::ffff:0:0:0", 96)) {
      // IPv4-translated IPv6 (RFC 2765)
      const mappedV4 = intToIpv4(Number(v6 & 0xffffffffn));
      return isPrivateIpv4(mappedV4);
    }
    if (inCidr6(v6, "64:ff9b::", 96)) return true; // NAT64 well-known prefix
    if (inCidr6(v6, "64:ff9b:1::", 48)) return true; // NAT64 local-use
    if (inCidr6(v6, "100::", 64)) return true; // discard-only prefix
    if (inCidr6(v6, "2001::", 32)) return true; // Teredo tunneling
    if (inCidr6(v6, "2001:db8::", 32)) return true; // documentation
    if (inCidr6(v6, "2002::", 16)) return true; // 6to4 tunneling
    if (inCidr6(v6, "fc00::", 7)) return true; // unique local
    if (inCidr6(v6, "fe80::", 10)) return true; // link-local
    if (inCidr6(v6, "fec0::", 10)) return true; // deprecated site-local
    if (inCidr6(v6, "ff00::", 8)) return true; // multicast
    return false;
  }

  // Fail closed on unparseable IP strings.
  return true;
}

export type ResolvedDnsRecord = {
  address: string;
  family: number;
};

export type ValidatedUpstreamTarget = {
  hostname: string;
  pinnedAddress: string | null;
  family: 4 | 6 | null;
};

const LOCAL_HOSTNAMES = new Set(["127.0.0.1", "localhost", "[::1]"]);

/**
 * Validates HTTP Host headers for loopback services (Proxy & UI), rejecting
 * DNS-rebinding hosts, path suffixes (`127.0.0.1:4748/extra`), userinfo, and
 * malformed syntax (M-5, M-11, N-M9, N-L3).
 */
export function checkLocalHostHeader(
  hostHeader: string | undefined,
  activePort: number,
  boundHost: string
): "ok" | "malformed" | "forbidden" {
  if (!hostHeader || typeof hostHeader !== "string") return "forbidden";
  if (/[/\\@?#\s\r\n\0]/.test(hostHeader)) return "malformed";
  let parsed: URL;
  try {
    parsed = new URL(`http://${hostHeader}`);
  } catch {
    return "malformed";
  }
  if (parsed.pathname !== "/" || parsed.search !== "" || parsed.hash !== "" || parsed.username || parsed.password) {
    return "malformed";
  }
  const h = parsed.hostname.toLowerCase().replace(/\.$/, "");
  const p = parsed.port || "80";
  const allowedHosts = new Set([...LOCAL_HOSTNAMES, boundHost.toLowerCase().replace(/\.$/, "")]);
  return allowedHosts.has(h) && p === String(activePort) ? "ok" : "forbidden";
}

export type AssertSafeUpstreamOptions = {
  allowPrivateForTests?: boolean;
  allowHttpForTests?: boolean;
  /** Permits non-default ports (other than 443 for HTTPS / 80 for HTTP). Disabled by default (N-M8). */
  allowNonStandardPort?: boolean;
  /** Strictly for automated DNS-rebinding regression tests. */
  lookupForTests?: (hostname: string) => Promise<ResolvedDnsRecord[]>;
};

/**
 * Synchronously validates URL port policy and rejects loopback, `.local`, `.internal`,
 * and private/reserved IP literals (reused by both `assertSafeUpstreamUrl()` and offline
 * validators such as `bridgeFromOpenApi()` — H-1, N-M8, B-M2).
 */
export function assertSafeStaticDestination(
  target: URL,
  options: { allowNonStandardPort?: boolean } = {}
): { hostname: string; strippedHost: string; literalFamily: number } {
  if (!options.allowNonStandardPort) {
    const defaultPort = target.protocol === "https:" ? "443" : "80";
    if (target.port !== "" && target.port !== defaultPort) {
      throw new Error(
        `Blocked non-standard upstream port "${target.port}". Only default port ${defaultPort} is permitted.`
      );
    }
  }
  const rawHostname = target.hostname.toLowerCase();
  const hostname = rawHostname.replace(/\.$/, "");
  if (!hostname) {
    throw new Error("Upstream URL is missing a hostname.");
  }

  const strippedHost = hostname.replace(/^\[|\]$/g, "");
  const literalFamily = net.isIP(strippedHost);

  if (
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname.endsWith(".local") ||
    hostname.endsWith(".internal")
  ) {
    throw new Error(`Blocked SSRF target hostname "${hostname}".`);
  }

  if (literalFamily && isPrivateOrReservedIp(strippedHost)) {
    throw new Error(`Blocked private/reserved IP address "${hostname}".`);
  }

  return { hostname, strippedHost, literalFamily };
}

/**
 * Validates scheme, absence of URL userinfo, port policy, hostname, and ALL resolved IPs,
 * returning a single pinned IP address so the HTTP client connects directly to that
 * validated IP without performing a second DNS lookup (H-1, H-2, N-M8, N-L2).
 */
export async function assertSafeUpstreamUrl(
  target: URL,
  options: AssertSafeUpstreamOptions = {}
): Promise<ValidatedUpstreamTarget> {
  if (target.protocol !== "https:") {
    if (!(options.allowHttpForTests && target.protocol === "http:")) {
      throw new Error(`Blocked non-HTTPS upstream protocol "${target.protocol}". Only HTTPS is permitted.`);
    }
  }
  if (target.username || target.password) {
    throw new Error("Blocked upstream URL containing embedded userinfo credentials.");
  }
  if (options.allowPrivateForTests) {
    if (!options.allowNonStandardPort) {
      const defaultPort = target.protocol === "https:" ? "443" : "80";
      if (target.port !== "" && target.port !== defaultPort) {
        throw new Error(
          `Blocked non-standard upstream port "${target.port}". Only default port ${defaultPort} is permitted.`
        );
      }
    }
    const hostname = target.hostname.toLowerCase().replace(/\.$/, "");
    if (!hostname) {
      throw new Error("Upstream URL is missing a hostname.");
    }
    const strippedHost = hostname.replace(/^\[|\]$/g, "");
    const literalFamily = net.isIP(strippedHost);
    return {
      hostname,
      pinnedAddress: literalFamily ? strippedHost : null,
      family: literalFamily === 4 || literalFamily === 6 ? literalFamily : null,
    };
  }

  const { hostname, strippedHost, literalFamily } = assertSafeStaticDestination(target, {
    allowNonStandardPort: options.allowNonStandardPort,
  });

  if (literalFamily) {
    return {
      hostname,
      pinnedAddress: strippedHost,
      family: literalFamily === 4 || literalFamily === 6 ? literalFamily : null,
    };
  }

  const records = options.lookupForTests
    ? await options.lookupForTests(hostname)
    : await dns.lookup(hostname, { all: true, verbatim: true });

  if (records.length === 0) {
    throw new Error(`Could not resolve hostname "${hostname}".`);
  }
  for (const rec of records) {
    if (isPrivateOrReservedIp(rec.address)) {
      throw new Error(
        `Blocked SSRF: "${hostname}" resolved to private/reserved IP "${rec.address}".`
      );
    }
  }
  const first = records[0]!;
  const family: 4 | 6 = first.family === 6 || net.isIPv6(first.address) ? 6 : 4;
  return {
    hostname,
    pinnedAddress: first.address,
    family,
  };
}

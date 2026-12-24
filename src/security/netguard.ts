import dns from "node:dns/promises";
import net from "node:net";

/**
 * Checks whether a hostname matches a grant/secret host allowlist pattern.
 * Supports exact matches ("api.openai.com") and single-label/sub-domain wildcards ("*.anthropic.com").
 */
export function hostMatchesPattern(hostname: string, pattern: string): boolean {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  const pat = pattern.toLowerCase().replace(/\.$/, "");
  if (!pat) return false;
  if (pat === "*") return true;
  if (pat.startsWith("*.")) {
    const suffix = pat.slice(2);
    return host === suffix || host.endsWith(`.${suffix}`);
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

function inCidr4(ip: string, base: string, prefix: number): boolean {
  const ipNum = ipv4ToInt(ip);
  const baseNum = ipv4ToInt(base);
  if (ipNum < 0 || baseNum < 0) return false;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (ipNum & mask) === (baseNum & mask);
}

/**
 * Rejects loopback, RFC1918 private, link-local, metadata, multicast, and reserved IPs.
 */
export function isPrivateOrReservedIp(rawIp: string): boolean {
  const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, "");

  // Handle IPv4-mapped IPv6 like ::ffff:127.0.0.1
  if (ip.startsWith("::ffff:")) {
    const mapped = ip.slice(7);
    if (net.isIPv4(mapped)) {
      return isPrivateOrReservedIp(mapped);
    }
  }

  if (net.isIPv4(ip)) {
    return (
      inCidr4(ip, "0.0.0.0", 8) ||
      inCidr4(ip, "10.0.0.0", 8) ||
      inCidr4(ip, "100.64.0.0", 10) ||
      inCidr4(ip, "127.0.0.0", 8) ||
      inCidr4(ip, "169.254.0.0", 16) || // AWS/GCP/Azure metadata endpoint lives here
      inCidr4(ip, "172.16.0.0", 12) ||
      inCidr4(ip, "192.0.0.0", 24) ||
      inCidr4(ip, "192.168.0.0", 16) ||
      inCidr4(ip, "198.18.0.0", 15) ||
      inCidr4(ip, "224.0.0.0", 4) ||
      inCidr4(ip, "240.0.0.0", 4)
    );
  }

  if (net.isIPv6(ip)) {
    if (ip === "::" || ip === "::1") return true;
    if (ip.startsWith("fc") || ip.startsWith("fd")) return true; // Unique local fc00::/7
    if (ip.startsWith("fe8") || ip.startsWith("fe9") || ip.startsWith("fea") || ip.startsWith("feb")) {
      return true; // Link-local fe80::/10
    }
    if (ip.startsWith("ff")) return true; // Multicast
    return false;
  }

  return true;
}

export async function assertSafeUpstreamUrl(
  target: URL,
  options: { allowPrivateForTests?: boolean; allowHttpForTests?: boolean } = {}
): Promise<void> {
  if (target.protocol !== "https:") {
    if (!(options.allowHttpForTests && target.protocol === "http:")) {
      throw new Error(`Blocked non-HTTPS upstream protocol "${target.protocol}". Only HTTPS is permitted.`);
    }
  }
  const hostname = target.hostname.toLowerCase();
  if (!hostname) {
    throw new Error("Upstream URL is missing a hostname.");
  }
  if (!options.allowPrivateForTests) {
    if (
      hostname === "localhost" ||
      hostname.endsWith(".localhost") ||
      hostname.endsWith(".local") ||
      hostname.endsWith(".internal")
    ) {
      throw new Error(`Blocked SSRF target hostname "${hostname}".`);
    }
    if (net.isIP(hostname.replace(/^\[|\]$/g, ""))) {
      if (isPrivateOrReservedIp(hostname)) {
        throw new Error(`Blocked private/reserved IP address "${hostname}".`);
      }
      return;
    }
    const records = await dns.lookup(hostname, { all: true, verbatim: true });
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
  }
}

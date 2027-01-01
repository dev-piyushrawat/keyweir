export function isTextualContentType(ct: string | undefined): boolean {
  if (!ct) return true;
  const lower = ct.toLowerCase();
  return (
    lower.includes("json") ||
    lower.includes("text/") ||
    lower.includes("xml") ||
    lower.includes("javascript") ||
    lower.includes("event-stream") ||
    lower.includes("urlencoded")
  );
}

const CHARSET_PARAM_RE = /;\s*charset\s*=\s*(?:"([^"]*)"|([^\s;]+))/gi;
export const UTF8_CHARSETS = new Set(["utf-8", "utf8", "us-ascii", "ascii"]);

/**
 * Extracts and normalizes the declared `charset` parameter from a `Content-Type` header.
 * Returns `"__ambiguous__"` if duplicate/conflicting `charset` parameters appear (FA-H1).
 */
export function parseResponseCharset(contentType: string | undefined): string | null {
  if (!contentType) return null;
  CHARSET_PARAM_RE.lastIndex = 0;
  let found: string | null = null;
  let m: RegExpExecArray | null;
  while ((m = CHARSET_PARAM_RE.exec(contentType)) !== null) {
    const val = (m[1] ?? m[2] ?? "").trim().toLowerCase();
    if (!val) return "__ambiguous__";
    if (found !== null) return "__ambiguous__";
    found = val;
  }
  return found;
}

export function replaceContentTypeCharsetUtf8(contentType: string | undefined): string {
  if (!contentType) return "text/plain; charset=utf-8";
  if (/;\s*charset\s*=/i.test(contentType)) {
    return contentType.replace(/;\s*charset\s*=\s*(?:"[^"]*"|[^\s;]+)/gi, "; charset=utf-8");
  }
  return `${contentType}; charset=utf-8`;
}

export type BomEncoding = "utf-16le" | "utf-16be" | "utf-32" | null;

export function detectUtfBom(buf: Buffer): BomEncoding {
  if (buf.byteLength >= 4) {
    if (buf[0] === 0x00 && buf[1] === 0x00 && buf[2] === 0xfe && buf[3] === 0xff) return "utf-32";
    if (buf[0] === 0xff && buf[1] === 0xfe && buf[2] === 0x00 && buf[3] === 0x00) return "utf-32";
  }
  if (buf.byteLength >= 2) {
    if (buf[0] === 0xff && buf[1] === 0xfe) return "utf-16le";
    if (buf[0] === 0xfe && buf[1] === 0xff) return "utf-16be";
  }
  return null;
}

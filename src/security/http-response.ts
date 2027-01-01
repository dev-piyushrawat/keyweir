import type http from "node:http";
import zlib from "node:zlib";
import { Transform } from "node:stream";
import { StringDecoder } from "node:string_decoder";
import type { SecretEntry } from "../types.js";
import { BinarySecretDetector, SecretScrubber, StreamingScrubber } from "./scrub.js";
import { StreamingUsageExtractor, type ExtractedUsage } from "../proxy/usage.js";

export const MAX_COMPRESSED_BYTES = 15 * 1024 * 1024;
export const MAX_DECOMPRESSED_BYTES = 50 * 1024 * 1024;

export type DecompressStreamResult =
  | { input: Transform; output: Transform; supported: true }
  | { input: null; output: null; supported: false }
  | { input: null; output: null; supported: true };

/**
 * Normalizes a response Content-Encoding header value. Rejects duplicate/chained
 * encodings (e.g. `"gzip, gzip"` or `"br, gzip"`) so every HTTP client fails closed
 * on ambiguous compression layers (N-H1).
 */
export function normalizeContentEncoding(raw: string | string[] | undefined): string {
  if (raw === undefined) return "";
  if (Array.isArray(raw)) {
    if (raw.length === 0) return "";
    if (raw.length > 1) return raw.join(", ").trim().toLowerCase();
    return (raw[0] ?? "").trim().toLowerCase();
  }
  return raw.trim().toLowerCase();
}

/**
 * Creates a bounded zlib decompression stream for `gzip`/`x-gzip`, `deflate`, or `br`.
 * Fails closed (`supported: false`) for any unsupported or chained encoding, and
 * destroys the decoder immediately if decompressed bytes exceed `maxDecompressedBytes` (N-H1).
 */
export function createSafeDecompressStream(
  contentEncoding: string | string[] | undefined,
  maxDecompressedBytes = MAX_DECOMPRESSED_BYTES
): DecompressStreamResult {
  const enc = normalizeContentEncoding(contentEncoding);
  if (!enc || enc === "identity") {
    return { input: null, output: null, supported: true };
  }
  let decoder: Transform;
  if (enc === "gzip" || enc === "x-gzip") {
    decoder = zlib.createGunzip();
  } else if (enc === "deflate") {
    decoder = zlib.createInflate();
  } else if (enc === "br") {
    decoder = zlib.createBrotliDecompress();
  } else {
    return { input: null, output: null, supported: false };
  }

  let total = 0;
  const limiter = new Transform({
    transform(chunk: Buffer, _encoding, cb) {
      total += chunk.byteLength;
      if (total > maxDecompressedBytes) {
        const err = new Error(
          `Decompressed response exceeded limit (${maxDecompressedBytes} bytes).`
        );
        decoder.destroy(err);
        cb(err);
        return;
      }
      cb(null, chunk);
    },
  });
  decoder.on("error", (err) => limiter.destroy(err));
  decoder.pipe(limiter);
  return { input: decoder, output: limiter, supported: true };
}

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
const UTF8_CHARSETS = new Set(["utf-8", "utf8", "us-ascii", "ascii"]);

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

type InspectorMode =
  | "binary"
  | "sniff-text"
  | "utf8"
  | "utf16le"
  | "utf16be"
  | "utf16-bom"
  | "unsupported";

export type InspectorPushResult =
  | { kind: "emit"; data: Buffer }
  | { kind: "block"; reason: string; matchedLabel?: string };

/**
 * Unified streaming response inspector shared across Proxy, MCP, and Bridge (N-H1, FA-H1).
 * - Never decodes UTF-16LE/BE/UTF-32 or unknown charsets as UTF-8.
 * - Sniffs BOMs across arbitrary 1-byte chunk splits (holds up to 4 initial bytes).
 * - Safely decodes declared or BOM-detected UTF-16LE/BE with `TextDecoder({ fatal: true })`,
 *   rejects odd trailing bytes or malformed surrogates, scrubs the decoded text, and outputs UTF-8.
 * - Rejects NUL bytes inside UTF-8/ASCII textual responses (blocks BOM-less UTF-16 smuggling).
 * - Inspects non-textual payloads byte-for-byte with `BinarySecretDetector`.
 */
export class SafeResponseBodyInspector {
  readonly isText: boolean;
  private mode: InspectorMode;
  private readonly declaredCharset: string | null;
  private readonly initialContentType: string | undefined;
  private outputContentType: string | undefined;
  private unsupportedReason: string | null = null;
  private readonly binaryDetector: BinarySecretDetector | null;
  private readonly streamScrubber: StreamingScrubber | null;
  private readonly usageExtractor: StreamingUsageExtractor | null;
  private headBuf: Buffer = Buffer.alloc(0);
  private headResolved = false;
  private utf16OddByte: Buffer | null = null;
  private utf16Decoder: TextDecoder | null = null;
  private readonly utf8Decoder = new StringDecoder("utf8");
  private blockedLabel: string | null = null;
  private utf16Rewritten = false;

  constructor(contentType: string | undefined, secrets: SecretEntry[]) {
    this.initialContentType = contentType;
    this.outputContentType = contentType;
    this.isText = isTextualContentType(contentType);
    this.declaredCharset = this.isText ? parseResponseCharset(contentType) : null;

    if (!this.isText) {
      this.mode = "binary";
      this.binaryDetector = new BinarySecretDetector(secrets);
      this.streamScrubber = null;
      this.usageExtractor = null;
      this.headResolved = true;
      return;
    }

    this.binaryDetector = null;
    this.streamScrubber = new StreamingScrubber(secrets);
    this.usageExtractor = new StreamingUsageExtractor();

    if (this.declaredCharset === null) {
      this.mode = "sniff-text";
    } else if (this.declaredCharset === "__ambiguous__") {
      this.mode = "unsupported";
      this.unsupportedReason = "Ambiguous or duplicate charset parameter in textual Content-Type; refusing unscrubbed passthrough.";
    } else if (UTF8_CHARSETS.has(this.declaredCharset)) {
      this.mode = "utf8";
    } else if (this.declaredCharset === "utf-16le") {
      this.mode = "utf16le";
      this.outputContentType = replaceContentTypeCharsetUtf8(contentType);
      this.utf16Rewritten = true;
    } else if (this.declaredCharset === "utf-16be") {
      this.mode = "utf16be";
      this.outputContentType = replaceContentTypeCharsetUtf8(contentType);
      this.utf16Rewritten = true;
    } else if (this.declaredCharset === "utf-16") {
      this.mode = "utf16-bom";
      this.outputContentType = replaceContentTypeCharsetUtf8(contentType);
      this.utf16Rewritten = true;
    } else {
      this.mode = "unsupported";
      this.unsupportedReason = `Unsupported textual Content-Type charset "${this.declaredCharset}"; refusing unscrubbed passthrough.`;
    }
  }

  getUnsupportedReason(): string | null {
    return this.unsupportedReason;
  }

  getOutputContentType(): string | undefined {
    return this.outputContentType;
  }

  didRewriteCharsetToUtf8(): boolean {
    return this.utf16Rewritten;
  }

  getMatchedLabel(): string | null {
    return this.blockedLabel;
  }

  getRedactionCount(): number {
    return this.streamScrubber?.getTotalRedactions() ?? (this.blockedLabel ? 1 : 0);
  }

  finishUsage(): ExtractedUsage {
    return this.usageExtractor?.finish() ?? { inputTokens: 0, outputTokens: 0, found: false };
  }

  private initUtf16Decoder(endianness: "utf-16le" | "utf-16be"): void {
    this.mode = endianness === "utf-16le" ? "utf16le" : "utf16be";
    this.utf16Decoder = new TextDecoder(endianness, { fatal: true, ignoreBOM: true });
    if (!this.utf16Rewritten) {
      this.outputContentType = replaceContentTypeCharsetUtf8(this.initialContentType);
      this.utf16Rewritten = true;
    }
  }

  private resolveHeader(isFlush: boolean): { ok: true; payload: Buffer } | { ok: false; reason: string } {
    if (this.headResolved) return { ok: true, payload: Buffer.alloc(0) };
    if (!isFlush && this.headBuf.byteLength < 4) {
      return { ok: true, payload: Buffer.alloc(0) };
    }

    const buf = this.headBuf;
    this.headBuf = Buffer.alloc(0);
    this.headResolved = true;

    if (buf.byteLength === 0) {
      return { ok: true, payload: Buffer.alloc(0) };
    }

    const bom = detectUtfBom(buf);

    if (this.mode === "utf8") {
      if (bom !== null) {
        return {
          ok: false,
          reason: `Response Content-Type declares UTF-8/ASCII but payload begins with a ${bom.toUpperCase()} BOM; refusing ambiguous decoding.`,
        };
      }
      return { ok: true, payload: buf };
    }

    if (this.mode === "sniff-text") {
      if (bom === "utf-32") {
        return {
          ok: false,
          reason: "Unsupported UTF-32 BOM detected in textual response; refusing unscrubbed passthrough.",
        };
      }
      if (bom === "utf-16le" || bom === "utf-16be") {
        this.initUtf16Decoder(bom);
        return { ok: true, payload: buf.subarray(2) };
      }
      this.mode = "utf8";
      return { ok: true, payload: buf };
    }

    if (this.mode === "utf16-bom") {
      if (bom === "utf-32") {
        return {
          ok: false,
          reason: "Unsupported UTF-32 BOM detected in response declaring charset=utf-16.",
        };
      }
      if (bom === "utf-16le" || bom === "utf-16be") {
        this.initUtf16Decoder(bom);
        return { ok: true, payload: buf.subarray(2) };
      }
      return {
        ok: false,
        reason: "Response declares charset=utf-16 without a valid UTF-16 BOM; refusing ambiguous decoding.",
      };
    }

    if (this.mode === "utf16le") {
      if (bom === "utf-32" || bom === "utf-16be") {
        return {
          ok: false,
          reason: `Response declares charset=utf-16le but payload begins with a ${bom.toUpperCase()} BOM.`,
        };
      }
      this.initUtf16Decoder("utf-16le");
      return { ok: true, payload: bom === "utf-16le" ? buf.subarray(2) : buf };
    }

    if (this.mode === "utf16be") {
      if (bom === "utf-32" || bom === "utf-16le") {
        return {
          ok: false,
          reason: `Response declares charset=utf-16be but payload begins with a ${bom.toUpperCase()} BOM.`,
        };
      }
      this.initUtf16Decoder("utf-16be");
      return { ok: true, payload: bom === "utf-16be" ? buf.subarray(2) : buf };
    }

    return { ok: false, reason: this.unsupportedReason ?? "Unsupported response encoding." };
  }

  private processTextPayload(payload: Buffer): InspectorPushResult {
    if (payload.byteLength === 0) {
      return { kind: "emit", data: Buffer.alloc(0) };
    }

    let decoded: string;
    if (this.mode === "utf16le" || this.mode === "utf16be") {
      const combined =
        this.utf16OddByte && this.utf16OddByte.byteLength > 0
          ? Buffer.concat([this.utf16OddByte, payload])
          : payload;
      const evenLen = combined.byteLength - (combined.byteLength % 2);
      this.utf16OddByte =
        evenLen < combined.byteLength ? Buffer.from(combined.subarray(evenLen)) : null;
      if (evenLen === 0) {
        return { kind: "emit", data: Buffer.alloc(0) };
      }
      try {
        decoded = this.utf16Decoder!.decode(combined.subarray(0, evenLen), { stream: true });
      } catch {
        return {
          kind: "block",
          reason: `Malformed ${this.mode.toUpperCase()} byte sequence in upstream response; failing closed.`,
        };
      }
    } else {
      // Reject embedded NUL bytes inside UTF-8/ASCII textual streams (prevents BOM-less UTF-16 smuggling).
      if (payload.includes(0)) {
        return {
          kind: "block",
          reason: "Unexpected NUL byte in UTF-8/ASCII textual response; refusing possible disguised UTF-16/binary payload.",
        };
      }
      decoded = this.utf8Decoder.write(payload);
    }

    this.usageExtractor!.push(decoded);
    const clean = this.streamScrubber!.push(decoded);
    return { kind: "emit", data: clean ? Buffer.from(clean, "utf8") : Buffer.alloc(0) };
  }

  push(chunk: Buffer): InspectorPushResult {
    if (this.mode === "unsupported") {
      return {
        kind: "block",
        reason: this.unsupportedReason ?? "Unsupported response Content-Type charset.",
      };
    }

    if (this.mode === "binary") {
      const safe = this.binaryDetector!.push(chunk);
      if (safe === null) {
        const label = this.binaryDetector!.getMatchedLabel() ?? "secret";
        this.blockedLabel = label;
        return {
          kind: "block",
          reason: `Response blocked: secret material (${label}) detected in binary payload.`,
          matchedLabel: label,
        };
      }
      return { kind: "emit", data: safe };
    }

    if (!this.headResolved) {
      this.headBuf = this.headBuf.byteLength > 0 ? Buffer.concat([this.headBuf, chunk]) : Buffer.from(chunk);
      if (this.headBuf.byteLength < 4) {
        return { kind: "emit", data: Buffer.alloc(0) };
      }
      const resolved = this.resolveHeader(false);
      if (!resolved.ok) {
        return { kind: "block", reason: resolved.reason };
      }
      return this.processTextPayload(resolved.payload);
    }

    return this.processTextPayload(chunk);
  }

  flush(): InspectorPushResult {
    if (this.mode === "unsupported") {
      return {
        kind: "block",
        reason: this.unsupportedReason ?? "Unsupported response Content-Type charset.",
      };
    }

    if (this.mode === "binary") {
      const tail = this.binaryDetector!.flush();
      if (tail === null) {
        const label = this.binaryDetector!.getMatchedLabel() ?? "secret";
        this.blockedLabel = label;
        return {
          kind: "block",
          reason: `Response blocked: secret material (${label}) detected in binary payload.`,
          matchedLabel: label,
        };
      }
      return { kind: "emit", data: tail };
    }

    const parts: Buffer[] = [];
    if (!this.headResolved) {
      const resolved = this.resolveHeader(true);
      if (!resolved.ok) {
        return { kind: "block", reason: resolved.reason };
      }
      if (resolved.payload.byteLength > 0) {
        const first = this.processTextPayload(resolved.payload);
        if (first.kind === "block") return first;
        if (first.data.byteLength > 0) parts.push(first.data);
      }
    }

    if (this.mode === "utf16le" || this.mode === "utf16be") {
      if (this.utf16OddByte && this.utf16OddByte.byteLength > 0) {
        this.utf16OddByte = null;
        return {
          kind: "block",
          reason: `Truncated odd-length ${this.mode.toUpperCase()} byte sequence in upstream response; failing closed.`,
        };
      }
      if (this.utf16Decoder) {
        try {
          const rest = this.utf16Decoder.decode();
          if (rest) {
            this.usageExtractor!.push(rest);
            const cleanRest = this.streamScrubber!.push(rest);
            if (cleanRest) parts.push(Buffer.from(cleanRest, "utf8"));
          }
        } catch {
          return {
            kind: "block",
            reason: `Malformed trailing ${this.mode.toUpperCase()} surrogate in upstream response; failing closed.`,
          };
        }
      }
    } else if (this.mode === "utf8") {
      const rest = this.utf8Decoder.end();
      if (rest) {
        this.usageExtractor!.push(rest);
        const cleanRest = this.streamScrubber!.push(rest);
        if (cleanRest) parts.push(Buffer.from(cleanRest, "utf8"));
      }
    }

    const tail = this.streamScrubber!.flush();
    if (tail) parts.push(Buffer.from(tail, "utf8"));
    return { kind: "emit", data: parts.length === 0 ? Buffer.alloc(0) : Buffer.concat(parts) };
  }
}

export type InspectedHttpResponse =
  | {
      blocked: true;
      statusCode: number;
      reason: string;
      redactionCount: number;
      isText: boolean;
    }
  | {
      blocked: false;
      statusCode: number;
      isText: boolean;
      buffer: Buffer;
      text: string;
      usage: ExtractedUsage;
      redactionCount: number;
      contentType?: string;
    };

/**
 * Shared response decoder & secret inspector for buffered HTTP clients (MCP & Bridge).
 * Uses the exact same `SafeResponseBodyInspector` as `KeyweirProxyServer` so charset,
 * BOM, UTF-16LE/BE, decompression, binary detection, and scrubbing behavior cannot drift (N-H1, FA-H1).
 */
export async function readAndInspectPinnedResponse(params: {
  res: http.IncomingMessage;
  secrets: SecretEntry[];
  maxCompressedBytes?: number;
  maxDecompressedBytes?: number;
  signal?: AbortSignal;
}): Promise<InspectedHttpResponse> {
  const { res, secrets } = params;
  const maxCompressedBytes = params.maxCompressedBytes ?? MAX_COMPRESSED_BYTES;
  const maxDecompressedBytes = params.maxDecompressedBytes ?? maxCompressedBytes;
  const statusCode = res.statusCode ?? 502;
  const contentEncoding = res.headers["content-encoding"];
  const encLabel = normalizeContentEncoding(contentEncoding);

  const declaredRaw = res.headers["content-length"];
  if (typeof declaredRaw === "string") {
    const declared = Number.parseInt(declaredRaw, 10);
    if (Number.isFinite(declared) && declared > maxCompressedBytes) {
      res.destroy();
      throw new Error(
        `Upstream response Content-Length (${declared}) exceeded size limit (${maxCompressedBytes} bytes).`
      );
    }
  }

  const decompress = createSafeDecompressStream(contentEncoding, maxDecompressedBytes);
  if (!decompress.supported) {
    res.destroy();
    return {
      blocked: true,
      statusCode: 502,
      reason: `Unsupported upstream content-encoding "${encLabel}"; refusing unscrubbed passthrough.`,
      redactionCount: 0,
      isText: false,
    };
  }

  const contentType =
    typeof res.headers["content-type"] === "string" ? res.headers["content-type"] : undefined;
  const inspector = new SafeResponseBodyInspector(contentType, secrets);
  const unsupported = inspector.getUnsupportedReason();
  if (unsupported) {
    res.destroy();
    return {
      blocked: true,
      statusCode: 502,
      reason: unsupported,
      redactionCount: 0,
      isText: inspector.isText,
    };
  }

  let rawTotal = 0;
  const compressedLimiter = new Transform({
    transform(chunk: Buffer, _encoding, cb) {
      rawTotal += chunk.byteLength;
      if (rawTotal > maxCompressedBytes) {
        const err = new Error(
          `Upstream response exceeded size limit (${maxCompressedBytes} bytes).`
        );
        res.destroy(err);
        cb(err);
        return;
      }
      cb(null, chunk);
    },
  });

  const pipelineTail: NodeJS.ReadableStream =
    decompress.input && decompress.output
      ? res.pipe(compressedLimiter).pipe(decompress.input) && decompress.output
      : res.pipe(compressedLimiter);

  const destroyAll = (err?: Error) => {
    if (!res.destroyed) res.destroy(err);
    if (!compressedLimiter.destroyed) compressedLimiter.destroy(err);
    if (decompress.input && !decompress.input.destroyed) decompress.input.destroy(err);
    if (decompress.output && !decompress.output.destroyed) decompress.output.destroy(err);
  };

  const chunks: Buffer[] = [];
  let decodedTotal = 0;
  let blockReason: string | null = null;

  try {
    await new Promise<void>((resolve, reject) => {
      let settled = false;
      const done = (err?: Error) => {
        if (settled) return;
        settled = true;
        params.signal?.removeEventListener("abort", onAbort);
        if (err) {
          destroyAll(err);
          reject(err);
        } else {
          resolve();
        }
      };

      const onAbort = () => done(new Error("Request aborted while reading upstream response."));
      if (params.signal?.aborted) {
        onAbort();
        return;
      }
      params.signal?.addEventListener("abort", onAbort, { once: true });

      res.once("error", (err) => done(err));
      compressedLimiter.once("error", (err) => done(err));
      if (decompress.input) decompress.input.once("error", (err) => done(err));
      if (decompress.output) decompress.output.once("error", (err) => done(err));

      pipelineTail.on("data", (chunk: Buffer) => {
        if (settled) return;
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        decodedTotal += buf.byteLength;
        if (decodedTotal > maxDecompressedBytes) {
          done(new Error(`Decompressed response exceeded limit (${maxDecompressedBytes} bytes).`));
          return;
        }
        const resPush = inspector.push(buf);
        if (resPush.kind === "block") {
          blockReason = resPush.reason;
          destroyAll();
          done();
          return;
        }
        if (resPush.data.byteLength > 0) chunks.push(resPush.data);
      });

      pipelineTail.once("end", () => {
        if (settled) return;
        const resFlush = inspector.flush();
        if (resFlush.kind === "block") {
          blockReason = resFlush.reason;
          done();
          return;
        }
        if (resFlush.data.byteLength > 0) chunks.push(resFlush.data);
        done();
      });
    });
  } catch (err) {
    const scrubber = new SecretScrubber(secrets);
    const rawMsg = err instanceof Error ? err.message : "Failed to read upstream response.";
    const cleanMsg = scrubber.scrub(rawMsg).text;
    const isDecompressErr =
      encLabel !== "" &&
      encLabel !== "identity" &&
      !/exceeded/i.test(cleanMsg) &&
      !/aborted/i.test(cleanMsg);
    throw new Error(
      isDecompressErr
        ? `Failed to decode compressed upstream response (${encLabel}).`
        : cleanMsg
    );
  }

  if (blockReason) {
    return {
      blocked: true,
      statusCode: 502,
      reason: blockReason,
      redactionCount: inspector.getRedactionCount(),
      isText: inspector.isText,
    };
  }

  const outBuf = Buffer.concat(chunks);
  if (!inspector.isText) {
    return {
      blocked: false,
      statusCode,
      isText: false,
      buffer: outBuf,
      text: "",
      usage: { inputTokens: 0, outputTokens: 0, found: false },
      redactionCount: 0,
      contentType: inspector.getOutputContentType(),
    };
  }

  return {
    blocked: false,
    statusCode,
    isText: true,
    buffer: outBuf,
    text: outBuf.toString("utf8"),
    usage: inspector.finishUsage(),
    redactionCount: inspector.getRedactionCount(),
    contentType: inspector.getOutputContentType(),
  };
}

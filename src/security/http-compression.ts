import zlib from "node:zlib";
import { Transform } from "node:stream";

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

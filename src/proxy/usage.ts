export type ExtractedUsage = {
  inputTokens: number;
  outputTokens: number;
  found: boolean;
  /** Set true when upstream usage contains NaN, Infinity, negative, or non-integer values (N-H3). */
  invalid?: boolean;
  invalidReason?: string;
};

function readTokenCount(
  raw: unknown,
  field: string
): { kind: "absent" } | { kind: "valid"; value: number } | { kind: "invalid"; reason: string } {
  if (raw === undefined) return { kind: "absent" };
  if (
    typeof raw !== "number" ||
    !Number.isFinite(raw) ||
    !Number.isSafeInteger(raw) ||
    raw < 0
  ) {
    return {
      kind: "invalid",
      reason: `Invalid token count for "${field}": expected finite non-negative safe integer.`,
    };
  }
  return { kind: "valid", value: raw };
}

/**
 * Extracts and strictly validates token usage counts from OpenAI, Anthropic, or
 * Gemini JSON/SSE payloads. Rejects NaN, Infinity, -Infinity, negative, fractional,
 * and non-numeric values so malformed usage can never corrupt spend tracking (N-H3).
 */
export function extractUsageFromObject(obj: unknown): ExtractedUsage {
  if (!obj || typeof obj !== "object") return { inputTokens: 0, outputTokens: 0, found: false };
  const rec = obj as Record<string, unknown>;
  let inputTokens = 0;
  let outputTokens = 0;
  let found = false;
  let invalid = false;
  let invalidReason: string | undefined;

  const markInvalid = (reason: string) => {
    if (!invalid) {
      invalid = true;
      invalidReason = reason;
    }
  };

  const applyField = (raw: unknown, field: string, target: "in" | "out") => {
    const res = readTokenCount(raw, field);
    if (res.kind === "absent") return;
    if (res.kind === "invalid") {
      markInvalid(res.reason);
      return;
    }
    found = true;
    if (target === "in") {
      inputTokens = Math.max(inputTokens, res.value);
    } else {
      outputTokens = Math.max(outputTokens, res.value);
    }
  };

  const usage = rec.usage;
  if (usage && typeof usage === "object") {
    const u = usage as Record<string, unknown>;
    applyField(u.prompt_tokens, "usage.prompt_tokens", "in");
    applyField(u.completion_tokens, "usage.completion_tokens", "out");
    applyField(u.input_tokens, "usage.input_tokens", "in");
    applyField(u.output_tokens, "usage.output_tokens", "out");
  }

  const meta = rec.usageMetadata;
  if (meta && typeof meta === "object") {
    const m = meta as Record<string, unknown>;
    applyField(m.promptTokenCount, "usageMetadata.promptTokenCount", "in");
    applyField(m.candidatesTokenCount, "usageMetadata.candidatesTokenCount", "out");
  }

  // Anthropic SSE `message_start` wraps usage inside `message.usage`
  const message = rec.message;
  if (message && typeof message === "object") {
    const nested = extractUsageFromObject(message);
    if (nested.invalid) {
      markInvalid(nested.invalidReason ?? "Invalid nested message usage metadata.");
    } else if (nested.found) {
      found = true;
      inputTokens = Math.max(inputTokens, nested.inputTokens);
      outputTokens = Math.max(outputTokens, nested.outputTokens);
    }
  }

  if (invalid) {
    return {
      inputTokens: 0,
      outputTokens: 0,
      found: false,
      invalid: true,
      invalidReason,
    };
  }

  return { inputTokens, outputTokens, found };
}

export function extractUsageFromText(body: string): ExtractedUsage {
  let inputTokens = 0;
  let outputTokens = 0;
  let found = false;
  let invalid = false;
  let invalidReason: string | undefined;
  const trimmed = body.trim();
  if (!trimmed) return { inputTokens: 0, outputTokens: 0, found: false };

  if (trimmed.startsWith("{")) {
    try {
      return extractUsageFromObject(JSON.parse(trimmed));
    } catch {
      // fall through to SSE scan
    }
  }

  for (const line of body.split("\n")) {
    if (!line.startsWith("data:")) continue;
    const jsonPart = line.slice(5).trim();
    if (!jsonPart || jsonPart === "[DONE]" || !jsonPart.startsWith("{")) continue;
    try {
      const u = extractUsageFromObject(JSON.parse(jsonPart));
      if (u.invalid) {
        invalid = true;
        invalidReason = invalidReason ?? u.invalidReason;
        continue;
      }
      if (u.found) {
        found = true;
        inputTokens = Math.max(inputTokens, u.inputTokens);
        outputTokens = Math.max(outputTokens, u.outputTokens);
      }
    } catch {
      // ignore partial lines
    }
  }
  if (invalid) {
    return { inputTokens: 0, outputTokens: 0, found: false, invalid: true, invalidReason };
  }
  return { inputTokens, outputTokens, found };
}

/**
 * Streaming SSE/JSON usage accumulator that processes EVERY line on the fly
 * (O(1) bounded memory) so final-chunk usage metadata on >512 KB streams is
 * never dropped (H-7) and invalid usage values latch fail-closed (N-H3).
 */
export class StreamingUsageExtractor {
  private lineCarry = "";
  private jsonBuffer = "";
  private jsonTooBig = false;
  private inputTokens = 0;
  private outputTokens = 0;
  private found = false;
  private invalid = false;
  private invalidReason: string | undefined;
  private readonly maxJsonBytes = 512 * 1024;

  private inspectLine(line: string): void {
    const trimmed = line.trim();
    if (!trimmed.startsWith("data:")) return;
    const jsonPart = trimmed.slice(5).trim();
    if (!jsonPart || jsonPart === "[DONE]" || !jsonPart.startsWith("{")) return;
    try {
      const u = extractUsageFromObject(JSON.parse(jsonPart));
      if (u.invalid) {
        this.invalid = true;
        this.invalidReason = this.invalidReason ?? u.invalidReason;
        return;
      }
      if (u.found) {
        this.found = true;
        this.inputTokens = Math.max(this.inputTokens, u.inputTokens);
        this.outputTokens = Math.max(this.outputTokens, u.outputTokens);
      }
    } catch {
      // ignore partial/malformed SSE line
    }
  }

  push(chunk: string): void {
    if (!this.jsonTooBig) {
      if (this.jsonBuffer.length + chunk.length <= this.maxJsonBytes) {
        this.jsonBuffer += chunk;
      } else {
        this.jsonTooBig = true;
        this.jsonBuffer = "";
      }
    }

    const combined = this.lineCarry + chunk;
    const lines = combined.split("\n");
    this.lineCarry = lines.pop() ?? "";
    // Guard against arbitrarily long non-newline lines exhausting RAM.
    if (this.lineCarry.length > 256 * 1024) {
      this.lineCarry = "";
    }
    for (const line of lines) {
      this.inspectLine(line);
    }
  }

  finish(): ExtractedUsage {
    if (this.lineCarry) {
      this.inspectLine(this.lineCarry);
      this.lineCarry = "";
    }
    if (!this.found && !this.invalid && !this.jsonTooBig && this.jsonBuffer.trim().startsWith("{")) {
      try {
        const u = extractUsageFromObject(JSON.parse(this.jsonBuffer.trim()));
        if (u.invalid) {
          this.invalid = true;
          this.invalidReason = this.invalidReason ?? u.invalidReason;
        } else if (u.found) {
          this.found = true;
          this.inputTokens = Math.max(this.inputTokens, u.inputTokens);
          this.outputTokens = Math.max(this.outputTokens, u.outputTokens);
        }
      } catch {
        // ignore invalid JSON
      }
    }
    this.jsonBuffer = "";
    if (this.invalid) {
      return {
        inputTokens: 0,
        outputTokens: 0,
        found: false,
        invalid: true,
        invalidReason: this.invalidReason,
      };
    }
    return {
      inputTokens: this.inputTokens,
      outputTokens: this.outputTokens,
      found: this.found,
    };
  }
}

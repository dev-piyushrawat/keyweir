export type ExtractedUsage = {
  inputTokens: number;
  outputTokens: number;
};

/**
 * Extracts token usage counts from OpenAI, Anthropic, or Gemini JSON/SSE payloads.
 */
export function extractUsageFromObject(obj: unknown): ExtractedUsage {
  if (!obj || typeof obj !== "object") return { inputTokens: 0, outputTokens: 0 };
  const rec = obj as Record<string, unknown>;
  let inputTokens = 0;
  let outputTokens = 0;

  const usage = rec.usage;
  if (usage && typeof usage === "object") {
    const u = usage as Record<string, unknown>;
    if (typeof u.prompt_tokens === "number") inputTokens = Math.max(inputTokens, u.prompt_tokens);
    if (typeof u.completion_tokens === "number") outputTokens = Math.max(outputTokens, u.completion_tokens);
    if (typeof u.input_tokens === "number") inputTokens = Math.max(inputTokens, u.input_tokens);
    if (typeof u.output_tokens === "number") outputTokens = Math.max(outputTokens, u.output_tokens);
  }

  const meta = rec.usageMetadata;
  if (meta && typeof meta === "object") {
    const m = meta as Record<string, unknown>;
    if (typeof m.promptTokenCount === "number") inputTokens = Math.max(inputTokens, m.promptTokenCount);
    if (typeof m.candidatesTokenCount === "number") outputTokens = Math.max(outputTokens, m.candidatesTokenCount);
  }

  // Anthropic SSE `message_start` wraps usage inside `message.usage`
  const message = rec.message;
  if (message && typeof message === "object") {
    const nested = extractUsageFromObject(message);
    inputTokens = Math.max(inputTokens, nested.inputTokens);
    outputTokens = Math.max(outputTokens, nested.outputTokens);
  }

  return { inputTokens, outputTokens };
}

export function extractUsageFromText(body: string): ExtractedUsage {
  let inputTokens = 0;
  let outputTokens = 0;
  const trimmed = body.trim();
  if (!trimmed) return { inputTokens: 0, outputTokens: 0 };

  if (trimmed.startsWith("{")) {
    try {
      return extractUsageFromObject(JSON.parse(trimmed));
    } catch {
      // fall through to SSE scan
    }
  }

  // SSE event stream lines: `data: {...}`
  for (const line of body.split("\n")) {
    if (!line.startsWith("data:")) continue;
    const jsonPart = line.slice(5).trim();
    if (!jsonPart || jsonPart === "[DONE]" || !jsonPart.startsWith("{")) continue;
    try {
      const u = extractUsageFromObject(JSON.parse(jsonPart));
      inputTokens = Math.max(inputTokens, u.inputTokens);
      outputTokens = Math.max(outputTokens, u.outputTokens);
    } catch {
      // ignore partial lines
    }
  }
  return { inputTokens, outputTokens };
}

import type { AuthInjection, TokenPricing } from "../types.js";

export type ProviderSpec = {
  id: string;
  label: string;
  defaultHosts: string[];
  inject: AuthInjection;
  envVars: string[];
  defaultBaseUrl?: string;
  pricing?: TokenPricing;
};

export const PROVIDERS: Record<string, ProviderSpec> = {
  openai: {
    id: "openai",
    label: "OpenAI",
    defaultHosts: ["api.openai.com"],
    inject: { kind: "bearer" },
    envVars: ["OPENAI_API_KEY"],
    defaultBaseUrl: "https://api.openai.com",
    pricing: { inputPerMillionUsd: 5, outputPerMillionUsd: 15 },
  },
  anthropic: {
    id: "anthropic",
    label: "Anthropic",
    defaultHosts: ["api.anthropic.com"],
    inject: { kind: "header", header: "x-api-key" },
    envVars: ["ANTHROPIC_API_KEY"],
    defaultBaseUrl: "https://api.anthropic.com",
    pricing: { inputPerMillionUsd: 3, outputPerMillionUsd: 15 },
  },
  gemini: {
    id: "gemini",
    label: "Google Gemini",
    defaultHosts: ["generativelanguage.googleapis.com"],
    inject: { kind: "header", header: "x-goog-api-key" },
    envVars: ["GEMINI_API_KEY", "GOOGLE_API_KEY"],
    defaultBaseUrl: "https://generativelanguage.googleapis.com",
    pricing: { inputPerMillionUsd: 1.25, outputPerMillionUsd: 10 },
  },
  openrouter: {
    id: "openrouter",
    label: "OpenRouter",
    defaultHosts: ["openrouter.ai"],
    inject: { kind: "bearer" },
    envVars: ["OPENROUTER_API_KEY"],
    defaultBaseUrl: "https://openrouter.ai/api",
    pricing: { inputPerMillionUsd: 3, outputPerMillionUsd: 15 },
  },
  groq: {
    id: "groq",
    label: "Groq",
    defaultHosts: ["api.groq.com"],
    inject: { kind: "bearer" },
    envVars: ["GROQ_API_KEY"],
    defaultBaseUrl: "https://api.groq.com/openai",
    pricing: { inputPerMillionUsd: 0.6, outputPerMillionUsd: 0.8 },
  },
  xai: {
    id: "xai",
    label: "xAI",
    defaultHosts: ["api.x.ai"],
    inject: { kind: "bearer" },
    envVars: ["XAI_API_KEY"],
    defaultBaseUrl: "https://api.x.ai",
    pricing: { inputPerMillionUsd: 3, outputPerMillionUsd: 15 },
  },
  deepseek: {
    id: "deepseek",
    label: "DeepSeek",
    defaultHosts: ["api.deepseek.com"],
    inject: { kind: "bearer" },
    envVars: ["DEEPSEEK_API_KEY"],
    defaultBaseUrl: "https://api.deepseek.com",
    pricing: { inputPerMillionUsd: 0.55, outputPerMillionUsd: 2.19 },
  },
  mistral: {
    id: "mistral",
    label: "Mistral",
    defaultHosts: ["api.mistral.ai"],
    inject: { kind: "bearer" },
    envVars: ["MISTRAL_API_KEY"],
    defaultBaseUrl: "https://api.mistral.ai",
    pricing: { inputPerMillionUsd: 2, outputPerMillionUsd: 6 },
  },
  github: {
    id: "github",
    label: "GitHub",
    defaultHosts: ["api.github.com", "uploads.github.com"],
    inject: { kind: "bearer" },
    envVars: ["GITHUB_TOKEN", "GH_TOKEN"],
    defaultBaseUrl: "https://api.github.com",
  },
  huggingface: {
    id: "huggingface",
    label: "Hugging Face",
    defaultHosts: ["api-inference.huggingface.co", "router.huggingface.co", "huggingface.co"],
    inject: { kind: "bearer" },
    envVars: ["HF_TOKEN", "HUGGINGFACE_API_KEY"],
    defaultBaseUrl: "https://router.huggingface.co",
  },
  replicate: {
    id: "replicate",
    label: "Replicate",
    defaultHosts: ["api.replicate.com"],
    inject: { kind: "header", header: "Authorization", prefix: "Token " },
    envVars: ["REPLICATE_API_TOKEN"],
    defaultBaseUrl: "https://api.replicate.com",
  },
  elevenlabs: {
    id: "elevenlabs",
    label: "ElevenLabs",
    defaultHosts: ["api.elevenlabs.io"],
    inject: { kind: "header", header: "xi-api-key" },
    envVars: ["ELEVENLABS_API_KEY"],
    defaultBaseUrl: "https://api.elevenlabs.io",
  },
  meshy: {
    id: "meshy",
    label: "Meshy (3D)",
    defaultHosts: ["api.meshy.ai"],
    inject: { kind: "bearer" },
    envVars: ["MESHY_API_KEY"],
    defaultBaseUrl: "https://api.meshy.ai",
  },
  tripo: {
    id: "tripo",
    label: "Tripo3D",
    defaultHosts: ["api.tripo3d.ai"],
    inject: { kind: "bearer" },
    envVars: ["TRIPO_API_KEY"],
    defaultBaseUrl: "https://api.tripo3d.ai",
  },
  stripe: {
    id: "stripe",
    label: "Stripe",
    defaultHosts: ["api.stripe.com"],
    inject: { kind: "bearer" },
    envVars: ["STRIPE_SECRET_KEY", "STRIPE_API_KEY"],
    defaultBaseUrl: "https://api.stripe.com",
  },
  slack: {
    id: "slack",
    label: "Slack",
    defaultHosts: ["slack.com"],
    inject: { kind: "bearer" },
    envVars: ["SLACK_BOT_TOKEN", "SLACK_TOKEN"],
    defaultBaseUrl: "https://slack.com",
  },
  discord: {
    id: "discord",
    label: "Discord",
    defaultHosts: ["discord.com"],
    inject: { kind: "header", header: "Authorization", prefix: "Bot " },
    envVars: ["DISCORD_BOT_TOKEN", "DISCORD_TOKEN"],
    defaultBaseUrl: "https://discord.com/api",
  },
  custom: {
    id: "custom",
    label: "Custom API",
    defaultHosts: [],
    inject: { kind: "bearer" },
    envVars: [],
  },
};

export function inferProvider(handleOrEnv: string, value?: string): ProviderSpec {
  const lower = handleOrEnv.toLowerCase();
  if (value) {
    if (value.startsWith("sk-ant-")) return PROVIDERS.anthropic!;
    if (value.startsWith("sk-or-")) return PROVIDERS.openrouter!;
    if (value.startsWith("sk-proj-") || /^sk-[A-Za-z0-9]{20,}$/.test(value)) return PROVIDERS.openai!;
    if (value.startsWith("AIza")) return PROVIDERS.gemini!;
    if (value.startsWith("ghp_") || value.startsWith("github_pat_") || value.startsWith("gho_")) return PROVIDERS.github!;
    if (value.startsWith("gsk_")) return PROVIDERS.groq!;
    if (value.startsWith("xai-")) return PROVIDERS.xai!;
    if (value.startsWith("hf_")) return PROVIDERS.huggingface!;
    if (value.startsWith("r8_")) return PROVIDERS.replicate!;
    if (value.startsWith("sk_live_") || value.startsWith("sk_test_") || value.startsWith("rk_live_")) return PROVIDERS.stripe!;
    if (value.startsWith("xoxb-") || value.startsWith("xoxp-")) return PROVIDERS.slack!;
    if (value.startsWith("msy_")) return PROVIDERS.meshy!;
  }
  for (const spec of Object.values(PROVIDERS)) {
    if (spec.id === "custom") continue;
    if (lower.includes(spec.id)) return spec;
    if (spec.envVars.some((e) => lower.includes(e.toLowerCase()))) return spec;
  }
  return PROVIDERS.custom!;
}

/**
 * Estimates USD cost conservatively based on input/output tokens and optional model pricing.
 * Throws on non-finite or negative token counts or pricing values (N-H3).
 */
export function estimateRequestCostUsd(
  provider: string,
  inputTokens: number,
  outputTokens: number,
  customPricing?: TokenPricing
): number {
  if (
    typeof inputTokens !== "number" ||
    !Number.isFinite(inputTokens) ||
    inputTokens < 0 ||
    typeof outputTokens !== "number" ||
    !Number.isFinite(outputTokens) ||
    outputTokens < 0
  ) {
    throw new Error("Invalid token counts for cost estimation.");
  }
  const pricing =
    customPricing ??
    (Object.hasOwn(PROVIDERS, provider) ? PROVIDERS[provider]?.pricing : undefined) ?? {
      inputPerMillionUsd: 3,
      outputPerMillionUsd: 12,
    };
  if (
    !pricing ||
    typeof pricing.inputPerMillionUsd !== "number" ||
    !Number.isFinite(pricing.inputPerMillionUsd) ||
    pricing.inputPerMillionUsd < 0 ||
    typeof pricing.outputPerMillionUsd !== "number" ||
    !Number.isFinite(pricing.outputPerMillionUsd) ||
    pricing.outputPerMillionUsd < 0
  ) {
    throw new Error(`Invalid pricing configuration for provider "${provider}".`);
  }
  const cost =
    (inputTokens / 1_000_000) * pricing.inputPerMillionUsd +
    (outputTokens / 1_000_000) * pricing.outputPerMillionUsd;
  if (!Number.isFinite(cost) || cost < 0) {
    throw new Error("Computed request cost is not a valid non-negative finite number.");
  }
  return Number(cost.toFixed(6));
}

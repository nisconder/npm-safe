/**
 * LLM provider configuration persistence and runtime resolution.
 *
 * {@link LlmConfigManager} reads/writes the `~/.npm-safe/llm.json` file. The
 * configuration is optional: when no API key is configured and no supported
 * environment variable is present, LLM scanning is silently disabled and the
 * rest of the engine keeps working normally.
 *
 * API keys are stored in plain text at the configured path. The file is created
 * with `0o600` permissions when possible (best effort on Windows).
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { createLlmProvider, isLlmReasoningEffort, LlmProviderType } from './provider.js';
import type { LlmProviderOptions, LlmReasoningEffort, LlmScanProvider } from './provider.js';
import { DEFAULT_LLM_LIMITS, resolveSourceReviewLimits, type LlmRequestLimits } from './limits.js';

const DEFAULT_MAX_INPUT_CHARS = 12_000;

const ENV_KEY_MAP: Readonly<Record<LlmProviderType, string>> = {
  [LlmProviderType.OpenAi]: 'OPENAI_API_KEY',
  [LlmProviderType.Gemini]: 'GEMINI_API_KEY',
  [LlmProviderType.Anthropic]: 'ANTHROPIC_API_KEY',
};

const ENV_BASE_URL_MAP: Readonly<Record<LlmProviderType, string>> = {
  [LlmProviderType.OpenAi]: 'OPENAI_BASE_URL',
  [LlmProviderType.Gemini]: 'GEMINI_BASE_URL',
  [LlmProviderType.Anthropic]: 'ANTHROPIC_BASE_URL',
};

const ENV_MODEL_MAP: Readonly<Record<LlmProviderType, string>> = {
  [LlmProviderType.OpenAi]: 'OPENAI_MODEL',
  [LlmProviderType.Gemini]: 'GEMINI_MODEL',
  [LlmProviderType.Anthropic]: 'ANTHROPIC_MODEL',
};

/** Persisted LLM configuration. */
export interface LlmConfig {
  /** Whether LLM scanning is enabled. */
  readonly enabled: boolean;
  /** Explicit opt-in to bounded source review during deep checks. Defaults to false. */
  readonly sourceReview?: boolean;
  /** Backend provider. */
  readonly provider: LlmProviderType;
  /** API key (optional; environment variable fallback is supported). */
  readonly apiKey?: string;
  /** Base URL of the LLM API endpoint. */
  readonly baseUrl?: string;
  /** Model identifier to use. */
  readonly model?: string;
  /** Request timeout in milliseconds. */
  readonly timeoutMs?: number;
  /** Maximum README characters to send to the model. */
  readonly maxInputChars?: number;
  /** Maximum response tokens when explicitly configured. */
  readonly maxTokens?: number;
  /** Optional OpenAI-compatible effort; omission keeps the service default. */
  readonly reasoningEffort?: LlmReasoningEffort;
}

/** Omission preserves an override. JSON null restores the default. */
export type LlmConfigUpdate = Omit<Partial<LlmConfig>, 'reasoningEffort' | 'maxTokens' | 'timeoutMs'> & {
  readonly reasoningEffort?: LlmReasoningEffort | null;
  readonly maxTokens?: number | null;
  readonly timeoutMs?: number | null;
};

/** Runtime status of the LLM integration, safe to display. */
export interface LlmStatus {
  /** Effective per-call limits of a deep source review. */
  readonly sourceReviewLimits?: LlmRequestLimits;
  /** Whether a saved output limit overrides the model defaults. */
  readonly maxTokensConfigured?: boolean;
  /** Whether LLM scanning is enabled. */
  readonly enabled: boolean;
  readonly sourceReview: boolean;
  /** Backend provider. */
  readonly provider: LlmProviderType;
  /** Whether an API key is available (from config or env). */
  readonly configured: boolean;
  /** Model identifier in use, if any. */
  readonly model?: string;
  /** Base URL in use, if any. */
  readonly baseUrl?: string;
  /** Masked API key (e.g. `"sk-****1234"`), or `undefined`. */
  readonly apiKey?: string;
  /** Maximum response tokens, if set. */
  readonly maxTokens?: number;
  /** Maximum input characters, if set. */
  readonly maxInputChars?: number;
  /** Explicit OpenAI-compatible override; absent means the service default. */
  readonly reasoningEffort?: LlmReasoningEffort;
}

/** Returns the default path for the LLM configuration file. */
export function getDefaultLlmConfigPath(): string {
  return path.join(os.homedir(), '.npm-safe', 'llm.json');
}

/** Masks an API key for display: keeps the first 4 and last 4 characters. */
function maskApiKey(key: string | undefined): string | undefined {
  if (!key) return undefined;
  if (key.length <= 8) return '*'.repeat(key.length);
  return `${key.slice(0, 4)}${'*'.repeat(key.length - 8)}${key.slice(-4)}`;
}

/**
 * Loads, mutates, and persists LLM provider configuration.
 *
 * Thread-safe per instance; concurrent instances may race on the file, which is
 * acceptable for a single-user desktop tool.
 */
export class LlmConfigManager {
  private readonly filePath: string;
  private config: LlmConfig;

  constructor(filePath?: string) {
    this.filePath = filePath ?? getDefaultLlmConfigPath();
    this.config = this.load();
  }

  /** Load (or initialize) the config file. */
  private load(): LlmConfig {
    try {
      const raw = fs.readFileSync(this.filePath, 'utf8');
      const parsed = JSON.parse(raw) as Partial<LlmConfig>;
      return this.normalize(parsed);
    } catch {
      return this.normalize({});
    }
  }

  /** Persist the current configuration to disk. */
  private save(): void {
    try {
      fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
      fs.writeFileSync(this.filePath, JSON.stringify(this.config, null, 2));
      try {
        fs.chmodSync(this.filePath, 0o600);
      } catch {
        // Ignore platforms/filesystems where chmod is unsupported.
      }
    } catch {
      // Best-effort persistence; in-memory config remains valid.
    }
  }

  /** Normalize a partial config into a full config with defaults. */
  private normalize(input: Partial<LlmConfig>): LlmConfig {
    const provider =
      input.provider && Object.values(LlmProviderType).includes(input.provider)
        ? input.provider
        : LlmProviderType.OpenAi;
    return {
      enabled: input.enabled === true,
      sourceReview: input.sourceReview === true,
      provider,
      apiKey: input.apiKey,
      baseUrl: input.baseUrl,
      model: input.model,
      timeoutMs: input.timeoutMs ?? undefined,
      maxInputChars: input.maxInputChars ?? DEFAULT_MAX_INPUT_CHARS,
      maxTokens: input.maxTokens ?? undefined,
      reasoningEffort: isLlmReasoningEffort(input.reasoningEffort) ? input.reasoningEffort : undefined,
    };
  }

  /** Returns the current config with ordinary request defaults and the raw API key. */
  getConfig(): LlmConfig {
    return {
      ...this.config,
      timeoutMs: this.config.timeoutMs ?? DEFAULT_LLM_LIMITS.timeoutMs,
      maxTokens: this.config.maxTokens ?? DEFAULT_LLM_LIMITS.maxTokens,
    };
  }

  /** Returns a masked status view suitable for display. */
  getStatus(): LlmStatus {
    const resolved = this.resolveApiKey();
    const model = this.resolveModel();
    const { provider, maxTokens, timeoutMs } = this.config;
    return {
      enabled: this.config.enabled,
      sourceReview: this.config.sourceReview === true,
      provider: this.config.provider,
      configured: !!resolved,
      model,
      baseUrl: this.resolveBaseUrl(),
      apiKey: maskApiKey(resolved),
      maxTokens: this.config.maxTokens ?? DEFAULT_LLM_LIMITS.maxTokens,
      maxTokensConfigured: this.config.maxTokens !== undefined,
      sourceReviewLimits: resolveSourceReviewLimits({ provider, model, maxTokens, timeoutMs }),
      maxInputChars: this.config.maxInputChars,
      reasoningEffort: this.config.reasoningEffort,
    };
  }

  /** Update the persisted config. */
  setConfig(update: LlmConfigUpdate): void {
    if (update.reasoningEffort !== undefined && update.reasoningEffort !== null && !isLlmReasoningEffort(update.reasoningEffort)) {
      throw new Error('Invalid reasoning effort. Expected none, low, high or max, or null to use the service default.');
    }
    const nextApiKey = update.apiKey !== undefined ? update.apiKey : this.config.apiKey;
    const next: LlmConfig = {
      enabled: update.enabled ?? this.config.enabled,
      sourceReview: update.sourceReview === undefined ? this.config.sourceReview === true : update.sourceReview === true,
      provider: update.provider && Object.values(LlmProviderType).includes(update.provider)
        ? update.provider
        : this.config.provider,
      apiKey: nextApiKey,
      baseUrl: update.baseUrl !== undefined ? update.baseUrl : this.config.baseUrl,
      model: update.model !== undefined ? update.model : this.config.model,
      timeoutMs: update.timeoutMs === undefined ? this.config.timeoutMs : update.timeoutMs ?? undefined,
      maxInputChars: update.maxInputChars ?? this.config.maxInputChars,
      maxTokens: update.maxTokens === undefined ? this.config.maxTokens : update.maxTokens ?? undefined,
      reasoningEffort: update.reasoningEffort === undefined ? this.config.reasoningEffort : update.reasoningEffort ?? undefined,
    };
    this.config = next;
    this.save();
  }

  /**
   * Resolve the effective API key, preferring the persisted config and falling
   * back to a provider-specific environment variable.
   */
  private resolveApiKey(): string | undefined {
    if (this.config.apiKey && this.config.apiKey.trim().length > 0) {
      return this.config.apiKey.trim();
    }
    const envKey = ENV_KEY_MAP[this.config.provider];
    return process.env[envKey]?.trim() || undefined;
  }

  /** Resolve the effective base URL. */
  private resolveBaseUrl(): string | undefined {
    return this.config.baseUrl?.trim() || process.env[ENV_BASE_URL_MAP[this.config.provider]]?.trim() || undefined;
  }

  /** Resolve the effective model. */
  private resolveModel(): string | undefined {
    return this.config.model?.trim() || process.env[ENV_MODEL_MAP[this.config.provider]]?.trim() || undefined;
  }

  /**
   * Create a configured {@link LlmScanProvider} if LLM scanning is enabled and
   * an API key is available; otherwise return `undefined`.
   */
  createProvider(): LlmScanProvider | undefined {
    const apiKey = this.resolveApiKey();
    if (!this.config.enabled || !apiKey) return undefined;

    const options: LlmProviderOptions = {
      provider: this.config.provider,
      apiKey,
      baseUrl: this.resolveBaseUrl(),
      model: this.resolveModel(),
      timeoutMs: this.config.timeoutMs,
      maxInputChars: this.config.maxInputChars,
      maxTokens: this.config.maxTokens,
      reasoningEffort: this.config.reasoningEffort,
    };
    return createLlmProvider(options);
  }

  /**
   * Test whether the current configuration can connect to the provider.
   *
   * Returns `false` when the provider is not configured or disabled.
   */
  async testConnection(): Promise<boolean> {
    const provider = this.createProvider();
    if (!provider) return false;
    return provider.testConnection();
  }
}

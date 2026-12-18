import { dataPath, readSettings, saveSettings } from '../local-config.js';
import { DEFAULT_LLM_LIMITS, resolveSourceReviewLimits, type LlmRequestLimits } from './limits.js';
import { createLlmProvider, isLlmReasoningEffort, LlmProviderType, type LlmProviderOptions,
  type LlmScanProvider } from './provider.js';
import { DEFAULT_MAX_INPUT_CHARS } from './source-transport.js';

export interface LlmConfig extends LlmProviderOptions {
  readonly enabled: boolean; readonly sourceReview?: boolean; readonly provider: LlmProviderType;
}
type Resettable = 'reasoningEffort' | 'maxTokens' | 'timeoutMs';
export type LlmConfigUpdate = Omit<Partial<LlmConfig>, Resettable> & {
  readonly [K in Resettable]?: LlmConfig[K] | null;
};
export interface LlmStatus extends Omit<LlmConfig, 'timeoutMs' | 'sourceReview'> {
  readonly sourceReview: boolean;
  readonly configured: boolean;
  readonly sourceReviewLimits?: LlmRequestLimits;
  readonly maxTokensConfigured?: boolean;
}

export const getDefaultLlmConfigPath = (): string => dataPath('llm.json');

function maskApiKey(key: string | undefined): string | undefined {
  if (!key) return undefined;
  return key.length <= 8 ? '*'.repeat(key.length) : `${key.slice(0, 4)}${'*'.repeat(key.length - 8)}${key.slice(-4)}`;
}

function mergeConfig(base: LlmConfig, patch: LlmConfigUpdate): LlmConfig {
  const { provider, timeoutMs, maxTokens, reasoningEffort } = patch;
  const text = (key: 'apiKey' | 'baseUrl' | 'model') => typeof patch[key] === 'string' ? patch[key] : base[key];
  const number = (n: number | null | undefined, fallback?: number) =>
    n === null ? undefined : typeof n === 'number' && Number.isFinite(n) ? n : fallback;
  return {
    enabled: (patch.enabled === undefined ? base.enabled : patch.enabled) === true,
    sourceReview: (patch.sourceReview === undefined ? base.sourceReview : patch.sourceReview) === true,
    provider: provider && Object.values(LlmProviderType).includes(provider) ? provider : base.provider,
    apiKey: text('apiKey'), baseUrl: text('baseUrl'), model: text('model'),
    timeoutMs: number(timeoutMs, base.timeoutMs), maxTokens: number(maxTokens, base.maxTokens),
    maxInputChars: number(patch.maxInputChars ?? undefined, base.maxInputChars),
    reasoningEffort: reasoningEffort === null ? undefined : isLlmReasoningEffort(reasoningEffort) ? reasoningEffort : base.reasoningEffort,
  };
}

export class LlmConfigManager {
  private config: LlmConfig;
  constructor(private readonly filePath = getDefaultLlmConfigPath()) {
    this.config = mergeConfig({ enabled: false, provider: LlmProviderType.OpenAi,
      maxInputChars: DEFAULT_MAX_INPUT_CHARS }, readSettings(filePath));
  }
  private resolved(): { apiKey?: string; baseUrl?: string; model?: string } {
    const p = this.config.provider.toUpperCase();
    const get = (v: string | undefined, k: string) => v?.trim() || process.env[`${p}_${k}`]?.trim() || undefined;
    return { apiKey: get(this.config.apiKey, 'API_KEY'), baseUrl: get(this.config.baseUrl, 'BASE_URL'), model: get(this.config.model, 'MODEL') };
  }
  getConfig(): LlmConfig {
    const { timeoutMs, maxTokens } = this.config;
    return { ...this.config, timeoutMs: timeoutMs ?? DEFAULT_LLM_LIMITS.timeoutMs, maxTokens: maxTokens ?? DEFAULT_LLM_LIMITS.maxTokens };
  }
  getStatus(): LlmStatus {
    const { apiKey, baseUrl, model } = this.resolved();
    const { enabled, sourceReview, provider, maxTokens, timeoutMs, maxInputChars, reasoningEffort } = this.config;
    return {
      enabled, sourceReview: sourceReview === true, provider, configured: !!apiKey, model, baseUrl,
      apiKey: maskApiKey(apiKey), maxTokens: maxTokens ?? DEFAULT_LLM_LIMITS.maxTokens, maxTokensConfigured: maxTokens !== undefined,
      sourceReviewLimits: resolveSourceReviewLimits({ provider, model, maxTokens, timeoutMs }), maxInputChars, reasoningEffort,
    };
  }
  setConfig(update: LlmConfigUpdate): void {
    if (update.reasoningEffort !== undefined && update.reasoningEffort !== null && !isLlmReasoningEffort(update.reasoningEffort)) {
      throw new Error('Invalid reasoning effort. Expected none, low, high or max, or null to use the service default.');
    }
    this.config = mergeConfig(this.config, update);
    saveSettings(this.filePath, this.config, true);
  }
  createProvider(): LlmScanProvider | undefined {
    const { apiKey, baseUrl, model } = this.resolved();
    if (!this.config.enabled || !apiKey) return undefined;
    return createLlmProvider({ ...this.config, apiKey, baseUrl, model });
  }
  async testConnection(): Promise<boolean> {
    return (await this.createProvider()?.testConnection()) ?? false;
  }
}

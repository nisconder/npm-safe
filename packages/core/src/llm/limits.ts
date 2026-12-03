import type { LlmProviderOptions } from './provider.js';

export interface LlmRequestLimits {
  readonly maxTokens: number;
  readonly timeoutMs: number;
}

export const DEFAULT_LLM_LIMITS: LlmRequestLimits = { maxTokens: 4096, timeoutMs: 30_000 };
const DEEPSEEK_FLASH_SOURCE_LIMITS: LlmRequestLimits = { maxTokens: 65_536, timeoutMs: 300_000 };
const DEEPSEEK_FLASH_MODELS = new Set(['deepseek-flash', 'deepseek-v4-flash', 'deepseek-v4-flash-vision-exp']);

/** Reasoning and final JSON share the DeepSeek source-review output budget. */
export function resolveSourceReviewLimits(options: Pick<LlmProviderOptions, 'provider' | 'model' | 'maxTokens' | 'timeoutMs'>): LlmRequestLimits {
  const flash = (options.provider ?? 'openai') === 'openai' && DEEPSEEK_FLASH_MODELS.has(options.model ?? '');
  const defaults = flash ? DEEPSEEK_FLASH_SOURCE_LIMITS : DEFAULT_LLM_LIMITS;
  return {
    maxTokens: options.maxTokens ?? defaults.maxTokens,
    timeoutMs: options.timeoutMs ?? defaults.timeoutMs,
  };
}

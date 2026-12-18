import type { LlmScanReport } from '../scanner/types.js';
import { AnthropicLlmProvider } from './anthropic.js';
import { GeminiLlmProvider } from './gemini.js';
import { resolveSourceReviewLimits, type LlmRequestLimits } from './limits.js';
import { asRecord, isRecord } from '../json.js';
import { LlmProviderError } from './parse.js';
import { BaseLlmProvider, type ProviderSpec } from './source-transport.js';

export { LlmProviderError, GeminiLlmProvider, AnthropicLlmProvider };
export interface LlmScanInput {
  readonly packageName: string; readonly version: string; readonly description: string; readonly readme: string;
  readonly packageJson?: Record<string, unknown>; readonly signal?: AbortSignal;
}
export interface LlmScanProvider {
  readonly sourceReviewLimits?: LlmRequestLimits;
  scan(input: LlmScanInput): Promise<LlmScanReport>;
  testConnection(): Promise<boolean>;
  reviewSource?(input: LlmSourceReviewInput): Promise<string>;
}

export interface LlmSourceReviewInput { readonly systemPrompt: string; readonly prompt: string; readonly signal?: AbortSignal }
export enum LlmProviderType { OpenAi = 'openai', Gemini = 'gemini', Anthropic = 'anthropic' }
export const LLM_REASONING_EFFORTS = ['none', 'low', 'high', 'max'] as const;
export type LlmReasoningEffort = typeof LLM_REASONING_EFFORTS[number];
export const isLlmReasoningEffort = (value: unknown): value is LlmReasoningEffort =>
  typeof value === 'string' && (LLM_REASONING_EFFORTS as readonly string[]).includes(value);

export interface LlmProviderOptions {
  readonly provider?: LlmProviderType; readonly apiKey?: string; readonly baseUrl?: string; readonly model?: string;
  readonly timeoutMs?: number; readonly maxInputChars?: number; readonly maxTokens?: number;
  readonly reasoningEffort?: LlmReasoningEffort;
}

/** @deprecated Use {@link LlmProviderOptions} instead. */
export type OpenAICompatibleLlmOptions = LlmProviderOptions;

const FINISH_ERRORS: Readonly<Record<string, string>> = {
  content_filter: "LLM response was blocked by the provider's content filter (finish_reason=content_filter).",
  insufficient_system_resource: 'LLM generation was interrupted by provider resource limits (finish_reason=insufficient_system_resource).',
  aborted: 'LLM generation was aborted by the provider (finish_reason=aborted).',
  tool_calls: 'LLM returned a tool call instead of a final answer.',
  function_call: 'LLM returned a tool call instead of a final answer.',
};

const SPEC: Omit<ProviderSpec, 'body'> = {
  envKey: 'OPENAI_API_KEY',
  baseUrl: 'https://api.openai.com/v1',
  model: 'gpt-4o-mini',
  url: (baseUrl) => `${baseUrl}/chat/completions`,
  headers: (apiKey) => ({ 'content-type': 'application/json', authorization: `Bearer ${apiKey}` }),
  extract: readResponseContent,
};

export function createLlmProvider(options?: LlmProviderOptions): LlmScanProvider {
  const p = options?.provider ?? LlmProviderType.OpenAi;
  return p === LlmProviderType.Gemini ? new GeminiLlmProvider(options)
    : p === LlmProviderType.Anthropic ? new AnthropicLlmProvider(options)
    : new OpenAICompatibleLlmProvider(options);
}

/** OpenAI-compatible `/chat/completions` LLM scan provider. */
export class OpenAICompatibleLlmProvider extends BaseLlmProvider {
  constructor(options: LlmProviderOptions = {}) {
    const { reasoningEffort } = options;
    if (reasoningEffort !== undefined && !isLlmReasoningEffort(reasoningEffort)) {
      throw new LlmProviderError(
        'Invalid reasoning effort. Expected none, low, high or max, or omit it for the service default.',
      );
    }
    super(options, {
      ...SPEC,
      body: ({ model, maxTokens }, kind, system, user) => {
        const base = { model, max_tokens: maxTokens, ...(reasoningEffort === undefined ? {} : { reasoning_effort: reasoningEffort }) };
        const prompt = { role: 'user', content: user };
        return kind === 'test' ? { ...base, messages: [prompt] }
          : { ...base, temperature: 0, response_format: { type: 'json_object' }, messages: [{ role: 'system', content: system }, prompt] };
      },
    }, resolveSourceReviewLimits(options));
  }
}

/** Incomplete generations and reasoning-only replies are never final answers. */
function readResponseContent(value: unknown, maxTokens: number, jsonMode: boolean): string | undefined {
  const { choices } = asRecord(value), choice = Array.isArray(choices) && choices[0];
  if (!isRecord(choice)) return;
  const { finish_reason: finish } = choice, { content, reasoning_content } = asRecord(choice.message);
  const hasReasoning = typeof reasoning_content === 'string' && reasoning_content.trim().length > 0;
  if (finish === 'length') {
    const empty = hasReasoning && (typeof content !== 'string' || !content.trim()) ? 'Only reasoning content was returned; the final answer is empty. ' : '';
    throw new LlmProviderError(
      `LLM output budget was exhausted or the context limit was reached (finish_reason=length; max_tokens=${maxTokens}). ${empty}Increase max output tokens or reduce the request.`,
    );
  }
  if (finish !== undefined && finish !== null && finish !== 'stop') {
    const msg = typeof finish === 'string' && Object.hasOwn(FINISH_ERRORS, finish) ? FINISH_ERRORS[finish] : undefined;
    throw new LlmProviderError(msg ?? 'LLM generation ended with an unsupported completion state.');
  }
  if (typeof content === 'string' && content.length > 0 && !content.trim()) {
    const tail = jsonMode ? ' in JSON mode. The provider returned no usable JSON final answer.' : ' and no usable final answer.';
    throw new LlmProviderError(`LLM response contained only whitespace${tail}`);
  }
  if ((typeof content !== 'string' || !content) && hasReasoning) {
    throw new LlmProviderError('LLM returned reasoning content but no final answer.');
  }
  return typeof content === 'string' ? content : undefined;
}

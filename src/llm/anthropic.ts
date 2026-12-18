import type { LlmProviderOptions } from './provider.js';
import { BaseLlmProvider, readNestedText, type ProviderSpec } from './source-transport.js';

const SPEC: ProviderSpec = {
  envKey: 'ANTHROPIC_API_KEY',
  baseUrl: 'https://api.anthropic.com',
  model: 'claude-3-5-sonnet-latest',
  url: (baseUrl) => `${baseUrl}/v1/messages`,
  headers: (apiKey) => ({ 'content-type': 'application/json', 'x-api-key': apiKey, 'anthropic-version': '2023-06-01' }),
  extract: (json) => readNestedText(json, 'content', 0, 'text'),
  body: ({ model, maxTokens }, kind, system, user) => {
    const messages = [{ role: 'user', content: user }];
    if (kind === 'test') return { model, max_tokens: maxTokens, messages };
    return { model, max_tokens: maxTokens, temperature: 0, system: system, messages };
  },
};

/** Anthropic Messages API LLM scan provider. */
export class AnthropicLlmProvider extends BaseLlmProvider {
  constructor(options: LlmProviderOptions = {}) { super(options, SPEC); }
}

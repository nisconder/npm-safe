import type { LlmProviderOptions } from './provider.js';
import { BaseLlmProvider, readNestedText, type ProviderSpec } from './source-transport.js';

const SPEC: ProviderSpec = {
  envKey: 'GEMINI_API_KEY',
  baseUrl: 'https://generativelanguage.googleapis.com/v1beta',
  model: 'gemini-2.0-flash',
  url: (baseUrl, model) => `${baseUrl}/models/${encodeURIComponent(model)}:generateContent`,
  headers: (apiKey) => ({ 'content-type': 'application/json', 'x-goog-api-key': apiKey }),
  extract: (json) => readNestedText(json, 'candidates', 0, 'content', 'parts', 0, 'text'),
  body: ({ maxTokens }, kind, system, user) => {
    const contents = [{ role: 'user', parts: [{ text: user }] }];
    if (kind === 'test') return { contents };
    return {
      contents,
      systemInstruction: { parts: [{ text: system }] },
      generationConfig: { temperature: 0, responseMimeType: 'application/json', ...(kind === 'source' ? { maxOutputTokens: maxTokens } : {}) },
    };
  },
};

/** Gemini Generative Language API LLM scan provider. */
export class GeminiLlmProvider extends BaseLlmProvider {
  constructor(options: LlmProviderOptions = {}) { super(options, SPEC); }
}

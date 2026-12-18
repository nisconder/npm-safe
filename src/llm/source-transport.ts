import { discard, readBody } from '../http.js';
import { errorMessage } from '../json.js';
import type { LlmScanReport } from '../scanner/types.js';
import { DEFAULT_LLM_LIMITS, type LlmRequestLimits } from './limits.js';
import { LlmProviderError, buildReport, parseJsonObject, SYSTEM_PROMPT } from './parse.js';
import type { LlmProviderOptions, LlmScanInput, LlmScanProvider, LlmSourceReviewInput } from './provider.js';

export const SOURCE_PROMPT_BYTES = 512 * 1024;
export const SOURCE_RESPONSE_BYTES = 256 * 1024;
const SOURCE_HTTP_RESPONSE_BYTES = 1024 * 1024;
export const DEFAULT_MAX_INPUT_CHARS = 12_000;
const BUDGET_MSG = 'Source-review response exceeds the byte budget.';

type Kind = 'scan' | 'test' | 'source';
type Body = Record<string, unknown>;
export interface ProviderSpec {
  readonly envKey: string; readonly baseUrl: string; readonly model: string;
  readonly url: (baseUrl: string, model: string) => string;
  readonly headers: (apiKey: string) => Record<string, string>;
  readonly body: (ctx: { model: string; maxTokens: number }, kind: Kind, system: string, user: string) => Body;
  readonly extract: (json: unknown, maxTokens: number, jsonMode: boolean) => string | undefined;
}

export function assertSourceResponse(content: string): void {
  if (Buffer.byteLength(content, 'utf8') > SOURCE_RESPONSE_BYTES) throw new LlmProviderError(BUDGET_MSG);
}

export function assertSourcePrompt(input: LlmSourceReviewInput): void {
  input.signal?.throwIfAborted();
  const bytes = Buffer.byteLength(input.systemPrompt) + Buffer.byteLength(input.prompt);
  if (bytes > SOURCE_PROMPT_BYTES) throw new LlmProviderError('Source-review prompt exceeds the byte budget.');
}

/** Bound the HTTP envelope before JSON parsing, including a streaming response. */
export async function readSourceResponse(response: Response): Promise<unknown> {
  if (!response.body) throw new LlmProviderError('Source-review response contained no body.');
  const bytes = await readBody(response, SOURCE_HTTP_RESPONSE_BYTES, () => new LlmProviderError(BUDGET_MSG));
  try { return JSON.parse(bytes.toString('utf8')); }
  catch { throw new LlmProviderError('Source-review HTTP response was not valid JSON.'); }
}

export function readNestedText(root: unknown, ...path: (string | number)[]): string | undefined {
  let cur: unknown = root;
  for (const key of path) {
    const invalid = typeof key === 'number' ? !Array.isArray(cur) || key >= cur.length : !cur || typeof cur !== 'object';
    if (invalid) return undefined;
    cur = (cur as Record<string | number, unknown>)[key];
  }
  return typeof cur === 'string' ? cur : undefined;
}

/** Shared HTTP, timeout, cooperative-abort, and scan/review lifecycle across providers. */
export class BaseLlmProvider implements LlmScanProvider {
  readonly sourceReviewLimits: LlmRequestLimits;
  readonly #spec: ProviderSpec;
  readonly #cfg: LlmRequestLimits & { apiKey?: string; baseUrl: string; model: string; maxInputChars: number };
  constructor(options: LlmProviderOptions, spec: ProviderSpec, limits?: LlmRequestLimits) {
    this.#spec = spec;
    this.#cfg = {
      apiKey: options.apiKey ?? process.env[spec.envKey],
      baseUrl: (options.baseUrl ?? spec.baseUrl).replace(/\/+$/, ''),
      model: options.model ?? spec.model,
      timeoutMs: options.timeoutMs ?? DEFAULT_LLM_LIMITS.timeoutMs,
      maxInputChars: options.maxInputChars ?? DEFAULT_MAX_INPUT_CHARS,
      maxTokens: options.maxTokens ?? DEFAULT_LLM_LIMITS.maxTokens,
    };
    this.sourceReviewLimits = limits ?? { maxTokens: this.#cfg.maxTokens, timeoutMs: this.#cfg.timeoutMs };
  }
  private send(kind: Kind, user: string, signal?: AbortSignal, system = SYSTEM_PROMPT) {
    const source = kind === 'source', { model } = this.#cfg;
    const { maxTokens } = source ? this.sourceReviewLimits : this.#cfg;
    return this.request(this.#spec.body({ model, maxTokens }, kind, system, user), signal, source);
  }
  async scan(input: LlmScanInput): Promise<LlmScanReport> {
    if (!this.#cfg.apiKey) return { enabled: false, reason: 'LLM provider is not configured.' };
    const { packageName, version, description, readme, signal } = input, max = this.#cfg.maxInputChars;
    const packageJson = input.packageJson && JSON.stringify(input.packageJson).slice(0, Math.floor(max / 3));
    const text = await this.send('scan', JSON.stringify({ packageName, version, description, readme: readme.slice(0, max), packageJson }), signal);
    return buildReport(parseJsonObject(text), new Date().toISOString());
  }
  async testConnection(): Promise<boolean> {
    if (!this.#cfg.apiKey) return false;
    await this.send('test', 'Reply with OK.');
    return true;
  }
  async reviewSource(input: LlmSourceReviewInput): Promise<string> {
    assertSourcePrompt(input);
    return this.send('source', input.prompt, input.signal, input.systemPrompt);
  }
  protected async request(body: Body, signal?: AbortSignal, sourceReview = false): Promise<string> {
    if (signal?.aborted) throw new DOMException('The operation was aborted.', 'AbortError');
    if (!this.#cfg.apiKey) throw new LlmProviderError('LLM provider is not configured.');
    const limits = sourceReview ? this.sourceReviewLimits : this.#cfg;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), limits.timeoutMs);
    try {
      const response = await fetch(this.#spec.url(this.#cfg.baseUrl, this.#cfg.model), {
        method: 'POST', headers: this.#spec.headers(this.#cfg.apiKey), body: JSON.stringify(body),
        signal: signal ? AbortSignal.any([controller.signal, signal]) : controller.signal,
      });
      if (!response.ok) {
        discard(response.body);
        throw new LlmProviderError(`LLM request failed with HTTP ${response.status}.`, response.status);
      }
      const json = sourceReview ? await readSourceResponse(response) : (await response.json() as unknown);
      const jsonMode = (body.response_format as { type?: unknown } | null | undefined)?.type === 'json_object';
      const content = this.#spec.extract(json, limits.maxTokens, jsonMode);
      if (!content) throw new LlmProviderError('LLM response contained no content.');
      if (sourceReview) assertSourceResponse(content);
      return content;
    } catch (error) {
      if (signal?.aborted) throw new DOMException('The operation was aborted.', 'AbortError');
      if (error instanceof LlmProviderError) throw error;
      if (error instanceof DOMException && error.name === 'AbortError') throw new LlmProviderError('LLM request timed out.');
      throw new LlmProviderError(`LLM request failed: ${errorMessage(error)}`);
    } finally {
      clearTimeout(timer);
    }
  }
}

import { ProviderNotConfigured, TranslationError, TranslatorProviderType as Provider,
  type TranslatorConfig, type TranslationResult } from './types.js';
export interface TranslatorProvider {
  readonly name: string;
  translate(text: string, targetLang: string, sourceLang?: string): Promise<TranslationResult>;
  testConnection(): Promise<boolean>;
}
/** Compatibility adapters. No translation request is sent until a provider is implemented. */
abstract class SkeletonAdapter implements TranslatorProvider {
  abstract readonly name: string;
  constructor(protected readonly apiKey: string | undefined, protected readonly baseUrl: string) {}
  async translate(_text: string, _targetLang: string, _sourceLang?: string): Promise<TranslationResult> {
    if (!this.apiKey) throw new ProviderNotConfigured(this.name, 'No API key provided. Configure it in Settings.');
    throw new TranslationError(`${this.name} translation not yet implemented`, this.name);
  }
  async testConnection(): Promise<boolean> {
    if (!this.apiKey) return false;
    throw new TranslationError(`${this.name} testConnection not yet implemented`, this.name);
  }
}
type Endpoint = { apiKey?: string; baseUrl?: string };
export class DeepLAdapter extends SkeletonAdapter {
  readonly name = 'DeepL';
  constructor({ apiKey, baseUrl }: Endpoint) { super(apiKey, baseUrl ?? 'https://api-free.deepl.com'); }
}
export class OpenAIAdapter extends SkeletonAdapter {
  readonly name = 'OpenAI';
  private readonly model: string;
  constructor({ apiKey, baseUrl, model }: Endpoint & { model?: string }) {
    super(apiKey, baseUrl ?? 'https://api.openai.com/v1');
    this.model = model ?? 'gpt-4o-mini';
  }
}
export function createTranslator(config: TranslatorConfig): TranslatorProvider {
  switch (config.provider) {
    case Provider.DeepL: return new DeepLAdapter(config);
    case Provider.OpenAI: return new OpenAIAdapter(config);
    case Provider.LibreTranslate: throw new TranslationError('LibreTranslate support not yet implemented', 'LibreTranslate');
  }
}

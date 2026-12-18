export enum TranslatorProviderType { DeepL = 'deepL', OpenAI = 'openAI', LibreTranslate = 'libreTranslate' }
export interface TranslationResult {
  readonly translatedText: string; readonly detectedSourceLang?: string; readonly usage?: { readonly characters: number };
}
export interface TranslatorConfig {
  readonly provider: TranslatorProviderType; readonly targetLang: string;
  readonly apiKey?: string; readonly baseUrl?: string; readonly model?: string;
}
export class ProviderNotConfigured extends Error {
  override name = 'ProviderNotConfigured';
  constructor(provider: string, reason: string) { super(`Translator provider "${provider}" is not configured: ${reason}`); }
}
export class TranslationError extends Error {
  override name = 'TranslationError';
  constructor(message: string, public readonly provider: string, public readonly statusCode?: number) { super(message); }
}

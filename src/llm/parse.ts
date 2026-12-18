import { errorMessage } from '../json.js';
import { FindingCategory, Severity, type LlmScanReport, type ScanFinding } from '../scanner/types.js';

export class LlmProviderError extends Error {
  constructor(message: string, public readonly statusCode?: number) {
    super(message);
    this.name = 'LlmProviderError';
  }
}

export const SYSTEM_PROMPT = `You are an npm package security analyst. Analyze the supplied package metadata and README for semantic risks that static rules may miss. Return only a JSON object with this exact shape:
{"summary":"string","functionalMatch":true,"suspiciousScore":0,"findings":[{"ruleId":"llm-...","ruleName":"string","severity":"low|medium|high|critical","message":"string","recommendation":"string","category":"informational|known-malicious|suspicious-dependency|sensitive-exposure|code-obfuscation|binary-download|install-script|typosquatting|homograph-attack|registry-mismatch"}]}
suspiciousScore is 0-100, where higher means more suspicious. Do not invent evidence that is not present in the input. Use an empty findings array when no concern is found.`;

const SEVERITIES = Object.values(Severity);
const CATEGORIES = Object.values(FindingCategory);
export const readOptionalString = (v: unknown): string | undefined => (typeof v === 'string' ? v : undefined);
export const readOptionalBoolean = (v: unknown): boolean | undefined => (typeof v === 'boolean' ? v : undefined);
export const readOptionalNumber = (v: unknown): number | undefined =>
  typeof v === 'number' && Number.isFinite(v) ? v : undefined;
export const clampScore = (v: number): number => Math.max(0, Math.min(100, Math.round(v)));
export const readSeverity = (v: unknown): Severity =>
  SEVERITIES.includes(v as Severity) ? (v as Severity) : Severity.Medium;
export const readCategory = (v: unknown): FindingCategory =>
  CATEGORIES.includes(v as FindingCategory) ? (v as FindingCategory) : FindingCategory.Informational;

export function parseJsonObject(content: string): Record<string, unknown> {
  const normalized = content.trim().replace(/^```json\s*/i, '').replace(/```$/, '').trim();
  try {
    const parsed = JSON.parse(normalized) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('expected a JSON object');
    return parsed as Record<string, unknown>;
  } catch (error) {
    throw new LlmProviderError(`LLM returned invalid JSON: ${errorMessage(error)}`);
  }
}

export function parseFindings(value: unknown): readonly ScanFinding[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((item, index) => {
    if (!item || typeof item !== 'object') return [];
    const f = item as Record<string, unknown>;
    const message = readOptionalString(f.message);
    if (!message) return [];
    return [{
      ruleId: readOptionalString(f.ruleId) ?? `llm-finding-${index + 1}`,
      ruleName: readOptionalString(f.ruleName) ?? 'LLM security finding',
      severity: readSeverity(f.severity),
      message,
      recommendation: readOptionalString(f.recommendation),
      category: readCategory(f.category),
    }];
  });
}

export function buildReport(parsed: Record<string, unknown>, scannedAt: string): LlmScanReport {
  return {
    enabled: true,
    summary: readOptionalString(parsed.summary),
    functionalMatch: readOptionalBoolean(parsed.functionalMatch),
    suspiciousScore: clampScore(readOptionalNumber(parsed.suspiciousScore) ?? 0),
    findings: parseFindings(parsed.findings),
    scannedAt,
  };
}

import { isUtf8 } from 'node:buffer';
import { createHash } from 'node:crypto';
import catalog from './data/npm-source-references.json' with { type: 'json' };
import { SourceReferenceMatcher } from './source-reference-matcher.js';
import { REFERENCE_MAX_BYTES, REFERENCE_MAX_TOKENS } from './source-reference-tokens.js';
import { boundedSourceLimit, tokenizeSourceDetailed, type SourceTokenization } from './source-tokens.js';
import { FindingCategory, Severity, type ScanFinding } from './types.js';

export const SOURCE_REFERENCE_REVISION = catalog.revision;
export const SOURCE_REFERENCE_RULE = {
  id: 'content-source-reference',
  name: 'Source resembles an advisory-backed malware reference',
  description: 'Distinct token windows from a verified reference snippet occur close together in a published source file.',
  severity: Severity.High, category: FindingCategory.SuspiciousDep,
} as const;
let matcher: SourceReferenceMatcher | undefined;

export function findSourceReference(path: string, bytes: Buffer, source: string, lexical?: SourceTokenization,
  maxTokens?: number): ScanFinding | undefined {
  if (bytes.length > REFERENCE_MAX_BYTES || path.split('/').includes('node_modules') || !isUtf8(bytes)) return;
  if (source.charCodeAt(0) === 0xfeff) {
    source = source.slice(1);
    lexical = undefined;
  }
  const budget = boundedSourceLimit(maxTokens, REFERENCE_MAX_TOKENS);
  lexical ??= tokenizeSourceDetailed(source, { maxTokens: budget });
  if (lexical.truncated || lexical.rawTokenCount > budget ||
      (lexical.rawTokenCount === budget && (lexical.tokens.at(-1)?.end ?? 0) < source.length)) return;
  matcher ??= new SourceReferenceMatcher(catalog);
  const match = matcher.find(lexical.tokens);
  if (!match) return;
  const { reference, matchedAnchors, offset } = match;
  return {
    ruleId: SOURCE_REFERENCE_RULE.id, ruleName: SOURCE_REFERENCE_RULE.name,
    severity: SOURCE_REFERENCE_RULE.severity, category: SOURCE_REFERENCE_RULE.category,
    filePath: path, lineNumber: source.slice(0, offset).split(/\r\n|[\r\n\u2028\u2029]/).length,
    message: `${matchedAnchors} of ${reference.anchors.length} distinct reference windows occur in this region. The reference is from ${reference.release} (${reference.advisory}).`,
    recommendation: 'Review the matched region and its use by the package before installation.',
    sourceReference: { sha256: reference.sha256, fileSha256: createHash('sha256').update(bytes).digest('hex'),
      release: reference.release, advisory: reference.advisory,
      matchedAnchors, totalAnchors: reference.anchors.length },
  };
}

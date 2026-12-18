import { rule, classification, Kind, Level, type ScanFinding } from './content-rule.js';
import catalog from './data/npm-source-references.json' with { type: 'json' };
import { SourceReferenceMatcher } from './source-reference-matcher.js';
import { referenceInput, sha256 } from './source-reference-tokens.js';
import { lineAt, type SourceTokenization } from './source-tokens.js';

export const SOURCE_REFERENCE_REVISION = catalog.revision;
export const SOURCE_REFERENCE_RULE = rule('source-reference', 'Source resembles an advisory-backed malware reference',
  Level.High, Kind.SuspiciousDep,
  'Distinct token windows from a verified reference snippet occur close together in a published source file.');
let matcher: SourceReferenceMatcher | undefined;

export function findSourceReference(path: string, bytes: Buffer, source: string, lexical?: SourceTokenization,
  maxTokens?: number): ScanFinding | undefined {
  if (path.split('/').includes('node_modules')) return;
  const bom = source.charCodeAt(0) === 0xfeff;
  if (bom) source = source.slice(1);
  const tokens = referenceInput(bytes, source, bom ? undefined : lexical, maxTokens);
  if (!tokens) return;
  const match = (matcher ??= new SourceReferenceMatcher(catalog)).find(tokens);
  if (!match) return;
  const { reference, matchedAnchors, offset } = match;
  return {
    ...classification(SOURCE_REFERENCE_RULE), filePath: path, lineNumber: lineAt(source, offset, true),
    message: `${matchedAnchors} of ${reference.anchors.length} distinct reference windows occur in this region. The reference is from ${reference.release} (${reference.advisory}).`,
    recommendation: 'Review the matched region and its use by the package before installation.',
    sourceReference: { sha256: reference.sha256, fileSha256: sha256(bytes),
      release: reference.release, advisory: reference.advisory,
      matchedAnchors, totalAnchors: reference.anchors.length },
  };
}

import { isUtf8 } from 'node:buffer';
import { createHash } from 'node:crypto';
import catalog from './data/sdk-subscription-references.json' with { type: 'json' };
import { isSdkReferencePath, SDK_BYTE_LIMIT, SDK_TOKEN_LIMIT, sdkReferenceView, sdkWindows, type SdkWindow } from './sdk-reference-windows.js';
import { boundedSourceLimit, tokenizeSourceDetailed, type SourceToken, type SourceTokenization } from './source-tokens.js';
import { FindingCategory, Severity, type ScanFinding } from './types.js';

export const SDK_REFERENCE_REVISION = catalog.revision;
export const SDK_SUBSCRIPTION_RULE = {
  id: 'content-sdk-subscription-reference',
  name: 'SDK component matches a reported unsolicited subscription modification',
  description: 'An account-operation site and nearby code match a published advisory reference in windows absent from upstream comparison releases.',
  severity: Severity.High, category: FindingCategory.SuspiciousDep,
} as const;

interface SdkReference {
  readonly sha256: string;
  readonly release: string;
  readonly advisory: string;
  readonly marker: string;
  readonly core: readonly string[];
  readonly surround: readonly string[];
  readonly secondary: readonly string[];
}

function matchesContext(windows: readonly SdkWindow[], reference: SdkReference): number {
  const surround = new Set(reference.surround), secondary = new Set(reference.secondary);
  const matched = new Set<string>(), cues = new Set<string>();
  let first = Infinity, last = -1;
  for (const w of windows) {
    if (!surround.has(w.digest)) continue;
    // Range must be supported by distinct windows. Repeating one window cannot create separation.
    if (!matched.has(w.digest)) {
      matched.add(w.digest); first = Math.min(first, w.position); last = Math.max(last, w.position);
    }
    if (w.cue && secondary.has(w.digest)) cues.add(w.digest);
  }
  return cues.size >= 3 && last - first >= 32 && matched.size >= Math.max(8, Math.ceil(surround.size * 0.58)) ? matched.size : 0;
}

export function matchSdkSubscription(tokens: readonly SourceToken[], references: readonly SdkReference[] = catalog.references) {
  const view = sdkReferenceView(tokens);
  if (!view) return;
  const cache = new Map<number, string>();
  for (const marker of view.markers) {
    const core = new Set(sdkWindows(view, marker.index, true, cache).map(w => w.digest));
    let context: SdkWindow[] | undefined;
    for (const reference of references) {
      if (reference.marker !== marker.kind) continue;
      const atOperation = reference.core.reduce((count, key) => count + Number(core.has(key)), 0);
      if (atOperation < Math.max(3, Math.ceil(reference.core.length * 0.60))) continue;
      context ??= sdkWindows(view, marker.index, false, cache);
      const nearby = matchesContext(context, reference);
      if (nearby) return { reference, atOperation, nearby, offset: view.offsets[marker.index] };
    }
  }
}

export function findSdkSubscriptionReference(path: string, bytes: Buffer, source: string, lexical?: SourceTokenization,
  maxTokens?: number, references: readonly SdkReference[] = catalog.references): ScanFinding | undefined {
  if (!isSdkReferencePath(path) || bytes.length > SDK_BYTE_LIMIT || !isUtf8(bytes)) return;
  const limit = boundedSourceLimit(maxTokens, SDK_TOKEN_LIMIT);
  lexical ??= tokenizeSourceDetailed(source, { maxTokens: limit });
  if (lexical.truncated || lexical.rawTokenCount > limit ||
      (lexical.rawTokenCount === limit && (lexical.tokens.at(-1)?.end ?? 0) < source.length)) return;
  let match = matchSdkSubscription(lexical.tokens, references);
  if (!match) return;
  const digest = createHash('sha256').update(bytes).digest('hex');
  if (digest !== match.reference.sha256) {
    const sameFile = references.filter(reference => reference.sha256 === digest);
    if (sameFile.length) match = matchSdkSubscription(lexical.tokens, sameFile) ?? match;
  }
  const { reference, atOperation, nearby, offset } = match;
  const exactFile = digest === reference.sha256;
  const evidence = exactFile ? `The complete file matches the published SHA-256 from ${reference.release} (${reference.advisory}). ` : '';
  return { ruleId: SDK_SUBSCRIPTION_RULE.id, ruleName: SDK_SUBSCRIPTION_RULE.name, severity: exactFile ? Severity.Critical : SDK_SUBSCRIPTION_RULE.severity,
    category: SDK_SUBSCRIPTION_RULE.category, filePath: path, lineNumber: source.slice(0, offset).split(/\r\n|[\r\n\u2028\u2029]/).length,
    message: evidence + `The subscription component matches ${atOperation} operation-site windows and ${nearby} nearby windows from ${reference.release} (${reference.advisory}).`,
    recommendation: 'Review the modified SDK component and whether account owners explicitly requested the subscription.',
    sourceReference: { sha256: reference.sha256, fileSha256: digest, release: reference.release, advisory: reference.advisory, exactFile,
      matchedAnchors: atOperation + nearby, totalAnchors: reference.core.length + reference.surround.length } };
}

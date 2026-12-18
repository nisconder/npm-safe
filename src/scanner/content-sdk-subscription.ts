import { rule, classification, Kind, Level, type ScanFinding } from './content-rule.js';
import { referenceInput, sha256 } from './source-reference-tokens.js';
import catalog from './data/sdk-subscription-references.json' with { type: 'json' };
import { isSdkReferencePath, SDK_TOKEN_LIMIT, sdkReferenceView, sdkWindows, type SdkWindow } from './sdk-reference-windows.js';
import { lineAt, type Tokens, type SourceTokenization } from './source-tokens.js';

export const SDK_REFERENCE_REVISION = catalog.revision;
export const SDK_SUBSCRIPTION_RULE = rule('sdk-subscription-reference', 'SDK component matches a reported unsolicited subscription modification',
  Level.High, Kind.SuspiciousDep,
  'An account-operation site and nearby code match a published advisory reference in windows absent from upstream comparison releases.');

type SdkReference = Readonly<{
  sha256: string; release: string; advisory: string; marker: string;
  core: readonly string[]; surround: readonly string[]; secondary: readonly string[];
}>;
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

export function matchSdkSubscription(tokens: Tokens, references: readonly SdkReference[] = catalog.references) {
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
  if (!isSdkReferencePath(path)) return;
  const tokens = referenceInput(bytes, source, lexical, maxTokens, SDK_TOKEN_LIMIT);
  if (!tokens) return;
  let match = matchSdkSubscription(tokens, references);
  if (!match) return;
  const digest = sha256(bytes);
  if (digest !== match.reference.sha256) {
    const sameFile = references.filter(reference => reference.sha256 === digest);
    if (sameFile.length) match = matchSdkSubscription(tokens, sameFile) ?? match;
  }
  const { reference, atOperation, nearby, offset } = match;
  const exactFile = digest === reference.sha256;
  const evidence = exactFile ? `The complete file matches the published SHA-256 from ${reference.release} (${reference.advisory}). ` : '';
  return { ...classification(SDK_SUBSCRIPTION_RULE), severity: exactFile ? Level.Critical : SDK_SUBSCRIPTION_RULE.severity,
    filePath: path, lineNumber: lineAt(source, offset, true),
    message: evidence + `The subscription component matches ${atOperation} operation-site windows and ${nearby} nearby windows from ${reference.release} (${reference.advisory}).`,
    recommendation: 'Review the modified SDK component and whether account owners explicitly requested the subscription.',
    sourceReference: { sha256: reference.sha256, fileSha256: digest, release: reference.release, advisory: reference.advisory, exactFile,
      matchedAnchors: atOperation + nearby, totalAnchors: reference.core.length + reference.surround.length } };
}

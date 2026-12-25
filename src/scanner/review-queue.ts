import type { StartupActivity, StartupAnalysis, StartupOperation, StartupPhase, ReviewReason } from './behavior/types.js';
import type { StartupActivityComparison } from '../release-diff.js';

export interface EvidenceCandidate {
  /** Opaque release digest. Never put names, code or URLs here. */
  readonly id: string; readonly level: 'safe' | 'unknown' | 'suspicious' | 'dangerous';
  readonly coverage: 'complete' | 'partial' | 'failed' | 'unavailable';
  readonly startup?: Pick<StartupAnalysis, 'activities' | 'deferredRuntimePaths'> & {
    readonly reviews: readonly { readonly reason: ReviewReason }[];
  };
  readonly change?: StartupActivityComparison;
}
/** maxSummaryChars counts UTF-16 code units, excluding provider framing. */
export interface EvidenceLimits { readonly maxPackages: number; readonly maxSummaryChars: number }
export interface EvidenceSelection { readonly id: string; readonly priority: number; readonly summary: string }
export interface EvidenceQueue {
  readonly selected: readonly EvidenceSelection[]; readonly summaryChars: number;
  readonly alreadyAlerted: readonly string[]; readonly remaining: number;
}

const activation = new Map<StartupPhase, number>([['preinstall', 2], ['install', 2], ['postinstall', 2], ['module', 1], ['bin', 0]]);
const effects = new Map<StartupOperation, number>([['dynamic-code', 5], ['sensitive-file-read', 5], ['external-request', 4],
  ['process-launch', 3], ['host-identity', 2], ['file-write', 1]]);
const reasons = new Set<ReviewReason>(['single-identifier', 'unresolved-destination', 'truncated-payload',
  'analysis-limit', 'unparsed-entry', 'missing-entry']);
function tags(values: readonly StartupActivity[]) {
  const ranks = new Map<string, number>();
  for (const { phase, operation } of values) {
    if (!activation.has(phase) || !effects.has(operation)) throw new TypeError('Unsupported startup activity');
    ranks.set(phase + '/' + operation, activation.get(phase)! * 6 + effects.get(operation)!);
  }
  return ranks;
}
function validate({ id, level, coverage, startup }: EvidenceCandidate) {
  if (typeof id !== 'string' || !/^[0-9a-f]{64}$/.test(id) || !['safe', 'unknown', 'suspicious', 'dangerous'].includes(level) ||
      !['complete', 'partial', 'failed', 'unavailable'].includes(coverage)) throw new TypeError('Invalid release or verdict in review plan');
  if (level === 'safe' && (coverage !== 'complete' || startup?.reviews.length))
    throw new TypeError('Inconsistent safe verdict in review plan');
}

/** Only allow-listed tags cross this boundary. The strongest single activity sets priority, never a verdict. */
export function summarizeReviewCandidate(item: EvidenceCandidate): EvidenceSelection {
  validate(item);
  const { id, level, coverage, startup, change } = item, ranks = tags(startup?.activities ?? []);
  const activities = [...ranks.keys()].sort(), deferred = (startup?.deferredRuntimePaths ?? 0) > 0;
  const reviews = [...new Set((startup?.reviews ?? []).map(r => r.reason))].sort();
  if (reviews.some(r => !reasons.has(r))) throw new TypeError('Unsupported review reason');
  const laterOnly = change?.status === 'comparable' && !change.reasons.length
    ? [...tags(change.afterOnly).keys()].filter(key => ranks.has(key)).sort() : [];
  const summary = JSON.stringify({ id, level, coverage, reviews, deferred, activities, laterOnly });
  const priority = (level === 'unknown' ? 64 : 0) + (reviews.length ? 32 : 0) + (laterOnly.length ? 20 : 0) +
    Math.max(0, ...ranks.values()) + (deferred ? 1 : 0);
  return { id, priority, summary };
}

export function planEvidenceReview(items: readonly EvidenceCandidate[], limits: EvidenceLimits): EvidenceQueue {
  if (![limits.maxPackages, limits.maxSummaryChars].every(n => Number.isSafeInteger(n) && n >= 0))
    throw new RangeError('Review limits must be non-negative safe integers');
  const seen = new Set<string>(), alreadyAlerted: string[] = [], candidates: EvidenceSelection[] = [], selected: EvidenceSelection[] = [];
  for (const item of items) {
    validate(item);
    if (seen.has(item.id)) throw new TypeError('Duplicate release in review plan');
    seen.add(item.id);
    if (item.level === 'dangerous' || item.level === 'suspicious') alreadyAlerted.push(item.id);
    else candidates.push(summarizeReviewCandidate(item));
  }
  candidates.sort((a, b) => b.priority - a.priority || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  let summaryChars = 0;
  for (const row of candidates) {
    if (selected.length >= limits.maxPackages) break;
    if (row.summary.length > limits.maxSummaryChars - summaryChars) continue;
    selected.push(row);
    summaryChars += row.summary.length;
  }
  return { selected, summaryChars, alreadyAlerted: alreadyAlerted.sort(), remaining: candidates.length - selected.length };
}

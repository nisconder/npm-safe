import type { InstallRiskSourceKind, InstallRiskTargetKind } from '../dsh/plugin-risk.js';
import { validatePackageName, validateVersion } from '../registry/validator.js';

export interface HistoryOrigin {
  readonly sourceKind: InstallRiskSourceKind;
  readonly targetKind: InstallRiskTargetKind;
  /** A concrete registry release or a full GitHub commit, never the user's raw selector. */
  readonly pinnedSpec: string;
}

export interface HistoryEntry {
  readonly packageName: string; readonly version?: string;
  readonly level: string; readonly score: number; readonly timestamp: string;
  readonly origin?: HistoryOrigin;
}

const githubPin = /^github:[a-z0-9][a-z0-9-]{0,38}\/(?!\.{1,2}#)[a-z0-9._-]{1,100}#[a-f0-9]{40}$/i;
function matches(name: string, version: string | undefined, origin: HistoryOrigin): boolean {
  if (!origin || !['auto', 'npm', 'dsh-plugin'].includes(origin.targetKind)) return false;
  const { sourceKind, pinnedSpec } = origin;
  if (sourceKind === 'github') {
    return version == null && typeof pinnedSpec === 'string' && githubPin.test(pinnedSpec) && !/\.git#/i.test(pinnedSpec);
  }
  return sourceKind === 'npm' && validatePackageName(name).valid && typeof version === 'string' &&
    version.length <= 256 && validateVersion(version) && pinnedSpec === name + '@' + version;
}

// Old clients replay package_name verbatim when version is absent. Store the
// immutable GitHub locator there, never a potentially unrelated npm name.
export function historyKey({ packageName, version, origin }: HistoryEntry): string {
  if (origin === undefined) return packageName;
  if (!matches(packageName, version, origin)) throw new Error('History requires a matching, pinned source.');
  return origin.sourceKind === 'github' ? origin.pinnedSpec : packageName;
}

export type HistoryRow = Omit<HistoryEntry, 'origin' | 'version'> & {
  version: string | null; sourceKind: InstallRiskSourceKind | null; targetKind: InstallRiskTargetKind | null;
  displayName: string | null; pinnedSpec: string | null;
};

export function historyEntry(row: HistoryRow, prefixLength: number): HistoryEntry {
  const { version, sourceKind, targetKind, displayName, pinnedSpec, level, score, timestamp } = row;
  const key = row.packageName.slice(prefixLength);
  const legacy = { packageName: key, level, score, timestamp };
  if (sourceKind === null) return version ? { ...legacy, version } : legacy;
  const packageName = displayName ?? key;
  const origin = targetKind && pinnedSpec && { sourceKind, targetKind, pinnedSpec };
  // A damaged side row must not turn a source into an actionable registry pin.
  if (!origin || key !== (sourceKind === 'github' ? pinnedSpec : packageName) ||
      !matches(packageName, version ?? undefined, origin)) return legacy;
  return { ...legacy, packageName, ...(version && { version }), origin };
}

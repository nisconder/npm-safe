import { isRecord as record, type JsonObject } from './json.js';
import { validateVersion } from './registry/validator.js';
import type { ScanFinding, StaticScanReport } from './scanner/types.js';
import type { StartupActivity } from './scanner/behavior/types.js';

export const RELEASE_MANIFEST_FIELDS = [
  'scripts', 'dependencies', 'optionalDependencies', 'peerDependencies', 'peerDependenciesMeta',
  'bundleDependencies', 'bundledDependencies', 'bin', 'main', 'module', 'types', 'typings',
  'exports', 'imports', 'files', 'engines', 'os', 'cpu', 'type', 'hasInstallScript',
] as const;

export type ManifestChange = Readonly<{
  path: string; kind: 'added' | 'removed' | 'changed'; before?: unknown; after?: unknown;
}>;
export type ReleaseSnapshot = Readonly<{
  version: string; integrity?: string; shasum?: string; report: StaticScanReport;
}>;
export type StartupActivityComparison = Readonly<{
  status: 'comparable' | 'limited';
  reasons: readonly ('incompatible-scans' | 'unverified-bytes' | 'missing-entry-coverage' | 'unresolved-paths')[];
  beforeOnly: readonly StartupActivity[]; afterOnly: readonly StartupActivity[]; shared: readonly StartupActivity[];
}>;
export type ReleaseDiffReport = Readonly<{
  schemaVersion: 1; packageName: string; generatedAt: string; status: 'complete' | 'inconclusive';
  before: ReleaseSnapshot; after: ReleaseSnapshot; manifestSource: 'registry-version-manifests';
  manifestChanges: readonly ManifestChange[]; startupActivities?: StartupActivityComparison;
  findings: Readonly<{
    added: readonly ScanFinding[]; removed: readonly ScanFinding[];
    persisting: readonly { before: ScanFinding; after: ScanFinding }[];
    unverifiedBefore: readonly ScanFinding[]; unverifiedAfter: readonly ScanFinding[];
  }>;
  limitations: readonly string[];
}>;

const OPERATIONAL_RULES = new Set(['content-scan-incomplete', 'content-scan-unavailable']);
export const isExactReleaseVersion = (v: string | undefined): v is string => typeof v === 'string' && validateVersion(v);
export function assertExactReleaseVersion(version: string): void {
  if (!isExactReleaseVersion(version)) throw new Error(`Release diff requires an exact version, not a tag or range: "${version}".`);
}
const own = (obj: Readonly<JsonObject>, k: string) => (Object.hasOwn(obj, k) ? obj[k] : undefined);

function canonical(value: unknown, depth = 0): string {
  if (depth > 64) throw new Error('Manifest nesting exceeds the release-diff limit (64).');
  if (Array.isArray(value)) return `[${value.map((item) => canonical(item, depth + 1)).join(',')}]`;
  if (record(value)) {
    return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonical(value[k], depth + 1)}`).join(',')}}`;
  }
  return JSON.stringify(value) ?? 'undefined';
}

export function diffReleaseManifests(
  before: Readonly<JsonObject>,
  after: Readonly<JsonObject>,
): ManifestChange[] {
  const changes: ManifestChange[] = [];
  const visit = (oldVal: unknown, newVal: unknown, pointer: string, depth: number): void => {
    if (depth > 64) throw new Error('Manifest nesting exceeds the release-diff limit (64).');
    if (canonical(oldVal) === canonical(newVal)) return;
    if (record(oldVal) && record(newVal)) {
      for (const key of [...new Set([...Object.keys(oldVal), ...Object.keys(newVal)])].sort()) {
        visit(own(oldVal, key), own(newVal, key), `${pointer}/${key.replace(/~/g, '~0').replace(/\//g, '~1')}`, depth + 1);
      }
      return;
    }
    changes.push({
      path: pointer, kind: oldVal === undefined ? 'added' : newVal === undefined ? 'removed' : 'changed',
      ...(oldVal === undefined ? {} : { before: oldVal }), ...(newVal === undefined ? {} : { after: newVal }),
    });
  };
  for (const field of RELEASE_MANIFEST_FIELDS) visit(own(before, field), own(after, field), `/${field}`, 0);
  return changes;
}

const findingKey = (f: ScanFinding): string => JSON.stringify([f.ruleId, f.filePath ?? '', f.codeSnippet ?? f.message]);

function compareStartupActivities(
  before: ReleaseSnapshot,
  after: ReleaseSnapshot,
  compatible: boolean,
): StartupActivityComparison {
  const reasons = new Set<StartupActivityComparison['reasons'][number]>(compatible ? [] : ['incompatible-scans']);
  const project = (snapshot: ReleaseSnapshot) => {
    const scan = snapshot.report.contentScan;
    if (!scan?.integrityVerified) reasons.add('unverified-bytes');
    const info = scan?.startupAnalysis;
    if (!info?.activities || !info.entries || !info.parsedFiles) reasons.add('missing-entry-coverage');
    if (info && (info.deferredRuntimePaths || info.reviews.length)) reasons.add('unresolved-paths');
    return new Map((info?.activities ?? []).map(({ phase, operation }) => [`${phase}/${operation}`, { phase, operation }]));
  };
  const left = project(before), right = project(after);
  const select = (a: Map<string, StartupActivity>, b: Map<string, StartupActivity>, match = false) =>
    [...a.keys()].filter((k) => b.has(k) === match).sort().map((k) => a.get(k)!);
  return {
    status: reasons.size ? 'limited' : 'comparable', reasons: [...reasons],
    beforeOnly: select(left, right), afterOnly: select(right, left), shared: select(left, right, true),
  };
}

export function compareReleaseSnapshots(
  packageName: string,
  before: ReleaseSnapshot,
  after: ReleaseSnapshot,
  beforeManifest: Readonly<JsonObject>,
  afterManifest: Readonly<JsonObject>,
): ReleaseDiffReport {
  for (const [snapshot, manifest] of [[before, beforeManifest], [after, afterManifest]] as const) {
    assertExactReleaseVersion(snapshot.version);
    if (!packageName || snapshot.report.packageName !== packageName || snapshot.report.version !== snapshot.version
      || manifest.name !== packageName || manifest.version !== snapshot.version) {
      throw new Error('Release snapshot, static report and manifest must identify the same package and exact version.');
    }
  }
  const complete = before.report.contentScan?.status === 'complete'
    && after.report.contentScan?.status === 'complete'
    && !!before.report.scannerFingerprint
    && before.report.scannerFingerprint === after.report.scannerFingerprint;
  const active = (s: ReleaseSnapshot) => s.report.findings.filter((item) => !OPERATIONAL_RULES.has(item.ruleId));
  const remaining = new Map<string, ScanFinding[]>();
  for (const finding of active(before)) {
    const key = findingKey(finding), group = remaining.get(key);
    if (group) group.push(finding);
    else remaining.set(key, [finding]);
  }
  const added: ScanFinding[] = [], persisting: { before: ScanFinding; after: ScanFinding }[] = [];
  for (const finding of active(after)) {
    const previous = remaining.get(findingKey(finding))?.shift();
    if (previous) persisting.push({ before: previous, after: finding });
    else added.push(finding);
  }
  const removed = [...remaining.values()].flat();
  return {
    schemaVersion: 1, packageName, generatedAt: new Date().toISOString(),
    status: complete ? 'complete' : 'inconclusive', before, after,
    manifestSource: 'registry-version-manifests',
    manifestChanges: diffReleaseManifests(beforeManifest, afterManifest),
    startupActivities: compareStartupActivities(before, after, complete),
    findings: {
      added: complete ? added : [], removed: complete ? removed : [], persisting,
      unverifiedBefore: complete ? [] : removed, unverifiedAfter: complete ? [] : added,
    },
    limitations: [
      'Compares static signals in two exact releases; findings do not establish malicious intent or runtime behavior.',
      'Manifest changes use registry version manifests, not a byte-for-byte comparison of archived package.json.',
      'Package-level README and optional LLM analysis are excluded because they are not version-bound evidence.',
      'Findings match by rule, path and snippet (or message), ignoring line shifts. Renames or changed snippets may appear as removal plus addition.',
      'Complete means both bounded scans completed under the same rules; skipped file types are not semantically analyzed.',
      ...(!complete ? ['Unmatched findings are unverified observations, not confirmed additions or removals, because a scan is incomplete or rule identities differ.'] : []),
    ],
  };
}

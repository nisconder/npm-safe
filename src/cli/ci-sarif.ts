import { isAbsolute, relative, sep } from 'node:path';
import type { ProjectDependency } from '../project-dependencies.js';
import { validateVersion } from '../registry/validator.js';
import { SecurityLevel } from '../scanner/types.js';

const reasons = {
  'scan-error': 'Dependency check could not finish',
  advisory: 'A local malware advisory matched this dependency',
  critical: 'A critical finding requires review',
  unavailable: 'The requested package is unavailable',
  incomplete: 'Deep inspection did not finish completely',
  'history-error': 'The scan result could not be saved',
  threshold: 'Dependency reached the configured failure level',
  review: 'Dependency needs review below the failure threshold',
} as const;

export type BlockReason = Exclude<keyof typeof reasons, 'review'>;
export interface CiDecision {
  readonly name: string; readonly version: string; readonly level: SecurityLevel;
  readonly blockingReasons: readonly BlockReason[];
  readonly ruleIds?: readonly string[];
}

export function projectUri(dir: string, lockfile: boolean) {
  const path = relative(process.cwd(), dir);
  const parts = isAbsolute(path) || path.split(sep)[0] === '..' ? [] : path.split(sep).filter(Boolean);
  return [...parts.map(encodeURIComponent), lockfile ? 'package-lock.json' : 'package.json'].join('/');
}

// Emit one alert per selected dependency. Only copy known fields. No scanner
// diagnostics, registry URLs, source excerpts, model text or local absolute paths.
export function ciSarif(uri: string, deps: readonly ProjectDependency[], rows: readonly CiDecision[],
    failLevel: SecurityLevel, failed: boolean, version?: string) {
  const rules = Object.entries(reasons).map(([id, text]) => ({
    id: 'npm-safe/' + id, shortDescription: { text }, properties: { tags: ['security', 'dependencies'] },
  }));
  const results = rows.flatMap((row, index) => {
    const { name, level, blockingReasons, ruleIds } = row;
    const blocked = blockingReasons.length > 0;
    if (!blocked && level === SecurityLevel.Safe) return [];
    const reason = blockingReasons[0] ?? 'review';
    const target = validateVersion(row.version) ? name + '@' + row.version : name;
    const details = (blocked ? blockingReasons : ['review'] as const).map(key => reasons[key]).join('. ');
    const rulesText = ruleIds?.length ? ' Rules: ' + ruleIds.join(', ') + '.' : '';
    const startLine = deps[index].line;
    return [{
      ruleId: 'npm-safe/' + reason, level: blocked ? 'error' : 'warning',
      message: { text: `${target} (${level}). ${details}.${rulesText}` },
      locations: [{ physicalLocation: { artifactLocation: { uri }, ...(startLine && { region: { startLine } }) } }],
      properties: { package: target, level, blockingReasons, ruleIds },
    }];
  });
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'npm-safe', version, informationUri: 'https://github.com/nisconder/npm-safe', rules } },
      properties: { dependencyCount: rows.length, failLevel, failed }, results,
    }],
  };
}

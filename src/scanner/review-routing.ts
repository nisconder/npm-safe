import { SecurityLevel, type StaticScanReport } from './types.js';
import type { MalwareAdvisoryResult } from './malware-index.js';

export type LocalReviewRoute = 'advisory' | 'static-alert' | 'local-complete' | 'manual-review'
  | 'bounded-review' | 'source-fallback' | 'unresolved';

/** Archive traversal and startup flow coverage are separate.
 * No newly identified gap authorizes an additional model call by itself. */
export function localReviewRoute(report: StaticScanReport, advisory: MalwareAdvisoryResult,
  enabled: boolean, budgeted: boolean): LocalReviewRoute {
  if (advisory.status === 'matched') return 'advisory';
  if (report.overallLevel === SecurityLevel.Dangerous) return 'static-alert';
  const coverage = report.contentScan;
  if (report.overallLevel === SecurityLevel.Suspicious &&
      (coverage?.status === 'complete' || coverage?.status === 'partial')) return 'static-alert';
  if (advisory.status === 'no-match') {
    if (coverage?.status === 'complete') {
      if (coverage.startupAnalysis?.reviews?.length) return enabled && budgeted ? 'bounded-review' : 'manual-review';
      return report.overallLevel === SecurityLevel.Safe ? 'local-complete' : 'unresolved';
    }
  }
  return enabled ? 'source-fallback' : 'unresolved';
}

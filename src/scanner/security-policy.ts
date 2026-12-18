import { SecurityLevel, Severity, type ContentScanSummary, type ScanFinding } from './types.js';
import { isUnverifiedDependencySource } from '../dependency-sources.js';

function hasVerifiedReference(coverage: ContentScanSummary, findings: readonly ScanFinding[]): boolean {
  const receipts = coverage.verifiedSourceReferences;
  if (coverage.status !== 'partial' || !coverage.integrityVerified || !Array.isArray(receipts)) return false;
  return findings.some(({ severity, ruleId, filePath, sourceReference }) =>
    severity === Severity.High && filePath && sourceReference?.fileSha256 &&
    /^[a-f0-9]{64}$/.test(sourceReference.fileSha256) && /^[a-f0-9]{64}$/.test(sourceReference.sha256) &&
    receipts.some(r => r?.ruleId === ruleId && r.filePath === filePath &&
      r.fileSha256 === sourceReference.fileSha256 && r.referenceSha256 === sourceReference.sha256));
}

/** Shared by live scans, persisted reports, the engine and CI. */
export function classifySecurity(score: number, findings: readonly ScanFinding[] = [],
    coverage: boolean | ContentScanSummary = true): SecurityLevel {
  if (score < 50 || critical(findings)) return SecurityLevel.Dangerous;
  if (!Number.isFinite(score)) return SecurityLevel.Unknown;
  const report = typeof coverage === 'object' ? coverage : undefined;
  if (!coverage || report && report.status !== 'complete')
    return report && hasVerifiedReference(report, findings) ? SecurityLevel.Suspicious : SecurityLevel.Unknown;
  if (score < 80 || findings.some(f => f.severity === Severity.High)) return SecurityLevel.Suspicious;
  return report?.startupAnalysis?.reviews?.length || findings.some(f => isUnverifiedDependencySource(f.ruleId))
    ? SecurityLevel.Unknown : SecurityLevel.Safe;
}

const critical = (rows: readonly ScanFinding[]) => rows.some(f => f.severity === Severity.Critical);
export const SECURITY_LEVEL_RANK: Readonly<Record<SecurityLevel, number>> = { unknown: 0, dangerous: 1, suspicious: 2, safe: 3 };

/** Inconclusive checks fail closed. Critical findings always block. */
export function shouldFailCi(level: SecurityLevel, failLevel: SecurityLevel = SecurityLevel.Dangerous,
    findings: readonly ScanFinding[] = [], coverage?: Pick<ContentScanSummary, 'status'>): boolean {
  return coverage !== undefined && coverage.status !== 'complete' || critical(findings) ||
    !Object.hasOwn(SECURITY_LEVEL_RANK, level) || !Object.hasOwn(SECURITY_LEVEL_RANK, failLevel) ||
    SECURITY_LEVEL_RANK[level] <= SECURITY_LEVEL_RANK[failLevel];
}

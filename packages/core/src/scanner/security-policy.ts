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
export function classifySecurity(
  score: number,
  findings: readonly ScanFinding[] = [],
  coverage: boolean | ContentScanSummary = true,
): SecurityLevel {
  if (findings.some((finding) => finding.severity === Severity.Critical) || score < 50) {
    return SecurityLevel.Dangerous;
  }
  if (!Number.isFinite(score)) return SecurityLevel.Unknown;
  const complete = typeof coverage === 'boolean' ? coverage : coverage.status === 'complete';
  if (!complete) return typeof coverage === 'object' && hasVerifiedReference(coverage, findings)
    ? SecurityLevel.Suspicious : SecurityLevel.Unknown;
  if (findings.some((finding) => finding.severity === Severity.High)) return SecurityLevel.Suspicious;
  if (score < 80) return SecurityLevel.Suspicious;
  return findings.some(finding => isUnverifiedDependencySource(finding.ruleId))
    ? SecurityLevel.Unknown : SecurityLevel.Safe;
}

export const SECURITY_LEVEL_RANK: Readonly<Record<SecurityLevel, number>> = {
  [SecurityLevel.Unknown]: 0,
  [SecurityLevel.Dangerous]: 1,
  [SecurityLevel.Suspicious]: 2,
  [SecurityLevel.Safe]: 3,
};

/** Inconclusive checks fail closed; critical findings always block. */
export function shouldFailCi(
  level: SecurityLevel,
  failLevel: SecurityLevel = SecurityLevel.Dangerous,
  findings: readonly ScanFinding[] = [],
  coverage?: Pick<ContentScanSummary, 'status'>,
): boolean {
  return (coverage !== undefined && coverage.status !== 'complete') ||
    findings.some((finding) => finding.severity === Severity.Critical) ||
    !Object.hasOwn(SECURITY_LEVEL_RANK, level) ||
    !Object.hasOwn(SECURITY_LEVEL_RANK, failLevel) ||
    SECURITY_LEVEL_RANK[level] <= SECURITY_LEVEL_RANK[failLevel];
}

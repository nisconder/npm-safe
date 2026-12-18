import type { SourceReviewReport } from '../llm/source-review.js';
import { t } from './i18n.js';

/** Model output, diff text, and source quotes are untrusted terminal text. */
export function cleanTerminalText(value: string): string {
  return value.replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g,
    (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`);
}

export function formatSourceReview(report: SourceReviewReport): string {
  const summary = t('check.sourceSummary', {
    status: report.status, verdict: report.verdict, calls: String(report.calls), chars: String(report.sourceCharsSent),
  });
  const lines = [`${t('check.label.sourceReview')}: ${summary}`, t('check.sourceScoreNote')];
  const corrections = Array.isArray(report.evidenceOffsetCorrections) ? report.evidenceOffsetCorrections.length : 0;
  if (corrections > 0) lines.push(t('check.sourceOffsetCorrections', { count: String(corrections) }));
  if (report.summary) lines.push(report.summary);
  if (report.reason) lines.push(report.reason);
  for (const f of report.findings) {
    lines.push(`  [${f.severity.toUpperCase()}] ${f.ruleId} — ${f.message}`);
    if (f.filePath) lines.push(`    ${f.filePath}:${f.lineNumber ?? '?'}`);
    if (f.codeSnippet) lines.push(`    ${f.codeSnippet}`);
  }
  if (report.review?.limitations.length) lines.push(`${t('check.sourceLimits')}:`, ...report.review.limitations.map((l) => `  ${l}`));
  return lines.map(cleanTerminalText).join('\n');
}

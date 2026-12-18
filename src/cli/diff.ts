import { Command } from 'commander';
import type { NpmSafeEngine } from '../index.js';
import { assertExactReleaseVersion, type ReleaseDiffReport } from '../release-diff.js';
import type { ScanFinding } from '../scanner/types.js';
import { createEngine, errMsg, failCommand, withEngine } from './shared.js';
import { cleanTerminalText } from './source-review-format.js';

export function formatReleaseDiff(report: ReleaseDiffReport): string {
  const sideLine = (label: string, s: ReleaseDiffReport['before']) =>
    `${label}: ${s.report.overallLevel}, ${s.report.score}/100, deep ${s.report.contentScan?.status ?? 'unavailable'}`;
  const lines = [
    `${report.packageName}: ${report.before.version} -> ${report.after.version}`,
    `Comparison: ${report.status} (static observations, not a safety guarantee)`,
    sideLine('Before', report.before), sideLine('After', report.after), '', 'Registry manifest changes:',
    ...(report.manifestChanges.length
      ? report.manifestChanges.map((c) => `  [${c.kind}] ${c.path}: ${JSON.stringify(c.before) ?? '(absent)'} -> ${JSON.stringify(c.after) ?? '(absent)'}`)
      : ['  None in the compared fields.']),
  ];
  const activity = report.startupActivities;
  if (activity) {
    lines.push('', `Startup observations (${activity.status})`, ...activity.reasons.map((r) => `  Limited by ${r}`));
    for (const [side, items] of [['Before only', activity.beforeOnly], ['After only', activity.afterOnly]] as const) {
      for (const item of items) lines.push(`  ${side} · ${item.phase} / ${item.operation}`);
    }
    lines.push(`  Shared observations ${activity.shared.length}`, '  An unobserved operation may still exist in either release.');
  }
  const addFindings = (label: string, entries: readonly ScanFinding[]): void => {
    lines.push('', `${label}: ${entries.length}`);
    for (const f of entries) {
      lines.push(`  [${f.severity}] ${f.ruleId} ${f.filePath ?? '(manifest)'}${f.lineNumber ? `:${f.lineNumber}` : ''}`, `    ${f.message}`);
      if (f.codeSnippet) lines.push(`    ${f.codeSnippet}`);
    }
  };
  addFindings('Added signals', report.findings.added);
  addFindings('Removed signals', report.findings.removed);
  addFindings('Persisting signals', report.findings.persisting.map((pair) => pair.after));
  if (report.status !== 'complete') {
    addFindings('Unverified before-only observations', report.findings.unverifiedBefore);
    addFindings('Unverified after-only observations', report.findings.unverifiedAfter);
  }
  lines.push('', ...report.limitations.map((limit) => `Note: ${limit}`));
  return lines.map(cleanTerminalText).join('\n');
}

type DiffEngineFactory = (db?: string, proxy?: string) => Promise<Pick<NpmSafeEngine, 'comparePackageVersions' | 'close'>>;

export function registerDiffCommand(program: Command, engineFactory: DiffEngineFactory = createEngine): void {
  program.command('diff <package> <from-version> <to-version>')
    .description('Compare static signals in two exact published releases (always deep-scans both)')
    .option('-j, --json', 'Output structured evidence and both complete scan reports')
    .action(async (name: string, from: string, to: string, options: { json?: boolean }) => {
      try {
        // Reject floating inputs before creating a database or making requests.
        assertExactReleaseVersion(from);
        assertExactReleaseVersion(to);
        await withEngine(program, async (engine, global) => {
          const report = await engine.comparePackageVersions(name, from, to);
          console.log(options.json || global.json ? JSON.stringify(report, null, 2) : formatReleaseDiff(report));
          if (report.status !== 'complete') process.exitCode = 2;
        }, undefined, engineFactory);
      } catch (error) {
        failCommand(cleanTerminalText(errMsg(error)));
      }
    });
}

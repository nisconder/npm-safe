import { InvalidArgumentError, type Command } from 'commander';
import type { CheckResult, NpmSafeEngine } from '../index.js';
import type { SourceReviewReport } from '../llm/source-review.js';
import { SourceReviewBudget } from '../llm/review-budget.js';
import type { StartupAnalysis, StartupFlow } from '../scanner/behavior/types.js';
import type { MalwareAdvisoryResult } from '../scanner/malware-index.js';
import type { LocalReviewRoute } from '../scanner/review-routing.js';
import { TelemetryManager } from '../telemetry/telemetry.js';
import { t } from './i18n.js';
import { failCommand, formatMalwareAdvisories, malwareAdvisoryCount } from './shared.js';

export interface ReviewOptions { readonly localFirst?: boolean; readonly reviewCalls?: number; readonly reviewChars?: number; }
export interface SecurityDetailFields {
  readonly malwareAdvisories?: MalwareAdvisoryResult; readonly startupAnalysis?: StartupAnalysis;
  readonly reviewRoute?: LocalReviewRoute; readonly sourceReview?: SourceReviewReport;
}
export function parseReviewLimit(value: string): number {
  if (!/^(?:0|[1-9][0-9]*)$/.test(value) || !Number.isSafeInteger(Number(value))) throw new InvalidArgumentError(t('review.invalidLimit'));
  return Number(value);
}
export function createReviewBudget(options: ReviewOptions): SourceReviewBudget | undefined {
  if (options.reviewCalls === undefined && options.reviewChars === undefined) return;
  if (invalidReviewFlags(options) || options.reviewCalls === undefined) throw new Error(t('review.missingFlags'));
  return new SourceReviewBudget({ maxCalls: options.reviewCalls, maxPromptChars: options.reviewChars });
}
export const invalidReviewFlags = ({ reviewCalls: n, reviewChars: c, localFirst }: ReviewOptions) =>
  (n !== undefined || c !== undefined) && (!localFirst || n === undefined);
export async function saveHistory(engine: NpmSafeEngine, result: CheckResult) {
  try { await engine.recordCheckHistory(result); return true; }
  catch { failCommand(t("check.historyError", { name: result.packageName })); return false; }
}
export const localFirstHelp = 'Use deep static inspection and local npm malware advisories first';
export function addReviewOptions(cmd: Command): Command {
  return cmd
    .option('--review-calls <n>', 'Cap source review calls across this local-first run, including supplements', parseReviewLimit)
    .option('--review-chars <n>', 'Cap total UTF-16 prompt units across source calls (requires --review-calls)', parseReviewLimit);
}
export function totalFindingCount(security: CheckResult['security']): number {
  return (security.staticScan?.findings.length ?? 0) + (security.sourceReview?.findings.length ?? 0) +
    malwareAdvisoryCount(security.malwareAdvisories);
}
export function printPackageSummary(
  header: string, details?: SecurityDetailFields & { readonly staticScan?: CheckResult['security']['staticScan'] | null },
): void {
  console.log(header);
  if (!details) return;
  if (details.malwareAdvisories) console.log(`    ${formatMalwareAdvisories(details.malwareAdvisories)}`);
  const startup = details.startupAnalysis ?? details.staticScan?.contentScan?.startupAnalysis;
  for (const line of formatReviewDecision(startup, details.reviewRoute)) console.log(`    ${line}`);
  if (details.sourceReview) {
    const { status, verdict } = details.sourceReview;
    console.log(`    ${t('check.label.sourceReview')}: ${status} / ${verdict}. ${t('check.sourceScoreNote')}`);
  }
}
export function recordCommandTelemetry(
  event: string, packageCount: number, levels: Record<string, number>, errorCount: number, durationMs?: number,
): void {
  try {
    new TelemetryManager().record({
      event, timestamp: new Date().toISOString(), packageCount, levels,
      ...(durationMs !== undefined ? { durationMs } : {}),
      error: errorCount > 0 ? `${errorCount} package(s) failed` : undefined,
    });
  } catch { /* Telemetry is best effort. */ }
}

const loc = (x: { readonly filePath: string; readonly line: number }) => `${x.filePath}:${x.line}`;
export function formatStartupFlow({
  phase, moduleLoad, inputs, shell, guard, responseStatus, decode, dns, fileBody, chunks, write, embedded, browserCookie, sink,
}: StartupFlow): string {
  const steps = [inputs.map((x) => x.kind).join(' + ')];
  if (shell) {
    if (shell.encoding !== 'plain') steps.push(shell.encoding);
    if (shell.readLoop) steps.push(t('review.readLoop'));
    steps.push(shell.client);
  }
  if (guard) steps.push(t(guard.kind === 'nonempty-file' ? 'review.nonemptyFile' : 'review.nonempty', { location: loc(guard) }));
  if (responseStatus) steps.push(t('review.http200', { location:loc(responseStatus) }));
  if (chunks) steps.push(t('review.chunks', { split: loc(chunks.split), loop: loc(chunks.loop) }), chunks.encoding, chunks.client);
  if (fileBody) steps.push(fileBody.json ? t('review.bodyJson', { location: loc(fileBody.json) }) : t('review.bodyText'), fileBody.client);
  if (decode) steps.push(t('review.decoded', { encoding: decode.encoding, location: loc(decode) }));
  if (embedded?.format === 'javascript') steps.push(t('review.embeddedModule'));
  if (embedded?.format === 'pe' && write) {
    steps.push(t('review.embeddedImage', { location: loc(write) }));
    if (embedded.rename) steps.push(t('review.embeddedRename', { location: loc(embedded.rename) }));
  }
  if (browserCookie) {
    steps.push(t('review.browserContext'));
    if (browserCookie.encoding === 'uri-component') steps.push('encodeURIComponent');
    steps.push(t(browserCookie.field === 'query' ? 'review.fetchQuery' : 'review.fetchBody'));
  }
  if (dns) {
    if (dns.queries === 2) steps.push(t('review.queryPair'));
    steps.push(dns.client);
  }
  steps.push(sink.kind);
  return `${moduleLoad ? `${phase} (${moduleLoad})` : phase} · ${steps.join(' → ')}`;
}
export function formatReviewDecision(analysis?: StartupAnalysis, route?: LocalReviewRoute): string[] {
  const output: string[] = [];
  if (analysis?.deferredRuntimePaths) output.push(t('review.deferred', { count: String(analysis.deferredRuntimePaths) }));
  if (analysis?.reviews.length) {
    output.push(t('review.gaps', { reasons: [...new Set(analysis.reviews.map((r) => `${r.phase} / ${r.reason}`))].join(', ') }));
    for (const gap of analysis.reviews) {
      if (gap.truncated?.secondCut) output.push(t('review.prefixPair', {
        cut:loc(gap.truncated.cut), second:loc(gap.truncated.secondCut), sink:loc(gap.location),
      }));
      else if (gap.truncated) output.push(t('review.truncated', { cut:loc(gap.truncated.cut), sink:loc(gap.location) }));
      if (gap.fallback) output.push(t('review.fallback', { source:loc(gap.fallback), sink:loc(gap.location) }));
    }
  }
  if (route) output.push(t('review.route', { route }));
  return output;
}

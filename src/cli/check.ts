import { Command } from "commander";
import type { BatchPackageResult, CheckResult } from "../index.js";
import { shouldFailCi } from "../scanner/security-policy.js";
import type { ScanFinding } from "../scanner/types.js";
import { batchInput, loadLastBatch, saveLastBatch, validRegistryTargets } from "./batch-history.js";
import { t } from "./i18n.js";
import {
  addReviewOptions, localFirstHelp, createReviewBudget, formatReviewDecision, formatStartupFlow, invalidReviewFlags,
  printPackageSummary, recordCommandTelemetry, saveHistory, totalFindingCount, type ReviewOptions,
} from "./review-options.js";
import { withEngine, failCommand, errMsg, formatMalwareAdvisories, type GlobalCliOptions } from "./shared.js";
import { formatSourceReview } from "./source-review-format.js";

export interface RunCheckOptions extends ReviewOptions, GlobalCliOptions {
  readonly refresh?: boolean; readonly concurrency?: number; readonly deep?: boolean;
}
type CheckCliFlags = Omit<RunCheckOptions, "concurrency"> & { file?: string; concurrency?: string };
function formatFinding(f: ScanFinding): string {
  const lines = [`  [${f.severity.toUpperCase()}] ${f.ruleId} — ${f.ruleName}`, `    ${f.message}`];
  for (const [k, v] of [
    ["recommendation", f.recommendation], ["snippet", f.codeSnippet], ["line", f.lineNumber], ["file", f.filePath],
  ] as const) if (v !== undefined && v !== "") lines.push(`    ${t(`check.finding.${k}`)}: ${v}`);
  if (f.startupFlow) lines.push(`    ${formatStartupFlow(f.startupFlow)}`);
  return lines.join("\n");
}

/** Output format must not change whether a check fails. */
function checkFailed(result: CheckResult): boolean {
  return !result.exists || shouldFailCi(result.security.overallLevel, undefined, [], result.security.staticScan?.contentScan);
}

/** Print the detailed single-package report. */
function printSingleResult(result: CheckResult, packageName: string): void {
  if (!result.exists) {
    console.error(t("check.notFound", { name: packageName }));
    if (result.security.malwareAdvisories) console.log(formatMalwareAdvisories(result.security.malwareAdvisories));
    return;
  }
  const { staticScan: report, reviewRoute, malwareAdvisories, sourceReview } = result.security, findingCount = report?.findings.length ?? 0;
  const lines = [
    `${t("check.label.package")}: ${result.packageName}`, `${t("check.label.latestVersion")}: ${result.latestVersion}`,
    `${t("check.label.securityLevel")}: ${result.security.overallLevel}`, `${t("check.label.score")}: ${result.security.overallScore}/100`,
    `${t("check.label.findings")}: ${findingCount}`, t("check.interpretation"),
  ];
  for (const [k, v] of [
    ["description", result.registryInfo?.description], ["homepage", result.registryInfo?.homepage],
    ["repository", result.registryInfo?.repository], ["cachedAt", result.cachedAt],
  ] as const) if (v) lines.push(`${t(`check.label.${k}`)}: ${v}`);
  if (report?.contentScan) {
    const { status, filesScanned, integrityVerified } = report.contentScan;
    lines.push(`${t("check.label.deepScan")}: ${t("check.deepSummary", {
      status, files: String(filesScanned), integrity: integrityVerified ? t("llm.yes") : t("llm.no"),
    })}`);
  }
  lines.push(...formatReviewDecision(report?.contentScan?.startupAnalysis, reviewRoute));
  if (report && findingCount > 0) lines.push("", `${t("check.label.findings")}:`, ...report.findings.map(formatFinding));
  if (malwareAdvisories) lines.push(formatMalwareAdvisories(malwareAdvisories));
  if (sourceReview) lines.push("", formatSourceReview(sourceReview));
  console.log(lines.join("\n"));
}

function emitSingle(result: CheckResult, name: string, json?: boolean): void {
  if (checkFailed(result)) process.exitCode = 1;
  if (json) console.log(JSON.stringify(result, null, 2));
  else printSingleResult(result, name);
}

export async function runCheck(packageNames: string[], options: RunCheckOptions): Promise<void> {
  const names = [...new Set(packageNames)].filter(n => n.trim());
  if (!names.length || !validRegistryTargets(names)) return;
  const { deep, localFirst, refresh, concurrency, json } = options, startedAt = Date.now();
  const single = names.length === 1 && !refresh, check = { deep, localFirst, reviewBudget: createReviewBudget(options) };
  await withEngine(options, async engine => {
    let results: BatchPackageResult[];
    if (single) {
      try { results = [{ name: names[0], ok: true, result: await engine.checkPackage(names[0], check) }]; }
      catch (error) { return failCommand(errMsg(error)); }
    } else results = await engine.checkPackages(names, { ...check, concurrency, forceRefresh: refresh });
    if (!single) saveLastBatch(results);
    const levels: Record<string, number> = {};
    let errors = 0, failed = false;
    for (const { ok, result } of results) {
      if (ok && result) await saveHistory(engine, result);
      if (!ok || !result?.exists) errors++;
      else {
        const level = result.security.overallLevel;
        levels[level] = (levels[level] ?? 0) + 1;
        failed ||= checkFailed(result);
      }
    }
    recordCommandTelemetry("check", results.length, levels, errors, Date.now() - startedAt);
    if (single) return emitSingle(results[0].result!, names[0], json);
    failed ||= errors > 0;
    if (failed) process.exitCode = 2;
    if (json) return console.log(JSON.stringify(results, null, 2));
    for (const { ok, result, name, error } of results) {
      if (!ok) printPackageSummary(`  [error] ${name} — ${error}`);
      else if (!result?.exists) printPackageSummary(`  [${t("check.notFoundShort")}] ${name}`, result?.security);
      else {
        const { packageName, latestVersion, security } = result;
        const score = `${security.overallScore}/100 (${totalFindingCount(security)} ${t("check.findings")})`;
        printPackageSummary(`  [${security.overallLevel}] ${packageName}@${latestVersion} — ${score}`, security);
      }
    }
    console.log(`${t("check.batchSummary", { count: String(names.length) })}${failed ? ` — ${t("check.batchFailed")}` : ""}`);
    console.log(t("check.interpretation"));
  });
}
/** Re-render the full report of the 1-based index of the last batch check without re-fetching. */
export async function runDetail(index: number, options: RunCheckOptions): Promise<void> {
  const batch = loadLastBatch();
  if (batch === null) return failCommand(t("check.detailNone"));
  if (index < 1 || index > batch.length) return failCommand(t("check.detailOutOfRange", { index: String(index), count: String(batch.length) }));
  const entry = batch[index - 1];
  if (!entry.ok) return failCommand(t("check.detailFailed", { name: entry.name, message: entry.error ?? "" }));
  const result = entry.result!;
  if (!result.exists) return failCommand(t("check.notFound", { name: entry.name }));
  emitSingle(result, entry.name, options.json);
}

export function registerCheckCommand(program: Command): void {
  const cmd = program.command("check [package-name...]")
    .description("Check npm packages by name, name@version, name@range or name@tag")
    .option("-j, --json", "Output raw JSON")
    .option("-r, --refresh", "Force a fresh registry fetch")
    .option("-f, --file <path>", "Read package names from a file (one per line)")
    .option("--concurrency <n>", "Max concurrent checks for batch mode (default: 5)")
    .option("--deep", "Download and inspect published package contents")
    .option("--local-first", localFirstHelp);

  addReviewOptions(cmd).action(async (packageName: string[] = [], options: CheckCliFlags) => {
    if (invalidReviewFlags(options)) return program.error(t("review.missingFlags"));
    const global = program.opts<GlobalCliOptions>();
    const opts = { ...global, ...options, concurrency: undefined, json: options.json ?? global.json };
    if (packageName[0] === "detail") {
      if (packageName.length < 2) return failCommand(t("check.detailMissingIndex"));
      const index = Number(packageName[1]);
      if (!Number.isInteger(index) || index < 1) return failCommand(t("check.detailInvalidIndex", { value: packageName[1] }));
      return runDetail(index, opts);
    }
    const batch = batchInput(packageName, options);
    if (batch) await runCheck(batch.names, { ...opts, concurrency: batch.concurrency });
  });
}

import { Command } from "commander";
import type { BatchPackageResult } from "../index.js";
import { withEngine, exportFile, failCommand as fail, type GlobalCliOptions } from "./shared.js";
import { batchInput, loadLastBatch, validRegistryTargets } from "./batch-history.js";
import { addReviewOptions, createReviewBudget, invalidReviewFlags, localFirstHelp, totalFindingCount, type ReviewOptions } from "./review-options.js";
import { t } from "./i18n.js";

type CmdOpts = ReviewOptions & { file?: string; batch?: boolean; deep?: boolean; format?: string; output?: string; concurrency?: string };
type ReportOptions = GlobalCliOptions & Readonly<Omit<CmdOpts, "concurrency"> & { concurrency?: number }>;
const csvEscape = (value: string): string => (/[",\r\n]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value);
function toCsv(results: readonly BatchPackageResult[]): string {
  const rows = results.map((entry) => {
    if (!entry.ok) return `${csvEscape(entry.name)},,error,,`;
    const r = entry.result!;
    const cols = [r.packageName, r.unavailableRelease?.version ?? r.latestVersion, r.security.overallLevel].map(csvEscape);
    return cols.concat(String(r.security.overallScore), String(totalFindingCount(r.security))).join(",");
  });
  return ["name,version,level,score,findingCount", ...rows, ""].join("\n");
}
export async function runReport(names: readonly string[], options: ReportOptions): Promise<void> {
  const format = (options.format ?? "json").toLowerCase();
  if (format !== "json" && format !== "csv") return fail(t("report.unsupportedFormat", { format }));
  let results: readonly BatchPackageResult[];
  if (options.batch) {
    const saved = loadLastBatch();
    if (!saved?.length) return fail(t("check.detailNone"));
    results = saved;
  } else {
    if (!validRegistryTargets(names)) return;
    results = await withEngine(options, engine => engine.checkPackages(names, {
      concurrency: options.concurrency, deep: options.deep, localFirst: options.localFirst, reviewBudget: createReviewBudget(options),
    }));
  }
  const payload = format === "csv" ? toCsv(results)
    : JSON.stringify({ exportedAt: new Date().toISOString(), count: results.length, packages: results }, null, 2);
  if (!options.output) return void process.stdout.write(payload);
  exportFile("report", options.output, payload);
}
export function registerReportCommand(program: Command): void {
  const cmd = program.command("report [package-name...]").description("Export npm checks for names or name@selector (JSON or CSV)")
    .option("-f, --file <path>", "Read package names from a file (one per line)")
    .option("-b, --batch", "Export the saved batch results without rescanning")
    .option("--deep", "Download and inspect published package contents")
    .option("--local-first", localFirstHelp)
    .option("--format <format>", "Output format: json or csv (default: json)")
    .option("-o, --output <path>", "Write to a file instead of stdout")
    .option("--concurrency <n>", "Max concurrent checks (default: 5)");
  addReviewOptions(cmd).action(async (packageName: string[] = [], options: CmdOpts) => {
    if (options.batch) {
      if (packageName.length || options.file !== undefined || options.concurrency !== undefined || options.deep ||
          options.localFirst || options.reviewCalls !== undefined || options.reviewChars !== undefined) return fail(t("report.batchConflict"));
      return runReport([], { batch: true, format: options.format, output: options.output });
    }
    if (invalidReviewFlags(options)) return program.error(t("review.missingFlags"));
    const batch = batchInput(packageName, options, true);
    if (batch) await runReport(batch.names, { ...program.opts<GlobalCliOptions>(), ...options, concurrency: batch.concurrency });
  });
}

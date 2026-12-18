import { Command } from "commander";
import type { BatchPackageResult } from "../index.js";
import { withEngine, exportFile, failCommand as fail, type GlobalCliOptions } from "./shared.js";
import { batchInput } from "./batch-history.js";
import { t } from "./i18n.js";

type CmdOpts = { file?: string; batch?: boolean; format?: string; output?: string; concurrency?: string };
type ReportOptions = GlobalCliOptions & Readonly<Pick<CmdOpts, "format" | "output"> & { concurrency?: number }>;
const csvEscape = (value: string): string => (/[",\n]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value);
function toCsv(results: readonly BatchPackageResult[]): string {
  const rows = results.map((entry) => {
    if (!entry.ok) return `${csvEscape(entry.name)},,error,,`;
    const r = entry.result!;
    const cols = [r.packageName, r.latestVersion, r.security.overallLevel].map(csvEscape);
    return cols.concat(String(r.security.overallScore), String(r.security.staticScan?.findings.length ?? 0)).join(",");
  });
  return ["name,version,level,score,findingCount", ...rows, ""].join("\n");
}
export async function runReport(names: readonly string[], options: ReportOptions): Promise<void> {
  const format = (options.format ?? "json").toLowerCase();
  if (format !== "json" && format !== "csv") return fail(t("report.unsupportedFormat", { format }));
  const results = await withEngine(options, engine => engine.checkPackages(names, { concurrency: options.concurrency }));
  const payload = format === "csv" ? toCsv(results)
    : JSON.stringify({ exportedAt: new Date().toISOString(), count: results.length, packages: results }, null, 2);
  if (!options.output) return void process.stdout.write(payload);
  exportFile("report", options.output, payload);
}
export function registerReportCommand(program: Command): void {
  program.command("report [package-name...]").description("Export security reports for packages (JSON or CSV)")
    .option("-f, --file <path>", "Read package names from a file (one per line)")
    .option("-b, --batch", "Export the most recent batch check results")
    .option("--format <format>", "Output format: json or csv (default: json)")
    .option("-o, --output <path>", "Write to a file instead of stdout")
    .option("--concurrency <n>", "Max concurrent checks (default: 5)")
    .action(async (packageName: string[] = [], options: CmdOpts) => {
      const batch = batchInput(packageName, options, true);
      if (batch) await runReport(batch.names, { ...program.opts<GlobalCliOptions>(), ...options, concurrency: batch.concurrency });
    });
}

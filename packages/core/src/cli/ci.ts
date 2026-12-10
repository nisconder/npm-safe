import { Command } from "commander";
import { readProjectDependencies, type ProjectDependency } from "../project-dependencies.js";
import { SECURITY_LEVEL_RANK, shouldFailCi } from "../scanner/security-policy.js";
import { TokenBucket } from "../scheduler/rate-limiter.js";

import { SecurityLevel, Severity } from "../scanner/types.js";
import { createEngine, formatMalwareAdvisories, malwareAdvisoryCount } from "./shared.js";
import { t } from "./i18n.js";

/**
 * Severity ordering used for the failure gate: lower rank = more severe.
 */
const LEVEL_RANK = SECURITY_LEVEL_RANK;

const LEVEL_ORDER: readonly string[] = [
  SecurityLevel.Safe,
  SecurityLevel.Suspicious,
  SecurityLevel.Dangerous,
  SecurityLevel.Unknown,
];

interface PackageResult {
  readonly name: string;
  readonly exists: boolean;
  readonly version: string;
  readonly level: string;
  readonly score: number;
  readonly findingCount: number;
  readonly staticScan?: null;
  readonly deepScanStatus?: "complete" | "partial" | "failed";
  readonly sourceReview?: import('../llm/source-review.js').SourceReviewReport;
  readonly malwareAdvisories?: import('../scanner/malware-index.js').MalwareAdvisoryResult;
  readonly error?: string;
}

interface CiReport {
  readonly dir: string;
  readonly scannedAt: string;
  readonly dependencyCount: number;
  readonly failLevel: string;
  readonly deep: boolean;
  readonly failed: boolean;
  readonly summary: Readonly<Record<string, number>>;
  readonly packages: readonly PackageResult[];
}

export function registerCiCommand(program: Command): void {
  program
    .command("ci")
    .description("Scan a project's dependencies and fail the build on severe findings")
    .option("-d, --dir <path>", "Project directory containing package.json (default: current directory)")
    .option("-j, --json", "Output raw JSON report")
    .option("--prod", "Scan production dependencies (including their transitive tree with --lockfile)")
    .option("--lockfile", "Scan every dependency in package-lock.json (including transitive)")
    .option("--deep", "Download and inspect each published package tarball")
    .option("--local-first", "Use deep static inspection and local npm malware advisories first")
    .option("--fail-level <level>", `Fail when any dependency reaches this level (${LEVEL_ORDER.join(" / ")}, default: dangerous)`)
    .option("--rate-limit <n>", "Package checks per second (default: 20)")
    .action(async (options: { dir?: string; json?: boolean; prod?: boolean; lockfile?: boolean; deep?: boolean; localFirst?: boolean; failLevel?: string; rateLimit?: string }) => {
      const deep = options.deep === true || options.localFirst === true;
      const opts = program.opts<{ db?: string; proxy?: string; json?: boolean }>();
      const dir = options.dir ?? process.cwd();
      const failLevel = (options.failLevel ?? SecurityLevel.Dangerous) as SecurityLevel;
      if (!Object.hasOwn(LEVEL_RANK, failLevel)) {
        console.error(t("ci.unknownLevel", { level: failLevel, supported: LEVEL_ORDER.join(" / ") }));
        process.exitCode = 1;
        return;
      }
      const rateLimit = options.rateLimit === undefined ? 20 : Number(options.rateLimit);
      if (!Number.isSafeInteger(rateLimit) || rateLimit < 1) {
        console.error(t("ci.invalidRateLimit", { value: options.rateLimit ?? "" }));
        process.exitCode = 1;
        return;
      }

      let deps: ProjectDependency[];
      try {
        deps = readProjectDependencies(dir, { lockfile: options.lockfile, prod: options.prod });
      } catch (err) {
        console.error(err instanceof Error ? err.message : String(err));
        process.exitCode = 1;
        return;
      }

      if (deps.length === 0) {
        const report: CiReport = {
          dir,
          scannedAt: new Date().toISOString(),
          dependencyCount: 0,
          failLevel,
          deep,
          failed: false,
          summary: { safe: 0, suspicious: 0, dangerous: 0, unknown: 0, errors: 0, deepIncomplete: 0 },
          packages: [],
        };
        if (options.json ?? opts.json) {
          console.log(JSON.stringify(report, null, 2));
        } else {
          console.log(t("ci.noDependencies"));
        }
        return;
      }

      const engine = await createEngine(opts.db, opts.proxy, { rateLimit });
      const limiter = new TokenBucket(rateLimit, 1);
      const results: PackageResult[] = [];
      let criticalDetected = false;
      const summary: Record<string, number> = {
        safe: 0,
        suspicious: 0,
        dangerous: 0,
        unknown: 0,
        errors: 0,
        deepIncomplete: 0,
      };

      try {
        for (const dep of deps) {
          try {
            await limiter.consume();
            const result = await engine.checkPackage(dep.name, { version: dep.version, deep, localFirst:options.localFirst });
            const { unavailableRelease } = result;
            if (!result.exists && !unavailableRelease) {
              results.push({
                name: dep.name,
                exists: false,
                version: dep.version ?? "",
                level: SecurityLevel.Unknown,
                score: 0,
                findingCount: 0,
                error: t("ci.notFound"),
              });
              summary.unknown++;
              continue;
            }
            const version = unavailableRelease?.version ?? result.latestVersion;
            if ((unavailableRelease || (options.lockfile && dep.version)) && version !== dep.version) {
              throw new Error(`Version mismatch: requested ${dep.name}@${dep.version}, scanned ${version}.`);
            }
            const level = result.security.overallLevel;
            criticalDetected ||= result.security.malwareAdvisories?.status === 'matched' || [
              ...(result.security.staticScan?.findings ?? []),
              ...(result.security.llmScan?.enabled ? result.security.llmScan.findings ?? [] : []),
              ...(result.security.sourceReview?.verdict === 'malicious' ? result.security.sourceReview.findings : []),
            ].some((finding) => finding.severity === Severity.Critical);
            const deepScanStatus = result.security.staticScan?.contentScan?.status;
            results.push({
              name: dep.name,
              exists: result.exists,
              version,
              level,
              score: result.security.overallScore,
              findingCount: (result.security.staticScan?.findings.length ?? 0) + (result.security.sourceReview?.findings.length ?? 0) +
                malwareAdvisoryCount(result.security.malwareAdvisories),
              deepScanStatus,
              ...(unavailableRelease ? { staticScan: null } : {}),
              ...(result.security.sourceReview ? { sourceReview: result.security.sourceReview } : {}),
              ...(result.security.malwareAdvisories ? { malwareAdvisories: result.security.malwareAdvisories } : {}),
            });
            summary[level] = (summary[level] ?? 0) + 1;
            if (deep && deepScanStatus !== "complete") summary.deepIncomplete++;
            await engine.recordCheckHistory(result);
          } catch (err) {
            results.push({
              name: dep.name,
              exists: false,
              version: dep.version ?? "",
              level: SecurityLevel.Unknown,
              score: 0,
              findingCount: 0,
              error: err instanceof Error ? err.message : String(err),
            });
            summary.errors++;
          }
        }
      } finally {
        limiter.dispose();
        engine.close();
      }

      const failed =
        criticalDetected ||
        summary.errors > 0 ||
        summary.deepIncomplete > 0 ||
        results.some(
          (r) => !r.exists || shouldFailCi(r.level as SecurityLevel, failLevel),
        );

      try {
        const { TelemetryManager } = await import("../telemetry/telemetry.js");
        const telemetry = new TelemetryManager();
        telemetry.record({
          event: "ci",
          timestamp: new Date().toISOString(),
          packageCount: deps.length,
          levels: {
            safe: summary.safe,
            suspicious: summary.suspicious,
            dangerous: summary.dangerous,
            unknown: summary.unknown,
          },
          error: summary.errors > 0 ? `${summary.errors} package(s) failed` : undefined,
        });
      } catch {
        // Telemetry must never break the command.
      }

      const report: CiReport = {
        dir,
        scannedAt: new Date().toISOString(),
        dependencyCount: deps.length,
        failLevel,
        deep,
        failed,
        summary,
        packages: results,
      };

      if (options.json ?? opts.json) {
        console.log(JSON.stringify(report, null, 2));
      } else {
        console.log(t("ci.summary", { count: String(deps.length), dir }));
        for (const r of results) {
          if (r.error) {
            console.log(`  [error] ${r.name} — ${r.error}`);
          } else if (!r.exists) {
            console.log(`  [${r.level}] ${r.name}@${r.version} — ${t("ci.notFound")}`);
          } else {
            console.log(
              `  [${r.level}] ${r.name}@${r.version} — ${r.score}/100 (${r.findingCount} ${t("ci.findings")})${r.deepScanStatus ? ` [${t("ci.deepStatus", { status: r.deepScanStatus })}]` : ""}`,
            );
          }
          if (r.malwareAdvisories) console.log('    ' + formatMalwareAdvisories(r.malwareAdvisories));
          if (r.sourceReview) console.log(`    ${t('check.label.sourceReview')}: ${r.sourceReview.status} / ${r.sourceReview.verdict}. ${t('check.sourceScoreNote')}`);
        }
        const summaryLine = Object.entries(summary)
          .filter(([, count]) => count > 0)
          .map(([level, count]) => `${level}: ${count}`)
          .join(", ");
        console.log(summaryLine ? `  ${summaryLine}` : "");
        if (failed) {
          console.error(t("ci.failed", { level: failLevel }));
        } else {
          console.log(t("ci.passed", { level: failLevel }));
        }
      }

      process.exitCode = failed ? 2 : 0;
    });
}

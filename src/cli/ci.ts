import { Command } from "commander";
import { readProjectDependencies, type ProjectDependency } from "../project-dependencies.js";
import { TokenBucket } from "../scheduler/rate-limiter.js";
import { SECURITY_LEVEL_RANK, shouldFailCi } from "../scanner/security-policy.js";
import { SecurityLevel, Severity } from "../scanner/types.js";
import { t } from "./i18n.js";
import { ciSarif, projectUri, type BlockReason, type CiDecision } from "./ci-sarif.js";
import {
  addReviewOptions, localFirstHelp, createReviewBudget, invalidReviewFlags, printPackageSummary,
  saveHistory, recordCommandTelemetry, totalFindingCount, type ReviewOptions, type SecurityDetailFields,
} from "./review-options.js";
import { errMsg, failCommand, withEngine, type GlobalCliOptions } from "./shared.js";

const LEVEL_ORDER: readonly string[] = [SecurityLevel.Safe, SecurityLevel.Suspicious, SecurityLevel.Dangerous, SecurityLevel.Unknown];

interface PackageResult extends SecurityDetailFields, CiDecision {
  readonly exists: boolean;
  readonly score: number; readonly findingCount: number; readonly staticScan?: null;
  readonly deepScanStatus?: "complete" | "partial" | "failed"; readonly error?: string;
}
type CiCliFlags = ReviewOptions & {
  sarif?: boolean;
  dir?: string; json?: boolean; prod?: boolean; lockfile?: boolean; deep?: boolean; failLevel?: string; rateLimit?: string;
};

export function registerCiCommand(program: Command): void {
  const cmd = program.command("ci").description("Scan a project's dependencies and fail the build on severe findings")
    .option("-d, --dir <path>", "Project directory containing package.json (default: current directory)")
    .option("-j, --json", "Output raw JSON report")
    .option("--sarif", "Output a SARIF 2.1.0 report for code scanning")
    .option("--prod", "Scan production dependencies (including their transitive tree with --lockfile)")
    .option("--lockfile", "Scan every dependency in package-lock.json (including transitive)")
    .option("--deep", "Download and inspect each published package tarball")
    .option("--local-first", localFirstHelp)
    .option("--fail-level <level>", `Fail when any dependency reaches this level (${LEVEL_ORDER.join(" / ")}, default: dangerous)`)
    .option("--rate-limit <n>", "Package checks per second (default: 20)");

  addReviewOptions(cmd).action(async (options: CiCliFlags) => {
    if (invalidReviewFlags(options)) return program.error(t("review.missingFlags"));
    const json = options.json ?? program.opts<GlobalCliOptions>().json;
    if (options.sarif && json) return failCommand(t("ci.outputConflict"));
    const { localFirst, lockfile, prod, dir = process.cwd() } = options;
    const reviewBudget = createReviewBudget(options), deep = !!(options.deep || localFirst);
    const failLevel = (options.failLevel ?? SecurityLevel.Dangerous) as SecurityLevel;
    if (!Object.hasOwn(SECURITY_LEVEL_RANK, failLevel))
      return failCommand(t("ci.unknownLevel", { level: failLevel, supported: LEVEL_ORDER.join(" / ") }));
    const rateLimit = Number(options.rateLimit ?? 20);
    if (!Number.isSafeInteger(rateLimit) || rateLimit < 1) return failCommand(t("ci.invalidRateLimit", { value: options.rateLimit ?? "" }));
    let deps: ProjectDependency[];
    try { deps = readProjectDependencies(dir, { lockfile, prod, locations: options.sarif }); }
    catch (err) { return failCommand(errMsg(err)); }

    const packages: PackageResult[] = [];
    let registryScope: "npm-public" | "custom" | undefined;
    const summary = { safe: 0, suspicious: 0, dangerous: 0, unknown: 0, errors: 0, deepIncomplete: 0 };
    if (deps.length) await withEngine(program, async engine => {
      registryScope = engine.registryScope;
      const limiter = new TokenBucket(rateLimit, 1);
      const builtin = new Set(engine.listRules().filter(r => r.source === "builtin").map(r => r.id));
      async function scan(dep: ProjectDependency): Promise<PackageResult> {
        const unknown = (error: string, reason: BlockReason): PackageResult => ({
          name: dep.name, exists: false, version: dep.version ?? "", blockingReasons: [reason],
          level: SecurityLevel.Unknown, score: 0, findingCount: 0, error });
        try {
          await limiter.consume();
          const result = await engine.checkPackage(dep.name, { version: dep.version, deep, localFirst, reviewBudget });
          const { exists, unavailableRelease, security } = result, version = unavailableRelease?.version ?? result.latestVersion;
          if (!exists && !unavailableRelease) { summary.unknown++; return unknown(t("ci.notFound"), "unavailable"); }
          if ((unavailableRelease || lockfile && dep.version) && version !== dep.version)
            throw new Error(`Version mismatch: requested ${dep.name}@${dep.version}, scanned ${version}.`);
          const { overallLevel: level, overallScore: score, staticScan, llmScan, sourceReview, malwareAdvisories } = security;
          const content = staticScan?.contentScan, deepScanStatus = content?.status;
          const blockingReasons: BlockReason[] = [];
          if (malwareAdvisories?.status === "matched") blockingReasons.push("advisory");
          if ([
            staticScan?.findings, llmScan?.enabled ? llmScan.findings : undefined,
            sourceReview?.verdict === "malicious" ? sourceReview.findings : undefined,
          ].some(list => list?.some(f => f.severity === Severity.Critical))) blockingReasons.push("critical");
          if (!exists) blockingReasons.push("unavailable");
          summary[level]++;
          if ((deep || content) && deepScanStatus !== "complete") { summary.deepIncomplete++; blockingReasons.push("incomplete"); }
          if (!await saveHistory(engine, result)) { summary.errors++; blockingReasons.push("history-error"); }
          if (shouldFailCi(level, failLevel)) blockingReasons.push("threshold");
          const ruleIds = [...new Set(staticScan?.findings.map(f => f.ruleId).filter(id => builtin.has(id)))].slice(0, 8);
          return { name: dep.name, exists, version, level, score, findingCount: totalFindingCount(security),
            blockingReasons, ...(ruleIds.length && { ruleIds }),
            deepScanStatus, startupAnalysis: content?.startupAnalysis, reviewRoute: security.reviewRoute,
            staticScan: unavailableRelease ? null : undefined, sourceReview, malwareAdvisories };
        } catch (err) { summary.errors++; return unknown(errMsg(err), "scan-error"); }
      }
      try { for (const dep of deps) packages.push(await scan(dep)); }
      finally { limiter.dispose(); }
    }, { rateLimit });
    const { errors, deepIncomplete, ...levels } = summary;
    const failed = packages.some(r => r.blockingReasons.length > 0);
    const dependencyCount = packages.length;
    if (dependencyCount) {
      recordCommandTelemetry("ci", dependencyCount, levels, errors);
      process.exitCode = failed ? 2 : 0;
    }
    if (options.sarif) return console.log(JSON.stringify(ciSarif(
      projectUri(dir, !!lockfile), deps, packages, failLevel, failed, program.version()), null, 2));
    if (json) return console.log(JSON.stringify({
      dir, scannedAt: new Date().toISOString(), dependencyCount, registryScope, failLevel, deep, failed, summary, packages,
    }, null, 2));
    if (!dependencyCount) return console.log(t("ci.noDependencies"));
    console.log(t("ci.summary", { count: String(dependencyCount), dir }));
    for (const r of packages) {
      const prefix = `  [${r.level}] ${r.name}@${r.version} — `;
      const status = r.deepScanStatus ? ` [${t("ci.deepStatus", { status: r.deepScanStatus })}]` : "";
      const score = `${r.score}/100 (${r.findingCount} ${t("ci.findings")})${status}`;
      printPackageSummary(r.error ? `  [error] ${r.name} — ${r.error}` : prefix + (r.exists ? score : t("ci.notFound")), r);
    }
    const counts = Object.entries(summary).filter(([, n]) => n > 0).map(([key, n]) => `${key}: ${n}`).join(", ");
    console.log(counts ? `  ${counts}` : "");
    if (failed) console.error(t("ci.failed", { level: failLevel }));
    else console.log(t("ci.passed", { level: failLevel }));
  });
}

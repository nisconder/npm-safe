import { classifySecurity } from './scanner/security-policy.js';
import { localReviewRoute, type LocalReviewRoute } from './scanner/review-routing.js';
import { SourceReviewBudget } from './llm/review-budget.js';
import { dataPath } from './local-config.js';
import { errorMessage, isRecord as isJsonObject } from './json.js';
import { lookupMalwareIndex, type MalwareAdvisoryResult } from './scanner/malware-index.js';
import { DatabaseManager } from './store/database.js';
import { CacheManager, type HistoryEntry } from './store/cache-manager.js';
import { discard } from './http.js';
import { NpmRegistryClient, readLimitedBody } from './registry/client.js';
import { parseRegistrySpec, resolvePackageVersion, selectedManifest } from './registry/package-version.js';
import { NpmRegistryError, repositoryToString, type AbbreviatedVersion, type SearchResult } from './registry/types.js';
import { TokenBucket } from './scheduler/rate-limiter.js';
import { StaticAnalyzer, type RuleDescriptor } from './scanner/static-rules.js';
import { RefreshScheduler, scanMetadata } from './scheduler/refresh-scheduler.js';
import { SecurityLevel, Severity, type LlmScanReport, type StaticScanReport, type ScanRule } from './scanner/types.js';
import { RuleConfigManager } from './scanner/rule-config.js';
import { loadRulesFromDirectory } from './scanner/rule-loader.js';
import { createLlmProvider, type LlmProviderOptions, type LlmScanProvider } from './llm/provider.js';
import { LlmConfigManager, type LlmConfig, type LlmConfigUpdate, type LlmStatus } from './llm/llm-config.js';
import { reviewPackageSource, unavailableSourceReview, type SourceReviewReport } from './llm/source-review.js';
import { CONTENT_SCAN_RULES, failedContent, MAX_PACKAGE_SCAN_TARBALL_BYTES, scanPackageTarball, type PackageContentScanOptions } from './scanner/package-content.js';
import type { PackageContentScanResult } from './scanner/package-content.js';
import {
  analyzeInstallManifest, classifyInstallRiskPackage, getBundlePatchPath, normalizePatchPath, unsafePatchPath,
  parsePluginSource, type InstallRiskAssessment, type InstallRiskTargetKind, type InstallManifestRiskInput,
} from './dsh/plugin-risk.js';
import { assertExactReleaseVersion, compareReleaseSnapshots, isExactReleaseVersion } from './release-diff.js';
import type { ReleaseDiffReport, ReleaseSnapshot } from './release-diff.js';

/** Options for a local engine. Paths other than dbPath default to the user's .npm-safe directory. */
export interface NpmSafeEngineOptions {
  readonly dbPath?: string; readonly cacheTtlMs?: number;
  readonly registryUrl?: string; readonly proxy?: string;
  /** Per-second refill and burst capacity. Defaults to 5 and 10. */
  readonly rateLimit?: number; readonly rateLimitBurst?: number;
  /** Source review sends bounded evidence only when explicitly enabled for deep checks. */
  readonly llm?: LlmProviderOptions; readonly sourceReview?: boolean;
  readonly malwareIndexPath?: string; readonly llmConfigPath?: string;
  readonly rulesConfigPath?: string; readonly rulesDir?: string;
}

export interface CheckResult {
  readonly packageName: string; readonly exists: boolean;
  /** Selected release, or an empty string for missing releases. */
  readonly latestVersion: string;
  /** Exact version explicitly listed in the local index even though it cannot be downloaded. */
  readonly unavailableRelease?: { readonly version: string };
  readonly security: {
    readonly overallLevel: SecurityLevel; readonly overallScore: number;
    readonly staticScan: StaticScanReport | null; readonly llmScan?: LlmScanReport;
    readonly sourceReview?: SourceReviewReport; readonly reviewRoute?: LocalReviewRoute;
    readonly malwareAdvisories?: MalwareAdvisoryResult;
  };
  readonly registryInfo: Readonly<{ description: string; homepage: string; repository: string }> | null;
  readonly cachedAt: string | null;
}

interface CheckOptions {
  /** Hard limits across all workers and supplemental requests. Requires localFirst. */
  readonly reviewBudget?: SourceReviewBudget;
  readonly forceRefresh?: boolean; readonly signal?: AbortSignal;
  /** localFirst includes a deep scan and advisory lookup before any optional model fallback. */
  readonly deep?: boolean; readonly localFirst?: boolean;
}
export interface PackageCheckOptions extends CheckOptions {
  /** Published version, tag or semver range. Defaults to latest. */
  readonly version?: string;
}
export interface BatchCheckOptions extends CheckOptions {
  readonly concurrency?: number;
  readonly onProgress?: (done: number, total: number, entry: BatchPackageResult) => void;
}
export interface BatchPackageResult {
  readonly name: string; readonly ok: boolean;
  readonly result?: CheckResult; readonly error?: string;
}

type InstallSource = InstallManifestRiskInput & { readme: string; content?: PackageContentScanResult };
const DOWNLOAD_UNAVAILABLE = 'The tarball download failed or was refused by the deep-scan safety policy.';
const digest = (m: AbbreviatedVersion) => ({
  integrity: m.dist?.integrity ?? m.integrity, shasum: m.dist?.shasum ?? m.shasum,
});

/** Reuse one instance across checks. Call close() when finished to release the scheduler, limiter and database. */
export class NpmSafeEngine {
  private readonly database: DatabaseManager;
  private readonly cache: CacheManager;
  private readonly client: NpmRegistryClient;
  private readonly limiter: TokenBucket;
  private readonly analyzer: StaticAnalyzer;
  private readonly ruleConfig: RuleConfigManager;
  private readonly scheduler: RefreshScheduler;
  private readonly llmConfig: LlmConfigManager;
  private llmProvider?: LlmScanProvider;
  private sourceReviewEnabled: boolean;
  private readonly malwareIndexPath: string;
  private readonly registryUrl: string;
  private readonly rulesReady: Promise<number>;
  private autoRefreshGeneration = 0;

  constructor(options?: NpmSafeEngineOptions) {
    const o = options ?? {};
    this.registryUrl = o.registryUrl ?? 'https://registry.npmjs.org';
    this.malwareIndexPath = o.malwareIndexPath ?? process.env.NPM_SAFE_MALWARE_INDEX ?? dataPath('malware-index.sqlite');
    this.database = new DatabaseManager(o.dbPath ?? './npm-safe.db');
    this.cache = new CacheManager(this.database, { cacheTtlMs: o.cacheTtlMs, registryUrl: this.registryUrl });
    this.client = new NpmRegistryClient({ baseUrl: o.registryUrl, proxy: o.proxy });
    this.limiter = new TokenBucket(o.rateLimit ?? 5, o.rateLimitBurst ?? 10);
    this.ruleConfig = new RuleConfigManager(o.rulesConfigPath);
    this.analyzer = new StaticAnalyzer(undefined, this.ruleConfig);
    this.llmConfig = new LlmConfigManager(o.llmConfigPath);
    this.sourceReviewEnabled = (o.sourceReview ?? this.llmConfig.getConfig().sourceReview) === true;
    this.llmProvider = o.llm ? createLlmProvider(o.llm) : this.llmConfig.createProvider();
    this.scheduler = new RefreshScheduler(this.client, this.cache, this.limiter, this.analyzer, () => this.llmProvider);
    this.rulesReady = this.loadRulePlugins(o.rulesDir);
  }

  /** Match reports to the public registry without exposing a mirror URL or credentials. */
  get registryScope(): 'npm-public' | 'custom' {
    return this.registryUrl.replace(/\/$/, '') === 'https://registry.npmjs.org' ? 'npm-public' : 'custom';
  }

  async checkPackage(name: string, options: PackageCheckOptions = {}): Promise<CheckResult> {
    const { signal, reviewBudget } = options;
    signal?.throwIfAborted();
    let selector = options.version;
    if (name.lastIndexOf('@') > 0) {
      if (selector !== undefined) throw new TypeError('Specify the version selector only once.');
      ({ name, version: selector } = parseRegistrySpec(name));
    }
    await this.rulesReady;
    signal?.throwIfAborted();
    const local = options.localFirst === true, deep = local || options.deep === true;
    if (reviewBudget !== undefined && (!local || !(reviewBudget instanceof SourceReviewBudget))) {
      throw new TypeError('reviewBudget requires localFirst and a SourceReviewBudget instance.');
    }
    const exact = local && isExactReleaseVersion(selector) ? selector : undefined;
    let meta = options.forceRefresh ? null : await this.cache.getPackage(name);
    let manifest: AbbreviatedVersion | undefined;
    if (meta && (!exact || (isJsonObject(meta.versions) && Object.hasOwn(meta.versions, exact)))) {
      try { manifest = selectedManifest(meta, name, resolvePackageVersion(meta, selector)); }
      catch { /* A newly published version may be absent from cached metadata. */ }
    }
    const hit = manifest !== undefined;
    if (!meta || !manifest) {
      try { meta = await this.client.getPackageMetadata(name, { signal }); }
      catch (error) {
        signal?.throwIfAborted();
        if (!(error instanceof NpmRegistryError && error.statusCode === 404)) throw error;
        await this.cache.expirePackage(name);
        return this.checkUnavailableRelease(name, exact) ?? missingRelease(name);
      }
      signal?.throwIfAborted();
      const missing = exact && unavailableReleaseKind(meta, name, exact);
      if (missing) {
        await this.cache.expirePackage(name);
        const unavailable = this.checkUnavailableRelease(name, exact, missing === 'unpublished');
        if (unavailable) return unavailable;
        if (missing === 'missing-version') throw new Error(`Package "${name}" has no published version matching "${exact}".`);
      }
      try { manifest = selectedManifest(meta, name, resolvePackageVersion(meta, selector)); }
      catch (error) {
        if (options.forceRefresh) await this.cache.expirePackage(name);
        throw error;
      }
      await this.cache.setPackage(meta);
    }
    // A new review always uses the selected archive. Never send a model evidence from a previous release.
    const { version } = manifest, requested = this.sourceReviewEnabled && deep;
    let archive: Buffer | undefined;
    let report = await this.cache.getSecurityReport(name, version, meta);
    signal?.throwIfAborted();
    // Findings can be disabled. Use the recorded failure stage, never retry integrity mismatches as an outage.
    const unavailable = report?.contentScan?.status === 'failed' && report.contentScan.reason === DOWNLOAD_UNAVAILABLE;
    // A metadata-only refresh must not download an unchanged archive or erase its existing coverage.
    const refresh = !hit && (deep || !report?.contentScan);
    if (refresh || requested || !report || !this.analyzer.canReuseReports() ||
        report.scannerFingerprint !== this.analyzer.getFingerprint() || (deep && (!report.contentScan || unavailable))) {
      const capture = requested ? (data: Buffer) => { archive = data; } : undefined;
      const content = deep || report?.contentScan ? await this.scanPackageContent(manifest, signal, capture) : undefined;
      report = this.analyzer.analyze(meta.readme ?? '', { ...manifest }, content?.findings, content?.summary);
      signal?.throwIfAborted();
      await this.cache.setSecurityReport(report, meta);
    }
    const cachedAt = hit ? null : new Date().toISOString();
    const advisories = local ? lookupMalwareIndex(this.malwareIndexPath, this.registryUrl, name, version) : undefined;
    const route = advisories ? localReviewRoute(report, advisories, requested, !!reviewBudget) : undefined;
    const review = requested && (!route || route === 'bounded-review' || route === 'source-fallback')
      ? await this.scanSourceWithLlm(archive, manifest, signal, reviewBudget) : undefined;
    const llm = !local && !requested && this.llmProvider
      ? (hit ? await this.cache.getLlmScanReport(name, version, meta) : undefined) ?? await scanMetadata(this.cache, this.llmProvider, meta, version, signal)
      : undefined;
    signal?.throwIfAborted();
    return {
      packageName: name, exists: true, latestVersion: version, security: assessment(report, llm, review, advisories, route),
      registryInfo: { description: meta.description ?? '', homepage: meta.homepage ?? '', repository: repositoryToString(meta.repository) },
      cachedAt,
    };
  }

  /** Resolve a comparison target against fresh metadata without downloading or scanning a tarball. */
  async resolveReleaseVersion(name: string, selector: string, { signal }: { readonly signal?: AbortSignal } = {}): Promise<string> {
    signal?.throwIfAborted();
    if (typeof name !== 'string' || typeof selector !== 'string' || selector.length > 256 ||
        parseRegistrySpec(`${name}@${selector}`).name !== name) throw new Error('Invalid registry target.');
    const meta = await this.client.getPackageMetadata(name, { signal });
    signal?.throwIfAborted();
    const version = resolvePackageVersion(meta, selector);
    assertExactReleaseVersion(version);
    selectedManifest(meta, name, version);
    return version;
  }

  /** Compare two pinned tarballs without installing them. Both manifests must match before either download. */
  async comparePackageVersions(name: string, from: string, to: string, { signal }: { readonly signal?: AbortSignal } = {})
    : Promise<ReleaseDiffReport> {
    assertExactReleaseVersion(from);
    assertExactReleaseVersion(to);
    signal?.throwIfAborted();
    await this.rulesReady;
    const meta = await this.client.getPackageMetadata(name, { signal });
    const manifests = [from, to].map(version => {
      const m = Object.hasOwn(meta.versions, version) ? meta.versions[version] : undefined;
      if (!m || m.name !== name || m.version !== version) throw new Error(`No matching published manifest for ${name}@${version}.`);
      return m;
    });
    const snapshots: ReleaseSnapshot[] = [];
    for (const m of manifests) {
      const content = await this.scanPackageContent(m, signal);
      signal?.throwIfAborted();
      const report = this.analyzer.analyze('', { ...m }, content.findings, content.summary);
      snapshots.push({ version: m.version, ...digest(m), report });
    }
    return compareReleaseSnapshots(name, snapshots[0], snapshots[1], { ...manifests[0] }, { ...manifests[1] });
  }

  async assessInstallRisk(input: string, profile = 'web', targetKind: InstallRiskTargetKind = 'auto'): Promise<InstallRiskAssessment> {
    classifyInstallRiskPackage({}, targetKind);
    await this.rulesReady;
    const src = parsePluginSource(input);
    const { content, readme, ...source } = src.kind === 'npm'
      ? await this.npmSource(input, src.packageName!, src.requestedVersion)
      : await githubSource(input, src.owner!, src.repository!, src.requestedRef, targetKind);
    const plugin = classifyInstallRiskPackage(source.manifest, targetKind) === 'dsh-plugin';
    const currentDshToolsVersion = plugin ? await this.getCurrentDshToolsVersion() : undefined;
    const staticScan = this.analyzer.analyze(readme, source.manifest, content?.findings, content?.summary);
    return analyzeInstallManifest({ ...source, profile, targetKind, currentDshToolsVersion, staticScan });
  }

  private async npmSource(input: string, name: string, requested = 'latest'): Promise<InstallSource> {
    const meta = await this.client.getPackageMetadata(name);
    const version = resolvePackageVersion(meta, requested);
    const m = selectedManifest(meta, name, version);
    const skippedText: { path: string; reason: 'byte-limit' | 'unreadable' }[] = [];
    const content = await this.inspectArchive(m, undefined, undefined, (path, reason) => {
      if (skippedText.length < 8) skippedText.push({ path: path.length <= 240 ? path : '…' + path.slice(-239), reason });
    }).catch(() => undefined);
    return {
      input, sourceKind: 'npm', sourceLabel: 'npm registry', sourceUrl: `https://www.npmjs.com/package/${name}/v/${version}`,
      manifest: { ...m }, pinnedSpec: `${name}@${version}`, readme: meta.readme ?? '', content,
      availableFiles: content?.filePaths, integrityVerified: content?.summary.integrityVerified ?? null,
      ...(content && skippedText.length && { skippedText }),
    };
  }

  async searchPackages(query: string, size?: number, signal?: AbortSignal): Promise<SearchResult[]> {
    return this.client.searchPackages(query, size, signal);
  }

  /** Input order is stable even when workers finish out of order. All workers share a single review budget. */
  async checkPackages(names: readonly string[], options?: BatchCheckOptions): Promise<BatchPackageResult[]> {
    const { concurrency = 5, signal, reviewBudget, deep, localFirst, forceRefresh } = options ?? {};
    if (!Number.isFinite(concurrency)) throw new RangeError('concurrency must be a finite number.');
    signal?.throwIfAborted();
    const length = Math.max(1, Math.min(Math.floor(concurrency), names.length));
    const results: BatchPackageResult[] = new Array(names.length);
    let next = 0, done = 0;
    const worker = async () => {
      for (;;) {
        signal?.throwIfAborted();
        const index = next++;
        if (index >= names.length) return;
        const name = names[index];
        try {
          await this.limiter.consume(1, signal);
          const result = await this.checkPackage(name, { reviewBudget, deep, localFirst, forceRefresh, signal });
          results[index] = { name, ok: true, result };
        } catch (error) {
          signal?.throwIfAborted();
          results[index] = { name, ok: false, error: errorMessage(error) };
        }
        options?.onProgress?.(++done, names.length, results[index]);
      }
    };
    await Promise.all(Array.from({ length }, worker));
    return results;
  }

  async getWatchlist(): Promise<string[]> { return this.cache.getWatchlist(); }
  async addToWatchlist(name: string): Promise<void> { return this.cache.addToWatchlist(name); }
  async removeFromWatchlist(name: string): Promise<void> { return this.cache.removeFromWatchlist(name); }
  async getSetting(key: string): Promise<string | null> { return this.cache.getSetting(key); }
  async setSetting(key: string, value: string): Promise<void> { return this.cache.setSetting(key, value); }
  async refreshPackage(name: string, options?: { signal?: AbortSignal }): Promise<boolean> {
    await this.rulesReady;
    return this.scheduler.refreshPackage(name, options);
  }
  async refreshAll(options?: { signal?: AbortSignal }): Promise<boolean> {
    await this.rulesReady;
    return this.scheduler.refreshAll(options);
  }
  async recordCheckHistory({ packageName, exists, security, latestVersion }: CheckResult): Promise<void> {
    if (exists) await this.recordHistoryEntry({
      packageName, version: latestVersion, level: security.overallLevel, score: security.overallScore, timestamp: new Date().toISOString(),
    });
  }
  async recordHistoryEntry(entry: HistoryEntry): Promise<void> { await this.cache.addHistoryEntry(entry); }
  async getCheckHistory(limit?: number): Promise<readonly HistoryEntry[]> { return this.cache.getHistory(limit); }
  async clearCheckHistory(): Promise<void> { return this.cache.clearHistory(); }

  registerRule(rule: ScanRule): void { this.analyzer.registerRule(rule); }
  unregisterRule(id: string): boolean { return this.analyzer.unregisterRule(id); }
  listRules(): RuleDescriptor[] {
    const rules = this.analyzer.listRules(), registered = new Set(rules.map(rule => rule.id));
    const content = CONTENT_SCAN_RULES.filter(r => !registered.has(r.id)).map(r => ({
      ...r, severity: this.ruleConfig.getSeverityOverride(r.id) ?? r.severity,
      enabled: this.ruleConfig.isEnabled(r.id, true), source: 'builtin' as const,
    }));
    return [...rules, ...content];
  }
  setRuleEnabled(id: string, enabled: boolean): void { this.ruleConfig.setEnabled(id, enabled); }
  setRuleSeverity(id: string, severity: Severity | undefined): void { this.ruleConfig.setSeverity(id, severity); }
  setRuleOptions(id: string, opts: Readonly<Record<string, unknown>>): void { this.ruleConfig.setOptions(id, opts); }
  getRuleConfig(): RuleConfigManager { return this.ruleConfig; }
  async loadRulePlugins(dir?: string): Promise<number> {
    const rules = (await loadRulesFromDirectory(dir)).flatMap(file => file.rules);
    for (const rule of rules) this.analyzer.registerRule(rule);
    return rules.length;
  }

  getLlmConfig(): LlmConfig { return this.llmConfig.getConfig(); }
  getLlmStatus(): LlmStatus {
    const status = this.llmConfig.getStatus();
    const sourceReviewLimits = this.llmProvider?.sourceReviewLimits ?? status.sourceReviewLimits;
    return { ...status, sourceReview: this.sourceReviewEnabled, sourceReviewLimits };
  }
  setLlmConfig(update: LlmConfigUpdate): void {
    this.llmConfig.setConfig(update);
    if (update.sourceReview !== undefined) this.sourceReviewEnabled = update.sourceReview === true;
    this.llmProvider = this.llmConfig.createProvider();
  }
  async testLlmConnection(): Promise<boolean> { return this.llmConfig.testConnection(); }
  startAutoRefresh(intervalMs?: number): void {
    const generation = ++this.autoRefreshGeneration;
    this.scheduler.stop();
    void this.rulesReady.then(() => {
      if (generation === this.autoRefreshGeneration) this.scheduler.start(intervalMs);
    });
  }
  stopAutoRefresh(): void {
    this.autoRefreshGeneration++;
    this.scheduler.stop();
  }
  close(): void {
    this.stopAutoRefresh();
    this.limiter.dispose();
    this.client.close();
    this.database.close();
  }

  private async getCurrentDshToolsVersion() {
    try {
      const tags = (await this.client.getPackageMetadata('@deepseek-ai/dsh-tools'))['dist-tags'];
      return tags.next ?? tags.latest;
    } catch { return undefined; }
  }

  private checkUnavailableRelease(name: string, version: string | undefined, unpublished = false) {
    if (!version) return;
    const evidence = lookupMalwareIndex(this.malwareIndexPath, this.registryUrl, name, version, { exactOnly: true });
    const matched = evidence.status === 'matched';
    if (!matched && (!unpublished || evidence.status === 'not-applicable')) return;
    return matched ? missingRelease(name, { version, evidence }) : missingRelease(name);
  }

  private async inspectArchive(m: AbbreviatedVersion, signal?: AbortSignal, capture?: (archive: Buffer) => void,
    onSkippedText?: PackageContentScanOptions['onSkippedText']) {
    const archive = await this.client.downloadTarball(m.dist.tarball, MAX_PACKAGE_SCAN_TARBALL_BYTES, signal);
    signal?.throwIfAborted();
    capture?.(archive);
    return scanPackageTarball(archive, onSkippedText ? { ...digest(m), onSkippedText } : digest(m), signal);
  }

  private async scanPackageContent(m?: AbbreviatedVersion, signal?: AbortSignal, capture?: (archive: Buffer) => void)
    : Promise<PackageContentScanResult> {
    const present = m?.dist?.tarball;
    if (present) {
      try { return await this.inspectArchive(m, signal, capture); }
      catch { signal?.throwIfAborted(); }
    }
    const reason = present ? DOWNLOAD_UNAVAILABLE
      : 'The registry metadata does not provide a package tarball URL.';
    return failedContent(0, reason, true);
  }
  private async scanSourceWithLlm(archive?: Buffer, m?: AbbreviatedVersion, signal?: AbortSignal, budget?: SourceReviewBudget) {
    signal?.throwIfAborted();
    if (!this.llmProvider) return unavailableSourceReview('Source review requires an enabled, configured LLM provider.', 'skipped');
    if (!archive || !m) return unavailableSourceReview('Source review could not obtain the selected package archive.');
    return reviewPackageSource(archive, { ...m, dist: { ...m.dist, ...digest(m) } }, this.llmProvider, signal, budget);
  }

}

function missingRelease(packageName: string, match?: { version: string; evidence: MalwareAdvisoryResult }): CheckResult {
  return {
    packageName, exists: false, latestVersion: '', registryInfo: null, cachedAt: null,
    security: assessment(null, undefined, undefined, match?.evidence, match && 'advisory'),
    ...(match && { unavailableRelease: { version: match.version } }),
  };
}

function assessment(staticScan: StaticScanReport | null, llmScan?: LlmScanReport, sourceReview?: SourceReviewReport,
  malwareAdvisories?: MalwareAdvisoryResult, reviewRoute?: LocalReviewRoute): CheckResult['security'] {
  const score = staticScan?.score ?? 0;
  const overallScore = !staticScan || !llmScan?.enabled ? score
    : Math.min(score, Math.round(score * 0.6 + (100 - (llmScan.suspiciousScore ?? 0)) * 0.4));
  const modelFindings = sourceReview?.status === 'complete' && sourceReview.verdict === 'malicious' ? sourceReview.findings : [];
  const metadata = llmScan?.enabled ? llmScan.findings ?? [] : [];
  let overallLevel = staticScan
    ? classifySecurity(overallScore, [...staticScan.findings, ...metadata, ...modelFindings], staticScan.contentScan)
    : SecurityLevel.Unknown;
  if (malwareAdvisories?.status === 'matched') overallLevel = SecurityLevel.Dangerous;
  if (overallLevel === SecurityLevel.Safe) {
    const uncertainReview = sourceReview && (sourceReview.status !== 'complete' || sourceReview.verdict === 'unknown');
    const uncertainIndex = malwareAdvisories && malwareAdvisories.status !== 'no-match' && sourceReview?.verdict !== 'benign';
    if (uncertainReview || uncertainIndex) overallLevel = SecurityLevel.Unknown;
  }
  return { overallLevel, overallScore, staticScan, llmScan, ...(sourceReview && { sourceReview }),
    ...(reviewRoute && { reviewRoute }), ...(malwareAdvisories && { malwareAdvisories }) };
}

function unavailableReleaseKind(meta: unknown, name: string, version: string): 'missing-version' | 'unpublished' | undefined {
  if (!isJsonObject(meta) || meta.name !== name) return undefined;
  const versions = meta.versions;
  const tags = meta['dist-tags'];
  if (isJsonObject(versions)) {
    if (Object.hasOwn(versions, version)) return undefined;
    const releases = Object.entries(versions);
    if (releases.length > 0) {
      return isJsonObject(tags)
        && Object.values(tags).every(target => typeof target === 'string' && Object.hasOwn(versions, target))
        && releases.every(([published, manifest]) =>
          isJsonObject(manifest) && manifest.name === name && manifest.version === published)
        ? 'missing-version' : undefined;
    }
  } else if (versions !== undefined) {
    return undefined;
  }
  // A tombstone can omit both maps. Invalid or nonempty maps cannot attest to a takedown.
  if (tags !== undefined && (!isJsonObject(tags) || Object.keys(tags).length > 0)) return undefined;
  const unpublished = isJsonObject(meta.time) ? meta.time.unpublished : undefined;
  if (!isJsonObject(unpublished) || typeof unpublished.time !== 'string') return undefined;
  const timestamp = unpublished.time;
  const isoTimestamp = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;
  if (!isoTimestamp.test(timestamp) || !Number.isFinite(Date.parse(timestamp))) return undefined;
  const date = timestamp.slice(0, 10);
  return new Date(date + 'T00:00:00Z').toISOString().slice(0, 10) === date ? 'unpublished' : undefined;
}

class GitHubSourceError extends Error {
  override name = 'GitHubSourceError';
  constructor(message: string, readonly statusCode?: number) { super(message); }
}
async function fetchGitHubJson(path: string, optional = false): Promise<unknown> {
  const signal = AbortSignal.timeout(10_000);
  try {
    const response = await fetch('https://api.github.com' + path, {
      headers: { Accept: 'application/vnd.github+json', 'User-Agent': '@npm-safe/core', 'X-GitHub-Api-Version': '2022-11-28' },
      signal,
    });
    if (!response.ok) {
      discard(response.body);
      if (optional && response.status === 404) return undefined;
      throw new GitHubSourceError(`GitHub 请求失败: ${response.status} ${response.statusText}`, response.status);
    }
    const body = await readLimitedBody(response, 5 * 1024 * 1024);
    return JSON.parse(new TextDecoder().decode(body));
  } catch (error) {
    if (error instanceof GitHubSourceError) throw error;
    if (error instanceof NpmRegistryError) throw new GitHubSourceError('GitHub 响应超过 5 MiB 安全上限。');
    if (signal.aborted || (error instanceof Error && error.name === 'AbortError')) {
      throw new GitHubSourceError('GitHub 请求在 10 秒后超时。');
    }
    throw new GitHubSourceError(error instanceof Error ? `GitHub 请求失败: ${error.message}` : 'GitHub 请求失败。');
  }
}

function decodeGitHubFile(value: unknown, label: string): string {
  if (!isJsonObject(value) || value.type !== 'file' || value.encoding !== 'base64' || typeof value.content !== 'string') {
    throw new GitHubSourceError(`${label} 不是可读取的 GitHub 文件。`);
  }
  return Buffer.from(value.content.replace(/\s+/g, ''), 'base64').toString('utf8');
}

async function githubSource(input: string, owner: string, repository: string, requested: string | undefined,
  targetKind: InstallRiskTargetKind): Promise<InstallSource> {
  const base = `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repository)}`;
  const repo = await fetchGitHubJson(base);
  if (!isJsonObject(repo) || typeof repo.default_branch !== 'string') throw new GitHubSourceError('GitHub 仓库信息缺少默认分支。');
  const commit = await fetchGitHubJson(`${base}/commits/${encodeURIComponent(requested || repo.default_branch)}`);
  if (!isJsonObject(commit) || typeof commit.sha !== 'string' || !/^[a-f0-9]{40}$/i.test(commit.sha)) {
    throw new GitHubSourceError('无法解析 GitHub commit SHA。');
  }
  const sha = commit.sha;
  if (requested && /^[a-f0-9]{40}$/i.test(requested) && requested.toLowerCase() !== sha.toLowerCase()) {
    throw new GitHubSourceError('GitHub 返回的提交与指定提交不一致。');
  }
  const at = (path: string, optional = false) => fetchGitHubJson(`${base}/${path}?ref=${sha}`, optional);
  const file = decodeGitHubFile(await at('contents/package.json'), 'package.json');
  let manifest: unknown;
  try { manifest = JSON.parse(file); }
  catch { throw new GitHubSourceError('GitHub 仓库根目录的 package.json 不是有效 JSON。'); }
  if (!isJsonObject(manifest)) throw new GitHubSourceError('GitHub 仓库根目录的 package.json 必须是 JSON 对象。');
  const text = await at('readme', true), readme = text === undefined ? '' : decodeGitHubFile(text, 'README');
  const result = await fetchGitHubJson(`${base}/git/trees/${sha}?recursive=1`);
  const files: string[] = [];
  if (isJsonObject(result) && Array.isArray(result.tree)) {
    for (const e of result.tree) if (isJsonObject(e) && e.type === 'blob' && typeof e.path === 'string') files.push(e.path);
  }
  const patch = getBundlePatchPath(manifest);
  if (patch && !unsafePatchPath(patch) && classifyInstallRiskPackage(manifest, targetKind) === 'dsh-plugin') {
    const path = normalizePatchPath(patch);
    const blob = await at('contents/' + path.split('/').map(encodeURIComponent).join('/'), true);
    if (blob !== undefined && !files.includes(path)) files.push(path);
  }
  return {
    input, sourceKind: 'github', sourceLabel: 'GitHub commit', manifest, readme, availableFiles: files, integrityVerified: null,
    pinnedSpec: `github:${owner}/${repository}#${sha}`,
    sourceUrl: typeof repo.html_url === 'string' ? repo.html_url : `https://github.com/${owner}/${repository}`,
    patchFileExists: patch ? files.some(file => normalizePatchPath(file) === normalizePatchPath(patch)) : undefined,
  };
}


export { createLlmProvider, LlmConfigManager, reviewPackageSource, SourceReviewBudget, RuleConfigManager, loadRulesFromDirectory,
  CONTENT_SCAN_RULES, analyzeInstallManifest, classifyInstallRiskPackage, getBundlePatchPath, parsePluginSource,
  DatabaseManager, CacheManager, classifySecurity, SecurityLevel, Severity, compareReleaseSnapshots };
export type { LlmProviderOptions, LlmScanProvider, LlmConfig, LlmConfigUpdate, LlmStatus, LocalReviewRoute, SourceReviewReport,
  RuleDescriptor, PackageContentScanResult, InstallManifestRiskInput, InstallRiskAssessment, InstallRiskTargetKind,
  StaticScanReport, MalwareAdvisoryResult, ReleaseDiffReport, ReleaseSnapshot };
export { LlmProviderError, type LlmReasoningEffort, type LlmScanInput } from './llm/provider.js';
export { getDefaultLlmConfigPath } from './llm/llm-config.js';
export type { SourceReviewLimits } from './llm/review-budget.js';
export type { RuleConfig, RuleConfigFile, RuleOptions } from './scanner/rule-config.js';
export type { LoadedRuleFile, RuleModuleExport } from './scanner/rule-loader.js';
export { analyzePackageTarball, DEFAULT_MAX_ARCHIVE_ENTRIES, DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_SCANNED_BYTES,
  DEFAULT_MAX_UNPACKED_BYTES, type PackageContentScanOptions } from './scanner/package-content.js';
export { analyzeDshPluginManifest, peerRangeIncludes, type DshManifestRiskInput, type InstallRiskCheck, type InstallRiskCoverage, type InstallRiskFinding,
  type InstallRiskLevel, type InstallRiskPackageKind, type InstallRiskSourceKind, type InstallRiskStatus,
  type ParsedPluginSource } from './dsh/plugin-risk.js';
export { FindingCategory, type ContentScanSummary, type ScanFinding, type VerifiedSourceReference } from './scanner/types.js';
export { DEFAULT_CACHE_TTL_MS, MAX_CHECK_HISTORY, type CacheManagerOptions, type HistoryEntry, type HistoryOrigin } from './store/cache-manager.js';
export { readProjectDependencies, type ProjectDependency } from './project-dependencies.js';
export { parseRegistrySpec, type RegistryTarget } from './registry/package-version.js';
export { shouldFailCi, SECURITY_LEVEL_RANK } from './scanner/security-policy.js';
export { planEvidenceReview, summarizeReviewCandidate, type EvidenceCandidate, type EvidenceLimits, type EvidenceQueue,
  type EvidenceSelection } from './scanner/review-queue.js';
export type { BrowserCookie, ChunkTransfer, DnsQuery, EmbeddedCode, FileBody, ShellTransfer, TruncatedPayload, StartupActivity, StartupOperation,
  StartupAnalysis, StartupFlow, StartupPhase, StartupReview, ReviewReason } from './scanner/behavior/types.js';
export { diffReleaseManifests, RELEASE_MANIFEST_FIELDS, type ManifestChange, type StartupActivityComparison } from './release-diff.js';

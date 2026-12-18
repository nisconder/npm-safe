import { errorMessage } from '../json.js';
/** Auto-refresh scheduler with rate-limited registry polling. */
import { EventEmitter } from "node:events";
import type { LlmScanProvider } from "../llm/provider.js";
import type { NpmRegistryClient } from "../registry/client.js";
import type { PackageMetadata } from "../registry/types.js";
import type { StaticAnalyzer } from "../scanner/static-rules.js";
import type { LlmScanReport, StaticScanReport } from "../scanner/types.js";
import type { CacheManager } from "../store/cache-manager.js";
import type { TokenBucket } from "./rate-limiter.js";

export interface RefreshStartPayload { readonly packageName: string }
export interface RefreshCompletePayload extends RefreshStartPayload { readonly report: StaticScanReport; readonly llmScan?: LlmScanReport }
export interface RefreshErrorPayload extends RefreshStartPayload { readonly error: unknown }
type Options = { readonly signal?: AbortSignal };
function check(signal?: AbortSignal) {
  if (signal?.aborted) throw new DOMException("The operation was aborted.", "AbortError");
}

/** Keep foreground checks and background refreshes on the same metadata-only path. */
export async function scanMetadata(cache: CacheManager, provider: LlmScanProvider | undefined,
  meta: PackageMetadata, version: string, signal?: AbortSignal): Promise<LlmScanReport> {
  if (!provider) return { enabled: false, reason: "LLM provider is not configured." };
  const { name, description, readme } = meta, manifest = meta.versions[version];
  async function save(report: LlmScanReport) {
    await cache.setLlmScanReport(name, version, report);
    return report;
  }
  try {
    return await save(await provider.scan({ signal, packageName: name, version, description: description ?? "", readme: readme ?? "",
      packageJson: manifest && { ...manifest } }));
  } catch (error) {
    signal?.throwIfAborted();
    return save({ enabled: false, reason: errorMessage(error), scannedAt: new Date().toISOString() });
  }
}

export class RefreshScheduler extends EventEmitter {
  private intervalId?: ReturnType<typeof setInterval>;
  constructor(private readonly client: NpmRegistryClient, private readonly cache: CacheManager,
    private readonly limiter: TokenBucket, private readonly analyzer: StaticAnalyzer,
    private llmProvider?: LlmScanProvider | (() => LlmScanProvider | undefined)) { super(); }
  setLlmProvider(provider?: LlmScanProvider): void { this.llmProvider = provider; }
  start(intervalMs = 3_600_000): void {
    this.stop();
    const refresh = async () => {
      for (const name of await this.cache.getWatchlist()) await this.refreshPackage(name);
    };
    void refresh();
    this.intervalId = setInterval(refresh, intervalMs);
  }
  stop(): void {
    clearInterval(this.intervalId);
    this.intervalId = undefined;
  }
  async refreshPackage(packageName: string, { signal }: Options = {}): Promise<boolean> {
    check(signal);
    this.emit("refresh:start", { packageName } satisfies RefreshStartPayload);
    try {
      await this.limiter.consume(1, signal);
      const meta = await this.client.getPackageMetadata(packageName, { signal });
      await this.cache.setPackage(meta);
      const version = meta["dist-tags"].latest, manifest = meta.versions[version];
      const report = this.analyzer.analyze(meta.readme ?? "", manifest && { ...manifest });
      await this.cache.setSecurityReport(report);
      const provider = typeof this.llmProvider === "function" ? this.llmProvider() : this.llmProvider;
      const llmScan = provider && await scanMetadata(this.cache, provider, meta, version, signal);
      this.emit("refresh:complete", { packageName, report, llmScan } satisfies RefreshCompletePayload);
      return true;
    } catch (error) {
      check(signal);
      this.emit("refresh:error", { packageName, error } satisfies RefreshErrorPayload);
      return false;
    }
  }
  async refreshAll({ signal }: Options = {}): Promise<boolean> {
    check(signal);
    let ok = true;
    for (const name of await this.cache.getStalePackages()) if (!await this.refreshPackage(name, { signal })) ok = false;
    return ok;
  }
}

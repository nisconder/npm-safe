import { isRecord } from '../json.js';
/** Cache read/write layer backed by DatabaseManager. */
import type Database from "better-sqlite3";
import { repositoryToString, type PackageMetadata } from "../registry/types.js";
import { classifySecurity } from "../scanner/security-policy.js";
import type { ContentScanSummary, LlmScanReport, ScanFinding, StaticScanReport } from "../scanner/types.js";
import type { DatabaseManager } from "./database.js";

export const DEFAULT_CACHE_TTL_MS = 3_600_000;
export const MAX_CHECK_HISTORY = 1000;
export interface CacheManagerOptions { readonly cacheTtlMs?: number; }

type ReportRow = { readonly score: number; readonly findingsJson: string; readonly summary: string; readonly scannedAt: string };
type HistoryEntry = { readonly packageName: string; readonly level: string; readonly score: number; readonly timestamp: string };

const NOW_MS_SQL = "strftime('%Y-%m-%d %H:%M:%f', 'now')";
const CONTENT_NUM_FIELDS = ["archiveBytes", "unpackedBytes", "filesScanned", "filesSkipped"] as const;
const UPSERT_REPORT_SQL = `INSERT INTO security_reports
  (package_name, version, scan_type, overall_score, findings_json, summary, scanned_at)
  VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(package_name, version, scan_type) DO UPDATE SET
  overall_score = excluded.overall_score, findings_json = excluded.findings_json,
  summary = excluded.summary, scanned_at = excluded.scanned_at`;

function parseJson(raw: string): unknown {
  try { return JSON.parse(raw); } catch { return undefined; }
}
function isContentScanSummary(v: unknown): v is ContentScanSummary {
  return isRecord(v) && (v.status === "complete" || v.status === "partial" || v.status === "failed") &&
    CONTENT_NUM_FIELDS.every((k) => typeof v[k] === "number") &&
    typeof v.integrityVerified === "boolean" && typeof v.truncated === "boolean";
}

export class CacheManager {
  private readonly db: Database.Database;
  private readonly cacheTtlMs: number;

  constructor(database: DatabaseManager, options?: CacheManagerOptions) {
    this.db = database.getDb();
    this.cacheTtlMs = options?.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS;
  }

  private run(sql: string, ...params: unknown[]): void { this.db.prepare(sql).run(...params); }
  private read(sql: string, key: string) { return this.db.prepare(sql).pluck().get(key) as string | undefined; }
  private column(sql: string) { return this.db.prepare(sql).pluck().all() as string[]; }
  private report(pkg: string, version: string, kind: "static" | "llm") {
    const row = this.db.prepare(`SELECT overall_score AS score, findings_json AS findingsJson, summary, scanned_at AS scannedAt
      FROM security_reports WHERE package_name = ? AND version = ? AND scan_type = ?`).get(pkg, version, kind) as ReportRow | undefined;
    if (!row) return;
    const list = parseJson(row.findingsJson), summary = parseJson(row.summary);
    const findings: readonly ScanFinding[] = Array.isArray(list) ? list : [];
    return { score: row.score, scannedAt: row.scannedAt, findings, details: isRecord(summary) ? summary : { reason: row.summary } };
  }
  async getPackage(name: string): Promise<PackageMetadata | null> {
    const raw = this.read(`SELECT registry_data FROM packages WHERE name = ? AND ttl_until >= ${NOW_MS_SQL}`, name);
    return raw ? (parseJson(raw) as PackageMetadata | undefined) ?? null : null;
  }
  async expirePackage(name: string): Promise<void> {
    this.run(`UPDATE packages SET ttl_until = datetime('now', '-1 second') WHERE name = ? AND ttl_until >= ${NOW_MS_SQL}`, name);
  }
  async setPackage(meta: PackageMetadata): Promise<void> {
    this.run(`INSERT INTO packages (name, latest_version, description, homepage, repository, registry_data, cached_at, ttl_until)
      VALUES (?, ?, ?, ?, ?, ?, datetime('now'), strftime('%Y-%m-%d %H:%M:%f', 'now', ?)) ON CONFLICT(name) DO UPDATE SET
      latest_version = excluded.latest_version, description = excluded.description, homepage = excluded.homepage,
      repository = excluded.repository, registry_data = excluded.registry_data, cached_at = excluded.cached_at,
      ttl_until = excluded.ttl_until`, meta.name, meta["dist-tags"].latest, meta.description ?? "", meta.homepage ?? "",
      repositoryToString(meta.repository), JSON.stringify(meta), `+${this.cacheTtlMs / 1000} seconds`);
  }
  async getSecurityReport(pkg: string, version: string): Promise<StaticScanReport | null> {
    const row = this.report(pkg, version, "static");
    if (!row) return null;
    const { score, findings, scannedAt, details } = row, candidate = details.contentScan ?? details;
    const contentScan = isContentScanSummary(candidate) ? candidate : undefined;
    const scannerFingerprint = typeof details.scannerFingerprint === "string" ? details.scannerFingerprint : undefined;
    return { packageName: pkg, version, overallLevel: classifySecurity(score, findings, contentScan),
      scannerFingerprint, score, findings, contentScan, scannedAt };
  }
  async setSecurityReport(r: StaticScanReport): Promise<void> {
    const { packageName, version, score, findings, contentScan, scannerFingerprint, scannedAt } = r;
    this.run(UPSERT_REPORT_SQL, packageName, version, "static", score, JSON.stringify(findings),
      JSON.stringify({ contentScan, scannerFingerprint }), scannedAt);
  }
  async getLlmScanReport(pkg: string, version: string): Promise<LlmScanReport | null> {
    const row = this.report(pkg, version, "llm");
    if (!row) return null;
    const { details: d, findings, scannedAt } = row;
    return { enabled: d.enabled === true,
      reason: typeof d.reason === "string" ? d.reason : undefined, summary: typeof d.summary === "string" ? d.summary : undefined,
      functionalMatch: typeof d.functionalMatch === "boolean" ? d.functionalMatch : undefined,
      suspiciousScore: typeof d.suspiciousScore === "number" ? d.suspiciousScore : undefined, findings, scannedAt };
  }
  async setLlmScanReport(pkg: string, version: string, r: LlmScanReport): Promise<void> {
    const { enabled, summary, reason, functionalMatch, suspiciousScore, findings, scannedAt } = r;
    this.run(UPSERT_REPORT_SQL, pkg, version, "llm", suspiciousScore ?? 0, JSON.stringify(findings ?? []),
      JSON.stringify({ enabled, summary, reason, functionalMatch, suspiciousScore }), scannedAt ?? new Date().toISOString());
  }
  async getWatchlist(): Promise<string[]> { return this.column("SELECT package_name FROM watchlist ORDER BY added_at ASC"); }
  async addToWatchlist(name: string): Promise<void> {
    this.run("INSERT OR IGNORE INTO watchlist (package_name) VALUES (?)", name);
  }
  async removeFromWatchlist(name: string): Promise<void> { this.run("DELETE FROM watchlist WHERE package_name = ?", name); }
  async getSetting(key: string): Promise<string | null> {
    return this.read("SELECT value FROM settings WHERE key = ?", key) ?? null;
  }
  async setSetting(key: string, value: string): Promise<void> {
    this.run("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", key, value);
  }
  async getStalePackages(): Promise<string[]> { return this.column(`SELECT name FROM packages WHERE ttl_until < ${NOW_MS_SQL}`); }
  async addHistoryEntry({ packageName, level, score, timestamp }: HistoryEntry): Promise<void> {
    this.db.transaction(() => {
      this.run("INSERT INTO check_history (package_name, level, score, timestamp) VALUES (?, ?, ?, ?)", packageName, level, score, timestamp);
      this.run(`DELETE FROM check_history WHERE id NOT IN (SELECT id FROM check_history ORDER BY timestamp DESC, id DESC LIMIT ?)`,
        MAX_CHECK_HISTORY);
    })();
  }
  async getHistory(limit?: number): Promise<ReadonlyArray<HistoryEntry>> {
    const capped = Math.max(1, Math.min(limit ?? MAX_CHECK_HISTORY, MAX_CHECK_HISTORY));
    const sql = "SELECT package_name AS packageName, level, score, timestamp FROM check_history ORDER BY timestamp DESC, id DESC LIMIT ?";
    return this.db.prepare(sql).all(capped) as HistoryEntry[];
  }
  async clearHistory(): Promise<void> { this.run("DELETE FROM check_history"); }
}

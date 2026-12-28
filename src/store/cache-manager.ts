import { createHash, randomUUID } from 'node:crypto';
import { isRecord } from '../json.js';
/** Cache read/write layer backed by DatabaseManager. */
import type Database from "better-sqlite3";
import { repositoryToString, type PackageMetadata } from "../registry/types.js";
import { classifySecurity } from "../scanner/security-policy.js";
import type { ContentScanSummary, LlmScanReport, ScanFinding, StaticScanReport } from "../scanner/types.js";
import type { DatabaseManager } from "./database.js";
import { historyEntry, historyKey, type HistoryEntry, type HistoryRow } from "./history-origin.js";
export type { HistoryEntry, HistoryOrigin } from "./history-origin.js";

export const DEFAULT_CACHE_TTL_MS = 3_600_000;
export const MAX_CHECK_HISTORY = 1000;
export interface CacheManagerOptions { readonly cacheTtlMs?: number; readonly registryUrl?: string; }

type ReportRow = { readonly score: number; readonly findingsJson: string; readonly summary: string; readonly scannedAt: string };

const NOW_MS_SQL = "strftime('%Y-%m-%d %H:%M:%f', 'now')";
const PUBLIC_REGISTRY = 'https://registry.npmjs.org';
const CONTENT_NUM_FIELDS = ["archiveBytes", "unpackedBytes", "filesScanned", "filesSkipped"] as const;
const upsertReport = (tablePrefix: "" | "scoped_") => `INSERT INTO ${tablePrefix}security_reports
  (package_name, version, scan_type, overall_score, findings_json, summary, scanned_at)
  VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(package_name, version, scan_type) DO UPDATE SET
  overall_score = excluded.overall_score, findings_json = excluded.findings_json,
  summary = excluded.summary, scanned_at = excluded.scanned_at`;

function parseJson(raw: string): unknown {
  try { return JSON.parse(raw); } catch { return undefined; }
}
function isMetadata(value: unknown, name: string): value is PackageMetadata {
  return isRecord(value) && value.name === name && isRecord(value.versions) && isRecord(value["dist-tags"]);
}
function isContentScanSummary(v: unknown): v is ContentScanSummary {
  return isRecord(v) && (v.status === "complete" || v.status === "partial" || v.status === "failed") &&
    CONTENT_NUM_FIELDS.every((k) => typeof v[k] === "number") &&
    typeof v.integrityVerified === "boolean" && typeof v.truncated === "boolean";
}

export class CacheManager {
  private readonly db: Database.Database;
  private readonly statements = new Map<string, Database.Statement>();
  private readonly cacheTtlMs: number;
  private readonly prefix: string;
  private readonly tables: "" | "scoped_";

  constructor(database: DatabaseManager, options?: CacheManagerOptions) {
    this.db = database.getDb();
    this.cacheTtlMs = options?.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS;
    // Retain public foreign keys across upgrades. Never put registry credentials into cache keys.
    const registry = options?.registryUrl?.replace(/\/$/, '') ?? PUBLIC_REGISTRY;
    this.prefix = registry === PUBLIC_REGISTRY ? '' : ':' + createHash('sha256').update(registry).digest('hex') + ':';
    this.tables = this.prefix ? "scoped_" : "";
  }

  private key(name: string) {
    if (name.startsWith(':')) throw new Error('Invalid package name.');
    return this.prefix + name;
  }
  // A fixed set of SQL templates per connection. Bind all package data on
  // each call so TTL, registry ownership and report contents stay live.
  private statement(sql: string): Database.Statement {
    let stmt = this.statements.get(sql);
    if (!stmt) {
      stmt = this.db.prepare(sql);
      this.statements.set(sql, stmt);
    }
    return stmt;
  }
  private knownSource(key: "name" | "package_name") {
    return this.prefix ? "1" : `EXISTS(SELECT 1 FROM public_registry_packages WHERE package_name = src.${key})`;
  }
  private packages(table: "watchlist" | "packages") {
    const key = table === "watchlist" ? "package_name" : "name";
    const filter = table === "watchlist" ? "ORDER BY added_at ASC, src.rowid ASC" : `AND ttl_until < ${NOW_MS_SQL}`;
    const rows = this.db.prepare(`SELECT src.${key} AS name, ${this.knownSource(key)} AS known FROM ${this.tables}${table} src
      WHERE src.${key} GLOB ? ${filter}`).all(this.prefix + "*") as { name: string; known: number }[];
    // These names may be sent to the network. Only pre-2.2 rows need a full metadata read.
    return rows.filter(row => row.known || !!this.metadata(row.name)).map(row => row.name.slice(this.prefix.length));
  }
  private metadata(name: string, fresh = false): PackageMetadata | undefined {
    const ttl = fresh ? ` AND ttl_until >= ${NOW_MS_SQL}` : '';
    const row = this.statement(`SELECT registry_data AS raw, ${this.knownSource("name")} AS known
      FROM ${this.tables}packages src WHERE name = ?${ttl}`).get(this.key(name)) as { raw: string; known: number } | undefined;
    if (!row) return;
    const stored = parseJson(row.raw);
    if (!isMetadata(stored, name)) return;
    if (row.known) return stored;
    // 2.1.0 had no registry scope. Only retain unmarked metadata with public tarball URLs throughout.
    const releases = Object.values(stored.versions);
    if (releases.length && releases.every(m => typeof m?.dist?.tarball === 'string' &&
      m.dist.tarball.startsWith(PUBLIC_REGISTRY + '/'))) return stored;
  }
  private preserveUnscoped(name: string) {
    if (this.prefix || !this.read(`SELECT name FROM packages src WHERE name = ? AND NOT ${this.knownSource("name")}`, name)
        || this.metadata(name)) return;
    // Keep legacy rows and foreign keys intact without adopting an old private watch into the public registry.
    const reserved = ':legacy:' + randomUUID() + ':' + name;
    this.run(`INSERT INTO scoped_packages (name, latest_version, description, homepage, repository, registry_data, cached_at, ttl_until)
      SELECT ?, latest_version, description, homepage, repository, registry_data, cached_at, ttl_until FROM packages WHERE name = ?`,
      reserved, name);
    for (const [table, fields] of [
      ["package_versions", "version, publish_time, has_readme, integrity"],
      ["security_reports", "version, scan_type, overall_score, findings_json, summary, scanned_at"],
      ["watchlist", "added_at"],
    ]) {
      this.run(`INSERT INTO scoped_${table} (package_name, ${fields}) SELECT ?, ${fields} FROM ${table} WHERE package_name = ?`,
        reserved, name);
      this.run(`DELETE FROM ${table} WHERE package_name = ?`, name);
    }
  }
  // Bind reports to the selected manifest and shared text, even when a sibling release was refreshed.
  private inputHash(name: string, version: string, meta?: PackageMetadata) {
    const source = meta ?? this.metadata(name);
    if (!source?.versions?.[version]) return;
    return createHash('sha256').update(JSON.stringify([source.name, source.description, source.readme, source.versions[version]])).digest('hex');
  }

  private run(sql: string, ...params: unknown[]): void { this.statement(sql).run(...params); }
  private read(sql: string, key: string) { return this.db.prepare(sql).pluck().get(key) as string | undefined; }
  private report(pkg: string, version: string, kind: "static" | "llm") {
    const row = this.statement(`SELECT overall_score AS score, findings_json AS findingsJson, summary, scanned_at AS scannedAt
      FROM ${this.tables}security_reports WHERE package_name = ? AND version = ? AND scan_type = ?`).get(this.key(pkg), version, kind) as ReportRow | undefined;
    if (!row) return;
    const list = parseJson(row.findingsJson), summary = parseJson(row.summary);
    const findings: readonly ScanFinding[] = Array.isArray(list) ? list : [];
    return { score: row.score, scannedAt: row.scannedAt, findings, details: isRecord(summary) ? summary : { reason: row.summary } };
  }
  async getPackage(name: string): Promise<PackageMetadata | null> {
    return this.metadata(name, true) ?? null;
  }
  async expirePackage(name: string): Promise<void> {
    if (!this.prefix && !this.metadata(name)) return;
    this.run(`UPDATE ${this.tables}packages SET ttl_until = datetime('now', '-1 second') WHERE name = ? AND ttl_until >= ${NOW_MS_SQL}`, this.key(name));
  }
  async setPackage(meta: PackageMetadata): Promise<void> {
    const key = this.key(meta.name), data = JSON.stringify(meta);
    this.db.transaction(() => {
      this.preserveUnscoped(meta.name);
      this.run(`INSERT INTO ${this.tables}packages (name, latest_version, description, homepage, repository, registry_data, cached_at, ttl_until)
        VALUES (?, ?, ?, ?, ?, ?, datetime('now'), strftime('%Y-%m-%d %H:%M:%f', 'now', ?)) ON CONFLICT(name) DO UPDATE SET
        latest_version = excluded.latest_version, description = excluded.description, homepage = excluded.homepage,
        repository = excluded.repository, registry_data = excluded.registry_data, cached_at = excluded.cached_at,
        ttl_until = excluded.ttl_until`, key, meta["dist-tags"].latest, meta.description ?? "", meta.homepage ?? "",
        repositoryToString(meta.repository), data, `+${this.cacheTtlMs / 1000} seconds`);
      if (!this.prefix) this.run("INSERT OR IGNORE INTO public_registry_packages (package_name) VALUES (?)", key);
    }).immediate();
  }
  async getSecurityReport(pkg: string, version: string, meta?: PackageMetadata): Promise<StaticScanReport | null> {
    const row = this.report(pkg, version, "static");
    if (!row) return null;
    const { score, findings, scannedAt, details } = row, candidate = details.contentScan ?? details;
    const contentScan = isContentScanSummary(candidate) ? candidate : undefined;
    // A stale report retains its depth but cannot be reused as a current assessment.
    const current = typeof details.inputHash === "string" && details.inputHash === this.inputHash(pkg, version, meta);
    if (!meta && !current) return null;
    const scannerFingerprint = current && typeof details.scannerFingerprint === "string" ? details.scannerFingerprint : undefined;
    return { packageName: pkg, version, overallLevel: classifySecurity(score, findings, contentScan),
      scannerFingerprint, score, findings, contentScan, scannedAt };
  }
  async setSecurityReport(r: StaticScanReport, meta?: PackageMetadata): Promise<void> {
    const { packageName, version, score, findings, contentScan, scannerFingerprint, scannedAt } = r;
    const inputHash = this.inputHash(packageName, version, meta);
    this.run(upsertReport(this.tables), this.key(packageName), version, "static", score, JSON.stringify(findings),
      JSON.stringify({ contentScan, scannerFingerprint, inputHash }), scannedAt);
  }
  async getLlmScanReport(pkg: string, version: string, meta?: PackageMetadata): Promise<LlmScanReport | null> {
    const row = this.report(pkg, version, "llm");
    if (!row || typeof row.details.inputHash !== "string" || row.details.inputHash !== this.inputHash(pkg, version, meta)) return null;
    const { details: d, findings, scannedAt } = row;
    return { enabled: d.enabled === true,
      reason: typeof d.reason === "string" ? d.reason : undefined, summary: typeof d.summary === "string" ? d.summary : undefined,
      functionalMatch: typeof d.functionalMatch === "boolean" ? d.functionalMatch : undefined,
      suspiciousScore: typeof d.suspiciousScore === "number" ? d.suspiciousScore : undefined, findings, scannedAt };
  }
  async setLlmScanReport(pkg: string, version: string, r: LlmScanReport, meta?: PackageMetadata): Promise<void> {
    const { enabled, summary, reason, functionalMatch, suspiciousScore, findings, scannedAt } = r;
    const inputHash = this.inputHash(pkg, version, meta);
    this.run(upsertReport(this.tables), this.key(pkg), version, "llm", suspiciousScore ?? 0, JSON.stringify(findings ?? []),
      JSON.stringify({ enabled, summary, reason, functionalMatch, suspiciousScore, inputHash }), scannedAt ?? new Date().toISOString());
  }
  async getWatchlist(): Promise<string[]> { return this.packages("watchlist"); }
  async addToWatchlist(name: string): Promise<void> {
    if (!this.metadata(name)) throw new Error('No cached package for the selected registry.');
    this.run(`INSERT OR IGNORE INTO ${this.tables}watchlist (package_name) VALUES (?)`, this.key(name));
  }
  async removeFromWatchlist(name: string): Promise<void> {
    if (this.metadata(name)) this.run(`DELETE FROM ${this.tables}watchlist WHERE package_name = ?`, this.key(name));
  }
  async getSetting(key: string): Promise<string | null> {
    return this.read("SELECT value FROM settings WHERE key = ?", key) ?? null;
  }
  async setSetting(key: string, value: string): Promise<void> {
    this.run("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", key, value);
  }
  async getStalePackages(): Promise<string[]> { return this.packages("packages"); }
  async addHistoryEntry(entry: HistoryEntry): Promise<void> {
    const { packageName, version, level, score, timestamp, origin } = entry;
    const key = this.key(historyKey(entry));
    const table = this.tables + "check_history", match = this.prefix + "*";
    this.db.transaction(() => {
      const row = this.db.prepare(`INSERT INTO ${table} (package_name, level, score, timestamp) VALUES (?, ?, ?, ?)`)
        .run(key, level, score, timestamp);
      if (origin) this.run(`INSERT INTO ${table}_origins
        (history_id, source_kind, target_kind, pinned_spec, display_name) VALUES (?, ?, ?, ?, ?)`,
        row.lastInsertRowid, origin.sourceKind, origin.targetKind, origin.pinnedSpec,
        origin.sourceKind === 'github' ? packageName : null);
      if (version) this.run(`INSERT INTO ${table}_versions (history_id, version) VALUES (?, ?)`, row.lastInsertRowid, version);
      this.run(`DELETE FROM ${table} WHERE package_name GLOB ? AND id NOT IN
        (SELECT id FROM ${table} WHERE package_name GLOB ? ORDER BY timestamp DESC, id DESC LIMIT ?)`, match, match, MAX_CHECK_HISTORY);
    })();
  }
  async getHistory(limit?: number): Promise<ReadonlyArray<HistoryEntry>> {
    const capped = Math.max(1, Math.min(limit ?? MAX_CHECK_HISTORY, MAX_CHECK_HISTORY));
    const table = this.tables + "check_history";
    const sql = `SELECT package_name AS packageName, version, level, score, timestamp,
        source_kind AS sourceKind, target_kind AS targetKind, pinned_spec AS pinnedSpec, display_name AS displayName
      FROM ${table} h LEFT JOIN ${table}_versions v ON v.history_id = h.id
      LEFT JOIN ${table}_origins o ON o.history_id = h.id
      WHERE package_name GLOB ? ORDER BY timestamp DESC, h.id DESC LIMIT ?`;
    const rows = this.db.prepare(sql).all(this.prefix + "*", capped) as HistoryRow[];
    return rows.map(row => historyEntry(row, this.prefix.length));
  }
  async clearHistory(): Promise<void> {
    this.run(`DELETE FROM ${this.tables}check_history WHERE package_name GLOB ?`, this.prefix + "*");
  }
}

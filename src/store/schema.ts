/** SQLite DDL schema and migration definitions for @npm-safe/core. */

export const MIGRATION_TABLE = `CREATE TABLE IF NOT EXISTS _migrations (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, applied_at TEXT NOT NULL DEFAULT (datetime('now'))
);`;
export const SCHEMA_SQL = `CREATE TABLE IF NOT EXISTS packages (
  name TEXT PRIMARY KEY, latest_version TEXT NOT NULL, description TEXT DEFAULT '',
  homepage TEXT DEFAULT '', repository TEXT DEFAULT '', registry_data TEXT DEFAULT '{}',
  cached_at TEXT NOT NULL DEFAULT (datetime('now')), ttl_until TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS package_versions (
  package_name TEXT NOT NULL REFERENCES packages(name) ON DELETE CASCADE, version TEXT NOT NULL,
  publish_time TEXT, has_readme INTEGER NOT NULL DEFAULT 0, integrity TEXT, PRIMARY KEY (package_name, version)
);
CREATE TABLE IF NOT EXISTS security_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT, package_name TEXT NOT NULL REFERENCES packages(name) ON DELETE CASCADE,
  version TEXT NOT NULL, scan_type TEXT NOT NULL CHECK(scan_type IN ('static', 'llm')),
  overall_score INTEGER NOT NULL CHECK(overall_score >= 0 AND overall_score <= 100),
  findings_json TEXT DEFAULT '[]', summary TEXT DEFAULT '',
  scanned_at TEXT NOT NULL DEFAULT (datetime('now')), UNIQUE(package_name, version, scan_type)
);
CREATE TABLE IF NOT EXISTS watchlist (
  package_name TEXT PRIMARY KEY REFERENCES packages(name) ON DELETE CASCADE,
  added_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS translations (
  source_hash TEXT PRIMARY KEY, source_text TEXT NOT NULL, target_lang TEXT NOT NULL,
  translated_text TEXT NOT NULL, provider TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_translations_lang ON translations(target_lang);
${MIGRATION_TABLE}`;

const history = `CREATE TABLE IF NOT EXISTS check_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT, package_name TEXT NOT NULL, level TEXT NOT NULL,
  score INTEGER NOT NULL CHECK(score >= 0 AND score <= 100), timestamp TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_check_history_timestamp ON check_history(timestamp DESC);`;
export const migrations = Object.freeze({ "001_initial.sql": SCHEMA_SQL, "002_check_history.sql": history });
export const getMigrationList = () => Object.keys(migrations);
export const getInitialMigration = () => SCHEMA_SQL;
export const getCheckHistoryMigration = () => history;

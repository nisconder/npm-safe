/** SQLite DDL schema and migration definitions for @npm-safe/core. */

export const MIGRATION_TABLE = `CREATE TABLE IF NOT EXISTS _migrations (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, applied_at TEXT NOT NULL DEFAULT (datetime('now'))
);`;
const packageTables = (prefix: "" | "scoped_") => `CREATE TABLE IF NOT EXISTS ${prefix}packages (
  name TEXT PRIMARY KEY, latest_version TEXT NOT NULL, description TEXT DEFAULT '',
  homepage TEXT DEFAULT '', repository TEXT DEFAULT '', registry_data TEXT DEFAULT '{}',
  cached_at TEXT NOT NULL DEFAULT (datetime('now')), ttl_until TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ${prefix}package_versions (
  package_name TEXT NOT NULL REFERENCES ${prefix}packages(name) ON DELETE CASCADE, version TEXT NOT NULL,
  publish_time TEXT, has_readme INTEGER NOT NULL DEFAULT 0, integrity TEXT, PRIMARY KEY (package_name, version)
);
CREATE TABLE IF NOT EXISTS ${prefix}security_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT, package_name TEXT NOT NULL REFERENCES ${prefix}packages(name) ON DELETE CASCADE,
  version TEXT NOT NULL, scan_type TEXT NOT NULL CHECK(scan_type IN ('static', 'llm')),
  overall_score INTEGER NOT NULL CHECK(overall_score >= 0 AND overall_score <= 100),
  findings_json TEXT DEFAULT '[]', summary TEXT DEFAULT '',
  scanned_at TEXT NOT NULL DEFAULT (datetime('now')), UNIQUE(package_name, version, scan_type)
);
CREATE TABLE IF NOT EXISTS ${prefix}watchlist (
  package_name TEXT PRIMARY KEY REFERENCES ${prefix}packages(name) ON DELETE CASCADE,
  added_at TEXT NOT NULL DEFAULT (datetime('now'))
);`;

export const SCHEMA_SQL = `${packageTables("")}
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS translations (
  source_hash TEXT PRIMARY KEY, source_text TEXT NOT NULL, target_lang TEXT NOT NULL,
  translated_text TEXT NOT NULL, provider TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_translations_lang ON translations(target_lang);
${MIGRATION_TABLE}`;

const historyTable = (prefix: "" | "scoped_") => `CREATE TABLE IF NOT EXISTS ${prefix}check_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT, package_name TEXT NOT NULL, level TEXT NOT NULL,
  score INTEGER NOT NULL CHECK(score >= 0 AND score <= 100), timestamp TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_${prefix}check_history_timestamp ON ${prefix}check_history(timestamp DESC);`;
const history = historyTable("");

// Old clients read public tables directly. Only new clients can enumerate the scoped tables.
// A 2.1 writer replaces registry_data without a source marker, so undo any prior attribution.
const registryScope = `${packageTables("scoped_")}
${historyTable("scoped_")}
CREATE TABLE IF NOT EXISTS public_registry_packages (
  package_name TEXT PRIMARY KEY REFERENCES packages(name) ON DELETE CASCADE
);
CREATE TRIGGER IF NOT EXISTS invalidate_public_registry AFTER UPDATE OF registry_data ON packages
BEGIN
  DELETE FROM public_registry_packages WHERE package_name = OLD.name;
END;`;
// Keep the 2.1 history table byte-for-byte compatible, including positional INSERTs.
const historyVersions = (table: "check_history" | "scoped_check_history") =>
  `CREATE TABLE IF NOT EXISTS ${table}_versions (
    history_id INTEGER PRIMARY KEY REFERENCES ${table}(id) ON DELETE CASCADE, version TEXT NOT NULL
  );`;
const historyOrigins = (table: "check_history" | "scoped_check_history") =>
  `CREATE TABLE IF NOT EXISTS ${table}_origins (
    history_id INTEGER PRIMARY KEY REFERENCES ${table}(id) ON DELETE CASCADE,
    source_kind TEXT NOT NULL CHECK(source_kind IN ('npm', 'github')),
    target_kind TEXT NOT NULL CHECK(target_kind IN ('auto', 'npm', 'dsh-plugin')),
    pinned_spec TEXT NOT NULL, display_name TEXT
  );`;
export const migrations = Object.freeze({
  "001_initial.sql": SCHEMA_SQL, "002_check_history.sql": history, "003_registry_scope.sql": registryScope,
  "004_history_version.sql": historyVersions("check_history") + historyVersions("scoped_check_history"),
  "005_history_origin.sql": historyOrigins("check_history") + historyOrigins("scoped_check_history"),
});
export const getMigrationList = () => Object.keys(migrations);
export const getInitialMigration = () => SCHEMA_SQL;
export const getCheckHistoryMigration = () => history;

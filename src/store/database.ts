import { errorMessage } from '../json.js';
import Database from "better-sqlite3";
import { MIGRATION_TABLE, migrations } from "./schema.js";

export class DatabaseManagerError extends Error {
  override name = "DatabaseManagerError";
  constructor(message: string, public readonly cause?: unknown) { super(message); }
}
function attempt<T>(action: string, run: () => T): T {
  const deadline = performance.now() + 5000;
  for (let wait = 2; ; wait = Math.min(32, wait * 2)) {
    try { return run(); }
    catch (err) {
      // Two new clients upgrading to WAL can get SQLITE_BUSY without SQLite waiting for busy_timeout.
      if (!(err instanceof Database.SqliteError && err.code === "SQLITE_BUSY" && performance.now() < deadline))
        throw new DatabaseManagerError(`Failed to ${action}: ${errorMessage(err)}`, err);
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, wait);
    }
  }
}
export class DatabaseManager {
  private readonly db: Database.Database;
  constructor(dbPath: string) {
    const db = this.db = attempt(`open database at ${dbPath}`, () => new Database(dbPath));
    try {
      for (const pragma of ["busy_timeout=5000", "journal_mode=WAL", "synchronous=NORMAL", "foreign_keys=ON"])
        attempt(`apply pragma "${pragma}"`, () => db.pragma(pragma));
      attempt("create _migrations tracking table", () => db.exec(MIGRATION_TABLE));
      const applied = db.prepare("SELECT name FROM _migrations WHERE name = ?");
      const mark = db.prepare("INSERT INTO _migrations (name) VALUES (?)");
      for (const [name, sql] of Object.entries(migrations)) {
        if (applied.get(name)) continue;
        attempt(`apply migration "${name}"`, () => db.transaction(() => {
          if (applied.get(name)) return; // Another process may have committed while we waited for the write lock.
          db.exec(sql);
          mark.run(name);
        }).immediate());
      }
    } catch (err) {
      db.close();
      throw err;
    }
  }
  getDb(): Database.Database {
    if (!this.db.open) throw new DatabaseManagerError("Database is not open");
    return this.db;
  }
  close(): void { if (this.db.open) attempt("close database", () => this.db.close()); }
  isOpen(): boolean { return this.db.open; }
}

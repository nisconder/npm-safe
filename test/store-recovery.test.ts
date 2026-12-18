import assert from "node:assert/strict";
import { test } from "node:test";
import { CacheManager, MAX_CHECK_HISTORY } from "../src/store/cache-manager.js";
import { DatabaseManager, DatabaseManagerError } from "../src/store/database.js";

test("history retention failure rolls back the new entry, then a retry commits exactly once", async (t) => {
  const manager = new DatabaseManager(":memory:");
  t.after(() => manager.close());
  const db = manager.getDb(), cache = new CacheManager(manager);
  const seed = db.prepare("INSERT INTO check_history(package_name, level, score, timestamp) VALUES (?, 'safe', 0, '2025')");
  db.transaction(() => {
    for (let i = 0; i < MAX_CHECK_HISTORY; i++) seed.run(String(i));
  })();
  const size = db.prepare("SELECT count(*) FROM check_history").pluck();
  const row = { packageName: "latest", level: "suspicious", score: 44, timestamp: "2026" };
  db.exec("CREATE TRIGGER simulate_full BEFORE DELETE ON check_history BEGIN SELECT RAISE(ABORT, 'cannot trim'); END");
  await assert.rejects(cache.addHistoryEntry(row), /cannot trim/);
  assert.equal(size.get(), MAX_CHECK_HISTORY);
  assert.equal((await cache.getHistory(1))[0]?.packageName, String(MAX_CHECK_HISTORY - 1));
  db.exec("DROP TRIGGER simulate_full");
  await cache.addHistoryEntry(row);
  assert.equal(size.get(), MAX_CHECK_HISTORY);
  const history = await cache.getHistory();
  assert.deepEqual(history[0], row);
  assert.equal(history.at(-1)?.packageName, "1");
});

test("the manager tracks the native handle even when a consumer closes it", () => {
  const manager = new DatabaseManager(":memory:");
  manager.getDb().close();
  assert.equal(manager.isOpen(), false);
  assert.throws(() => manager.getDb(), DatabaseManagerError);
  manager.close();
});

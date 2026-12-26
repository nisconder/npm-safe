import assert from 'node:assert/strict';
import { it } from 'node:test';
import { CacheManager, DatabaseManager, MAX_CHECK_HISTORY, type HistoryEntry } from '../src/index.js';

const base = { packageName: 'orbit', level: 'safe', score: 94, timestamp: '2026-12-26' };
const pinnedSpec = 'github:sample/orbit#' + 'a'.repeat(40);
const gh = { ...base, origin: { sourceKind: 'github', targetKind: 'npm', pinnedSpec } } as const;
const npm = { ...base, version: '1.0.0', origin: { sourceKind: 'npm', targetKind: 'dsh-plugin', pinnedSpec: 'orbit@1.0.0' } } as const;

it('round trips each check independently and old clients see a GitHub locator, never an npm fallback', async t => {
  const db = new DatabaseManager(':memory:');
  t.after(() => db.close());
  const cache = new CacheManager(db);
  const raw = db.getDb();
  const legacy = { ...base, version: '0.9.0' };
  for (const item of [base, legacy, gh, npm]) await cache.addHistoryEntry(item);
  assert.deepEqual(await cache.getHistory(), [npm, gh, legacy, base]);
  assert.deepEqual(raw.prepare('SELECT package_name, version FROM check_history LEFT JOIN check_history_versions ON id=history_id WHERE id=3').get(),
    { package_name: pinnedSpec, version: null });
  raw.prepare('INSERT INTO check_history VALUES (NULL,?,?,?,?)').run('from-2.1', 'safe', 100, base.timestamp);
  assert.equal((await cache.getHistory(1))[0].packageName, 'from-2.1');
  raw.exec("UPDATE check_history_versions SET version='2.0.0' WHERE history_id=4");
  assert.deepEqual((await cache.getHistory())[1], base);
  raw.exec('DELETE FROM check_history WHERE id=3');
  assert.equal(raw.prepare('SELECT COUNT(*) FROM check_history_origins').pluck().get(), 1);
  await cache.clearHistory();
  assert.equal(raw.prepare('SELECT COUNT(*) FROM check_history_origins').pluck().get(), 0);
});

it('keeps origins scoped through capacity eviction and per-registry clearing', async t => {
  const db = new DatabaseManager(':memory:');
  t.after(() => db.close());
  const left = new CacheManager(db, { registryUrl: 'https://first.invalid' });
  const right = new CacheManager(db, { registryUrl: 'https://second.invalid' });
  const count = db.getDb().prepare('SELECT COUNT(*) FROM scoped_check_history_origins').pluck();
  await left.addHistoryEntry(gh);
  await right.addHistoryEntry(gh);
  for (let i = 0; i < MAX_CHECK_HISTORY; i++) await left.addHistoryEntry(npm);
  assert.equal(count.get(), MAX_CHECK_HISTORY + 1);
  assert.deepEqual(await left.getHistory(1), [npm]);
  assert.deepEqual(await right.getHistory(), [gh]);
  assert.deepEqual(await new CacheManager(db).getHistory(), []);
  await left.clearHistory();
  assert.equal(count.get(), 1);
  await right.clearHistory();
  assert.equal(count.get(), 0);
});

it('rejects invalid origins and rolls back the entire insert when origin storage fails', async t => {
  const db = new DatabaseManager(':memory:');
  t.after(() => db.close());
  const cache = new CacheManager(db);
  for (const item of [
    { ...gh, version: '1.0.0' }, { ...gh, origin: { ...gh.origin, pinnedSpec: 'github:sample/orbit#main' } },
    { ...gh, origin: { ...gh.origin, pinnedSpec: pinnedSpec.replace('/orbit', '/..') } },
    { ...gh, origin: { ...gh.origin, targetKind: 'other' } }, { ...npm, packageName: 'other' },
    { ...npm, version: 'latest', origin: { ...npm.origin, pinnedSpec: 'orbit@latest' } },
  ]) await assert.rejects(cache.addHistoryEntry(item as HistoryEntry), /pinned/);
  db.getDb().exec("CREATE TRIGGER reject_origin BEFORE INSERT ON check_history_origins BEGIN SELECT RAISE(ABORT, 'fixture'); END;");
  await assert.rejects(cache.addHistoryEntry(npm), /fixture/);
  assert.deepEqual(await cache.getHistory(), []);
  assert.equal(db.getDb().prepare('SELECT COUNT(*) FROM check_history_versions').pluck().get(), 0);
});

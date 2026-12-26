import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { it } from 'node:test';
import Database from 'better-sqlite3';
import { CacheManager, MAX_CHECK_HISTORY } from '../src/store/cache-manager.js';
import { DatabaseManager } from '../src/store/database.js';
import { getCheckHistoryMigration, getInitialMigration, getMigrationList } from '../src/store/schema.js';
import type { PackageMetadata } from '../src/registry/types.js';

const official = 'https://registry.npmjs.org', mirror = 'https://mirror.invalid/team', version = '1.0.0';
function metadata(name: string, base = official): PackageMetadata {
  return {
    name, description: 'offline-registry-fixture', modified: '2026-01-01', 'dist-tags': { latest: version },
    versions: { [version]: { name, version, dist: { tarball: base + '/' + name + '/-/example.tgz' } } },
  };
}
const entry = (packageName: string) => ({ packageName, level: 'safe', score: 100, timestamp: '2026-01-01' });

it('extends a 2.1 database while keeping its native JSON, public tables and old SQL readers working', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'npm-safe-r33-scope-'));
  const file = join(dir, 'cache.db'), legacy = new Database(file);
  t.after(() => { legacy.close(); rmSync(dir, { recursive: true, force: true }); });
  legacy.pragma('foreign_keys=ON');
  legacy.exec(getInitialMigration());
  legacy.exec(getCheckHistoryMigration());
  legacy.exec("INSERT INTO _migrations(name) VALUES ('001_initial.sql'), ('002_check_history.sql')");
  const tables = legacy.prepare("SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'scoped_%' " +
    "AND name NOT IN ('public_registry_packages','check_history_versions','check_history_origins') ORDER BY name");
  const initial = tables.all();
  legacy.prepare("INSERT INTO check_history(package_name,level,score,timestamp) VALUES (?,'safe',100,'2026-01-01')").run('legacy');
  const db = new DatabaseManager(file);
  try {
    const name = 'public-fixture', secret = '@fixture/private-name';
    const current = new CacheManager(db), custom = new CacheManager(db, { registryUrl: mirror });
    assert.deepEqual(tables.all(), initial);
    await current.addHistoryEntry({ ...entry(name), version });
    await custom.addHistoryEntry({ ...entry(secret), version: '2.0.0' });
    assert.deepEqual((await current.getHistory()).map(r => r.version), [version, undefined]);
    assert.equal((await custom.getHistory())[0].version, '2.0.0');
    legacy.prepare('DELETE FROM check_history WHERE package_name=?').run(name);
    await custom.clearHistory();
    for (const table of ['check_history_versions', 'scoped_check_history_versions']) {
      assert.equal(legacy.prepare('SELECT count(*) FROM ' + table).pluck().get(), 0);
    }
    assert.deepEqual(legacy.prepare('SELECT name FROM _migrations ORDER BY id').pluck().all(), getMigrationList());
    await current.setPackage(metadata(name));
    await current.addToWatchlist(name);
    await custom.setPackage(metadata(secret, mirror));
    await custom.addToWatchlist(secret);
    await custom.setLlmScanReport(secret, version, { enabled: true, summary: 'local fixture' });
    await custom.addHistoryEntry(entry(secret));
    await custom.expirePackage(secret);
    // Use the old reader's SQL without any prefix or registry filtering.
    assert.equal(legacy.prepare('SELECT registry_data FROM packages WHERE name=?').pluck().get(name), JSON.stringify(metadata(name)));
    assert.deepEqual(legacy.prepare('SELECT name FROM packages').pluck().all(), [name]);
    assert.deepEqual(legacy.prepare('SELECT package_name FROM watchlist').pluck().all(), [name]);
    assert.deepEqual(legacy.prepare("SELECT name FROM packages WHERE ttl_until < datetime('now')").pluck().all(), []);
    assert.deepEqual(legacy.prepare('SELECT package_name FROM security_reports').pluck().all(), []);
    assert.deepEqual(legacy.prepare('SELECT package_name FROM check_history').pluck().all(), ['legacy']);
    assert.deepEqual(await custom.getStalePackages(), [secret]);
    assert.deepEqual(await custom.getWatchlist(), [secret]);
    await custom.clearHistory();
    assert.deepEqual((await current.getHistory()).map(r => r.packageName), ['legacy']);
    assert.deepEqual(await custom.getHistory(), []);

    // A writer unaware of registry scope must invalidate public attribution, even without a timestamp change.
    const replacement = { ...metadata(name, mirror), registryKey: '', _npmSafeRegistry: '' };
    legacy.prepare("UPDATE packages SET registry_data = ?, ttl_until = datetime('now','+1 hour') WHERE name = ?")
      .run(JSON.stringify(replacement), name);
    assert.equal(await current.getPackage(name), null);
    assert.deepEqual(await current.getWatchlist(), []);
    legacy.prepare("UPDATE packages SET ttl_until = datetime('now','-1 hour') WHERE name = ?").run(name);
    assert.deepEqual(await current.getStalePackages(), []);
    await current.setPackage(metadata(name));
    assert.deepEqual(legacy.prepare('SELECT package_name FROM watchlist').all(), []);
    assert.deepEqual(legacy.pragma('foreign_key_check'), []);
    assert.equal(legacy.pragma('integrity_check', { simple: true }), 'ok');
  } finally { db.close(); }
});

it('keeps settings shared and trims and clears new history only within the selected registry', async t => {
  const db = new DatabaseManager(':memory:');
  t.after(() => db.close());
  const publicCache = new CacheManager(db), team = new CacheManager(db, { registryUrl: mirror });
  const neighbor = new CacheManager(db, { registryUrl: mirror + '-other' });
  await publicCache.setSetting('lang', 'zh');
  assert.equal(await team.getSetting('lang'), 'zh');
  await team.setSetting('lang', 'en');
  assert.equal(await publicCache.getSetting('lang'), 'en');
  await publicCache.addHistoryEntry(entry('public'));
  await neighbor.addHistoryEntry(entry('neighbor'));
  for (let i = 0; i <= MAX_CHECK_HISTORY; i++) await team.addHistoryEntry(entry('team-' + i));
  const history = await team.getHistory();
  assert.equal(history.length, MAX_CHECK_HISTORY);
  assert.equal(history.at(-1)?.packageName, 'team-1');
  assert.equal((await neighbor.getHistory())[0]?.packageName, 'neighbor');
  assert.equal((await publicCache.getHistory())[0]?.packageName, 'public');
  await publicCache.clearHistory();
  assert.equal((await team.getHistory()).length, MAX_CHECK_HISTORY);
  await team.clearHistory();
  assert.deepEqual(await team.getHistory(), []);
  assert.equal((await neighbor.getHistory())[0]?.packageName, 'neighbor');
});

it('enumerates current watches and expired entries without parsing each packument', async t => {
  const db = new DatabaseManager(':memory:');
  t.after(() => db.close());
  const cache = new CacheManager(db), custom = new CacheManager(db, { registryUrl: mirror });
  const names = Array.from({ length: 32 }, (_, i) => 'registry-fixture-' + i);
  for (const name of names) for (const target of [cache, custom]) {
    await target.setPackage(metadata(name, target === cache ? official : mirror));
    await target.addToWatchlist(name);
    await target.expirePackage(name);
  }
  const parse = t.mock.method(JSON, 'parse');
  for (const target of [cache, custom]) {
    assert.deepEqual(await target.getWatchlist(), names);
    assert.deepEqual(new Set(await target.getStalePackages()), new Set(names));
  }
  assert.equal(parse.mock.calls.filter(call => call.arguments[0]?.includes('offline-registry-fixture')).length, 0);
});

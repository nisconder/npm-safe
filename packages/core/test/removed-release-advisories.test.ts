import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, it } from 'node:test';
import Database from 'better-sqlite3';
import { NpmSafeEngine, SecurityLevel } from '../src/index.js';

const name = 'retired-version-fixture';
const version = '1.2.3';
const registry = 'https://registry.npmjs.org';
const advisory = 'MAL-2026-123';

describe('advisory evidence for a requested unavailable release', () => {
  let directory: string;
  let db: Database.Database;
  let engine: NpmSafeEngine;
  let response: () => Response;
  let originalFetch: typeof fetch;
  let calls: number;

  function createEngine(registryUrl = registry) {
    return new NpmSafeEngine({
      registryUrl, proxy: '', dbPath: ':memory:', sourceReview: false,
      malwareIndexPath: path.join(directory, 'index.sqlite'),
      rulesDir: path.join(directory, 'plugins'), rulesConfigPath: path.join(directory, 'rules.json'),
      llmConfigPath: path.join(directory, 'llm.json'),
    });
  }

  function packument(versions: string[]) {
    return { name, 'dist-tags': { latest: versions.at(-1) },
      versions: Object.fromEntries(versions.map(v => [v, { name, version: v }])) };
  }

  beforeEach(() => {
    directory = mkdtempSync(path.join(os.tmpdir(), 'npm-safe-unavailable-'));
    db = new Database(path.join(directory, 'index.sqlite'));
    db.exec(`
      PRAGMA application_id=0x4E534D49;
      PRAGMA user_version=2;
      CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT);
      CREATE TABLE versions(name TEXT, version TEXT, id TEXT);
      CREATE TABLE ranges(name TEXT, id TEXT, events TEXT);
      CREATE TABLE datadog(name TEXT, version TEXT, PRIMARY KEY(name, version));
    `);
    const meta = db.prepare('INSERT INTO metadata VALUES(?,?)');
    meta.run('sha256', 'a'.repeat(64));
    meta.run('datadog_sha256', 'b'.repeat(64));
    db.prepare('INSERT INTO versions VALUES(?,?,?)').run(name, version, advisory);
    engine = createEngine();
    originalFetch = globalThis.fetch;
    calls = 0;
    response = () => Response.json({ error: 'Not found' }, { status: 404 });
    globalThis.fetch = async input => {
      assert.ok([registry, 'https://mirror.invalid'].some(base => String(input) === base + '/' + name));
      calls++;
      return response();
    };
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    engine.close();
    db.close();
    rmSync(directory, { recursive: true, force: true });
  });

  it('retains an explicitly listed version after 404, removal from a packument, or a registry tombstone', async () => {
    const replies = [
      response,
      () => Response.json(packument(['2.0.0'])),
      () => Response.json({ name, time: { unpublished: { time: '2025-11-12T11:11:22.522Z', versions: [version] } } }),
    ];
    for (const reply of replies) {
      response = reply;
      const before = calls;
      const result = await engine.checkPackage(name, { version, localFirst: true, forceRefresh: true });
      assert.ok(calls > before);
      assert.equal(result.exists, false);
      assert.equal(result.latestVersion, '');
      assert.equal(result.unavailableRelease?.version, version);
      assert.equal(result.registryInfo, null);
      assert.equal(result.security.overallLevel, SecurityLevel.Dangerous);
      assert.deepEqual(result.security.malwareAdvisories?.advisories, [advisory]);
      assert.equal(result.security.staticScan, null);
      assert.equal(result.security.sourceReview, undefined);
    }
  });

  it('accepts an exact Datadog row even when the same name also has a package-wide entry', async () => {
    db.exec('DELETE FROM versions');
    const insert = db.prepare('INSERT INTO datadog VALUES(?, ?)');
    insert.run(name, '');
    insert.run(name, version);
    const result = await engine.checkPackage(name, { version, localFirst: true });
    assert.equal(result.security.malwareAdvisories?.datadog?.scope, 'exact-version');
    assert.equal(result.security.overallLevel, SecurityLevel.Dangerous);
  });

  it('keeps an unavailable release unresolved when the index supplies only a range or a package-wide warning', async () => {
    db.exec('DELETE FROM versions');
    db.prepare('INSERT INTO ranges VALUES(?,?,?)').run(name, advisory, '[{"introduced":"0"}]');
    db.prepare('INSERT INTO datadog VALUES(?,?)').run(name, '');
    const result = await engine.checkPackage(name, { version, localFirst: true });
    assert.equal(result.unavailableRelease, undefined);
    assert.equal(result.security.overallLevel, SecurityLevel.Unknown);
    response = () => Response.json(packument(['2.0.0']));
    await assert.rejects(engine.checkPackage(name, { version, localFirst: true }), /no published version matching/);
  });

  it('returns an unavailable result for a valid public tombstone with only a package-wide advisory', async () => {
    db.exec('DELETE FROM versions');
    db.prepare('INSERT INTO datadog VALUES(?,?)').run(name, '');
    response = () => Response.json({ name, time: { unpublished: {
      time: '2025-11-12T11:11:22.522Z', versions: ['0.0.1-security.0'],
    } } });
    const result = await engine.checkPackage(name, { version, localFirst: true });
    assert.equal(result.exists, false);
    assert.equal(result.latestVersion, '');
    assert.equal(result.security.overallLevel, SecurityLevel.Unknown);
    assert.equal(result.security.staticScan, null);
    assert.equal(result.security.malwareAdvisories, undefined);
    assert.equal(result.unavailableRelease, undefined);
  });

  it('preserves unmatched selectors, the default mode, private registries, and upstream failures', async () => {
    for (const requested of ['latest', '^1.0.0', '9.0.0']) {
      const result = await engine.checkPackage(name, { version: requested, localFirst: true });
      assert.equal(result.security.overallLevel, SecurityLevel.Unknown);
      assert.equal(result.unavailableRelease, undefined);
    }
    const normal = await engine.checkPackage(name, { version });
    assert.equal(normal.security.overallLevel, SecurityLevel.Unknown);
    response = () => Response.json({ name, time: { unpublished: {} } });
    await assert.rejects(engine.checkPackage(name, { version, localFirst: true }));
    response = () => Response.json({ name, versions: {}, 'dist-tags': {} });
    await assert.rejects(engine.checkPackage(name, { version, localFirst: true }), /no published version matching/);
    response = () => Response.json({ ...packument(['2.0.0']), name: 'different-fixture' });
    await assert.rejects(engine.checkPackage(name, { version, localFirst: true }));
    response = () => Response.json({}, { status: 403 });
    await assert.rejects(engine.checkPackage(name, { version, localFirst: true }), { statusCode: 403 });
    const beforeAbort = calls;
    await assert.rejects(engine.checkPackage(name, { version, localFirst: true, signal: AbortSignal.abort() }), { name: 'AbortError' });
    assert.equal(calls, beforeAbort);
    engine.close();
    engine = createEngine('https://mirror.invalid');
    response = () => Response.json({}, { status: 404 });
    const mirrored = await engine.checkPackage(name, { version, localFirst: true });
    assert.equal(mirrored.unavailableRelease, undefined);
    assert.equal(mirrored.security.overallLevel, SecurityLevel.Unknown);
  });

  it('uses the ordinary published result if refreshed metadata now contains the requested version', async () => {
    response = () => Response.json(packument(['2.0.0']));
    const missing = await engine.checkPackage(name, { version, localFirst: true });
    assert.equal(missing.unavailableRelease?.version, version);
    response = () => Response.json(packument([version, '2.0.0']));
    const found = await engine.checkPackage(name, { version, localFirst: true });
    assert.equal(found.exists, true);
    assert.equal(found.latestVersion, version);
    assert.equal(found.unavailableRelease, undefined);
    assert.equal(found.security.overallLevel, SecurityLevel.Dangerous);
    assert.ok(found.security.staticScan);
    assert.equal(calls, 2);
  });

  it('rechecks availability after a forced refresh reveals a removal', async () => {
    const unavailable = response;
    response = () => Response.json(packument([version]));
    const published = await engine.checkPackage(name, { version, localFirst: true });
    assert.equal(published.exists, true);
    response = unavailable;
    const removed = await engine.checkPackage(name, { version, localFirst: true, forceRefresh: true });
    const afterRefresh = calls;
    const again = await engine.checkPackage(name, { version, localFirst: true });
    for (const result of [removed, again]) {
      assert.equal(result.exists, false);
      assert.equal(result.unavailableRelease?.version, version);
      assert.equal(result.security.staticScan, null);
    }
    assert.ok(calls > afterRefresh);
  });

  it('keeps an exact build identifier separate from a published sibling', async () => {
    const build = version + '+archived';
    db.prepare('INSERT INTO versions VALUES(?,?,?)').run(name, build, advisory);
    response = () => Response.json(packument([version, build]));
    const present = await engine.checkPackage(name, { version: build, localFirst: true });
    assert.equal(present.latestVersion, build);
    response = () => Response.json(packument([version]));
    const removed = await engine.checkPackage(name, { version: build, localFirst: true, forceRefresh: true });
    assert.equal(removed.unavailableRelease?.version, build);
    assert.equal(removed.exists, false);
    assert.equal(removed.security.overallLevel, SecurityLevel.Dangerous);
    db.prepare('DELETE FROM versions WHERE name=? AND version=?').run(name, build);
    await assert.rejects(engine.checkPackage(name, { version: build, localFirst: true, forceRefresh: true }),
      /no published version matching/);
  });
});

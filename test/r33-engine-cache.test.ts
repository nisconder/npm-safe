import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { NpmSafeEngine } from '../src/index.js';
import { NpmRegistryClient } from '../src/registry/client.js';
import { NpmRegistryError, type PackageMetadata } from '../src/registry/types.js';
import { FindingCategory, SecurityLevel, Severity } from '../src/scanner/types.js';
import { CacheManager } from '../src/store/cache-manager.js';
import { DatabaseManager } from '../src/store/database.js';
import { makeTarball } from './helpers/package-tarball.js';
import { runOfflineCli } from './helpers/run-cli.js';

const name = 'r33-cache-fixture', version = '1.0.0', next = '2.0.0';
const registry = 'https://registry.npmjs.org';
const archive = makeTarball([{ path: 'package/index.js', content: 'export const value = 1;' }]);
const other = makeTarball([{ path: 'package/index.js', content: 'export const value = 2;' }]);
const integrity = (data: Buffer) => 'sha512-' + createHash('sha512').update(data).digest('base64');
function metadata(base = registry, data = archive, latest = version): PackageMetadata {
  return {
    name, description: base, modified: '2026-01-01', 'dist-tags': { latest },
    versions: Object.fromEntries([version, next].map(v => [v, {
      name, version: v, dist: { tarball: base + '/' + v + '.tgz', integrity: integrity(v === version ? data : archive) },
    }])),
  };
}

describe('R33 engine cache across rechecks and refreshes', () => {
  let dir: string, engine: NpmSafeEngine, meta: PackageMetadata, requests: string[], original: typeof fetch;
  function open(registryUrl = registry) {
    return new NpmSafeEngine({
      registryUrl, dbPath: join(dir, 'cache.db'), llmConfigPath: join(dir, 'llm.json'),
      rulesConfigPath: join(dir, 'rules.json'), rulesDir: join(dir, 'rules'), malwareIndexPath: join(dir, 'index.db'),
    });
  }
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'npm-safe-r33-'));
    meta = metadata();
    requests = [];
    original = globalThis.fetch;
    globalThis.fetch = async input => {
      const url = String(input);
      requests.push(url);
      return url.endsWith('.tgz') ? new Response(Uint8Array.from(archive)) : Response.json(meta);
    };
    engine = open();
  });
  afterEach(() => {
    engine.close();
    globalThis.fetch = original;
    rmSync(dir, { recursive: true, force: true });
  });

  it('rescans a pre-R33 deep row without losing user settings, history or watches', async () => {
    const db = new DatabaseManager(join(dir, 'cache.db'));
    try {
      const cache = new CacheManager(db);
      // The 2.1.0 schema stored raw metadata and no scan-input hash in the report summary.
      db.getDb().prepare("INSERT INTO packages(name, latest_version, registry_data, ttl_until) VALUES (?,?,?,datetime('now','+1 hour'))")
        .run(name, version, JSON.stringify(metadata(registry, other)));
      const contentScan = { status: 'complete', archiveBytes: 20, unpackedBytes: 10,
        filesScanned: 1, filesSkipped: 0, integrityVerified: true, truncated: false };
      db.getDb().prepare("INSERT INTO security_reports(package_name,version,scan_type,overall_score,summary) VALUES (?,?,'static',100,?)")
        .run(name, version, JSON.stringify({ contentScan, scannerFingerprint: 'legacy-2.1.0' }));
      await cache.addToWatchlist(name);
      await cache.setSetting('lang', 'zh');
      await cache.addHistoryEntry({ packageName: name, score: 100, level: SecurityLevel.Safe, timestamp: '2026-01-01' });
    } finally { db.close(); }
    for (let i = 0; i < 2; i++) {
      const result = await engine.checkPackage(name);
      assert.equal(result.security.staticScan?.contentScan?.status, 'failed');
      assert.notEqual(result.security.overallLevel, SecurityLevel.Safe);
    }
    assert.deepEqual(requests, [registry + '/' + version + '.tgz']);
    assert.deepEqual(await engine.getWatchlist(), [name]);
    assert.equal(await engine.getSetting('lang'), 'zh');
    assert.equal((await engine.getCheckHistory())[0].packageName, name);
  });

  it('rejects private legacy metadata even when a registry field resembles a local scope marker', async () => {
    const db = new DatabaseManager(join(dir, 'cache.db'));
    try {
      db.getDb().prepare("INSERT INTO packages(name, latest_version, registry_data, ttl_until) VALUES (?,?,?,datetime('now','+1 hour'))")
        .run(name, version, JSON.stringify({ ...metadata('https://legacy.test/team'), _npmSafeRegistry: '', registryKey: '' }));
    } finally { db.close(); }
    assert.equal((await engine.checkPackage(name)).registryInfo?.description, registry);
    assert.deepEqual(requests, [registry + '/' + name]);
  });

  it('isolates legacy private watches before background refresh and same-name public writes', async () => {
    const db = new DatabaseManager(join(dir, 'cache.db'));
    try {
      const cache = new CacheManager(db), sql = db.getDb();
      sql.prepare("INSERT INTO packages(name, latest_version, registry_data, ttl_until) VALUES (?,?,?,datetime('now','-1 hour'))")
        .run(name, version, JSON.stringify(metadata('https://legacy.test/team')));
      sql.prepare("INSERT INTO security_reports(package_name,version,scan_type,overall_score) VALUES (?,?,'static',90)").run(name, version);
      sql.prepare("INSERT INTO package_versions(package_name,version) VALUES (?,?)").run(name, version);
      sql.prepare("INSERT INTO watchlist(package_name) VALUES (?)").run(name);
      await cache.addHistoryEntry({ packageName: name, score: 90, level: SecurityLevel.Safe, timestamp: '2026-01-01' });
      assert.deepEqual(await engine.getWatchlist(), []);
      assert.deepEqual(await cache.getStalePackages(), []);
      await engine.refreshAll();
      assert.deepEqual(requests, []);
      await engine.removeFromWatchlist(name);
      assert.equal(sql.prepare("SELECT COUNT(*) FROM watchlist WHERE package_name = ?").pluck().get(name), 1);
      // Fail after foreign keys were moved but before the replacement package could be saved.
      sql.exec("CREATE TRIGGER interrupt_write BEFORE UPDATE ON packages BEGIN SELECT RAISE(ABORT, 'fixture interruption'); END");
      await assert.rejects(cache.setPackage(meta), /fixture interruption/);
      sql.exec('DROP TRIGGER interrupt_write');
      assert.equal(sql.prepare("SELECT COUNT(*) FROM packages").pluck().get(), 1);
      assert.equal(sql.prepare("SELECT package_name FROM watchlist").pluck().get(), name);
      assert.deepEqual(sql.pragma('foreign_key_check'), []);
      // Explicit public check is allowed, but must not adopt the old private watch or report.
      await engine.checkPackage(name);
      assert.deepEqual(requests, [registry + '/' + name]);
      assert.deepEqual(await engine.getWatchlist(), []);
      assert.deepEqual(await cache.getStalePackages(), []);
      assert.equal((await engine.getCheckHistory())[0].packageName, name);
      assert.equal(sql.prepare(`SELECT COUNT(*) FROM scoped_watchlist w JOIN scoped_packages p ON p.name = w.package_name
        JOIN scoped_security_reports r ON r.package_name = p.name JOIN scoped_package_versions v ON v.package_name = p.name
        WHERE r.overall_score = 90 AND p.registry_data LIKE '%legacy.test%'`).pluck().get(), 1);
      assert.deepEqual(sql.prepare('SELECT package_name FROM watchlist').all(), []);
      assert.deepEqual(sql.prepare("SELECT name FROM packages WHERE ttl_until < datetime('now')").all(), []);
      assert.deepEqual(sql.pragma('foreign_key_check'), []);
      await engine.addToWatchlist(name);
      assert.deepEqual(await engine.getWatchlist(), [name]);
    } finally { db.close(); }
  });

  it('checks metadata identity before caching a registry response or a watch refresh', async () => {
    const good = metadata();
    for (const wrong of [{ name: 'unrelated-package' }, { version: next }]) {
      meta = { ...good, versions: { ...good.versions, [version]: { ...good.versions[version], ...wrong } } };
      await assert.rejects(engine.checkPackage(name, { deep: true }), /matching published manifest/);
      assert.equal(await engine.refreshPackage(name), false);
    }
    assert.ok(requests.every(url => url === registry + '/' + name));
    meta = good;
    assert.equal((await engine.checkPackage(name)).security.staticScan?.packageName, name);
    assert.equal(requests.length, 5);
  });

  it('accepts legacy manifests without a repeated package name', async () => {
    const { name: _omitted, ...release } = meta.versions[version];
    meta = JSON.parse(JSON.stringify({ ...meta, versions: { [version]: release } }));
    const result = await engine.checkPackage(name);
    assert.equal(result.security.staticScan?.packageName, name);
    assert.equal(result.security.staticScan?.version, version);
    assert.equal((await engine.checkPackage(name)).cachedAt, null);
    assert.equal(requests.length, 1);
  });

  it('retries unavailable content on the next explicit deep check, even after restart', async t => {
    t.mock.method(NpmRegistryClient.prototype, 'downloadTarball').mock.mockImplementationOnce(async () => {
      throw new NpmRegistryError('not yet available', 404);
    });
    const first = await engine.checkPackage(name, { deep: true });
    assert.equal(first.security.overallLevel, SecurityLevel.Unknown);
    engine.close();
    engine = open();
    assert.equal((await engine.checkPackage(name)).security.staticScan?.contentScan?.status, 'failed');
    assert.equal(requests.length, 1);
    for (const options of [{ localFirst: true }, { deep: true }]) {
      const result = await engine.checkPackage(name, options);
      assert.equal(result.security.staticScan?.contentScan?.status, 'complete');
    }
    assert.deepEqual(requests, [registry + '/' + name, registry + '/' + version + '.tgz']);
  });

  it('retries failed downloads even when their optional finding is disabled', async t => {
    engine.setRuleEnabled('content-scan-unavailable', false);
    t.mock.method(NpmRegistryClient.prototype, 'downloadTarball').mock.mockImplementationOnce(async () => {
      throw new NpmRegistryError('offline', 503);
    });
    const first = await engine.checkPackage(name, { deep: true });
    assert.equal(first.security.staticScan?.findings.length, 0);
    assert.equal(first.security.staticScan?.contentScan?.status, 'failed');
    assert.equal((await engine.checkPackage(name, { deep: true })).security.staticScan?.contentScan?.status, 'complete');
  });

  for (const mode of ['watchlist', 'force']) it('preserves deep coverage on an unchanged ' + mode + ' refresh', async () => {
    meta = metadata(registry, other);
    const first = await engine.checkPackage(name, { deep: true });
    assert.equal(first.security.staticScan?.contentScan?.status, 'failed');
    if (mode === 'force') await engine.checkPackage(name, { forceRefresh: true });
    else assert.equal(await engine.refreshPackage(name), true);
    const again = await engine.checkPackage(name);
    assert.equal(again.security.staticScan?.contentScan?.status, 'failed');
    assert.equal(again.security.overallLevel, first.security.overallLevel);
    assert.equal(requests.filter(url => url.endsWith('.tgz')).length, 1);
  });

  it('defers renewed archive coverage after a watch refresh changes the manifest', async () => {
    await engine.checkPackage(name, { deep: true });
    meta = metadata(registry, other);
    assert.equal(await engine.refreshPackage(name), true);
    assert.equal(requests.filter(url => url.endsWith('.tgz')).length, 1);
    const result = await engine.checkPackage(name);
    assert.equal(result.security.staticScan?.contentScan?.status, 'failed');
    assert.equal(requests.filter(url => url.endsWith('.tgz')).length, 2);
  });

  it('invalidates a sibling report when refreshing a different release with changed metadata', async () => {
    assert.equal((await engine.checkPackage(name, { deep: true })).security.overallLevel, SecurityLevel.Safe);
    meta = metadata(registry, other, next);
    await engine.checkPackage(name, { forceRefresh: true });
    const result = await engine.checkPackage(name, { version, deep: true });
    assert.equal(result.security.staticScan?.contentScan?.status, 'failed');
    assert.ok(result.security.staticScan?.findings.some(f => f.ruleId === 'content-integrity-mismatch'));
  });

  it('does not revive a cached package after the registry returns a forced 404', async t => {
    await engine.checkPackage(name);
    t.mock.method(NpmRegistryClient.prototype, 'getPackageMetadata', async () => {
      throw new NpmRegistryError('removed', 404);
    });
    assert.equal((await engine.checkPackage(name, { forceRefresh: true })).exists, false);
    assert.equal((await engine.checkPackage(name)).exists, false);
  });

  it('propagates cancellation after registry resolution before writing the watch refresh', async t => {
    const controller = new AbortController();
    t.mock.method(NpmRegistryClient.prototype, 'getPackageMetadata').mock.mockImplementationOnce(async () => {
      controller.abort();
      return metadata(registry, other);
    });
    await assert.rejects(engine.refreshPackage(name, { signal: controller.signal }), { name: 'AbortError' });
    const result = await engine.checkPackage(name, { deep: true });
    assert.equal(result.security.staticScan?.contentScan?.status, 'complete');
    assert.equal(requests[0], registry + '/' + name);
  });

  it('never lets CLI check --refresh fall back to cached success after a registry outage', async () => {
    await engine.checkPackage(name);
    const mock = 'data:text/javascript,' + encodeURIComponent("globalThis.fetch = async () => new Response(null, {status: 503});");
    const command = fileURLToPath(new URL('../src/cli/cli.ts', import.meta.url));
    const result = spawnSync(process.execPath, ['--import', 'tsx', '--import', mock, command, '--db', join(dir, 'cache.db'),
      'check', '--refresh', '--json', name], {
      encoding: 'utf8', timeout: 30_000, env: { ...process.env, HOME: dir, USERPROFILE: dir,
        NPM_SAFE_COMMAND_LOG: join(dir, 'commands.jsonl'), OPENAI_API_KEY: '', ANTHROPIC_API_KEY: '', GEMINI_API_KEY: '', GOOGLE_API_KEY: '' },
    });
    assert.equal(result.status, 2, result.stderr);
    const [entry] = JSON.parse(result.stdout);
    assert.equal(entry.ok, false);
    assert.match(entry.error, /503/);
  });

  it('enforces cached partial coverage in CLI ci even when the current request omits --deep', async () => {
    const scan = (await engine.checkPackage(name, { deep: true })).security.staticScan!;
    const ruleId = 'content-source-reference', filePath = 'package/index.js';
    const fileSha256 = 'a'.repeat(64), referenceSha256 = 'b'.repeat(64);
    const dbPath = join(dir, 'cache.db');
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'fixture', dependencies: { [name]: version } }));
    for (const status of ['partial', 'complete'] as const) {
      const db = new DatabaseManager(dbPath);
      try {
        await new CacheManager(db).setSecurityReport({
          ...scan, score: 85, overallLevel: SecurityLevel.Suspicious,
          findings: [{ ruleId, ruleName: 'Fixture', message: 'Fixture', category: FindingCategory.Informational,
            severity: Severity.High, filePath, sourceReference: { sha256: referenceSha256, fileSha256,
              release: name + '@' + version, advisory: 'fixture', matchedAnchors: 3, totalAnchors: 4 } }],
          contentScan: { ...scan.contentScan!, status, truncated: status === 'partial',
            verifiedSourceReferences: [{ ruleId, filePath, fileSha256, referenceSha256 }] },
        }, meta);
      } finally { db.close(); }
      const result = runOfflineCli(['--db', dbPath, 'ci', '--dir', dir, '--json'], dir, {});
      const report = JSON.parse(result.stdout);
      assert.equal(report.deep, false);
      assert.equal(report.packages[0].level, 'suspicious');
      assert.equal(report.packages[0].deepScanStatus, status);
      assert.equal(result.status, status === 'partial' ? 2 : 0, result.stderr);
      assert.equal(report.summary.deepIncomplete, status === 'partial' ? 1 : 0);
    }
  });

  it('never reuses a different registry’s metadata or reports in a shared database', async () => {
    await engine.checkPackage(name, { deep: true });
    await engine.addToWatchlist(name);
    engine.close();
    const privateBase = 'https://registry.test/team';
    engine = open(privateBase);
    assert.deepEqual(await engine.getWatchlist(), []);
    meta = metadata(privateBase, other);
    const second = await engine.checkPackage(name, { deep: true });
    assert.equal(second.registryInfo?.description, privateBase);
    assert.equal(second.security.staticScan?.contentScan?.status, 'failed');
    await engine.addToWatchlist(name);
    engine.close();
    engine = open(privateBase + '/');
    assert.deepEqual(await engine.getWatchlist(), [name]);
    await engine.removeFromWatchlist(name);
    engine.close();
    engine = open();
    assert.deepEqual(await engine.getWatchlist(), [name]);
    assert.equal((await engine.checkPackage(name)).security.overallLevel, SecurityLevel.Safe);
    assert.equal(requests.length, 4);
  });

  it('scopes stale names and metadata-model reports to registry path and scan inputs', async () => {
    const db = new DatabaseManager(join(dir, 'cache.db'));
    try {
      const team = 'https://registry.test/team';
      const cache = new CacheManager(db, { registryUrl: team });
      const sibling = new CacheManager(db, { registryUrl: team + '-other' });
      const source = metadata(team);
      await cache.setPackage(source);
      await cache.setLlmScanReport(name, version, { enabled: true, summary: 'fixture' }, source);
      assert.equal((await cache.getLlmScanReport(name, version, source))?.summary, 'fixture');
      assert.equal(await cache.getLlmScanReport(name, version, { ...source, readme: 'changed' }), null);
      assert.equal(await sibling.getLlmScanReport(name, version, source), null);
      await cache.expirePackage(name);
      assert.deepEqual(await cache.getStalePackages(), [name]);
      assert.deepEqual(await sibling.getStalePackages(), []);
      assert.deepEqual(await new CacheManager(db).getStalePackages(), []);
    } finally { db.close(); }
  });
});

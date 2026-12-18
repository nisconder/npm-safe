import assert from 'node:assert/strict';
import { it } from 'node:test';
import { NpmRegistryClient } from '../src/registry/client.js';
import { StaticAnalyzer } from '../src/scanner/static-rules.js';
import { RefreshScheduler } from '../src/scheduler/refresh-scheduler.js';
import { TokenBucket } from '../src/scheduler/rate-limiter.js';
import { DatabaseManager } from '../src/store/database.js';
import { CacheManager } from '../src/store/cache-manager.js';

it('preserves static refresh and records one failed optional review when its cache write fails once', async t => {
  const client = new NpmRegistryClient({ baseUrl: 'https://registry.npmjs.org' });
  const db = new DatabaseManager(':memory:');
  const cache = new CacheManager(db);
  const limiter = new TokenBucket();
  t.after(() => { limiter.dispose(); db.close(); });
  const name = 'test-example', version = '1.0.0';
  t.mock.method(client, 'getPackageMetadata', async () => ({
    name, 'dist-tags': { latest: version }, versions: { [version]: { name, version } },
  }));
  const scan = t.mock.fn(async () => ({ enabled: true }));
  const scheduler = new RefreshScheduler(client, cache, limiter, new StaticAnalyzer(), { scan, testConnection: async () => true });
  const write = t.mock.method(cache, 'setLlmScanReport');
  write.mock.mockImplementationOnce(async () => { throw new Error('review persistence failed'); });
  assert.equal(await scheduler.refreshPackage(name), true);
  assert.equal(scan.mock.callCount(), 1);
  assert.equal(write.mock.callCount(), 2);
  assert.equal((await cache.getLlmScanReport(name, version))?.reason, 'review persistence failed');
  assert.equal((await cache.getSecurityReport(name, version))?.score, 100);
});

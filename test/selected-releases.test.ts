import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseManager, CacheManager, NpmSafeEngine } from '../src/index.js';
import { registryMetadata, runOfflineCli } from './helpers/run-cli.js';
import { resolvePackageVersion } from '../src/registry/package-version.js';

const name = '@team/widget';
const metadata = registryMetadata(name, ['1.0.0', '1.2.0', '2.0.0'], {
  'dist-tags': { latest: '2.0.0', previous: '1.0.0' },
});
const specs = [name + '@previous', name + '@>=1 <2', name, name + '@1.0.0'];

function session(t: import('node:test').TestContext) {
  const home = mkdtempSync(join(tmpdir(), 'npm-safe-selected-'));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const db = join(home, 'cache.db'), requests = join(home, 'requests.jsonl');
  const run = (...args: string[]) => runOfflineCli(['--db', db, ...args], home, { [name]: metadata }, requests);
  return { home, db, requests, run };
}

test('check, shorthand, file input and saved history keep selected scoped releases', async t => {
  const { run, db, home, requests } = session(t);
  const single = run('--json', specs[0]);
  assert.equal(single.status, 0, single.stderr);
  assert.equal(JSON.parse(single.stdout).latestVersion, '1.0.0');
  const list = join(home, 'specs.txt');
  writeFileSync(list, specs.slice(0, 2).join('\n'));
  const batch = run('check', '--file', list, ...specs.slice(2), '--concurrency', '1', '--json');
  assert.equal(batch.status, 0, batch.stderr);
  const rows = JSON.parse(batch.stdout);
  assert.deepEqual(rows.map((row: any) => row.name), specs);
  assert.deepEqual(rows.map((row: any) => row.result.latestVersion), ['1.0.0', '1.2.0', '2.0.0', '1.0.0']);
  assert.deepEqual(readFileSync(requests, 'utf8').trim().split('\n').map(line => JSON.parse(line).name), [name]);
  const store = new DatabaseManager(db);
  try {
    const history = await new CacheManager(store).getHistory();
    assert.deepEqual(history.map(r => r.version), ['1.0.0', '2.0.0', '1.2.0', '1.0.0', '1.0.0']);
    assert.ok(history.every(r => r.packageName === name));
  } finally { store.close(); }
});

test('reject invalid selectors before a batch makes requests or saves raw input', t => {
  const { run, requests, home } = session(t);
  for (const args of [['check', name, name + '@'], ['report', name, 'pkg@https://token.invalid/a.tgz'], ['check', name + '@  ']]) {
    const result = run(...args);
    assert.equal(result.status, 1);
    assert.doesNotMatch(result.stderr, /token\.invalid|node:internal/);
  }
  assert.equal(existsSync(requests), false);
  assert.equal(existsSync(join(home, '.npm-safe', 'last-batch.json')), false);
});

test('a missing version fails without selecting latest or printing a stack trace', t => {
  const { run } = session(t);
  const check = run('check', name + '@7.0.0');
  assert.equal(check.status, 1);
  assert.match(check.stderr, /no published version matching "7.0.0"/);
  assert.doesNotMatch(check.stderr, /node:internal|2\.0\.0/);
});

test('report --batch preserves deep coverage and errors without a registry, a database or a new scan', t => {
  const { run, home } = session(t);
  const batch = run('check', specs[0], name + '@7.0.0', '--deep', '--json');
  assert.equal(batch.status, 2, batch.stderr);
  const rows = JSON.parse(batch.stdout);
  assert.equal(rows[0].result.security.staticScan.contentScan.status, 'failed');
  assert.equal(rows[1].ok, false);
  const log = join(home, 'replay.log');
  const replay = runOfflineCli(['--db', home, 'report', '--batch'], home, {}, log);
  assert.equal(replay.status, 0, replay.stderr);
  assert.deepEqual(JSON.parse(replay.stdout).packages, rows);
  assert.equal(existsSync(log), false);
  for (const arg of ['--deep', '--local-first', 'other', '--file=another.txt']) {
    assert.equal(run('report', '--batch', arg).status, 1);
  }
  const csv = run('report', specs[0], '--format', 'csv', '--deep');
  assert.equal(csv.status, 0, csv.stderr);
  assert.ok(csv.stdout.includes(name + ',1.0.0,unknown,'));
});

test('a numeric tag cannot redirect a pin or replace an unavailable build with a sibling', () => {
  const releases = registryMetadata(name, ['1.0.0', '1.0.0+build', '2.0.0']);
  const meta = { ...releases, 'dist-tags': { latest: '2.0.0', '1.0.0': '2.0.0' } };
  assert.equal(resolvePackageVersion(meta, '1.0.0'), '1.0.0');
  assert.equal(resolvePackageVersion(meta, 'v1.0.0+build'), '1.0.0+build');
  assert.throws(() => resolvePackageVersion(meta, '1.0.0+missing'), /no published version/);
});

test('SDK batch, pinned checks and desktop preflight use the same selector rules', async t => {
  const engine = new NpmSafeEngine({ dbPath: ':memory:' });
  t.after(() => engine.close());
  // Node 20.12 exposes fetch through an accessor, which mock.method cannot replace.
  const original = globalThis.fetch;
  t.after(() => { globalThis.fetch = original; });
  globalThis.fetch = async input => decodeURIComponent(new URL(input instanceof Request ? input.url : input).pathname.slice(1)) === name
    ? Response.json(metadata) : new Response(null, { status: 404 });
  const rows = await engine.checkPackages(specs);
  assert.deepEqual(rows.map(r => r.result?.latestVersion), ['1.0.0', '1.2.0', '2.0.0', '1.0.0']);
  await assert.rejects(engine.checkPackage(specs[0], { version: '2.0.0' }), /selector/i);
  assert.equal((await engine.assessInstallRisk(name + '@^1', 'web', 'npm')).version, '1.2.0');
  await assert.rejects(engine.assessInstallRisk(name + '@', 'web', 'npm'));
});

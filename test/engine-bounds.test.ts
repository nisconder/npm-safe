import { it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { NpmSafeEngine, type CheckResult } from '../src/index.js';
import { mockFetch } from './helpers/mock-fetch.js';

function open(t: import('node:test').TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'sdk-bounds-'));
  const engine = new NpmSafeEngine({
    dbPath: ':memory:', proxy: '', rulesDir: join(dir, 'rules'), rulesConfigPath: join(dir, 'rules.json'),
    llmConfigPath: join(dir, 'llm.json'), rateLimit: 100, rateLimitBurst: 20,
  });
  t.after(() => { engine.close(); rmSync(dir, { recursive: true, force: true }); });
  return engine;
}

it('cancels oversized GitHub JSON during a chunked read, even if cancellation rejects', async t => {
  const engine = open(t);
  let cancelled = false;
  const slab = new Uint8Array(1024 * 1024);
  const fetch = mockFetch(t, async () => new Response(new ReadableStream({
    pull(controller) { controller.enqueue(slab); },
    cancel() { cancelled = true; throw new Error('late transport failure'); },
  })));
  await assert.rejects(engine.assessInstallRisk('https://github.com/acme/library'), /5 MiB/);
  assert.equal(fetch.mock.callCount(), 1);
  assert.ok(cancelled);
});

it('bounds declared GitHub JSON without pulling or parsing it', async t => {
  const engine = open(t);
  let cancelled = false;
  mockFetch(t, async () => new Response(new ReadableStream({
    pull() { assert.fail('unexpected read'); },
    cancel() { cancelled = true; },
  }, { highWaterMark: 0 }), { headers: { 'content-length': String(5 * 1024 * 1024 + 1) } }));
  await assert.rejects(engine.assessInstallRisk('https://github.com/acme/library'), /5 MiB/);
  assert.ok(cancelled);
});

it('reports exactly one batch progress event per success or failure in completion order', async t => {
  const engine = open(t);
  const events: Array<[string, number, number, boolean]> = [];
  t.mock.method(engine, 'checkPackage', async (name: string) => {
    if (name === 'slow') await new Promise(resolve => setImmediate(resolve));
    if (name === 'missing') throw new Error('offline');
    return { packageName: name } as CheckResult;
  });
  const items = await engine.checkPackages(['slow', 'missing', 'fast'], {
    concurrency: 2, onProgress: (i, n, entry) => events.push([entry.name, i, n, entry.ok]),
  });
  assert.deepEqual(events, [['missing',1,3,false],['fast',2,3,true],['slow',3,3,true]]);
  assert.deepEqual(items.map(e => e.name), ['slow','missing','fast']);
  assert.equal(items[1].error, 'offline');
});

it('does not reclassify callback errors or count a completed package twice', async t => {
  const engine = open(t);
  t.mock.method(engine, 'checkPackage', async () => ({} as CheckResult));
  let progress = 0;
  await assert.rejects(engine.checkPackages(['one'], {
    onProgress() { progress++; throw new Error('broken callback'); },
  }), /broken callback/);
  assert.equal(progress, 1);
});

it('aborts between packages without reporting progress for unstarted work', async t => {
  const engine = open(t), c = new AbortController();
  const check = t.mock.method(engine, 'checkPackage', async () => ({} as CheckResult));
  let progress = 0;
  await assert.rejects(engine.checkPackages(['one', 'two'], {
    signal: c.signal, concurrency: 1, onProgress(i) { progress = i; c.abort(); },
  }), { name: 'AbortError' });
  assert.equal(progress, 1);
  assert.equal(check.mock.callCount(), 1);
});

it('never returns sparse success arrays when concurrency is not a number', async t => {
  const engine = open(t);
  const check = t.mock.method(engine, 'checkPackage', async () => ({} as CheckResult));
  await assert.rejects(engine.checkPackages(['one', 'two'], { concurrency: NaN }), /concurrency/);
  assert.equal(check.mock.callCount(), 0);
});

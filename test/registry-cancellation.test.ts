import assert from 'node:assert/strict';
import { it } from 'node:test';
import { NpmRegistryClient } from '../src/registry/client.js';

it('normalizes backoff cancellation to the same DOMException as in-flight requests', async t => {
  const controller = new AbortController();
  const client = new NpmRegistryClient({ baseUrl: 'https://registry.example.invalid', proxy: '' });
  const request = t.mock.method(globalThis, 'fetch', async () => {
    setImmediate(() => controller.abort());
    return new Response(null, { status: 503 });
  });
  await assert.rejects(client.getPackageMetadata('fixture', { signal: controller.signal }), (error: unknown) =>
    error instanceof DOMException && error.name === 'AbortError' && error.message === 'The operation was aborted.');
  assert.equal(request.mock.callCount(), 1);
});

it('releases an oversized response without consuming its body or retrying', async t => {
  const registry = 'https://registry.example.invalid';
  const client = new NpmRegistryClient({ baseUrl: registry, proxy: '' });
  let cancelled = 0;
  const fetch = t.mock.method(globalThis, 'fetch', async () =>
    new Response(new ReadableStream({ cancel() { cancelled++; } }), { headers: { 'content-length': '25' } }));
  await assert.rejects(client.downloadTarball(registry + '/a', 24), /25 bytes/);
  assert.equal(fetch.mock.callCount(), 1);
  assert.equal(cancelled, 1);
});

it('releases failed HTTP responses before backing off', async t => {
  const controller = new AbortController();
  const client = new NpmRegistryClient({ baseUrl: 'https://registry.example.invalid', proxy: '' });
  let cancelled = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    setImmediate(() => controller.abort());
    return new Response(new ReadableStream({ cancel() { cancelled++; } }), { status: 503 });
  });
  await assert.rejects(client.getPackageMetadata('fixture', { signal: controller.signal }), { name: 'AbortError' });
  assert.equal(cancelled, 1);
});

it('rejects invalid size limits or credentials before attempting a tarball download', async t => {
  const registry = 'https://registry.example.invalid';
  const client = new NpmRegistryClient({ baseUrl: registry, proxy: '' });
  const fetch = t.mock.method(globalThis, 'fetch', async () => new Response());
  for (const limit of [NaN, -1, Infinity, 1.25]) {
    await assert.rejects(client.downloadTarball(registry + '/file', limit), /limit/);
  }
  await assert.rejects(client.downloadTarball('https://example@registry.example.invalid/file'), /URL is invalid/);
  assert.equal(fetch.mock.callCount(), 0);
});

it('stops an oversized body without a declared content length at the first excess byte', async t => {
  const registry = 'https://registry.example.invalid';
  const client = new NpmRegistryClient({ baseUrl: registry, proxy: '' });
  let cancelled = 0;
  const fetch = t.mock.method(globalThis, 'fetch', async () =>
    new Response(new ReadableStream({
      start(controller) { for (const size of [0, 20, 4, 1]) controller.enqueue(new Uint8Array(size)); },
      cancel() { cancelled++; },
    })));
  await assert.rejects(client.downloadTarball(registry + '/file', 24), /24-byte/);
  assert.equal(cancelled, 1);
  assert.equal(fetch.mock.callCount(), 1);
});

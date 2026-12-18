import type { TestContext } from 'node:test';

export function mockFetch(t: TestContext, handler: typeof globalThis.fetch) {
  // Node 20.12 installs fetch as a method only after the first read.
  void globalThis.fetch;
  return t.mock.method(globalThis, 'fetch', handler);
}

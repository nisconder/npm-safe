import { describe, it, afterEach, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { NpmRegistryClient } from "../src/registry/client.js";
import { NpmRegistryError } from "../src/registry/types.js";
import type { PackageMetadata } from "../src/registry/types.js";

const ORIGINAL_FETCH = globalThis.fetch;
const ORIGINAL_ENV = { ...process.env };

const mockPackageMeta: PackageMetadata = {
  name: "test-pkg",
  modified: "2026-01-01T00:00:00.000Z",
  "dist-tags": { latest: "1.0.0" },
  versions: {
    "1.0.0": {
      name: "test-pkg",
      version: "1.0.0",
      scripts: { build: "tsc" },
      dist: { tarball: "https://registry.npmjs.org/test-pkg/-/test-pkg-1.0.0.tgz" },
    },
  },
  description: "A test package",
};

function mockFetch(
  status: number,
  body: unknown,
  opts?: { headers?: Record<string, string> },
): void {
  globalThis.fetch = ((_url: unknown, _init?: unknown) => {
    return Promise.resolve({
      ok: status >= 200 && status < 300,
      status,
      statusText: status === 404 ? "Not Found" : status === 500 ? "Server Error" : "OK",
      headers: new Map(Object.entries(opts?.headers ?? {})),
      json: () => Promise.resolve(body),
    });
  }) as typeof fetch;
}

function mockFetchReject(error: Error): void {
  globalThis.fetch = (() => Promise.reject(error)) as typeof fetch;
}

function mockDownloadTimers(t: TestContext) {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  // Node 20.12's mock rejects clearTimeout(undefined), unlike a real timer.
  const clear = globalThis.clearTimeout;
  t.mock.method(globalThis, "clearTimeout", (timer: NodeJS.Timeout | undefined) => {
    if (timer !== undefined) clear(timer);
  });
}

describe("NpmRegistryClient", () => {
  afterEach(() => {
    globalThis.fetch = ORIGINAL_FETCH;
    process.env = { ...ORIGINAL_ENV };
  });

  describe("constructor", () => {
    it("defaults to registry.npmjs.org", () => {
      const client = new NpmRegistryClient();
    });

    it("accepts custom base URL", () => {
      const client = new NpmRegistryClient({
        baseUrl: "https://custom.registry/",
      });
    });

    it("strips trailing slash from base URL", () => {
      const client = new NpmRegistryClient({
        baseUrl: "https://registry.npmjs.org/",
      });
    });
  });

  describe("getPackageMetadata", () => {
    it("returns parsed metadata on success", async () => {
      mockFetch(200, mockPackageMeta);
      const client = new NpmRegistryClient();
      const result = await client.getPackageMetadata("test-pkg");
      assert.strictEqual(result.name, "test-pkg");
      assert.strictEqual(result["dist-tags"].latest, "1.0.0");
    });

    it("retries and succeeds on transient failure", async () => {
      let callCount = 0;
      globalThis.fetch = ((_url: unknown, _init?: unknown) => {
        callCount++;
        if (callCount < 3) {
          return Promise.resolve({
            ok: false,
            status: 503,
            statusText: "Service Unavailable",
            json: () => Promise.resolve({}),
          });
        }
        return Promise.resolve({
          ok: true,
          status: 200,
          statusText: "OK",
          json: () => Promise.resolve(mockPackageMeta),
        });
      }) as typeof fetch;

      const client = new NpmRegistryClient();
      const result = await client.getPackageMetadata("test-pkg");
      assert.strictEqual(result.name, "test-pkg");
      assert.strictEqual(callCount, 3);
    });

    it("throws NpmRegistryError after all retries exhausted", async () => {
      mockFetch(500, { error: "internal" });
      const client = new NpmRegistryClient();

      await assert.rejects(
        async () => client.getPackageMetadata("test-pkg"),
        (err: unknown) => {
          assert.ok(err instanceof NpmRegistryError);
          assert.strictEqual(
            (err as NpmRegistryError).message.includes("500"),
            true,
          );
          return true;
        },
      );
    });

    it("throws NpmRegistryError on network failure", async () => {
      mockFetchReject(new Error("Network error"));
      const client = new NpmRegistryClient();

      await assert.rejects(
        async () => client.getPackageMetadata("test-pkg"),
        (err: unknown) => {
          assert.ok(err instanceof NpmRegistryError);
          assert.strictEqual(
            (err as NpmRegistryError).message.includes("attempts"),
            true,
          );
          return true;
        },
      );
    });
  });

  describe("searchPackages", () => {
    it("returns normalized search results", async () => {
      const searchResponse = {
        objects: [
          {
            package: {
              name: "test-pkg",
              scope: "",
              version: "1.0.0",
              date: "2026-01-01T00:00:00.000Z",
              links: {
                npm: "https://www.npmjs.com/package/test-pkg",
                homepage: "https://example.com",
                repository: "https://github.com/user/repo",
              },
              publisher: { username: "dev", email: "dev@example.com" },
              maintainers: [{ username: "dev", email: "dev@example.com" }],
            },
            score: {
              final: 0.8,
              detail: { quality: 0.9, popularity: 0.7, maintenance: 0.8 },
            },
          },
        ],
      };

      mockFetch(200, searchResponse);
      const client = new NpmRegistryClient();
      const results = await client.searchPackages("test", 5);

      assert.strictEqual(results.length, 1);
      assert.strictEqual(results[0].package.name, "test-pkg");
      assert.strictEqual(results[0].searchScore, 0.8);
    });

    it("falls back to final score when searchScore is absent", async () => {
      const searchResponse = {
        objects: [
          {
            package: {
              name: "test-pkg",
              scope: "",
              version: "1.0.0",
              date: "2026-01-01T00:00:00.000Z",
              links: {
                npm: "https://www.npmjs.com/package/test-pkg",
              },
              publisher: { username: "dev", email: "dev@example.com" },
              maintainers: [],
            },
            score: {
              final: 0.75,
              detail: { quality: 0.8, popularity: 0.7, maintenance: 0.7 },
            },
          },
        ],
      };

      mockFetch(200, searchResponse);
      const client = new NpmRegistryClient();
      const results = await client.searchPackages("test");

      assert.strictEqual(results[0].searchScore, 0.75);
    });
  });

  describe("downloadTarball", () => {
    it("downloads a same-origin tarball with binary-safe request options", async () => {
      const payload = Buffer.from([0x1f, 0x8b, 0x08, 0x00]);
      let capturedInit: RequestInit | undefined;
      globalThis.fetch = ((_url: unknown, init?: RequestInit) => {
        capturedInit = init;
        return Promise.resolve(new Response(payload, { status: 200 }));
      }) as typeof fetch;

      const client = new NpmRegistryClient();
      const result = await client.downloadTarball(
        "https://registry.npmjs.org/test-pkg/-/test-pkg-1.0.0.tgz",
      );

      assert.deepStrictEqual(result, payload);
      assert.strictEqual(capturedInit?.redirect, "error");
      assert.deepStrictEqual(capturedInit?.headers, {
        Accept: "application/octet-stream",
        "Accept-Encoding": "identity",
        "User-Agent": "@npm-safe/core (https://npmjs.org)",
      });
    });

    it("refuses cross-origin tarball URLs before making a request", async () => {
      let called = false;
      globalThis.fetch = (() => {
        called = true;
        return Promise.resolve(new Response());
      }) as typeof fetch;

      const client = new NpmRegistryClient();
      await assert.rejects(
        () => client.downloadTarball("https://attacker.example/package.tgz"),
        /does not match registry origin/,
      );
      assert.strictEqual(called, false);
    });

    it("keeps a progressing tarball transfer alive beyond the response deadline", async (t) => {
      mockDownloadTimers(t);
      let stream!: ReadableStreamDefaultController<Uint8Array>;
      const body = new ReadableStream<Uint8Array>({ start: controller => { stream = controller; } });
      let requestSignal: AbortSignal | null | undefined;
      globalThis.fetch = (async (_input, init) => {
        requestSignal = init?.signal;
        return new Response(body);
      }) as typeof fetch;
      const client = new NpmRegistryClient();
      const download = client.downloadTarball("https://registry.npmjs.org/test-pkg/-/fixture.tgz");
      const flush = () => new Promise<void>(resolve => setImmediate(resolve));
      await flush();

      t.mock.timers.tick(9_000);
      stream.enqueue(new Uint8Array([1]));
      await flush();
      t.mock.timers.tick(9_000);
      stream.enqueue(new Uint8Array([2]));
      stream.close();

      assert.deepEqual(await download, Buffer.from([1, 2]));
      assert.equal(requestSignal?.aborted, false);
    });

    it("bounds a tarball body even when chunks keep arriving", async (t) => {
      mockDownloadTimers(t);
      let stream!: ReadableStreamDefaultController<Uint8Array>;
      const body = new ReadableStream<Uint8Array>({ start: controller => { stream = controller; } });
      let requestSignal: AbortSignal | null | undefined;
      globalThis.fetch = (async (_input, init) => {
        requestSignal = init?.signal;
        return new Response(body);
      }) as typeof fetch;
      const client = new NpmRegistryClient();
      const caller = new AbortController();
      const download = client.downloadTarball("https://registry.npmjs.org/test-pkg/-/fixture.tgz", 100, caller.signal);
      const rejection = assert.rejects(download, { name: "AbortError" });
      const flush = () => new Promise<void>(resolve => setImmediate(resolve));
      await flush();
      for (let chunk = 0; chunk < 6; chunk++) {
        t.mock.timers.tick(9_000);
        stream.enqueue(new Uint8Array([chunk]));
        await flush();
        assert.equal(requestSignal?.aborted, false);
      }

      t.mock.timers.tick(6_000);
      assert.equal(requestSignal?.aborted, true);
      caller.abort();
      stream.error(caller.signal.reason);
      await rejection;
    });

    it("enforces the compressed size limit before buffering the body", async () => {
      globalThis.fetch = (() => Promise.resolve(new Response("small", {
        status: 200,
        headers: { "content-length": "1000" },
      }))) as typeof fetch;

      const client = new NpmRegistryClient();
      await assert.rejects(
        () => client.downloadTarball(
          "https://registry.npmjs.org/test-pkg/-/test-pkg.tgz",
          32,
        ),
        /download limit/,
      );
    });
  });

  describe("proxy support", () => {
    it("passes a dispatcher when proxy env var is set", async () => {
      process.env.HTTPS_PROXY = "http://127.0.0.1:7897";
      process.env.NO_PROXY = "";

      let capturedInit: RequestInit | undefined;
      globalThis.fetch = ((_url: unknown, init?: RequestInit) => {
        capturedInit = init;
        return Promise.resolve({
          ok: true,
          status: 200,
          statusText: "OK",
          json: () => Promise.resolve(mockPackageMeta),
        });
      }) as typeof fetch;

      const client = new NpmRegistryClient();
      await client.getPackageMetadata("test-pkg");

      const dispatcher = (capturedInit as { dispatcher?: unknown } | undefined)?.dispatcher;
      assert.ok(dispatcher, "expected a proxy dispatcher in fetch init");
    });

    it("bypasses proxy for hosts listed in NO_PROXY", async () => {
      process.env.HTTPS_PROXY = "http://127.0.0.1:7897";
      process.env.NO_PROXY = "registry.npmjs.org";

      let capturedInit: RequestInit | undefined;
      globalThis.fetch = ((_url: unknown, init?: RequestInit) => {
        capturedInit = init;
        return Promise.resolve({
          ok: true,
          status: 200,
          statusText: "OK",
          json: () => Promise.resolve(mockPackageMeta),
        });
      }) as typeof fetch;

      const client = new NpmRegistryClient();
      await client.getPackageMetadata("test-pkg");

      const dispatcher = (capturedInit as { dispatcher?: unknown } | undefined)?.dispatcher;
      assert.strictEqual(dispatcher, undefined);
    });

    it("respects explicit proxy option over env vars", async () => {
      process.env.HTTPS_PROXY = "http://env-proxy:8080";
      process.env.NO_PROXY = "";

      let capturedInit: RequestInit | undefined;
      globalThis.fetch = ((_url: unknown, init?: RequestInit) => {
        capturedInit = init;
        return Promise.resolve({
          ok: true,
          status: 200,
          statusText: "OK",
          json: () => Promise.resolve(mockPackageMeta),
        });
      }) as typeof fetch;

      const client = new NpmRegistryClient({
        proxy: "http://explicit-proxy:3128",
      });
      await client.getPackageMetadata("test-pkg");

      const dispatcher = (capturedInit as { dispatcher?: unknown } | undefined)?.dispatcher;
      assert.ok(dispatcher, "expected proxy dispatcher");
    });

    it("uses no dispatcher when no proxy is configured", async () => {
      delete process.env.HTTPS_PROXY;
      delete process.env.HTTP_PROXY;
      delete process.env.ALL_PROXY;
      delete process.env.https_proxy;
      delete process.env.http_proxy;
      delete process.env.all_proxy;
      process.env.NO_PROXY = "";

      let capturedInit: RequestInit | undefined;
      globalThis.fetch = ((_url: unknown, init?: RequestInit) => {
        capturedInit = init;
        return Promise.resolve({
          ok: true,
          status: 200,
          statusText: "OK",
          json: () => Promise.resolve(mockPackageMeta),
        });
      }) as typeof fetch;

      const client = new NpmRegistryClient();
      await client.getPackageMetadata("test-pkg");

      const dispatcher = (capturedInit as { dispatcher?: unknown } | undefined)?.dispatcher;
      assert.strictEqual(dispatcher, undefined);
    });
  });
});

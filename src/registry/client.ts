import { discard, readBody } from '../http.js';
/** HTTP client for the npm registry API v2 with timeout, retry, proxy, and origin-pinned tarballs. */

import { setTimeout as delay } from 'node:timers/promises';
import { ProxyAgent, type Dispatcher } from 'undici';
import { NpmRegistryError, type AbbreviatedVersion, type PackageMetadata, type SearchResult } from './types.js';

const REQUEST_TIMEOUT_MS = 10_000;
const TARBALL_BODY_TIMEOUT_MS = 60_000;
export const DEFAULT_MAX_TARBALL_BYTES = 20 * 1024 * 1024;
const MAX_ATTEMPTS = 3;

type SignalOption = { readonly signal?: AbortSignal };
type SearchBody = {
  readonly objects: ReadonlyArray<Omit<SearchResult, 'searchScore'> & { readonly searchScore?: number }>;
};
const abortError = (): DOMException => new DOMException('The operation was aborted.', 'AbortError');
const envProxyUrl = (): string | undefined =>
  ['HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'ALL_PROXY', 'all_proxy']
    .map((key) => process.env[key])
    .find((val) => val?.trim());

const parseUrl = (raw: string) => URL.canParse(raw) ? new URL(raw) : undefined;

class RegistryPolicyError extends NpmRegistryError {}

export const readLimitedBody = (response: Response, maxBytes: number, progress?: () => void) =>
  readBody(response, maxBytes, declared => new RegistryPolicyError(declared === undefined
    ? `Tarball exceeds the ${maxBytes}-byte download limit.`
    : `Tarball declares ${declared} bytes, above the ${maxBytes}-byte download limit.`), progress);

export class NpmRegistryClient {
  private readonly baseUrl: string;
  private readonly userAgent: string;
  private readonly proxyUrl?: string;
  private proxyAgent?: Dispatcher;
  private readonly noProxyHosts: ReadonlySet<string>;

  constructor(options?: { readonly baseUrl?: string; readonly userAgent?: string; readonly proxy?: string }) {
    const base = options?.baseUrl ?? 'https://registry.npmjs.org';
    this.baseUrl = base.endsWith('/') ? base.slice(0, -1) : base;
    this.userAgent = options?.userAgent ?? '@npm-safe/core (https://npmjs.org)';
    this.proxyUrl = options?.proxy ?? envProxyUrl();
    const rawNoProxy = process.env.NO_PROXY ?? process.env.no_proxy ?? '';
    this.noProxyHosts = new Set(rawNoProxy.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean));
  }

  private getDispatcher(url: string): Dispatcher | undefined {
    const host = this.proxyUrl && parseUrl(url)?.hostname.toLowerCase();
    if (!host || !this.proxyUrl || this.noProxyHosts.has('*')) return;
    for (const entry of this.noProxyHosts) {
      const base = entry.replace(/^\./, '');
      if (host === base || host.endsWith('.' + base)) return;
    }
    return this.proxyAgent ??= new ProxyAgent(this.proxyUrl);
  }
  close() {
    void this.proxyAgent?.close().catch(() => {});
    this.proxyAgent = undefined;
  }
  async getPackageMetadata(name: string, options?: SignalOption): Promise<PackageMetadata> {
    return this.request<PackageMetadata>(`${this.baseUrl}/${encodeURIComponent(name)}`, options?.signal);
  }
  async getVersionManifest(name: string, version: string, options?: SignalOption): Promise<AbbreviatedVersion> {
    const path = `${encodeURIComponent(name)}/${encodeURIComponent(version)}`;
    return this.request<AbbreviatedVersion>(`${this.baseUrl}/${path}`, options?.signal);
  }
  async searchPackages(query: string, size: number = 20, signal?: AbortSignal): Promise<SearchResult[]> {
    const qs = `text=${encodeURIComponent(query)}&size=${encodeURIComponent(String(size))}`;
    const body = await this.request<SearchBody>(`${this.baseUrl}/-/v1/search?${qs}`, signal);
    return body.objects.map((h) => ({ package: h.package, score: h.score, searchScore: h.searchScore ?? h.score.final }));
  }
  async downloadTarball(tarballUrl: string, maxBytes = DEFAULT_MAX_TARBALL_BYTES, signal?: AbortSignal): Promise<Buffer> {
    const target = parseUrl(tarballUrl), registry = parseUrl(this.baseUrl);
    if (!target || !registry || target.username || target.password) throw new RegistryPolicyError('Tarball URL is invalid.');
    if (target.origin !== registry.origin)
      throw new RegistryPolicyError(`Tarball origin ${target.origin} does not match registry origin ${registry.origin}.`);
    if (target.protocol !== 'https:' && target.protocol !== 'http:') throw new RegistryPolicyError('Tarball download requires HTTPS.');
    if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) throw new RegistryPolicyError('Invalid tarball download limit.');
    return this.request(target.href, signal, maxBytes);
  }

  private request<T>(url: string, signal?: AbortSignal): Promise<T>;
  private request(url: string, signal: AbortSignal | undefined, limit: number): Promise<Buffer>;
  private async request(url: string, signal?: AbortSignal, limit?: number): Promise<unknown> {
    const binary = limit !== undefined;
    const headers = { Accept: binary ? 'application/octet-stream' : 'application/json',
      'Accept-Encoding': binary ? 'identity' : 'gzip, deflate', 'User-Agent': this.userAgent };
    let lastError: unknown = null;
    for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
      if (signal?.aborted) throw abortError();
      let idleTimer: NodeJS.Timeout | undefined, bodyTimer: NodeJS.Timeout | undefined;
      let timeout = REQUEST_TIMEOUT_MS;
      try {
        if (attempt > 1) await delay(1_000 * 2 ** (attempt - 2), undefined, { signal });
        const controller = new AbortController();
        const armIdle = (): void => {
          clearTimeout(idleTimer);
          idleTimer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
        };
        armIdle();
        const dispatcher = this.getDispatcher(url);
        const init: RequestInit & { dispatcher?: Dispatcher } = {
          method: 'GET', headers, redirect: binary ? 'error' : 'follow',
          signal: signal ? AbortSignal.any([controller.signal, signal]) : controller.signal,
          ...(dispatcher ? { dispatcher } : {}),
        };
        const response = await fetch(url, init);
        if (!response.ok) {
          discard(response.body);
          const msg = `Registry request to ${url} failed: ${response.status} ${response.statusText}`;
          lastError = new NpmRegistryError(msg, response.status, response.statusText);
          continue;
        }
        if (!binary) return await response.json();
        armIdle();
        bodyTimer = setTimeout(() => {
          timeout = TARBALL_BODY_TIMEOUT_MS;
          controller.abort();
        }, TARBALL_BODY_TIMEOUT_MS);
        return await readLimitedBody(response, limit, armIdle);
      } catch (error) {
        if (signal?.aborted) throw abortError();
        if (error instanceof RegistryPolicyError) throw error;
        lastError = error instanceof Error && error.name === 'AbortError'
          ? new NpmRegistryError(`Registry request to ${url} timed out after ${timeout}ms.`)
          : error;
      } finally {
        clearTimeout(idleTimer);
        clearTimeout(bodyTimer);
      }
    }
    if (lastError instanceof NpmRegistryError) throw lastError;
    const detail = lastError instanceof Error ? `: ${lastError.message}` : '.';
    throw new NpmRegistryError(`Registry request to ${url} failed after ${MAX_ATTEMPTS} attempts${detail}`);
  }
}

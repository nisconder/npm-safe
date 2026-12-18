import { destination } from './transport.js';
import type { BrowserCookie, Location, StartupFlow } from './types.js';
import { fields, symbol, type Scope, type Value } from './values.js';

export type CookieText = Readonly<{ read: Location; encoding: BrowserCookie['encoding']; query?: boolean }>;

/** A fixed HTTP authority and the query delimiter must precede the read.
 * Content after the first fragment marker is never sent to a server. */
export function cookieQuery(parts: Value[]): Value | undefined {
  const index = parts.findIndex(v => v.cookieText);
  if (index < 0 || parts.some((v, i) => v.urlObject || i !== index && v.text === undefined)) return;
  const input = parts[index], cookieText = input.cookieText!;
  if (parts.every((v, i) => i === index || v.text === '')) return input;
  if (cookieText.query) return parts.slice(0, index).every(v => v.text === '') ? input : undefined;
  let prefix = '';
  for (const part of parts.slice(0, index)) {
    if (prefix.length + part.text!.length > 2048) return;
    prefix += part.text;
  }
  if (!/^https?:\/\/[^/?#]+/i.test(prefix) || !prefix.includes('?') || prefix.includes('#')) return;
  return { urlPrefix: prefix, cookieText: { ...cookieText, query: true } };
}

function fixedEndpoint(address: string | undefined): boolean {
  if (!address || !/^https?:\/\/[^/?#]+/i.test(address) || /[\s\\\x00-\x1F\x7F]/.test(address) ||
      destination(address, false) !== 'external') return false;
  const url = new URL(address);
  return !url.username && !url.password;
}

function options(init: Value, body: boolean): boolean {
  const props = fields(init);
  if (!props) return false;
  const method = props.has('method') ? props.get('method')?.text?.toUpperCase() : 'GET';
  if (!method || !(body ? /^(?:POST|PUT|PATCH)$/ : /^(?:GET|HEAD|POST|PUT|PATCH)$/).test(method)) return false;
  for (const [key, value] of props) {
    const text = value.text ?? '';
    if (key === 'method' || key === 'body' && body) continue;
    if (key === 'mode' && (text === 'cors' || text === 'no-cors' && /^(GET|HEAD|POST)$/.test(method))) continue;
    if (key === 'credentials' && /^(include|omit|same-origin)$/.test(text)) continue;
    if (key !== 'headers' || fields(value)?.size !== 1) return false;
    const [[name, field]] = value.properties!;
    if (name.toLowerCase() !== 'content-type' || !/^text\/plain(?:;\s*charset=utf-8)?$/i.test(field.text ?? '')) return false;
  }
  return true;
}

// Each browser pass owns one set of globals, shared by all its modules.
const binding = (name: string) => ({ ...symbol(name), truth: true });
export class BrowserContext {
  private readonly globals = {
    document: binding('browser-document'), window: binding('browser-window'), globalThis: binding('global'),
    fetch: binding('fetch'), encodeURIComponent: binding('encodeURIComponent'),
  };
  private valid = true;
  constructor() {
    for (const root of [this.globals.globalThis, this.globals.window])
      for (const [key, value] of Object.entries(this.globals)) root.overrides!.set(key, value);
  }
  bind(scope: Scope): void {
    for (const [key, value] of Object.entries(this.globals)) scope.set(key, value);
  }
  private isRoot(v: Value): boolean {
    const { document, window, globalThis } = this.globals;
    return v === document || v === window || v === globalThis;
  }
  typeOf(v: Value): string | undefined {
    if (!this.valid) return;
    if (v === this.globals.fetch || v === this.globals.encodeURIComponent) return 'function';
    if (this.isRoot(v)) return 'object';
    if (v.cookieText) return 'string';
  }
  mutate(v: Value): void { if (this.isRoot(v)) this.valid = false; }
  assign(key: string, v: Value): void {
    if ((key === 'fetch' || key === 'encodeURIComponent') && v === this.globals[key]) this.valid = false;
    if (['document', 'window', 'globalThis'].includes(key)) this.mutate(v);
  }
  request(callee: Value, args: Value[], startupPath: readonly string[], at: Location): StartupFlow | undefined {
    if (!this.valid || callee !== this.globals.fetch || args.length < 1 || args.length > 2) return;
    const [url, init] = args;
    const query = url.cookieText?.query, input = query ? url.cookieText : init?.properties?.get('body')?.cookieText;
    if (url.urlObject || !input || !query && input.query || init && !options(init, !query) ||
        !fixedEndpoint(query ? url.urlPrefix : url.text)) return;
    return {
      phase: 'module', startupPath, destination: 'external',
      inputs: [{ ...input.read, kind: 'browser-cookie' }],
      browserCookie: { client: 'fetch', field: query ? 'query' : 'body', encoding: input.encoding },
      sink: { ...at, kind: 'http' },
    };
  }
}

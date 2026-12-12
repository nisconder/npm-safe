import { posix } from 'node:path';
import { delimiterPairs } from './network-flow-expression.js';
import { globalReferenceCheck } from './source-bindings.js';
import { boundedSourceLimit, tokenizeSourceDetailed, type SourceToken } from './source-tokens.js';

const CODE = /\.(?:js|cjs)$/;
const SAFE = /^[\w@./-]+$/;
const MAX_DEPTH = 6;
const MAX_VISITS = 48;
const MAX_IMPORTS = 64;
const MAX_TOKENS = 8192;

function ordinary(path: string): boolean {
  return path.length > 0 && path.length <= 512 && SAFE.test(path) && !path.startsWith('/') &&
    !path.split('/').some(part => !part || part === '.' || part.endsWith('.') || part.toLowerCase() === 'node_modules');
}

/** Archive-only subset of LOAD_AS_FILE / LOAD_AS_DIRECTORY. Never consult the host filesystem. */
export function resolveLocalRequire(from: string, request: string, files: ReadonlySet<string>,
  ambiguous: (name: string) => boolean = () => false): string | undefined {
  if (!ordinary(from) || !files.has(from) || !CODE.test(from) || request.length > 512 ||
      !/^\.\.?\//.test(request) || !SAFE.test(request) || /(?:^|\/)node_modules(?:\/|$)/i.test(request)) return;
  const target = posix.join(posix.dirname(from), request).replace(/\/$/, '');
  if (!ordinary(target)) return;
  const directory = /\/(?:\.{1,2})?$/.test(request);
  if (!directory) {
    if (ambiguous(target)) return;
    if (files.has(target)) return CODE.test(target) ? target : undefined;
    if (ambiguous(target + '.js')) return;
    if (files.has(target + '.js')) return target + '.js';
    for (const suffix of ['.json', '.node']) {
      if (files.has(target + suffix) || ambiguous(target + suffix)) return;
    }
  }
  const manifest = target + '/package.json';
  const index = target + '/index.js';
  if (files.has(manifest) || ambiguous(manifest) || ambiguous(index)) return;
  return files.has(index) ? index : undefined;
}

// Only an unconditional statement or a single direct initializer can create an edge.
// Reassignment, a local loader, a computed request or an incomplete token stream proves nothing.
function eagerRequests(source: string, limit: number): string[] {
  const { tokens, truncated } = tokenizeSourceDetailed(source, { maxTokens: boundedSourceLimit(limit, MAX_TOKENS) });
  if (truncated || tokens.some(t => t.kind === 'opaque')) return [];
  const pairs = delimiterPairs(tokens);
  const global = globalReferenceCheck(tokens, pairs, ['require', 'module']);
  const punct = (t: SourceToken | undefined, s: string) => t?.kind === 'punctuation' && t.value === s;
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.kind === 'identifier' && t.value === 'require' && !punct(tokens[i - 1], '.') &&
        (!global(i, 'require') || !punct(tokens[i + 1], '('))) return [];
  }
  const found: string[] = [];
  let start = 0;
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.kind === 'punctuation') {
      if (t.value === ';') start = i + 1;
      else if (['(', '[', '{'].includes(t.value)) {
        const close = pairs.get(i);
        if (close === undefined) return [];
        i = close;
      } else if ([')',']','}'].includes(t.value)) return [];
      continue;
    }
    if (t.kind !== 'identifier') continue;
    if (t.value === 'return' || t.value === 'throw') break;
    if (t.value !== 'require' || pairs.get(i + 1) !== i + 3) continue;
    const spec = tokens[i + 2];
    if (spec.kind !== 'string' || spec.concealed || !spec.value.startsWith('.')) continue;
    if (i + 4 < tokens.length && !punct(tokens[i + 4], ';')) continue;
    const head = tokens[start];
    const assignment = i === start + 3 && head.kind === 'identifier' && ['const','let','var'].includes(head.value)
      && tokens[start + 1].kind === 'identifier' && punct(tokens[start + 2], '=');
    const forwarding = i === start + 4 && head.kind === 'identifier' && head.value === 'module' &&
      global(start, 'module') && punct(tokens[start + 1], '.') && tokens[start + 2].value === 'exports' && punct(tokens[start + 3], '=');
    if (i === start || assignment || forwarding) found.push(spec.value);
    if (found.length >= MAX_IMPORTS) break;
  }
  return found;
}

/** Store bounded source views until the TAR directory and the set of startup-only findings are known. */
export class StartupGraph {
  private readonly sources = new Map<string, string>();
  constructor(private readonly tokenLimit = MAX_TOKENS) {}

  observe(path: string, source: string): void {
    if (CODE.test(path) && source.length <= 65536 && source.includes('require') && source.includes('./')) {
      this.sources.set(path, source);
    }
  }

  *walk(root: string, entries: ReadonlyMap<string, string>, start: string,
    usable: (path: string) => boolean): Generator<readonly string[]> {
    if (!this.sources.has(start) || !usable(start)) return;
    const prefix = root + '/';
    const files = new Set<string>();
    const names = new Map<string, string>();
    for (const [path, kind] of entries) {
      if (!path.startsWith(prefix)) continue;
      const relative = path.slice(prefix.length);
      if (kind !== 'directory') files.add(relative);
      const key = relative.toLowerCase();
      if (names.has(key) || kind === 'unusable') return;
      names.set(key, relative);
    }
    const ambiguous = (p: string) => (names.get(p.toLowerCase()) ?? p) !== p;
    const seen = new Set([start]);
    const queue = [[start]];
    for (const chain of queue) {
      if (chain.length > MAX_DEPTH) continue;
      const current = chain[chain.length - 1];
      const source = this.sources.get(current);
      if (!source) continue;
      for (const request of eagerRequests(source, this.tokenLimit)) {
        const relative = resolveLocalRequire(current.slice(prefix.length), request, files, ambiguous);
        if (!relative) continue;
        const next = prefix + relative;
        if (seen.has(next) || !usable(next)) continue;
        const path = [...chain, next];
        yield path;
        queue.push(path);
        seen.add(next);
        if (seen.size >= MAX_VISITS) return;
      }
    }
  }
}

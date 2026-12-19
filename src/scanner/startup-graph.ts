import { posix } from 'node:path';
import { tokenView } from './source-binding-patterns.js';
import { delimiterPairs } from './network-flow-expression.js';
import { globalReferenceCheck } from './source-bindings.js';
import { boundedSourceLimit, tokenizeSourceDetailed } from './source-tokens.js';

const CODE = /\.(?:js|cjs)$/;
const SAFE = /^[\w@./-]+$/;
const MAX_DEPTH = 6, MAX_VISITS = 48, MAX_IMPORTS = 64, MAX_TOKENS = 8192;

// The syntax graph rejects any collision. The interpreter can inspect unrelated paths.
export function archiveIndex(root: string, entries: ReadonlyMap<string, string>) {
  const prefix = root + '/', files = new Set<string>(), names = new Map<string, string>();
  let unique = true, safe = true, protocolTree = false;
  for (const [path, kind] of entries) {
    if (!path.startsWith(prefix)) continue;
    const relative = path.slice(prefix.length), key = relative.toLowerCase(), collision = names.has(key);
    if (/^https?:(?:\/|$)/.test(key)) protocolTree = true;
    if (kind !== 'directory') files.add(relative);
    if (collision) unique = false;
    if (collision || kind === 'unusable') safe = false;
    names.set(key, collision || kind === 'unusable' ? '' : relative);
  }
  const ambiguous = (name: string) => (names.get(name.toLowerCase()) ?? name) !== name;
  return { prefix, files, names, ambiguous, unique, safe, protocolTree };
}

function ordinary(path: string): boolean {
  return path.length > 0 && path.length <= 512 && SAFE.test(path) && !path.startsWith('/') &&
    !path.split('/').some(part => !part || part === '.' || part.endsWith('.') || part.toLowerCase() === 'node_modules');
}

/** Archive-only subset of LOAD_AS_FILE / LOAD_AS_DIRECTORY. Never consult the host filesystem. */
export function resolveLocalRequire(from: string, request: string, files: ReadonlySet<string>,
  ambiguous: (name: string) => boolean = () => false, created = false): string | undefined {
  if (!ordinary(from) || !files.has(from) || !(CODE.test(from) || created && from.endsWith('.mjs')) || request.length > 512 ||
      !/^\.\.?\//.test(request) || !SAFE.test(request) || /(?:^|\/)node_modules(?:\/|$)/i.test(request)) return;
  const target = posix.join(posix.dirname(from), request).replace(/\/$/, '');
  return resolveScript(target, files, ambiguous, /\/(?:\.{1,2})?$/.test(request));
}
function resolveScript(target: string, files: ReadonlySet<string>, ambiguous: (name: string) => boolean, directory = false) {
  if (!ordinary(target)) return;
  if (!directory) {
    if (ambiguous(target)) return;
    if (files.has(target)) return CODE.test(target) ? target : undefined;
    if (ambiguous(target + '.js')) return;
    if (files.has(target + '.js')) return target + '.js';
    if (['.json','.node'].some(s => files.has(target + s) || ambiguous(target + s))) return;
  }
  const manifest = target + '/package.json', index = target + '/index.js';
  if (files.has(manifest) || ambiguous(manifest) || ambiguous(index)) return;
  return files.has(index) ? index : undefined;
}

/** Legacy main uses file-before-directory lookup even for a trailing slash. Exports targets are exact. */
export function implicitMain(main: string, { safe, files, ambiguous, prefix }: ReturnType<typeof archiveIndex>) {
  const target = main.replace(/^\.\//, '').replace(/\/$/, '');
  if (!safe || !/^[\w-]+(?:\/[\w-]+)*$/.test(target)) return;
  const relative = resolveScript(target, files, ambiguous);
  if (relative) return prefix + relative;
}

// Only an unconditional statement or a single direct initializer can create an edge.
function eagerRequests(source: string, limit: number): string[] {
  const { tokens, truncated } = tokenizeSourceDetailed(source, { maxTokens: boundedSourceLimit(limit, MAX_TOKENS) });
  if (truncated || tokens.some(t => t.kind === 'opaque')) return [];
  const pairs = delimiterPairs(tokens), global = globalReferenceCheck(tokens, pairs, ['require', 'module']);
  const { id, str, code } = tokenView(tokens), found: string[] = [];
  if (tokens.some((_, i) => id(i) === 'require' && !code(i - 1, '.') && (!global(i, 'require') || !code(i + 1, '(')))) return [];
  let start = 0;
  for (let i = 0; i < tokens.length && found.length < MAX_IMPORTS; i++) {
    const { kind, value } = tokens[i];
    if (kind === 'punctuation') {
      if (value === ';') start = i + 1;
      else if ('([{'.includes(value)) {
        const close = pairs.get(i);
        if (close === undefined) return [];
        i = close;
      } else if (')]}'.includes(value)) return [];
      continue;
    }
    if (kind !== 'identifier') continue;
    if (value === 'return' || value === 'throw') break;
    if (value !== 'require' || pairs.get(i + 1) !== i + 3 || i + 4 < tokens.length && !code(i + 4, ';')) continue;
    const spec = str(i + 2);
    if (!spec?.startsWith('.') || tokens[i + 2].concealed) continue;
    const assign = i === start + 3 && ['const', 'let', 'var'].includes(id(start) ?? '') && id(start + 1) && code(start + 2, '=');
    const forward = i === start + 4 && code(start, 'module', '.', 'exports', '=') && global(start, 'module');
    if (i === start || assign || forward) found.push(spec);
  }
  return found;
}

/** Store bounded source views until the TAR directory and the set of startup-only findings are known. */
export class StartupGraph {
  private readonly sources = new Map<string, string>();
  constructor(private readonly tokenLimit = MAX_TOKENS) {}

  observe(path: string, source: string): void {
    if (CODE.test(path) && source.length <= 65536 && source.includes('require') && source.includes('./'))
      this.sources.set(path, source);
  }

  *walk(index: ReturnType<typeof archiveIndex>, start: string, usable: (path: string) => boolean): Generator<readonly string[]> {
    if (!this.sources.has(start) || !usable(start) || !index.safe) return;
    const { prefix, files, ambiguous } = index, seen = new Set([start]), queue = [[start]];
    for (const chain of queue) {
      if (chain.length > MAX_DEPTH) continue;
      const current = chain.at(-1)!, source = this.sources.get(current);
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

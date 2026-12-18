import { posix } from 'node:path';
import { secretSyntax, type SecretBinding } from '../../scanner/secret-flow-syntax.js';
import { globalReferenceCheck } from '../../scanner/source-bindings.js';
import { tokenView } from '../../scanner/source-binding-patterns.js';
import { tokenizeSourceDetailed } from '../../scanner/source-tokens.js';
import type { ManifestContext, SourceCandidate, SourceOmission } from './types.js';

const MODULE_SUFFIXES = ['', '.js', '.cjs', '.mjs', '.ts', '.cts', '.mts', '.tsx', '.jsx', '.json', '.node',
  '/index.js', '/index.cjs', '/index.mjs', '/index.ts', '/index.tsx', '/index.json'];
const FILE_READS = new Set(['readFileSync', 'readFile', 'createReadStream']);
const relativeModule = (s: string) => /^\.{1,2}(?:\/|$)/.test(s);
const relativePath = (s: string) => !!s && s.length <= 500 && !/^(?:[/\\]|[a-z][\w+.-]*:)|[\x00-\x1f]/i.test(s);
type Source = ReturnType<typeof tokenView>;
interface Reference { request: string; module: boolean; computedBase?: boolean; base64Text?: boolean }
/** Match a UTF-8 read used directly, or through one immutable binding, by a UTF-8 Base64 decoder. */
function base64TextReads(content: string, { tokens, code, id, str }: Source) {
  const reads = new Set<number>();
  if (tokens.length > 4096 || !['readFileSync', 'Buffer', 'toString'].every(key => content.includes(key))) return reads;
  const decoders = tokens.flatMap((_, i) => !code(i - 1, '.') && code(i, 'Buffer', '.', 'from', '(') ? [i] : []);
  if (!decoders.length || !tokens.some((_, i) => str(i) === 'base64')) return reads;
  const scope = secretSyntax(content, tokens);
  const global = globalReferenceCheck(tokens, scope.pairs, ['Buffer', 'require', '__dirname', 'URL']);
  if (tokens.some((_, i) => id(i) === 'Buffer' && global(i, 'Buffer') && !code(i - 1, 'typeof') &&
    !(code(i + 1, '.') && id(i + 2) && code(i + 3, '(')))) return reads;
  const modules = new Map<SecretBinding, { name: string; at: number }>();
  const bindingAt = (i: number) => id(i) ? scope.binding(tokens[i].value, i) : undefined;
  const utf8 = (i: number) => /^utf-?8$/i.test(str(i) ?? '');
  for (let i = 0; i < tokens.length; i++) {
    const binding = bindingAt(i + 1);
    if (!binding) continue;
    const esm = code(i, 'import') && code(i + 2, 'from') && !binding.values.length;
    const cjs = code(i, 'const') && code(i + 2, '=', 'require', '(') && global(i + 3, 'require') &&
      code(i + 6, ')') && binding.values.length === 1 && binding.values[0].end === i + 7;
    const spec = esm ? str(i + 3) : cjs ? str(i + 5) : undefined;
    if (spec && /^(?:node:)?(?:fs|path)$/.test(spec)) modules.set(binding, { name: spec.replace(/^node:/, ''), at: i });
  }
  const builtin = (i: number, name: string) => {
    const binding = bindingAt(i), m = binding && modules.get(binding);
    return m?.name === name && m.at < i && !scope.mutated(tokens[i].value, i, tokens[i + 2]?.value);
  };
  for (const decoder of decoders) {
    const close = scope.pairs.get(decoder + 3);
    const hasToString = close !== undefined && code(close + 1, '.', 'toString', '(') &&
      (code(close + 4, ')') || (utf8(close + 4) && code(close + 5, ')')));
    if (!hasToString || !global(decoder, 'Buffer') || !code(close - 2, ',') || str(close - 1) !== 'base64') continue;
    let [start, end] = [decoder + 4, close - 2];
    if (end === start + 1 && id(start)) {
      const b = bindingAt(start);
      const val = b && !b.parameter && b.values.length === 1 ? b.values[0] : undefined;
      if (!val || !code(val.at - 1, 'const') || val.at >= decoder || scope.owner(val.at) !== scope.owner(decoder)) continue;
      [start, end] = [val.start, val.end];
    }
    if (!builtin(start, 'fs') || !code(start + 1, '.', 'readFileSync', '(') ||
        scope.pairs.get(start + 3) !== end - 1 || !code(end - 3, ',') || !utf8(end - 2)) continue;
    const base = start + 4;
    const validBase = code(base, 'new', 'URL', '(') ? global(base + 1, 'URL') && scope.pairs.get(base + 2) === end - 4
      : code(base, '__dirname', '+') ? global(base, '__dirname') && base + 3 === end - 3
        : builtin(base, 'path') && code(base + 4, '__dirname') &&
          global(base + 4, '__dirname') && scope.pairs.get(base + 3) === end - 4;
    if (validBase) reads.add(start + 2);
  }
  return reads;
}
/** A transformed module URL can identify a candidate, but cannot establish its execution path. */
function moduleRelativeRead({ tokens, code, id, str }: Source, at: number): Reference | undefined {
  const finish = (request: string, end: number, computedBase = false): Reference | undefined =>
    relativePath(request) && (code(end, ',') || code(end, ')')) ? { request, module: false, computedBase } : undefined;
  if (code(at, 'new', 'URL', '(') && str(at + 3) !== undefined && code(at + 4, ',', 'import', '.', 'meta', '.', 'url')) {
    const url = tokens[at + 3].value;
    if (!relativePath(url) || /[\\?#]|%2f|%5c/i.test(url)) return;
    let request: string;
    try { request = decodeURIComponent(url); } catch { return; }
    let [end, computedBase] = [at + 10, false];
    if (code(end, '.') && id(end + 1) && code(end + 2, '(')) {
      computedBase = true;
      end += 3;
      let depth = 1;
      while (depth && end < tokens.length && end - at < 128) {
        depth += code(end, '(') ? 1 : code(end, ')') ? -1 : 0;
        end++;
      }
      if (depth) return;
    }
    return code(end, ')') ? finish(request, end + 1, computedBase) : undefined;
  }
  if (code(at, '__dirname', '+') && str(at + 2) !== undefined) {
    return /^[/\\]/.test(tokens[at + 2].value) ? finish(tokens[at + 2].value.slice(1), at + 3) : undefined;
  }
  if (id(at) && code(at + 1, '.')) at += 2;
  if (!(code(at, 'join', '(', '__dirname') || code(at, 'resolve', '(', '__dirname'))) return;
  let end = at + 3;
  const parts: string[] = [];
  while (code(end, ',') && str(end + 1) !== undefined) {
    if (!relativePath(tokens[end + 1].value) || parts.length >= 32) return;
    parts.push(tokens[end + 1].value);
    end += 2;
  }
  return parts.length && code(end, ')') ? finish(parts.join('/'), end + 1) : undefined;
}
function readReferences(text: string, budget: number): { references: Reference[]; truncated: boolean } {
  if (!/\b(?:require|import|from|readFileSync|readFile|createReadStream)\b/.test(text)) return { references: [], truncated: false };
  const { tokens, truncated } = tokenizeSourceDetailed(text, { maxTokens: 128_000 });
  const source = tokenView(tokens), { id, str, code } = source;
  const decodedReads = truncated ? new Set<number>() : base64TextReads(text, source);
  const references: Reference[] = [];
  for (let i = 0; i < tokens.length; i++) {
    const token = id(i);
    if (!token) continue;
    let ref: Reference | undefined;
    if (FILE_READS.has(token) && code(i + 1, '(')) {
      ref = moduleRelativeRead(source, i + 2);
      if (ref && !ref.computedBase && decodedReads.has(i)) ref.base64Text = true;
    } else if ((token === 'require' || token === 'import') && code(i + 1, '(') &&
        str(i + 2) !== undefined && (code(i + 3, ')') || code(i + 3, ','))) {
      ref = { request: tokens[i + 2].value, module: true };
    } else if ((token === 'from' || token === 'import') && str(i + 1) !== undefined) {
      ref = { request: tokens[i + 1].value, module: true };
    }
    if (!ref || !relativePath(ref.request) || (ref.module && !relativeModule(ref.request))) continue;
    if (references.length >= budget) return { references, truncated: true };
    references.push(ref);
  }
  return { references, truncated };
}
export function traceSourceReferences(
  context: ManifestContext, root: string, members: ReadonlySet<string>,
  read: (path: string) => SourceCandidate | undefined, omitted: SourceOmission[],
) {
  const [entryPaths, reachable, resources, possibleResources, gaps] = Array.from({ length: 5 }, () => new Set<string>());
  const base64ReadsByCaller = new Map<string, Set<string>>();
  let visited = 0, remaining = 4096;
  const gap = (path: string, reason: string) => {
    const key = `${path}\0${reason}`;
    if (!gaps.has(key)) { gaps.add(key); omitted.push({ path, reason }); }
  };
  function resolve(from: string, request: string, module: boolean, report: boolean): string | undefined {
    if (!relativePath(request)) return;
    const path = posix.join(from, request.replace(/\\/g, '/'));
    if (path === '..' || path.startsWith('../') || (root !== '.' && !path.startsWith(`${root}/`) && path !== root)) {
      if (report) gap(path, 'Referenced path is outside the package');
      return;
    }
    if (!module && members.has(path)) return path;
    if (module) for (const suffix of MODULE_SUFFIXES) {
      if (path === root && !suffix.startsWith('/')) continue;
      const file = posix.normalize(path + suffix);
      if (members.has(file)) return file;
    }
    if (report) gap(path, 'Referenced file is absent from the readable package archive');
  }
  const entry = (request: string, report = true) => {
    if (/[*?]/.test(request)) return;
    const path = resolve(root, request, true, report);
    if (path) { entryPaths.add(path); reachable.add(path); }
  };
  const scriptRe = /(?:^|\s|["'])([\w./@-]+\.(?:[cm]?[jt]s|sh|bash|ps1|py))(?=$|\s|["';&])/g;
  const scriptRefs = Object.values(context.lifecycleScripts).flatMap(s => [...s.matchAll(scriptRe)].map(m => m[1]));
  for (const request of [...context.declaredEntryPaths, ...scriptRefs]) entry(request);
  if (!entryPaths.size) entry('index', false);
  // Set iteration also visits paths discovered during traversal, in insertion order.
  for (const path of reachable) {
    if (visited++ >= 512 || !remaining) { gap(path, 'Runtime reference traversal limit'); break; }
    const file = read(path);
    if (!file || file.resource || file.manifest || file.readme || /\.d\.[cm]?tsx?$/i.test(path) ||
        !(/\.[cm]?[jt]sx?$/i.test(path) || /^#![^\n]*\bnode\b/.test(file.text))) continue;
    const found = readReferences(file.text, Math.min(512, remaining));
    remaining -= found.references.length;
    if (found.truncated) gap(path, 'Runtime reference analysis limit');
    for (const ref of found.references) {
      const target = resolve(posix.dirname(path), ref.request, ref.module, !ref.computedBase);
      if (ref.computedBase) {
        gap(path, 'Computed module URL base; the runtime target is unresolved');
        if (target) { possibleResources.add(target); read(target); }
      } else if (target && ref.module) {
        reachable.add(target);
      } else if (target) {
        resources.add(target);
        read(target);
        if (ref.base64Text) base64ReadsByCaller.set(path, (base64ReadsByCaller.get(path) ?? new Set()).add(target));
      }
    }
  }
  return { entryPaths, reachable, resources, possibleResources, base64ReadsByCaller };
}

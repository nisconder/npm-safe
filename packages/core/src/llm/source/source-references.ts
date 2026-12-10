import { posix } from 'node:path';
import { secretSyntax, type SecretBinding } from '../../scanner/secret-flow-syntax.js';
import { globalReferenceCheck } from '../../scanner/source-bindings.js';
import { tokenizeSourceDetailed, type SourceToken } from '../../scanner/source-tokens.js';
import type { ManifestContext, SourceCandidate, SourceOmission } from './types.js';

const MODULE_SUFFIXES = ['', '.js', '.cjs', '.mjs', '.ts', '.cts', '.mts', '.tsx', '.jsx', '.json', '.node',
  '/index.js', '/index.cjs', '/index.mjs', '/index.ts', '/index.tsx', '/index.json'];
const MAX_TRACED_FILES = 512;
const MAX_REFERENCES = 4096;
const FILE_READS = new Set(['readFileSync', 'readFile', 'createReadStream']);
const relativeModule = (s: string) => /^\.{1,2}(?:\/|$)/.test(s);
const relativePath = (s: string) => !!s && s.length <= 500 && !/^(?:[/\\]|[a-z][\w+.-]*:)|[\x00-\x1f]/i.test(s);

function syntax(tokens: readonly SourceToken[], at: number, ...values: string[]): boolean {
  return values.every((value, offset) => {
    const token = tokens[at + offset];
    return token && (token.kind === 'identifier' || token.kind === 'punctuation') && token.value === value;
  });
}

interface Reference { request: string; module: boolean; computedBase?: boolean; base64Text?: boolean }

const utf8 = (token?: SourceToken) => token?.kind === 'string' && /^utf-?8$/i.test(token.value);

/** Match a UTF-8 read used directly, or through one immutable binding, by a UTF-8 Base64 decoder. */
function base64TextReads(content: string, tokens: readonly SourceToken[]): Set<number> {
  const reads = new Set<number>();
  if (tokens.length > 4096 || !content.includes('readFileSync') || !content.includes('Buffer') || !content.includes('toString')) return reads;
  const decoders = tokens.flatMap((token, at) => token.kind === 'identifier' && token.value === 'Buffer' &&
    !syntax(tokens, at - 1, '.') && syntax(tokens, at + 1, '.', 'from', '(') ? [at] : []);
  if (!decoders.length || !tokens.some(token => token.kind === 'string' && token.value === 'base64')) return reads;
  const scope = secretSyntax(content, tokens);
  const global = globalReferenceCheck(tokens, scope.pairs, ['Buffer', 'require', '__dirname', 'URL']);
  // An escaped or overwritten Buffer can have a different decoder, including via an alias.
  const ambiguousBuffer = tokens.some((token, i) => token.kind === 'identifier' && token.value === 'Buffer' &&
    global(i, 'Buffer') && !syntax(tokens, i - 1, 'typeof') && !(syntax(tokens, i + 1, '.') &&
      tokens[i + 2]?.kind === 'identifier' && syntax(tokens, i + 3, '(')));
  if (ambiguousBuffer) return reads;
  const modules = new Map<SecretBinding, {name: string; at: number}>();
  for (let i = 0; i < tokens.length; i++) {
    const name = tokens[i + 1];
    if (name?.kind !== 'identifier') continue;
    const binding = scope.binding(name.value, i + 1);
    if (!binding) continue;
    let spec: SourceToken | undefined;
    if (syntax(tokens, i, 'import') && syntax(tokens, i + 2, 'from') && !binding.values.length) spec = tokens[i + 3];
    if (syntax(tokens, i, 'const') && syntax(tokens, i + 2, '=', 'require', '(') && global(i + 3, 'require') &&
        syntax(tokens, i + 6, ')') && binding.values.length === 1 && binding.values[0].end === i + 7) spec = tokens[i + 5];
    if (spec?.kind === 'string' && /^(?:node:)?(?:fs|path)$/.test(spec.value))
      modules.set(binding, {name: spec.value.replace(/^node:/, ''), at: i});
  }
  function builtin(at: number, name: string): boolean {
    const receiver = tokens[at];
    if (receiver?.kind !== 'identifier') return false;
    const binding = scope.binding(receiver.value, at);
    const module = binding && modules.get(binding);
    return module?.name === name && module.at < at && !scope.mutated(receiver.value, at, tokens[at + 2]?.value);
  }
  for (const decoder of decoders) {
    const close = scope.pairs.get(decoder + 3);
    if (close === undefined || !global(decoder, 'Buffer') || !syntax(tokens, close - 2, ',') ||
        tokens[close - 1]?.kind !== 'string' || tokens[close - 1].value !== 'base64' ||
        !syntax(tokens, close + 1, '.', 'toString', '(') ||
        !(syntax(tokens, close + 4, ')') || (utf8(tokens[close + 4]) && syntax(tokens, close + 5, ')')))) continue;
    let start = decoder + 4, end = close - 2;
    if (end === start + 1 && tokens[start].kind === 'identifier') {
      const binding = scope.binding(tokens[start].value, start);
      if (!binding || binding.parameter || binding.values.length !== 1) continue;
      const value = binding.values[0];
      if (!syntax(tokens, value.at - 1, 'const') || value.at >= decoder || scope.owner(value.at) !== scope.owner(decoder)) continue;
      start = value.start; end = value.end;
    }
    if (!builtin(start, 'fs') || !syntax(tokens, start + 1, '.', 'readFileSync', '(') ||
        scope.pairs.get(start + 3) !== end - 1 || !syntax(tokens, end - 3, ',') || !utf8(tokens[end - 2])) continue;
    const base = start + 4;
    if (syntax(tokens, base, 'new', 'URL', '(')) {
      if (!global(base + 1, 'URL') || scope.pairs.get(base + 2) !== end - 4) continue;
    } else if (syntax(tokens, base, '__dirname', '+')) {
      if (!global(base, '__dirname') || base + 3 !== end - 3) continue;
    } else if (!builtin(base, 'path') || !syntax(tokens, base + 4, '__dirname') ||
        !global(base + 4, '__dirname') || scope.pairs.get(base + 3) !== end - 4) continue;
    reads.add(start + 2);
  }
  return reads;
}

/** A transformed module URL can identify a candidate, but cannot establish its execution path. */
function moduleRelativeRead(tokens: readonly SourceToken[], at: number): Reference | undefined {
  let end: number, request: string;
  let computedBase = false;
  if (syntax(tokens, at, 'new', 'URL', '(') && tokens[at + 3]?.kind === 'string' &&
      syntax(tokens, at + 4, ',', 'import', '.', 'meta', '.', 'url')) {
    const url = tokens[at + 3].value;
    if (!relativePath(url) || /[\\?#]|%2f|%5c/i.test(url)) return;
    try { request = decodeURIComponent(url); } catch { return; }
    end = at + 10;
    if (syntax(tokens, end, '.') && tokens[end + 1]?.kind === 'identifier' && syntax(tokens, end + 2, '(')) {
      computedBase = true;
      end += 3;
      let depth = 1;
      while (depth && end < tokens.length && end - at < 128) {
        if (syntax(tokens, end, '(')) depth++;
        if (syntax(tokens, end, ')')) depth--;
        end++;
      }
      if (depth) return;
    }
    if (!syntax(tokens, end, ')')) return;
    end++;
  } else if (syntax(tokens, at, '__dirname', '+') && tokens[at + 2]?.kind === 'string') {
    const suffix = tokens[at + 2].value;
    if (!/^[/\\]/.test(suffix)) return;
    request = suffix.slice(1);
    end = at + 3;
  } else {
    if (tokens[at]?.kind === 'identifier' && syntax(tokens, at + 1, '.')) at += 2;
    if (!(syntax(tokens, at, 'join', '(', '__dirname') || syntax(tokens, at, 'resolve', '(', '__dirname'))) return;
    end = at + 3;
    const parts: string[] = [];
    while (syntax(tokens, end, ',') && tokens[end + 1]?.kind === 'string') {
      const part = tokens[end + 1].value;
      if (!relativePath(part) || parts.length >= 32) return;
      parts.push(part);
      end += 2;
    }
    if (!parts.length || !syntax(tokens, end, ')')) return;
    request = parts.join('/');
    end++;
  }
  if (relativePath(request) && (syntax(tokens, end, ',') || syntax(tokens, end, ')')))
    return { request, module: false, computedBase };
}

function readReferences(text: string, budget: number): { references: Reference[]; truncated: boolean } {
  if (!/\b(?:require|import|from|readFileSync|readFile|createReadStream)\b/.test(text)) return { references: [], truncated: false };
  const { tokens, truncated } = tokenizeSourceDetailed(text, { maxTokens: 128_000 });
  const decodedReads = truncated ? new Set<number>() : base64TextReads(text, tokens);
  const references: Reference[] = [];
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    if (token.kind !== 'identifier') continue;
    let reference: Reference | undefined;
    if (FILE_READS.has(token.value) && syntax(tokens, i + 1, '(')) {
      reference = moduleRelativeRead(tokens, i + 2);
      if (reference && !reference.computedBase && decodedReads.has(i)) reference.base64Text = true;
    } else if ((token.value === 'require' || token.value === 'import') && syntax(tokens, i + 1, '(')
        && tokens[i + 2]?.kind === 'string' && (syntax(tokens, i + 3, ')') || syntax(tokens, i + 3, ','))) {
      reference = { request: tokens[i + 2].value, module: true };
    } else if ((token.value === 'from' || token.value === 'import') && tokens[i + 1]?.kind === 'string') {
      reference = { request: tokens[i + 1].value, module: true };
    }
    if (!reference || !relativePath(reference.request) || (reference.module && !relativeModule(reference.request))) continue;
    if (references.length >= budget) return { references, truncated: true };
    references.push(reference);
  }
  return { references, truncated };
}

export function traceSourceReferences(
  context: ManifestContext, root: string, members: ReadonlySet<string>,
  read: (path: string) => SourceCandidate | undefined, omitted: SourceOmission[],
) {
  const entryPaths = new Set<string>(), reachable = new Set<string>(), resources = new Set<string>();
  const base64ReadsByCaller = new Map<string, Set<string>>();
  const queue: string[] = [], gaps = new Set<string>(), possibleResources = new Set<string>();
  let remaining = MAX_REFERENCES;
  function gap(path: string, reason: string) {
    const key = path + '\0' + reason;
    if (!gaps.has(key)) { gaps.add(key); omitted.push({ path, reason }); }
  }
  function resolve(from: string, request: string, module: boolean, report: boolean): string | undefined {
    if (!relativePath(request)) return;
    const path = posix.join(from, request.replace(/\\/g, '/'));
    if (path === '..' || path.startsWith('../') || (root !== '.' && !path.startsWith(root + '/') && path !== root)) {
      if (report) gap(path, 'Referenced path is outside the package');
      return;
    }
    let found: string | undefined;
    if (module) {
      for (const suffix of MODULE_SUFFIXES) {
        // A directory import of the package root may resolve its index, never a sibling file.
        if (path === root && !suffix.startsWith('/')) continue;
        const candidate = posix.normalize(path + suffix);
        if (members.has(candidate)) { found = candidate; break; }
      }
    } else if (members.has(path)) {
      found = path;
    }
    if (!found && report) gap(path, 'Referenced file is absent from the readable package archive');
    return found;
  }
  function enqueue(path: string) {
    if (!reachable.has(path)) { reachable.add(path); queue.push(path); }
  }
  function entry(request: string, report = true) {
    if (/[*?]/.test(request)) return;
    const path = resolve(root, request, true, report);
    if (path) { entryPaths.add(path); enqueue(path); }
  }
  for (const request of context.declaredEntryPaths) entry(request);
  for (const script of Object.values(context.lifecycleScripts)) {
    for (const match of script.matchAll(/(?:^|\s|["'])([\w./@-]+\.(?:[cm]?[jt]s|sh|bash|ps1|py))(?=$|\s|["';&])/g)) entry(match[1]);
  }
  if (!entryPaths.size) entry('index', false);
  for (let i = 0; i < queue.length; i++) {
    const path = queue[i];
    if (i >= MAX_TRACED_FILES || !remaining) { gap(path, 'Runtime reference traversal limit'); break; }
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
        continue;
      }
      if (!target) continue;
      if (ref.module) enqueue(target);
      else {
        resources.add(target); read(target);
        if (ref.base64Text) {
          if (!base64ReadsByCaller.has(path)) base64ReadsByCaller.set(path, new Set());
          base64ReadsByCaller.get(path)!.add(target);
        }
      }
    }
  }
  return { entryPaths, reachable, resources, possibleResources, base64ReadsByCaller };
}

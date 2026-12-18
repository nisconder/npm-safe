import { blocks, view, type BindingRange, type Pairs } from './source-binding-patterns.js';
import type { Tokens } from './source-tokens.js';

const defaults = ['fetch', 'window', 'globalThis', 'XMLHttpRequest', 'Response', 'require'] as const;
type Check = (index: number, name: string) => boolean;
const standard = new Set([...defaults, 'process', 'module', 'exports', '__dirname', 'URL', 'JSON', 'Buffer',
  'URLSearchParams', 'Error', 'eval', 'Function', 'Math', 'setInterval', 'setTimeout']);
const cache = new WeakMap<Pairs, { tokens: Tokens; test: ReturnType<typeof analyze> }>();
const declarations = ['var', 'let', 'const'], reserved = ['if', 'while', 'for', 'with', 'switch', 'catch', 'function'];
const classPrefixes = new Set('= : ( , [ ? > < ! ~ + - * / % & | ^ return throw void typeof delete await yield new in instanceof case'.split(' '));

/** Standard checks share lexical scopes and lazily computed writes. An unrequested name stays unfiltered. */
export function globalReferenceCheck(t: Tokens, pairs: Pairs, globals: readonly string[] = defaults, writes = false): Check {
  if (globals.length > 8) throw new RangeError('Too many names for the lexical scope mask.');
  const shared = standard.size <= 32 && globals.every(name => standard.has(name)), prior = shared && cache.get(pairs);
  const test = prior && prior.tokens === t ? prior.test : analyze(t, pairs, shared ? standard : new Set(globals));
  if (shared && (!prior || prior.tokens !== t)) cache.set(pairs, { tokens: t, test });
  return (i, name) => !globals.includes(name) || test(i, name, writes);
}

function analyze(t: Tokens, pairs: Pairs, globals: ReadonlySet<string>) {
  const { scopes, at, braces, opening } = blocks(t, pairs), { id, v, is, names, ranges } = view(t, pairs);
  const length = t.length, ends = new Uint32Array(length + 1), functions = new Set([0]);
  const intervals = new Map(Array.from(globals, name => [name, [] as BindingRange[]]));
  const bind = (variables: string[], scope: BindingRange) => { for (const name of variables) intervals.get(name)?.push(scope); };
  ends[length] = length;
  for (let i = length - 1; i >= 0; i--) {
    const close = pairs.get(i), next = (close ?? i) + 1;
    const delimiter = t[i].kind === 'punctuation' && [',', ';', ')', ']', '}'].includes(v(i));
    const declaration = id(i) && declarations.includes(v(i)) && v(i - 1) !== '.';
    const newStmt = close !== undefined && v(close) === ')' && id(next) && !['in','instanceof','as','satisfies'].includes(v(next));
    ends[i] = delimiter || declaration ? i : newStmt ? next : ends[next];
  }
  const body = (start: number) => {
    const block = braces.get(start);
    if (block !== undefined) functions.add(block);
    return { start, end: v(start) === '{' && pairs.has(start) ? pairs.get(start)! : (ends[start] ?? length) - 1 };
  };
  const params = (open: number, close: number, scope: BindingRange) => bind(ranges(open + 1, close).flatMap(names), scope);
  for (let i = 0; i < length; i++) {
    if (id(i) === 'function' || id(i) === 'catch') {
      let open = i + (v(i + 1) === '*' ? 2 : 1);
      const name = id(open);
      if (name) open++;
      const close = pairs.get(open);
      if (v(open) === '(' && close !== undefined) {
        const scope = body(close + 1);
        params(open, close, scope);
        if (name) bind([name], ['=', ':', '(', ',', 'return'].includes(v(i - 1)) ? scope : scopes[at[i]]);
      }
    }
    if (is(i + 1, '=', '>')) {
      const scope = body(i + 3), open = opening.get(i);
      if (v(i) === ')' && open !== undefined) params(open, i, scope);
      else if (id(i)) bind([v(i)], scope);
    }
    const close = pairs.get(i);
    if (i && v(i) === '(' && close !== undefined && v(close + 1) === '{' && !reserved.includes(v(i - 1)) &&
        (['identifier', 'string'].includes(t[i - 1].kind) || v(i - 1) === ']')) params(i, close, body(close + 1));
  }
  for (let i = 0; i < length; i++) {
    const kind = id(i);
    if (!kind) continue;
    let scope = at[i];
    if (declarations.includes(kind)) {
      if (kind === 'var') while (!functions.has(scope)) scope = scopes[scope].parent;
      let span: BindingRange = scopes[scope];
      const loop = v(i - 2) === 'for' || is(i - 3, 'for', 'await'), head = pairs.get(i - 1);
      if (loop && v(i - 1) === '(' && kind !== 'var' && head !== undefined)
        span = { start: i, end: v(head + 1) === '{' ? pairs.get(head + 1) ?? head : ends[head + 1] - 1 };
      for (let start = i + 1; start < length;) {
        const end = (pairs.get(start) ?? start) + 1;
        bind(names({ start, end }), span);
        const after = v(end) === '=' ? ends[end + 1] : end;
        if (v(after) !== ',') break;
        start = after + 1;
      }
    } else if (kind === 'class' && id(i + 1) && intervals.has(v(i + 1))) {
      if (!classPrefixes.has(v(i - 1))) bind([v(i + 1)], scopes[scope]);
      else {
        let j = i + 2;
        if (v(j) === 'extends') for (let n = 0; n < 256 && j < length && !['{', '}', ';'].includes(v(j)); n++) j = (pairs.get(j) ?? j) + 1;
        if (v(j) === '{' && pairs.has(j)) bind([v(i + 1)], { start: i + 1, end: pairs.get(j)! });
      }
    } else if (kind === 'import' && !['(', '.'].includes(v(i + 1))) {
      for (let j = i + 1; j < length && t[j].kind !== 'string' && ![';', 'from'].includes(v(j)); j++)
        if (id(j) && v(j) !== 'as' && v(j + 1) !== 'as') bind([v(j)], scopes[scope]);
    }
  }
  const activeNames = [...intervals].filter(([, spans]) => spans.length), bits = new Map<string, number>();
  const size = activeNames.length ? length : 0, delta = new Int32Array(size + 1);
  const masks = activeNames.length > 8 ? new Uint32Array(size) : new Uint8Array(size);
  for (const [name, spans] of activeNames) {
    const bit = 1 << bits.size;
    bits.set(name, bit);
    delta.fill(0);
    for (const { start, end } of spans) { delta[start]++; delta[Math.min(end + 1, length)]--; }
    for (let i = 0, active = 0; i < length; i++) if ((active += delta[i]) > 0) masks[i] |= bit;
  }
  const clear = (i: number, name: string) => !(masks[i] & (bits.get(name) ?? 0));
  function writes() {
    const modified = new Set<string>();
    for (let i = 0; i < length; i++) {
      const name = id(i), prev = v(i - 1);
      if (!name || !globals.has(name) || ['module', 'exports'].includes(name) || !clear(i, name) ||
          prev === '.' && v(i - 2) !== 'globalThis') continue;
      let j = i + 1;
      while (v(j) === '.' && id(j + 1) || v(j) === '[' && pairs.has(j)) j = v(j) === '.' ? j + 2 : pairs.get(j)! + 1;
      if (prev === 'delete' || v(j) === '=' && !['=', '>'].includes(v(j + 1)) ||
          prev === '(' && ['defineProperty', 'defineProperties', 'assign', 'set'].includes(v(i - 2)) &&
          ['Object', 'Reflect'].includes(v(i - 4))) modified.add(name);
    }
    return modified;
  }
  let modified: Set<string> | undefined;
  return (i: number, name: string, check: boolean) => clear(i, name) && !(check && (modified ??= writes()).has(name));
}

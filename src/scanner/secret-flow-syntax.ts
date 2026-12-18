import { delimiterPairs, expressionEnd } from './network-flow-expression.js';
import { blocks, view, type BindingRange } from './source-binding-patterns.js';
import type { Tokens } from './source-tokens.js';
import { compound, propertyMutationCheck } from './secret-flow-writes.js';

export interface SecretFunction extends BindingRange {
  readonly id: number; readonly key?: string; readonly nameIndex: number; readonly parentScope: number; readonly scope: number;
  readonly parameters: readonly string[]; readonly blockedParameters: readonly string[];
}
export interface SecretBinding {
  readonly scope: number; readonly parameter?: { functionId: number; position: number };
  readonly values: Array<BindingRange & { at: number; scope: number }>;
}
export interface SecretSyntax extends ReturnType<typeof view> {
  readonly content: string; readonly functions: readonly SecretFunction[];
  owner(index: number): number | undefined;
  binding(name: string, index: number): SecretBinding | undefined;
  visible(scope: number, index: number): boolean;
  mutated(name: string, index: number, property?: string): boolean;
  functionForCall(key: string, index: number): SecretFunction | undefined;
}

export function requiredModuleAt(s: SecretSyntax, i: number, method: string, global: (i: number, name: string) => boolean) {
  const name = s.id(i);
  if (!name || s.v(i - 1) === '.' || s.mutated(name, i, method)) return;
  const binding = s.binding(name, i);
  if (binding?.values.length !== 1) return;
  const { start, end, at, scope } = binding.values[0];
  if (at < i && s.visible(scope, i) && end === start + 4 && s.is(start, 'require', '(') &&
      global(start, 'require') && s.pairs.get(start + 1) === end - 1) return s.str(start + 2)?.replace(/^node:/, '');
}

// Several independent detectors inspect the same immutable token stream. The weak key bounds retention to its lifetime.
const cache = new WeakMap<Tokens, SecretSyntax>();
export function secretSyntax(content: string, tokens: Tokens): SecretSyntax {
  const existing = cache.get(tokens);
  if (existing?.content === content) return existing;
  const context = view(tokens, delimiterPairs(tokens)), { v, id, pairs, ranges, names, is } = context;
  const { scopes, at, braces, opening } = blocks(tokens, pairs), classes = new Map<number, string>();
  const functions: SecretFunction[] = [], length = tokens.length;
  const endAt = (start: number) => expressionEnd(tokens, start, pairs, content);
  const register = (scope: number, nameIndex: number, args: BindingRange[],
    head?: { key?: string; parentScope?: number }) => {
    const parameters = args.map(r => id(r.start) ?? '');
    const blockedParameters = args.flatMap((r, i) => parameters[i] ? [] : names(r));
    const { start, end } = scopes[scope];
    scopes[scope].owner = functions.length;
    functions.push({ id: functions.length, nameIndex, parentScope: head?.parentScope ?? scopes[scope].parent,
      scope, start, end, parameters, blockedParameters, ...(head ? { key: head.key } : {}) });
  };
  for (let i = 0; i < length; i++) {
    if (v(i) !== 'class' || !id(i + 1)) continue;
    for (let j = i + 2; j < Math.min(length, i + 32); j++) if (v(j) === '{') {
      if (braces.has(j)) classes.set(braces.get(j)!, v(i + 1));
      break;
    }
  }
  for (let i = 1; i < length; i++) {
    const close = pairs.get(i), prev = v(i - 1);
    if (v(i) !== '(' || close === undefined || close - i > 128 || ['if', 'while', 'for', 'switch', 'with'].includes(prev)) continue;
    const arrow = is(close + 1, '=', '>'), scope = braces.get(close + (arrow ? 3 : 1));
    if (scope === undefined || !(arrow || id(i - 1) || prev === 'function' || prev === 'catch')) continue;
    const cls = v(i - 2) === 'static' && classes.get(at[i]), args = ranges(i + 1, close);
    const name = v(i - 2) === 'function' ? prev : cls ? cls + '.' + prev : undefined;
    if (args.length <= 16) register(scope, i - 1, args, { key: name, parentScope: cls ? scopes[at[i]].parent : undefined });
  }
  // A concise arrow has an expression scope. Reparent only its immediate children.
  for (let i = 1; i < length - 2; i++) {
    if (!is(i, '=', '>')) continue;
    const body = i + 2, parens = v(i - 1) === ')', first = parens ? opening.get(i - 1) : i - 1;
    let scope = braces.get(body);
    if (first === undefined || !parens && !id(first) || scope !== undefined && scopes[scope].owner !== undefined) continue;
    const args = parens ? ranges(first + 1, i - 1) : [{ start: first, end: i }];
    if (args.length > 16) continue;
    if (scope === undefined) {
      const parent = at[body], end = endAt(body);
      if (end === undefined) continue;
      scope = scopes.push({ parent, start: body, end: end - 1 }) - 1;
      for (let j = body; j < end; j++) {
        if (at[j] === parent) at[j] = scope;
        else if (scopes[at[j]].parent === parent) scopes[at[j]].parent = scope;
      }
    }
    register(scope, first, args);
  }

  const bindings = scopes.map(() => new Map<string, SecretBinding>());
  function lookup<T>(i: number, get: (n: number) => T | undefined) {
    for (let n = at[i] ?? 0, depth = 0; n >= 0 && depth < 64; n = scopes[n].parent, depth++) {
      const result = get(n);
      if (result !== undefined) return result;
    }
  }
  const owner = (i: number) => lookup(i, n => scopes[n].owner);
  const visible = (scope: number, i: number) => !!lookup(i, n => n === scope || undefined);
  const binding = (name: string, i: number) => lookup(i, n => bindings[n].get(name));
  const bind = (scope: number, name: string, parameter?: SecretBinding['parameter']) =>
    bindings[scope].set(name, { scope, values: [], ...(parameter ? { parameter } : {}) });
  const named = new Map<string, SecretFunction[]>();
  for (const fn of functions) {
    fn.parameters.forEach((name, position) => { if (name) bind(fn.scope, name, { functionId: fn.id, position }); });
    for (const name of fn.blockedParameters) bind(fn.scope, name);
    if (fn.key) {
      if (!named.has(fn.key)) named.set(fn.key, []);
      named.get(fn.key)!.push(fn);
    }
  }
  for (let i = 0; i < length - 1; i++) {
    const kind = v(i);
    let scope = at[i];
    if (['const', 'let', 'var'].includes(kind)) {
      if (kind === 'var') while (scope && scopes[scope].owner === undefined) scope = scopes[scope].parent;
      for (let start = i + 1, n = 0; n < 32; n++) {
        const end = endAt(start);
        for (const name of names({ start, end: end ?? (pairs.get(start) ?? start) + 1 }))
          if (!bindings[scope].has(name)) bind(scope, name);
        if (end === undefined || v(end) !== ',') break;
        start = end + 1;
      }
    } else if (['class', 'function', 'import'].includes(kind)) {
      if (id(i + 1)) bind(scope, v(i + 1));
      if (kind !== 'import') continue;
      const open = id(i + 1) && v(i + 2) === ',' ? i + 3 : i + 1, close = pairs.get(open);
      if (v(open) !== '{' || close === undefined || v(close + 1) !== 'from') continue;
      for (const { start, end } of ranges(open + 1, close)) {
        const local = v(start + 1) === 'as' ? start + 2 : start;
        if (local + 1 === end && id(local)) bind(scope, v(local));
      }
    }
  }
  for (let i = 0; i < length; i++) {
    if (!id(i) || ['.', '?'].includes(v(i - 1))) continue;
    const start = i + 2, direct = v(i + 1) === '=' && !['=', '>'].includes(v(start));
    if (!direct && !compound(tokens, i + 1)) continue;
    const end = direct ? endAt(start) ?? start : start;
    binding(v(i), i)?.values.push({ start, end, at: i, scope: at[i] });
  }
  const mutated = propertyMutationCheck(tokens, pairs, binding, visible, i => at[i]);
  const functionForCall = (key: string, i: number) => {
    const candidates = named.get(key)?.filter(fn => visible(fn.parentScope, i));
    if (candidates?.length !== 1) return;
    const [name, member] = key.split('.'), fn = candidates[0], decl = binding(name, i);
    if (mutated(name, i, member) || decl?.parameter || decl && decl.scope !== fn.parentScope ||
        decl?.values.some(v => v.at < i && visible(v.scope, i))) return;
    return fn;
  };
  const result = { ...context, content, functions, owner, binding, visible, mutated, functionForCall };
  cache.set(tokens, result);
  return result;
}

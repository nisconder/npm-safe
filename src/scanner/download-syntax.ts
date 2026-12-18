import { delimiterPairs, expressionEnd } from './network-flow-expression.js';
import { view, type BindingRange as Range } from './source-binding-patterns.js';
import { globalReferenceCheck } from './source-bindings.js';
import type { Tokens } from './source-tokens.js';

export type { Range };
export type DownloadSyntax = ReturnType<typeof downloadSyntax>;
export interface LocalFunction extends Range { name: string; params: string[]; declaration: number }
export interface Call { start: number; open: number; close: number; name: string; method?: string; args: Range[] }
const kinds = new Map(Object.entries({ fs: 'fs', path: 'path', https: 'http', http: 'http', 'node-7z': 'seven', child_process: 'process' }));

/** Only stable CommonJS imports and unambiguous local helpers participate. */
export function downloadSyntax(content: string, tokens: Tokens) {
  const s = view(tokens, delimiterPairs(tokens)), { v, id, is, str, pairs, ranges, names } = s;
  const global = globalReferenceCheck(tokens, pairs), reverse = new Map([...pairs].map(([a, b]) => [b, a]));
  const modules = new Map<string, string>(), parameters = new Set<string>(), functions: LocalFunction[] = [];
  const declarations = new Set<string>(), writes = new Set<string>(), helpers = new Set<string>();
  const ambiguousValues = new Set<string>(), unstable = new Set<string>(), duplicates = new Set<string>();
  const count = (name: string, set: Set<string>, repeat: Set<string>) => (set.has(name) ? repeat : set).add(name);
  const assigns = (i: number) => id(i) && v(i + 1) === '=' && !['=', '>'].includes(v(i + 2));
  const args = (a: number, b: number) => ranges(a + 1, b).filter(r => r.start < r.end);
  const params = (a: number) => {
    const b = pairs.get(a);
    if (v(a) === '(' && b !== undefined) for (const name of ranges(a + 1, b).flatMap(names)) parameters.add(name);
  };
  for (let i = 0; i < tokens.length; i++) {
    const word = v(i), next = id(i + 1), close = pairs.get(i);
    if (word === 'function' || word === 'catch') {
      const at = i + (v(i + 1) === '*' ? 2 : 1);
      params(id(at) ? at + 1 : at);
    }
    if (is(i + 1, '=', '>')) {
      if (id(i)) parameters.add(word);
      if (word === ')' && reverse.has(i)) params(reverse.get(i)!);
    }
    if (word === '(' && id(i - 1) && !['if', 'while', 'for', 'switch', 'with'].includes(v(i - 1)) &&
        close !== undefined && v(close + 1) === '{') params(i);
    if (word === 'function' && next && v(i + 2) === '(') {
      const last = pairs.get(i + 2), end = last === undefined ? undefined : pairs.get(last + 1);
      if (last !== undefined && end !== undefined && v(last + 1) === '{' && end - last <= 12000) {
        const params = args(i + 2, last).map(r => r.end === r.start + 1 ? id(r.start) : undefined);
        if (params.every((x): x is string => x !== undefined)) {
          count(next, helpers, duplicates);
          functions.push({ name: next, params, start: last + 2, end, declaration: i });
        }
      }
    }
    if (next && ['var', 'const', 'let'].includes(word)) count(next, declarations, ambiguousValues);
    if (assigns(i)) count(word, writes, unstable);
    if (!is(i - 1, '=', 'require', '(') || pairs.get(i + 1) !== i + 3 || !global(i, 'require')) continue;
    const kind = kinds.get(str(i + 2)?.replace(/^node:/, '') ?? ''), open = reverse.get(i - 2);
    if (kind && id(i - 2)) modules.set(v(i - 2), kind);
    if (kind === 'process' && v(i - 2) === '}' && open !== undefined) for (const { start } of ranges(open + 1, i - 2)) {
      const local = id(v(start + 1) === ':' ? start + 2 : start);
      if (local && ['spawn', 'execSync', 'exec'].includes(v(start))) modules.set(local, v(start));
    }
  }
  for (const name of modules.keys()) if (unstable.has(name) || ambiguousValues.has(name) || parameters.has(name)) modules.delete(name);
  const unique = functions.filter(({ name }) => !duplicates.has(name) && !writes.has(name) && !parameters.has(name));
  function call(i: number): Call | undefined {
    const name = id(i), method = v(i + 1) === '.' ? id(i + 2) : undefined;
    if (!name || ['.', '?', 'function', 'class'].includes(v(i - 1))) return;
    const open = i + (method ? 3 : 1), close = pairs.get(open);
    if (v(open) === '(' && close !== undefined && close - i <= 12000 && v(close + 1) !== '{')
      return { start: i, open, close, name, method, args: args(open, close) };
  }
  function assignment(i: number) {
    if (!assigns(i) || ['.', '?'].includes(v(i - 1))) return;
    const start = i + 2;
    return { name: v(i), value: { start, end: expressionEnd(tokens, start, pairs, content) ?? start } };
  }
  const literal = (r?: Range) => r && r.end === r.start + 1 ? str(r.start) : undefined;
  // Apply local writes in order and skip nested declarations in every pass.
  function* callsIn<T>({ start, end }: Range, env: Map<string, T>, read: (r: Range) => T | undefined, stop?: string) {
    for (let i = start; i < end; i++) {
      if (v(i) === 'function' && id(i + 1)) {
        const close = pairs.get(i + 2), nested = close === undefined ? undefined : pairs.get(close + 1);
        if (nested !== undefined) { i = nested; continue; }
      }
      if (stop && is(i, stop, '=')) return;
      const write = assignment(i);
      if (write) {
        const x = read(write.value);
        if (x === undefined) env.delete(write.name);
        else env.set(write.name, x);
      }
      const site = call(i);
      if (site) yield site;
    }
  }
  return { ...s, content, functions: unique, modules, ambiguousValues, call, assignment, literal, callsIn };
}

/** Recover literal lookup tables and pure numeric wrappers without running the source. */
import { constantExpression, type ConstantContext } from './concealed-expression.js';
import { delimiterPairs } from './network-flow-expression.js';
import { view } from './source-binding-patterns.js';
import { secretSyntax, type SecretSyntax } from './secret-flow-syntax.js';
import { readonlyLookupAliases } from './readonly-lookup-alias.js';
import type { Tokens } from './source-tokens.js';

interface Shape { name?: string; parameters: string[]; start: number; open: number; close: number }
interface Table { strings: string[]; rotation: number; resolved: boolean }
const decl = ['const', 'let', 'var'];

export function concealedConstants(tokens: Tokens, content = '') {
  const pairs = delimiterPairs(tokens), { v, id, is, str, ranges } = view(tokens, pairs);
  const empty = { pairs, value: (_a: number, _b: number) => undefined, recovered: 0 };
  const shapes: Shape[] = [], named = new Map<string, Shape>(), unstable = new Set<string>();
  const writes = new Map<string, number>(), aliases = new Set<string>(), wrappers = new Map<string, Shape>();
  const tables = new Map<string, Table>(), lookups = new Map<string, { table: Table; offset: number }>();
  for (let i = 0; i < tokens.length; i++) {
    const word = id(i);
    if (word && v(i + 1) === '=') writes.set(word, (writes.get(word) ?? 0) + 1);
    if (word === 'parseInt' && (v(i + 1) === '=' || ['function', ...decl].includes(v(i - 1)))) return empty;
    if (word !== 'function') continue;
    const name = id(i + 1), args = i + (name ? 2 : 1), last = pairs.get(args);
    if (v(args) !== '(' || last === undefined || last - args > 24) continue;
    const open = last + 1, close = pairs.get(open);
    if (v(open) !== '{' || close === undefined) continue;
    const parameters = ranges(args + 1, last).filter(r => r.start < r.end).map(r => r.end === r.start + 1 ? id(r.start) : undefined);
    if (!parameters.every((x): x is string => x !== undefined)) continue;
    const shape = { name, parameters, start: i, open, close };
    if (shapes.push(shape) >= 2048 || parameters.includes('parseInt')) return empty;
    for (const param of parameters) unstable.add(param);
    if (name && named.has(name)) unstable.add(name);
    if (name) named.set(name, shape);
  }
  for (const name of unstable) named.delete(name);
  for (let i = 1; i < tokens.length; i++) {
    if ((id(i - 1) === 'const' || id(i - 1) === 'var') && id(i) && v(i + 1) === '=' &&
        named.has(v(i + 2)) && [',', ';'].includes(v(i + 3))) aliases.add(v(i));
  }
  let syntax: SecretSyntax | undefined;
  let readonly: ReadonlySet<number> | undefined;
  function lookup(name: string, at: number) {
    if (!lookups.size || lookups.has(name) || !aliases.has(name)) return lookups.get(name);
    syntax ??= secretSyntax(content, tokens);
    const b = syntax.binding(name, at);
    if (b?.values.length !== 1) return;
    const [r] = b.values, key = v(r.start), fn = named.get(key);
    if (!fn || r.at >= at || r.end !== r.start + 1 ||
        syntax.binding(key, r.start) !== syntax.binding(key, fn.start)) return;
    if (id(r.at - 1) === 'const') return lookups.get(key);
    if (id(r.at - 1) === 'var' && lookups.has(key)) {
      readonly ??= readonlyLookupAliases(content, tokens) ?? new Set();
      if (readonly.has(tokens[r.at].start)) return lookups.get(key);
    }
  }
  const ctx: ConstantContext = {
    tokens, pairs, remaining: 2_000_000,
    call(name, args, depth, at) {
      if (depth > 24) return;
      const link = lookup(name, at);
      if (link) {
        const i = Number(args[0]) - link.offset, { strings, rotation } = link.table;
        if (Number.isInteger(i) && i >= 0 && i < strings.length) return strings[(i + rotation) % strings.length];
        return;
      }
      const f = wrappers.get(name);
      if (f && args.length === f.parameters.length) return constantExpression(ctx, f.open + 2, f.close - 1,
        new Map(f.parameters.map((p, i) => [p, args[i]])), depth + 1);
    },
  };
  const value = (a: number, b: number) => constantExpression(ctx, a, b);
  const tail = (a: number, b: number, ...words: string[]) => a + words.length === b && is(a, ...words);
  for (const [name, fn] of named) {
    const { open, close, parameters } = fn, begin = open + 4, stop = pairs.get(begin);
    if (v(open + 1) === 'return' && v(close - 1) === ';' && !writes.has(name)) wrappers.set(name, fn);
    if (parameters.length || writes.get(name) !== 1 || tables.size >= 32 || !decl.includes(v(open + 1)) ||
        !is(begin - 1, '=', '[') || stop === undefined || stop >= close) continue;
    if (!tail(stop + 1, close, ';', name, '=', 'function', '(', ')', '{', 'return', v(open + 2),
        ';', '}', ';', 'return', name, '(', ')', ';')) continue;
    const strings = ranges(begin + 1, stop).map(r => r.end === r.start + 1 ? str(r.start) : undefined);
    if (strings.length >= 8 && strings.length <= 2048 && strings.every((x): x is string => x !== undefined))
      tables.set(name, { strings, rotation: 0, resolved: false });
  }
  // Match the self-replacing lookup and its numeric index offset.
  for (const [name, f] of named) {
    const i = f.open + 1, table = tables.get(v(i + 3));
    if (!table || writes.get(name) !== 1 || !decl.includes(v(i)) || v(i + 2) !== '=' ||
        !is(i + 4, '(', ')', ';', 'return', name, '=')) continue;
    const inner = shapes.find(x => !x.name && x.start === i + 10 && x.close < f.close);
    const args = f.parameters.flatMap((p, j) => j ? [',', p] : [p]);
    if (!inner?.parameters.length || !tail(inner.close + 1, f.close, ',', name, '(', ...args, ')', ';')) continue;
    const p = inner.parameters[0], a = inner.open + 1;
    if (!is(a, p, '=', p, '-')) continue;
    let end = a + 4;
    while (end < inner.close && end - a < 128 && v(end) !== ';') end++;
    const offset = value(a + 4, end);
    if (typeof offset === 'number' && Number.isFinite(offset) && decl.includes(v(end + 1)) &&
        tail(end + 3, inner.close, '=', v(i + 1), '[', p, ']', ';', 'return', v(end + 2), ';')) lookups.set(name, { table, offset });
  }
  // Orientation must be uniquely determined by the factory's startup checksum.
  for (const { name, parameters, open, close } of shapes) {
    const end = pairs.get(close + 1);
    if (name || parameters.length !== 2 || v(close + 1) !== '(' || end === undefined) continue;
    const args = ranges(close + 2, end), [factory, checksum] = args;
    if (args.length !== 2 || factory.end !== factory.start + 1) continue;
    const table = tables.get(v(factory.start)), target = value(checksum.start, checksum.end);
    if (!table || typeof target !== 'number' || !Number.isFinite(target)) continue;
    let array: string | undefined, declaring = false, loopEnd = -1;
    for (let i = open + 1; i < close; i = (pairs.get(i) ?? i) + 1) {
      if (decl.includes(v(i))) declaring = true;
      if (v(i) === ';') declaring = false;
      if (declaring && (v(i) === ',' || decl.includes(v(i))) && id(i + 1) && is(i + 2, '=', parameters[0], '(', ')')) {
        array = v(i + 1);
        break;
      }
    }
    if (!array) continue;
    for (let i = open + 1; i < close; i++) {
      if (i - 8 > open && is(i - 8, 'while', '(', '!', '!', '[', ']', ')', '{')) loopEnd = Math.max(loopEnd, pairs.get(i - 1) ?? -1);
      if (i >= loopEnd || !is(i, 'if', '(') || !is(i + 3, '=', '=', '=', parameters[1]) || !is(i + 8, 'break', ';', 'else')) continue;
      const branch = i + (v(i + 11) === '{' ? 12 : 11);
      if (!is(branch, array, '[', 'push', ']', '(', array, '[', 'shift', ']', '(', ')', ')', ';')) continue;
      let start = i - 1;
      while (start > open && i - start < 2048 && !is(start, v(i + 2), '=')) start--;
      if (start <= open || v(i - 1) !== ';' || !decl.includes(v(start - 1))) continue;
      const matches: number[] = [];
      for (let j = 0; j < table.strings.length && ctx.remaining > 0; j++) {
        table.rotation = j;
        if (value(start + 2, i - 1) === target) matches.push(j);
      }
      if (ctx.remaining > 0 && matches.length === 1) { table.rotation = matches[0]; table.resolved = true; }
      break;
    }
  }
  for (const [name, x] of lookups) if (!x.table.resolved) lookups.delete(name);
  return { pairs, value, recovered: lookups.size };
}

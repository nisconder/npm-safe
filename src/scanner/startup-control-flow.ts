import { expressionEnd } from './network-flow-expression.js';
import type { SecretFunction, SecretSyntax } from './secret-flow-syntax.js';

type Enabled = (i: number) => boolean;
type Owner = number | undefined;
const masks = new WeakMap<SecretSyntax, Enabled>();

/** Discard statically disabled branches and statements after unconditional block exits. */
export function executablePositions(s: SecretSyntax): Enabled {
  const prior = masks.get(s);
  if (prior) return prior;
  const { tokens: t, pairs, content, id, v, is } = s, changes = new Int32Array(t.length + 1), blocks: number[] = [];
  const endAt = (start: number) => expressionEnd(t, start, pairs, content);
  const statement = (start: number) => v(start) === '{' ? pairs.get(start) : endAt(start);
  const exclude = (a: number, b?: number) => { if (b !== undefined && b > a) { changes[a]++; changes[b]--; } };
  for (let i = 0; i < t.length; i++) {
    const word = v(i), prev = v(i - 1);
    if (word === '}' && blocks.at(-1) === i) blocks.pop();
    if (word === '{' && pairs.has(i)) blocks.push(pairs.get(i)!);
    if (!id(i) || prev === '.') continue;
    const op = word === 'true' ? '|' : word === 'false' || word === 'null' ? '&' : undefined;
    if (op && (!i || [';', '{', '(', ',', '=', 'return'].includes(prev)) && is(i + 1, op, op)) {
      let end = endAt(i + 3);
      if (end !== undefined) for (let j = i + 3; j < end; j++) {
        if (pairs.has(j)) j = pairs.get(j)!;
        else if (t[j].kind === 'punctuation' && (['?', ':'].includes(v(j)) || op === '&' && is(j, '|', '|'))) end = j;
      }
      exclude(i + 3, end);
    }
    if (['if', 'while'].includes(word) && v(i + 1) === '(' && pairs.get(i + 1) === i + 3) {
      const end = statement(i + 4);
      if (t[i + 2].kind !== 'string' && ['false', '0', 'null'].includes(v(i + 2))) exclude(i + 4, end);
      if (word === 'if' && id(i + 2) === 'true' && end !== undefined && v(end + 1) === 'else') exclude(end + 2, statement(end + 2));
    }
    if (['return', 'throw'].includes(word) && (!i || ['{', ';'].includes(prev)) && v(i + 1) !== ':') {
      const asi = word === 'return' && /[\r\n\u2028\u2029]/.test(content.slice(t[i].end, t[i + 1]?.start));
      const end = asi ? i + 1 : endAt(i + 1);
      if (end !== undefined && (asi || v(end) !== ',')) exclude(end, blocks.at(-1) ?? t.length);
    }
  }
  for (let i = 1; i < changes.length; i++) changes[i] += changes[i - 1];
  const enabled = (i: number) => changes[i] === 0;
  masks.set(s, enabled);
  return enabled;
}

export function functionExpression(s: SecretSyntax, start: number, end: number, fn: SecretFunction): boolean {
  if (end !== fn.end + 1) return false;
  const { v, id, pairs } = s;
  if (v(start) === 'async') start++;
  if (v(start) === 'function') {
    const open = start + (id(start + 1) ? 2 : 1);
    return v(open) === '(' && pairs.get(open) === fn.start - 1;
  }
  const last = v(start) === '(' ? pairs.get(start) : start;
  return last !== undefined && s.is(last + 1, '=', '>') && last + 3 === fn.start;
}

function connect(edges: Map<Owner, Set<number>>, from: Owner, to: number) {
  if (!edges.has(from)) edges.set(from, new Set());
  edges.get(from)!.add(to);
}

/** Follow direct calls, IIFEs and only those callbacks invoked by a recognized contract. */
export function startupOwners(s: SecretSyntax, request: Enabled, enabled: Enabled = () => true,
  extra?: ReadonlyMap<number, Owner>): Set<Owner> {
  const { tokens, v, id, owner, binding, pairs, functions, ranges } = s;
  const edges = new Map<Owner, Set<number>>(), invoked = new Map<Owner, Set<number>>(), handlers = new Map<number, Owner>();
  const ends = new Map(functions.map(fn => [fn.end, fn])), starts = new Map([...pairs].map(([a, b]) => [b, a]));
  const callback = ({ start, end }: { start: number; end: number }) => {
    const fn = ends.get(end - 1);
    if (fn && functionExpression(s, start, end, fn)) return fn.id;
  };
  for (const fn of functions) {
    const open = starts.get(fn.end + 1);
    if (open !== undefined && enabled(open) && v(open) === '(' && v(fn.end + 2) === '(' &&
        functionExpression(s, open + 1, fn.end + 1, fn)) connect(edges, owner(open), fn.id);
  }
  for (const i of s.calls('on', 'once')) {
    const b = binding(v(i), i), close = pairs.get(i + 3);
    if (close === undefined || !b || b.parameter || b.values.length !== 1 || s.mutated(v(i), i, v(i + 2))) continue;
    const { start, end, at } = b.values[0];
    if (at >= i || v(at - 1) !== 'const' || !enabled(i) || !enabled(start) || !request(start) || pairs.get(start + 3) !== end - 1) continue;
    const args = ranges(i + 4, close), event = args[0];
    if (args.length !== 2 || event.end !== event.start + 1 ||
      !['error', 'response', 'timeout', 'socket', 'finish', 'close'].includes(s.str(event.start) ?? '')) continue;
    const fn = callback(args[1]);
    if (fn !== undefined) handlers.set(fn, owner(i));
  }
  if (extra) for (const [fn, parent] of extra) handlers.set(fn, parent);
  for (const [fn, parent] of handlers) connect(edges, parent, fn);
  const calls: number[] = [];
  for (let i = 0; i < tokens.length; i++) {
    if (!id(i) || v(i + 1) !== '(' || v(i - 1) === '.' || !enabled(i)) continue;
    if (v(i - 1) !== 'function') calls.push(i);
    const b = binding(v(i), i), p = b?.parameter;
    if (!p || b.values.length) continue;
    let parent = owner(i), steps = handlers.size;
    while (parent !== undefined && parent !== p.functionId && handlers.has(parent) && steps-- > 0) parent = handlers.get(parent);
    if (parent === p.functionId) connect(invoked, parent, p.position);
  }
  for (const i of calls) {
    const fn = s.functionForCall(v(i), i), close = pairs.get(i + 1), parent = owner(i);
    if (!fn || fn.nameIndex === i || close === undefined) continue;
    connect(edges, parent, fn.id);
    const params = invoked.get(fn.id);
    if (params) ranges(i + 2, close).forEach((arg, n) => {
      const child = params.has(n) ? callback(arg) : undefined;
      if (child !== undefined) connect(edges, parent, child);
    });
  }
  const reachable = new Set<Owner>([undefined]);
  for (const parent of reachable) for (const child of edges.get(parent) ?? []) reachable.add(child);
  return reachable;
}

import type { Tokens } from './source-tokens.js';
export interface BindingRange { readonly start: number; readonly end: number }
export type Pairs = ReadonlyMap<number, number>;

/** Use id/str for typed matches. v also reads punctuation and untyped keys. */
export function tokenView(tokens: Tokens) {
  const v = (i: number) => tokens[i]?.value;
  const id = (i: number) => tokens[i]?.kind === 'identifier' ? v(i) : undefined;
  const str = (i: number) => tokens[i]?.kind === 'string' ? v(i) : undefined;
  const is = (i: number, ...words: string[]) => words.every((w, n) => v(i + n) === w);
  const code = (i: number, ...words: string[]) => words.every((w, n) => v(i + n) === w &&
    (tokens[i + n].kind === 'identifier' || tokens[i + n].kind === 'punctuation'));
  return { tokens, v, id, str, is, code };
}
export function view(tokens: Tokens, pairs: Pairs) {
  const lex = tokenView(tokens), { id, v } = lex;
  const ranges = (a: number, b: number) => topLevelRanges(tokens, pairs, a, b);
  const names = ({ start, end }: BindingRange) => bindingNames(tokens, pairs, start, end);
  const member = (i: number, ...methods: string[]) => !!id(i) && v(i - 1) !== '.' && v(i + 1) === '.' &&
    v(i + 3) === '(' && (!methods.length || methods.includes(v(i + 2)));
  const calls = function* (...methods: string[]) {
    for (let i = 0; i < tokens.length; i++) if (member(i, ...methods)) yield i;
  };
  return { ...lex, ranges, names, member, calls, pairs };
}

interface Block extends BindingRange { parent: number; owner?: number }
export function blocks(t: Tokens, pairs: Pairs) {
  const scopes: Block[] = [{ parent: -1, start: 0, end: t.length }], at = new Uint32Array(t.length);
  const braces = new Map<number, number>(), opening = new Map<number, number>();
  let current = 0;
  for (const [start, end] of pairs) opening.set(end, start);
  for (let i = 0; i < t.length; i++) {
    while (current && i > scopes[current].end) current = scopes[current].parent;
    if (t[i].kind === 'punctuation' && t[i].value === '{' && pairs.has(i)) {
      current = scopes.push({ parent: current, start: i, end: pairs.get(i)! }) - 1;
      braces.set(i, current);
    }
    at[i] = current;
  }
  return { scopes, at, braces, opening };
}
/** Split syntax-level lists without entering nested expressions. */
export function topLevelRanges(tokens: Tokens, pairs: Pairs, start: number, end: number): BindingRange[] {
  const ranges: BindingRange[] = [];
  let first = start;
  for (let i = start; i < end; i++) {
    if (tokens[i].kind !== 'punctuation') continue;
    const close = pairs.get(i);
    if (close !== undefined && close < end) i = close;
    else if (tokens[i].value === ',') { ranges.push({ start: first, end: i }); first = i + 1; }
  }
  ranges.push({ start: first, end });
  return ranges;
}

/** Resolve binding patterns only; never interpret default-value expressions. */
export function bindingNames(tokens: Tokens, pairs: Pairs, start: number, end: number): string[] {
  const names: string[] = [];
  const pending: BindingRange[] = [{ start, end }];
  while (pending.length) {
    const range = pending.pop()!;
    let first = range.start;
    while (tokens[first]?.value === '.' && first < range.end) first++;
    if (first >= range.end) continue;
    const token = tokens[first];
    if (token.kind === 'identifier') { names.push(token.value); continue; }
    if (!['{', '['].includes(token.value)) continue;
    const close = pairs.get(first);
    if (close === undefined || close >= range.end) continue;
    for (const part of topLevelRanges(tokens, pairs, first + 1, close)) {
      let valueStart = part.start;
      if (token.value === '{') {
        for (let i = part.start; i < part.end; i++) {
          const nested = pairs.get(i);
          if (nested !== undefined && nested < part.end) i = nested;
          else if (tokens[i].value === ':') { valueStart = i + 1; break; }
          else if (tokens[i].value === '=') break;
        }
      }
      pending.push({ start: valueStart, end: part.end });
    }
  }
  return names;
}

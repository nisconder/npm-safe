/** Only literal arithmetic, constant bindings and known numeric wrappers are admissible. */
import { topLevelRanges, type Pairs } from './source-binding-patterns.js';
import type { Tokens } from './source-tokens.js';

export type Constant = string | number;
export interface ConstantContext {
  readonly tokens: Tokens; readonly pairs: Pairs; remaining: number;
  readonly call: (name: string, args: readonly Constant[], depth: number, at: number) => Constant | undefined;
}
const rank: Record<string, number> = { '+': 1, '-': 1, '*': 2, '/': 2, '%': 2 };
export function constantExpression(ctx: ConstantContext, start: number, end: number,
    bindings: ReadonlyMap<string, Constant> = new Map(), depth = 0): Constant | undefined {
  if (depth > 24 || end <= start || end - start > 1024 || ctx.remaining-- <= 0) return;
  const { tokens, pairs } = ctx, sub = (a: number, b: number) => constantExpression(ctx, a, b, bindings, depth + 1);
  let i = start;
  function primary(): Constant | undefined {
    const at = i++, { kind, value } = tokens[at];
    if (kind === 'string') return value;
    if (kind === 'number') return Number.isFinite(+value) ? +value : undefined;
    if (kind === 'identifier' && tokens[i]?.value !== '(') return bindings.get(value);
    const group = kind === 'punctuation' && value === '(';
    if (!group && kind !== 'identifier') return;
    const close = pairs.get(group ? at : i);
    if (close === undefined || close >= end) return;
    const first = group ? i : i + 1;
    i = close + 1;
    if (group) return sub(first, close);
    const args = topLevelRanges(tokens, pairs, first, close).filter(r => r.end > r.start);
    if (args.length > 8) return;
    const values = args.map(r => sub(r.start, r.end));
    if (!values.every((x): x is Constant => x !== undefined)) return;
    if (value === 'parseInt' && values.length === 1) return Number.parseInt(String(values[0]));
    if (!bindings.has(value)) return ctx.call(value, values, depth + 1, at);
  }
  function binary(minimum: number): Constant | undefined {
    // A long chain of unary signs spends the same fuel as before, without a JS frame per sign.
    const first = i;
    let negative = false;
    while (i < end && tokens[i].kind === 'punctuation' && ['+', '-'].includes(tokens[i].value)) {
      if (ctx.remaining-- <= 0) return;
      if (tokens[i++].value === '-') negative = !negative;
    }
    if (i >= end || ctx.remaining-- <= 0) return;
    const signed = i !== first;
    let left = primary();
    if (left === undefined) return;
    if (signed) left = negative ? -Number(left) : Number(left);
    while (i < end && tokens[i].kind === 'punctuation' && rank[tokens[i].value] >= minimum) {
      const op = tokens[i++].value, right = binary(rank[op] + 1);
      if (right === undefined) return;
      if (op === '+') left = typeof left === 'string' || typeof right === 'string' ? String(left) + right : left + right;
      else if (op === '-') left = Number(left) - Number(right);
      else if (op === '*') left = Number(left) * Number(right);
      else if (op === '/') left = Number(left) / Number(right);
      else left = Number(left) % Number(right);
      if (typeof left === 'string' && left.length > 4096) return;
    }
    return left;
  }
  const result = binary(0);
  if (i === end) return result;
}

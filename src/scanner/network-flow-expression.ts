import type { Tokens } from './source-tokens.js';
import type { view, Pairs, BindingRange as Range } from './source-binding-patterns.js';
export const methods = new Set(['exec', 'execSync', 'spawn', 'spawnSync', 'execFile', 'execFileSync']);
export const processModule = /^(?:node:)?child_process$/;
export type FlowTag = 'response' | 'body' | 'module' | 'exec' | 'execSync' | 'spawn' | 'spawnSync' | 'execFile' | 'execFileSync' | 'blocked';
const MAX_EXPRESSION_TOKENS = 256;
const pairsByTokens = new WeakMap<Tokens, Pairs>();

export function delimiterPairs(tokens: Tokens): Pairs {
  const cached = pairsByTokens.get(tokens);
  if (cached) return cached;
  const pairs = new Map<number, number>();
  const stack: number[] = [];
  const opening: Readonly<Record<string, string>> = { ')': '(', ']': '[', '}': '{' };
  for (let index = 0; index < tokens.length; index++) {
    const token = tokens[index];
    if (token.kind !== 'punctuation') continue;
    if (['(', '[', '{'].includes(token.value)) stack.push(index);
    else if (opening[token.value]) {
      const start = stack.pop();
      if (start !== undefined && tokens[start].value === opening[token.value]) pairs.set(start, index);
      else stack.length = 0;
    }
  }
  pairsByTokens.set(tokens, pairs);
  return pairs;
}

/** Statement/list boundary, including conservative automatic-semicolon boundaries. */
export function expressionEnd(tokens: Tokens, start: number, pairs: Pairs, content: string) {
  const limit = Math.min(tokens.length, start + MAX_EXPRESSION_TOKENS);
  for (let index = start; index < limit; index++) {
    const token = tokens[index];
    if (token.kind === 'punctuation' && [';', ',', ')', ']', '}'].includes(token.value)) return index;
    if (index > start && token.kind === 'identifier' && !['in', 'instanceof', 'await'].includes(token.value)
      && !['await', 'new', '.', '+', '-', '=', '?', ':', '(', '[', '{', ','].includes(tokens[index - 1].value)
      && /[\r\n\u2028\u2029]/.test(content.slice(tokens[index - 1].end, token.start))) return index;
    const close = pairs.get(index);
    if (close !== undefined) {
      if (close >= limit) return;
      index = close;
    }
  }
  return limit === tokens.length ? limit : undefined;
}


export function expressions(s: ReturnType<typeof view>, global: (i: number, name: string) => boolean,
    binding: (name: string) => FlowTag | undefined, literal: (name: string) => string | undefined) {
  const { tokens, pairs, v, id, str, is } = s;
  const valid = (a: number, b: number, depth: number) => depth <= 8 && b > a &&
    b - a <= MAX_EXPRESSION_TOKENS && tokens[b - 1].end - tokens[a].start <= 4096;
  const plus = (a: number, b: number) => {
    for (let i = a; i < b; i++) {
      const close = pairs.get(i);
      if (close !== undefined && close < b) i = close;
      else if (tokens[i].kind === 'punctuation' && v(i) === '+') return i;
    }
  };
  function constant({ start: a, end: b }: Range, depth = 0): string | undefined {
    if (!valid(a, b, depth)) return;
    while (v(a) === '(' && pairs.get(a) === b - 1) { a++; b--; }
    if (b === a + 1) return id(a) ? literal(v(a)) : str(a);
    const op = plus(a, b);
    if (op === undefined) return;
    const l = constant({ start: a, end: op }, depth + 1), r = constant({ start: op + 1, end: b }, depth + 1);
    if (l !== undefined && r !== undefined && l.length + r.length <= 4096) return l + r;
  }
  function value(a: number, b: number, depth = 0): FlowTag | undefined {
    if (!valid(a, b, depth)) return;
    while (v(a) === 'await') a++;
    if (a >= b) return;
    const op = plus(a, b);
    if (op !== undefined) {
      const l = value(a, op, depth + 1), r = value(op + 1, b, depth + 1);
      const text = (i: number, j: number) => j === i + 1 && str(i) !== undefined;
      if (l === 'body' && (r === 'body' || text(op + 1, b)) || r === 'body' && text(a, op)) return 'body';
      return;
    }
    const name = id(a);
    let i = a + 1, tag: FlowTag | undefined;
    if (v(a) === '(') {
      const close = pairs.get(a);
      if (close === undefined || close >= b) return;
      tag = value(a + 1, close, depth + 1);
      i = close + 1;
    } else if (!name) return;
    else if (name === 'require' && !binding(name) && global(a, name) && v(i) === '(') {
      if (pairs.get(i) !== i + 2 || !processModule.test(str(i + 1) ?? '')) return;
      tag = 'module'; i += 3;
    } else if (global(a, name) && (name === 'fetch' && v(i) === '(' ||
        ['window', 'globalThis'].includes(name) && is(i, '.', 'fetch', '('))) {
      const close = pairs.get(name === 'fetch' ? i : i + 2);
      if (close === undefined || close >= b) return;
      tag = 'response'; i = close + 1;
    } else tag = binding(name);
    while (i < b) {
      const key = v(i + 1);
      if (v(i) === '.' && id(i + 1)) i += 2;
      else if (v(i) === '[' && str(i + 1) !== undefined && v(i + 2) === ']') i += 3;
      else return;
      if (tag === 'module' && methods.has(key)) tag = key as FlowTag;
      else if ((tag === 'response' && key === 'text' || tag === 'body' && key === 'toString') &&
          v(i) === '(' && pairs.get(i) === i + 1) { tag = 'body'; i += 2; }
      else return;
    }
    return tag;
  }
  return { value, constant };
}

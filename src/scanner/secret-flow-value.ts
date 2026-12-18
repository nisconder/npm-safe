import type { BindingRange as Range } from './source-binding-patterns.js';
import type { SecretSyntax as Syntax } from './secret-flow-syntax.js';

export const PRIVATE_MATERIAL = 1 << 16, ENVIRONMENT_DATA = 1 << 17;
const CREDENTIAL = /(?:^|_)(?:TOKEN|PASSWORD|SECRET|SECRET_KEY|PRIVATE_KEY|ACCESS_KEY_ID)$/i;
const KEY = /^_?(?:privateKey|secretKey|mnemonic)$/i;
const COPIES = new Set(['slice', 'substring', 'substr', 'subarray', 'split', 'reverse', 'join', 'toString']);
const CONVERT = new Set(['JSON.stringify', 'Buffer.from', 'Array.from', 'Uint8Array.from', 'String',
  'toBuffer', 'encodeURIComponent', 'btoa']);

export function assignedValue(s: Syntax, name: string, i: number): Range | undefined {
  return s.binding(name, i)?.values.findLast(value => value.at < i && s.visible(value.scope, i));
}
export function singleAssignedValue(s: Syntax, name: string, i: number) {
  const b = s.binding(name, i);
  if (b && !b.parameter && b.values.length === 1) return assignedValue(s, name, i);
}

function sourceCall(s: Syntax, path: string, method: string, i: number) {
  if (method !== 'generateSeed') return ['generatePrivateKey', 'randomPrivateKey', 'generateMnemonic',
    'mnemonicToSeed', 'mnemonicToSeedSync'].includes(method);
  // Generic random-number seeds qualify only through a known key API.
  const r = assignedValue(s, path.split('.')[0], i);
  return r && s.tokens.slice(r.start, r.end).some(t =>
    t.kind === 'string' && /(?:^|\/)(?:ripple-keypairs|bip39)(?:\/|$)/.test(t.value));
}

// Alias diamonds revisit the same lexical range many times. Include depth in
// the key so a long path cannot lend its tighter budget to a shorter one.
function once<T>(memo: Map<string, T>, r: Range, depth: number, read: () => T): T {
  const key = depth + '/' + r.start + '/' + r.end;
  if (!memo.has(key)) memo.set(key, read());
  return memo.get(key)!;
}
interface ObjectFields { readonly fields: ReadonlyMap<string, Range | undefined>; readonly unknown: boolean }
/** Apply writes in order. Unknown keys may overwrite any field, accessors only their own. */
export function objectFields(s: Syntax, r?: Range, depth = 0, budget?: { remaining: number },
  memo = new Map<string, ObjectFields | undefined>()): ObjectFields | undefined {
  if (!r || depth > 8 || r.end - r.start > 512 || (budget && --budget.remaining < 0)) return;
  const { id, v, is, tokens, pairs, ranges } = s, { start, end } = r;
  const resolve = (range?: Range) => range && (budget ? objectFields(s, range, depth + 1, budget, memo)
    : once(memo, range, depth, () => objectFields(s, range, depth + 1, budget, memo)));
  if (end === start + 1 && id(start))
    return s.mutated(v(start), start) ? undefined : resolve(assignedValue(s, v(start), start));
  if (v(start) !== '{' || pairs.get(start) !== end - 1) return;
  const fields = new Map<string, Range | undefined>();
  let unknown = false;
  const invalidate = () => { fields.clear(); unknown = true; };
  for (const field of ranges(start + 1, end - 1)) {
    const { start: i, end: stop } = field;
    if (i === stop) continue;
    if (is(i, '.', '.', '.')) {
      const spread = resolve({ start: i + 3, end: stop });
      if (budget && budget.remaining < 0) return;
      if (!spread || spread.unknown) invalidate();
      for (const [key, value] of spread?.fields ?? []) fields.set(key, value);
      continue;
    }
    const k = ['get', 'set', 'async'].includes(v(i)) && ![':', '('].includes(v(i + 1)) && stop > i + 1 ? i + 1 : i;
    const computed = v(k) === '[' && pairs.get(k) === k + 2 && ['string', 'number'].includes(tokens[k + 1]?.kind);
    if (!computed && !['identifier', 'string', 'number'].includes(tokens[k]?.kind)) { invalidate(); continue; }
    const next = k + (computed ? 3 : 1);
    fields.set(v(computed ? k + 1 : k), v(next) === ':' ? { start: next + 1, end: stop }
      : k === i && stop === next ? field : undefined);
  }
  return { fields, unknown };
}

/** Copies and reversible encodings preserve bytes. Comparisons, signatures and hashes do not. */
export function secretValue(s: Syntax, start: number, end: number, owner?: number, depth = 0, memo = new Map<string, number>()): number {
  if (depth > 12 || end - start > 512) return 0;
  const { tokens, pairs, v, is, id, str, ranges } = s;
  const sub = (a: number, b: number) => once(memo, { start: a, end: b }, depth,
    () => secretValue(s, a, b, owner, depth + 1, memo));
  const read = (r?: Range) => r ? sub(r.start, r.end) : 0;
  while (v(start) === 'await') start++;
  if (start >= end) return 0;
  for (let j = start; j < end; j++) {
    const close = pairs.get(j);
    if (close !== undefined && close < end) { j = close; continue; }
    if (tokens[j].kind !== 'punctuation') continue;
    if (v(j) === '+') return sub(start, j) | sub(j + 1, end);
    if (['=', '?', '&', '|', '<', '>'].includes(v(j))) return 0;
  }
  const first = v(start), close = pairs.get(start);
  if (id(start) && is(start, 'process', '.', 'env') && !s.binding(first, start)) {
    const key = start + 4;
    if (end === start + 3 || (end === key + 2 && v(key - 1) === '[' && v(key + 1) === ']' &&
      str(key) && tokens[key].concealed && CREDENTIAL.test(v(key)))) return ENVIRONMENT_DATA;
  }
  if (first === '{' || first === '[') {
    if (close !== end - 1) return 0;
    const parts = ranges(start + 1, close);
    if (first === '[') return parts.reduce((bits, r) => bits | read(r), 0);
    if (is(start + 1, '.', '.', '.') && parts.length === 1) {
      const spread = sub(start + 4, close);
      if (spread & ENVIRONMENT_DATA) return spread;
    }
    let bits = 0;
    for (const r of objectFields(s, { start, end }, depth)?.fields.values() ?? []) bits |= read(r);
    return bits;
  }
  let i = start + 1, value = 0, path = '', mutated = false, shape: Range | undefined;
  if (first === '(') {
    if (close === undefined || close >= end) return 0;
    const last = ranges(start + 1, close).at(-1)!; // Transpiled (0, module.method)(...)
    value = read(last);
    path = tokens.slice(last.start, last.end).map(t => t.value).join('');
    i = close + 1;
  } else if (id(start)) {
    path = first;
    const b = s.binding(first, start), p = b?.parameter;
    shape = assignedValue(s, first, start);
    mutated = s.mutated(first, start);
    if (!mutated) {
      value = shape ? read(shape) : p && p.functionId === owner ? 1 << p.position : 0;
      if (!shape && (!b || p) && KEY.test(first)) value |= PRIVATE_MATERIAL;
    }
  } else if (!['string', 'number'].includes(tokens[start].kind)) return 0;
  while (i < end) {
    const dot = v(i) === '.' && !!id(i + 1);
    if (dot || v(i) === '[' && str(i + 1) !== undefined && v(i + 2) === ']') {
      const property = v(i + 1), object = objectFields(s, shape);
      path += '.' + property;
      shape = object?.fields.get(property);
      i += dot ? 2 : 3;
      if (mutated || object) value = mutated ? 0 : read(shape);
      else if (KEY.test(property)) value = PRIVATE_MATERIAL;
      else if (!dot || ['publicKey', '_publicKey', 'length', 'byteLength'].includes(property) ||
          v(i) !== '(' && property !== 'default') value = 0;
      continue;
    }
    const stop = pairs.get(i);
    if (v(i) !== '(' || stop === undefined || stop >= end) return 0;
    const method = path.split('.').at(-1)!;
    shape = undefined;
    if (sourceCall(s, path, method, start)) value = PRIVATE_MATERIAL;
    else if (CONVERT.has(path) || method === 'encode' && /(?:^|\.)(?:bs58(?:__default)?|base58|base64)(?:\.|$)/i.test(path))
      value = read(ranges(i + 1, stop)[0]);
    else if (!COPIES.has(method)) value = 0;
    i = stop + 1;
  }
  return value;
}

export function networkPayload(s: Syntax, start: number, end: number, owner?: number, depth = 0): number {
  const fields = objectFields(s, { start, end }, depth)?.fields;
  return ['body', 'headers'].reduce((bits, name) => {
    const r = fields?.get(name);
    return r ? bits | secretValue(s, r.start, r.end, owner) : bits;
  }, 0);
}
export function literalDestination(s: Syntax, start: number, end: number, depth = 0): boolean {
  if (depth > 8 || end !== start + 1) return false;
  if (s.str(start) !== undefined) return /^https?:\/\//i.test(s.v(start));
  const r = s.id(start) && assignedValue(s, s.v(start), start);
  return !!r && literalDestination(s, r.start, r.end, depth + 1);
}

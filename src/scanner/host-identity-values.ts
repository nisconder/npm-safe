import type { Inspection, Range } from './source-inspection.js';
import { objectFields } from './secret-flow-value.js';
import { expressionEnd } from './network-flow-expression.js';

export type GlobalCheck = (index: number, name: string) => boolean;
export const enum HostField { Hostname = 1, Account = 2, Directory = 4 }
const declaration = ['const', 'let', 'var'];

function used(s: Inspection, at: number, start: number, end: number) {
  for (let i = start; i < end; i++) if (s.id(i) === s.v(at) && s.v(i - 1) !== '.') return true;
  return false;
}
export function unreadValue(s: Inspection, i: number) {
  const r = s.init(i);
  if (r && !used(s, i, r.end, i)) return r;
}

function scalar(s: Inspection, r?: Range, depth = 0): number {
  if (!r || depth > 6 || !s.id(r.start)) return 0;
  const { start: i, end } = r, { v, pairs } = s, method = v(i + 2);
  if (end === i + 1) return scalar(s, s.init(i), depth + 1);
  if (v(i + 1) !== '.' || v(i + 3) !== '(' || pairs.get(i + 3) !== i + 4) return 0;
  if (v(i) === 'process' && s.global(i, 'process') && method === 'cwd' && end === i + 5) return HostField.Directory;
  if (s.moduleAt(i) !== 'os') return 0;
  if (end === i + 5 && method === 'hostname') return HostField.Hostname;
  if (end === i + 5 && method === 'homedir') return HostField.Directory;
  return end === i + 7 && method === 'userInfo' && v(i + 5) === '.' && ['username', 'uid'].includes(v(i + 6)) ? HostField.Account : 0;
}

/** Only final scalar fields on plain objects establish disclosure. */
export function hostObject(s: Inspection, r?: Range, depth = 0): number {
  if (!r || depth > 6) return 0;
  const { start, end } = r;
  if (end === start + 1 && s.id(start)) return hostObject(s, unreadValue(s, start), depth + 1);
  if (s.v(start) !== '{' || s.pairs.get(start) !== end - 1) return 0;
  const obj = objectFields(s, r, 0, { remaining: 80 });
  if (!obj || obj.unknown || obj.fields.has('toJSON') || obj.fields.has('__proto__')) return 0;
  return [...obj.fields.values()].reduce((bits, r) => bits | scalar(s, r), 0);
}

/** Allow one direct alias of a fresh object. Any other read or escape breaks the proof. */
export function assembledHostForm(s: Inspection, { start: at, end }: Range) {
  const { v, id, str, pairs, owner, init } = s, initial = init(at);
  if (end !== at + 1 || !id(at) || !initial || owner(initial.start) !== owner(at)) return 0;
  const alias = initial.end === initial.start + 1 && id(initial.start), use = alias ? initial.start : at;
  const obj = alias ? init(use) : initial;
  if (!obj || obj.end !== obj.start + 2 || v(obj.start) !== '{' || pairs.get(obj.start) !== obj.start + 1 ||
      owner(obj.start) !== owner(at) || at - obj.start > 512 || v(obj.end) !== ';') return 0;
  const values = new Map<string, number>();
  let i = obj.end + 1;
  while (i < use && id(i) === v(use)) {
    if (s.bound(i) !== s.bound(use) || values.size >= 24) return 0;
    const key = v(i + 2);
    if (v(i + 1) === '.' && id(i + 2)) i += 3;
    else if (v(i + 1) === '[' && str(i + 2) !== undefined && pairs.get(i + 1) === i + 3) i += 4;
    else return 0;
    if (['__proto__', 'constructor', 'toJSON'].includes(key) || v(i) !== '=' || ['=', '>'].includes(v(i + 1))) return 0;
    const start = i + 1, end = expressionEnd(s.tokens, start, pairs, s.content);
    if (!end || end <= start || end >= use || ![';', ','].includes(v(end)) || used(s, use, start, end)) return 0;
    values.set(key, scalar(s, { start, end }));
    i = end + 1;
  }
  if (v(i - 1) !== ';') return 0;
  if (alias) {
    if (i + 3 !== use || !declaration.includes(v(i)) || !s.is(i + 1, v(at), '=') || ![',', ';'].includes(v(use + 1))) return 0;
    i = use + 2;
  }
  if (declaration.includes(v(i))) i++;
  if (id(i) && v(i + 1) === '=') i += 2;
  return i === at - 3 ? [...values.values()].reduce((a, b) => a | b, 0) : 0;
}

/** Literal padding only preserves object fields after explicit serialization. */
export function responseHostFields(s: Inspection, { start, end }: Range, depth = 0): number {
  const { str, v } = s;
  if (depth > 8 || start >= end || end - start > 512) return 0;
  if (str(start) !== undefined && v(start + 1) === '+') return responseHostFields(s, { start: start + 2, end }, depth + 1);
  if (str(end - 1) !== undefined && v(end - 2) === '+') return responseHostFields(s, { start, end: end - 2 }, depth + 1);
  if (!s.is(start, 'JSON', '.', 'stringify', '(') || !s.global(start, 'JSON') || s.pairs.get(start + 3) !== end - 1)
    return depth ? 0 : hostObject(s, { start, end });
  const [obj, filter, pad, extra] = s.args(start + 3);
  if (extra || filter && (filter.end !== filter.start + 1 || v(filter.start) !== 'null') ||
      pad && (pad.end !== pad.start + 1 || !['number', 'string'].includes(s.tokens[pad.start].kind))) return 0;
  return hostObject(s, obj);
}

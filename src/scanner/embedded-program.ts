import type { Inspection, Range } from './source-inspection.js';
import type { SecretBinding } from './secret-flow-syntax.js';
const UTF8 = /^utf-?8$/i;

/** Check the envelope without decoding, decrypting or retaining literal contents. */
function embeddedLiteral(s: Inspection, r: Range, format: string) {
  if (r.end !== r.start + 1) return false;
  if (s.id(r.start)) {
    const init = s.init(r.start);
    if (!init || init.end > r.start || init.end !== init.start + 1 || !s.enabled(init.start)) return false;
    r = init;
  }
  const value = s.tokens[r.start];
  if (!['string', 'opaque'].includes(value.kind) || value.end - value.start > 512 * 1024) return false;
  const text = s.content.slice(value.start, value.end);
  if (text.length < 130 || !['"', "'"].includes(text[0]) || text.at(-1) !== text[0]) return false;
  const body = text.slice(1,-1);
  if (format === 'hex') return body.length % 2 === 0 && /^[a-f\d]+$/i.test(body);
  return format === 'base64' && body.length % 4 === 0 && /^[a-zA-Z0-9+/]+={0,2}$/.test(body);
}

function tryCopy(s: Inspection, b: SecretBinding, use: number) {
  if (b.values.length !== 1 || b.parameter) return;
  const [r] = b.values, finish = s.after(r.end);
  if (r.end !== r.start + 1 || r.end >= use || s.owner(r.at) !== s.owner(use) ||
      ![';', '{'].includes(s.v(r.at - 1)) || !s.is(finish, '}', 'catch')) return;
  for (let i = r.at - 1; i >= Math.max(1, r.at - 256); i--)
    if (s.pairs.get(i) === finish && s.v(i - 1) === 'try' && s.visible(b.scope, i)) return r;
}

/** The update and final calls must use the same binding, in one expression or adjacent writes. */
export function embeddedProgram(s: Inspection, { start, end }: Range): boolean {
  const { v, id, is, enabled, pairs, bound } = s;
  let tail: number | undefined;
  for (let depth = 0; depth < 4 && start + 1 === end && id(start); depth++) {
    const b = bound(start);
    if (!b || b.parameter || s.mutated(v(start), start)) return false;
    if (b.values.length === 2) {
      const [first, last] = b.values;
      if (first.scope !== last.scope || !s.visible(first.scope, start) || !['const', 'let', 'var'].includes(v(first.at - 1)) ||
          !enabled(first.at) || !enabled(last.at) || !is(last.at + 1, '+', '=') ||
          (first.end !== last.at && s.after(first.end) !== last.at)) return false;
      tail = last.at + 3;
      const stop = pairs.get(tail + 3);
      if (stop === undefined || stop >= start || ![';', '}'].includes(v(stop + 1))) return false;
      ({ start, end } = first);
      break;
    }
    const r = s.init(start) ?? tryCopy(s, b, start);
    if (!r || r.end > start || !enabled(r.start)) return false;
    ({ start, end } = r);
  }
  const name = id(start), close = pairs.get(start + 3);
  if (!name || !is(start + 1, '.', 'update', '(') || s.mutated(name, start, 'update') || close === undefined || close >= end) return false;
  if (tail === undefined) {
    if (v(close + 1) !== '+' || pairs.get(close + 5) !== end - 1) return false;
    tail = close + 2;
  } else if (close !== end - 1) return false;
  if (id(tail) !== name || bound(start) !== bound(tail) || !is(tail + 1, '.', 'final', '(') ||
      !UTF8.test(s.str(tail + 4) ?? '') || pairs.get(tail + 3) !== tail + 5 || s.mutated(name, tail, 'final')) return false;
  const d = s.init(start);
  if (!d || d.end > start || !enabled(d.start) || !s.member(d.start, 'createDecipheriv') ||
      pairs.get(d.start + 3) !== d.end - 1 || s.moduleAt(d.start) !== 'crypto') return false;
  const params = s.args(d.start + 3), args = s.args(start + 3);
  return [3, 4].includes(params.length) && params.every(r => r.start < r.end) && args.length === 3 &&
    UTF8.test(s.one(args[2]) ?? '') && embeddedLiteral(s, args[0], s.one(args[1])?.toLowerCase() ?? '');
}

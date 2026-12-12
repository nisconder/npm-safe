import type { GlobalCheck } from './host-identity-values.js';
import { requiredModuleAt, type SecretBinding, type SecretSyntax } from './secret-flow-syntax.js';
import { singleAssignedValue } from './secret-flow-value.js';
import { topLevelRanges, type BindingRange } from './source-binding-patterns.js';

type Enabled = (i: number) => boolean;
const UTF8 = /^utf-?8$/i;
const DECL = /^(?:const|let|var)$/;

/** Check the envelope without decoding, decrypting, or retaining literal contents. */
function embeddedLiteral(s: SecretSyntax, range: BindingRange, format: string, enabled: Enabled): boolean {
  let { start, end } = range;
  const t = s.tokens;
  if (end !== start + 1) return false;
  if (t[start].kind === 'identifier') {
    const init = singleAssignedValue(s, t[start].value, start);
    if (!init || init.end > start || init.end !== init.start + 1 || !enabled(init.start)) return false;
    start = init.start;
  }
  const value = t[start];
  if (!['string', 'opaque'].includes(value.kind) || value.end - value.start > 512 * 1024) return false;
  const text = s.content.slice(value.start, value.end);
  if (text.length < 130 || !['"', "'"].includes(text[0]) || text.at(-1) !== text[0]) return false;
  const body = text.slice(1,-1);
  if (format === 'hex') return body.length % 2 === 0 && /^[a-f\d]+$/i.test(body);
  return format === 'base64' && body.length % 4 === 0 && /^[a-zA-Z0-9+/]+={0,2}$/.test(body);
}

/** A well-defined successful path may copy plaintext to an outer variable in a try block. */
function tryCopy(s: SecretSyntax, binding: SecretBinding, use: number): BindingRange | undefined {
  if (binding.values.length !== 1 || binding.parameter) return;
  const value = binding.values[0], t = s.tokens;
  if (value.end !== value.start + 1 || value.end >= use || s.owner(value.at) !== s.owner(use) ||
      ![';', '{'].includes(t[value.at - 1]?.value)) return;
  const finish = t[value.end]?.value === ';' ? value.end + 1 : value.end;
  if (t[finish]?.value !== '}' || t[finish + 1]?.value !== 'catch') return;
  for (let i = value.at - 1; i >= Math.max(1, value.at - 256); i--) {
    if (s.pairs.get(i) === finish && t[i-1].value === 'try' && s.visible(binding.scope, i)) return value;
  }
}

/** Verify the exact decoder, the encoded constant, and the joining of update and final.
 * Only a local expression or two adjacent writes are supported. */
export function embeddedProgram(s: SecretSyntax, range: BindingRange, global: GlobalCheck, enabled: Enabled): boolean {
  const { tokens: t, pairs } = s;
  let start = range.start, end = range.end, tail: number | undefined;
  for (let depth = 0; depth < 4 && start + 1 === end && t[start]?.kind === 'identifier'; depth++) {
    const binding = s.binding(t[start].value, start);
    if (!binding || binding.parameter || s.mutated(t[start].value, start)) return false;
    if (binding.values.length === 2) {
      const [a, b] = binding.values;
      if (a.scope !== b.scope || !s.visible(a.scope, start) || !DECL.test(t[a.at-1]?.value) ||
          !enabled(a.at) || !enabled(b.at) || t[b.at+1]?.value !== '+' || t[b.at+2]?.value !== '=' ||
          (a.end !== b.at && !(t[a.end]?.value === ';' && a.end + 1 === b.at))) return false;
      tail = b.at + 3;
      const last = pairs.get(tail+3);
      if (last === undefined || last >= start || ![';', '}'].includes(t[last+1]?.value)) return false;
      start = a.start; end = a.end;
      break;
    }
    const init = singleAssignedValue(s, t[start].value, start) ?? tryCopy(s, binding, start);
    if (!init || init.end > start || !enabled(init.start)) return false;
    start = init.start; end = init.end;
  }
  const receiver = t[start];
  if (receiver?.kind !== 'identifier' || t[start+1]?.value !== '.' || t[start+2]?.value !== 'update' ||
      t[start+3]?.value !== '(' || s.mutated(receiver.value, start, 'update')) return false;
  const close = pairs.get(start+3);
  if (close === undefined || close >= end) return false;
  if (tail === undefined) {
    if (t[close+1]?.value !== '+' || pairs.get(close+5) !== end-1) return false;
    tail = close+2;
  } else if (close !== end-1) return false;
  if (t[tail]?.kind !== 'identifier' || receiver.value !== t[tail].value ||
      s.binding(receiver.value, start) !== s.binding(receiver.value, tail) ||
      t[tail+1]?.value !== '.' || t[tail+2]?.value !== 'final' || t[tail+3]?.value !== '(' ||
      t[tail+4]?.kind !== 'string' || !UTF8.test(t[tail+4].value) || pairs.get(tail+3) !== tail+5 ||
      s.mutated(receiver.value, tail, 'final')) return false;
  const decoder = singleAssignedValue(s, receiver.value, start);
  if (!decoder || decoder.end > start || !enabled(decoder.start)) return false;
  const at = decoder.start;
  if (t[at+1]?.value !== '.' || t[at+2]?.value !== 'createDecipheriv' || t[at+3]?.value !== '(' ||
      pairs.get(at+3) !== decoder.end-1 || requiredModuleAt(s, at, 'createDecipheriv', global) !== 'crypto') return false;
  const params = topLevelRanges(t, pairs, at+4, decoder.end-1);
  if (params.length < 3 || params.length > 4 || params.some(r => r.start === r.end)) return false;
  const args = topLevelRanges(t, pairs, start+4, close);
  if (args.length !== 3 || !args.slice(1).every(a => a.start+1 === a.end && t[a.start].kind === 'string') ||
      !UTF8.test(t[args[2].start].value)) return false;
  return embeddedLiteral(s, args[0], t[args[1].start].value.toLowerCase(), enabled);
}

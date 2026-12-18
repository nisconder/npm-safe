import type { SecretBinding } from './secret-flow-syntax.js';
import type { Tokens } from './source-tokens.js';
import { view, type Pairs } from './source-binding-patterns.js';

const operator = (tokens: Tokens, i: number) => tokens.slice(i, i + 4).map(t => t.value).join('');
export const compound = (t: Tokens, i: number) => /^(?:\+\+|--|(?:\+|-|\*\*?|\/|%|&{1,2}|\|{1,2}|\?\?|\^|<{2}|>{2,3})=)/.test(operator(t, i));

export function propertyMutationCheck(tokens: Tokens, pairs: Pairs,
  binding: (name: string, index: number) => SecretBinding | undefined, visible: (scope: number, index: number) => boolean,
  scopeAt: (index: number) => number) {
  const { id, str, v } = view(tokens, pairs);
  const writes = new Map<SecretBinding, Array<{ at: number; scope: number; property: string }>>();
  const latest = (b: SecretBinding, i: number) => b.values.findLast(x => x.at < i && visible(x.scope, i));
  const alias = (b: SecretBinding, i: number) => {
    const x = latest(b, i);
    if (x && x.end === x.start + 1 && id(x.start)) return binding(v(x.start), x.start);
  };
  for (let i = 0; i < tokens.length; i++) {
    if (!id(i) || ['.', '?'].includes(v(i - 1))) continue;
    let pos = i + 1;
    for (let n = 0; n < 16; n++) {
      if (v(pos) === '.' && id(pos + 1)) pos += 2;
      else if (v(pos) === '[' && pairs.has(pos)) pos = pairs.get(pos)! + 1;
      else break;
    }
    if (pos === i + 1 || v(i - 1) !== 'delete' && !/^=(?!=|>)/.test(operator(tokens, pos)) && !compound(tokens, pos)) continue;
    const property = v(i + 1) === '.' ? v(i + 2) : str(i + 2) ?? '*';
    for (let b = binding(v(i), i), depth = 0; b && depth < 8; b = alias(b, i), depth++) {
      if (!writes.has(b)) writes.set(b, []);
      writes.get(b)!.push({ at: i, scope: scopeAt(i), property });
    }
  }
  return (name: string, i: number, prop?: string) => {
    for (let b = binding(name, i), depth = 0; b && depth <= 8; b = alias(b, i), depth++) {
      const min = latest(b, i)?.at ?? -1;
      if (writes.get(b)?.some(w => w.at < i && w.at > min && (!prop || w.property === prop || w.property === '*')
        && visible(w.scope, i))) return true;
    }
    return false;
  };
}

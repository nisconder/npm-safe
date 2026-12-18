import { candidate } from './content-rule.js';
import { tokenizeSource, type Tokens } from './source-tokens.js';
import { inspect } from './source-inspection.js';
import { literalDestination, networkPayload, PRIVATE_MATERIAL, secretValue } from './secret-flow-value.js';

interface Sink { sinkStart: number; sinkEnd: number }
export interface SecretExfiltrationSignal {
  readonly start: number; readonly end: number; readonly sinkStart: number; readonly sinkEnd: number;
  readonly kind: 'private-material-network';
}
export const hasSecretFlowCandidate = candidate(/fetch|\\[xu]/, /key|seed|mnemonic|\\[xu]|\+/i);

/** Trace up to three local calls back from a fetch body/header and a literal destination. */
export function findSecretExfiltration(content: string, tokens: Tokens = tokenizeSource(content)): SecretExfiltrationSignal | undefined {
  if (!tokens.some((t, i) => t.kind === 'identifier' && t.value === 'fetch' && tokens[i + 1]?.value === '(') ||
      !tokens.some(t => t.kind === 'string' && /^https?:\/\//i.test(t.value)) ||
      !tokens.some(t => t.value === 'body' || t.value === 'headers')) return;
  const s = inspect(content, tokens, ['fetch', 'window', 'globalThis']), { v, id, global, owner } = s;
  const summaries = new Map<number, Sink & { mask: number }>();
  const calls: Array<{ i: number; end: number; key: string }> = [];
  const signal = (start: number, end: number, { sinkStart, sinkEnd }: Sink): SecretExfiltrationSignal =>
    ({ start, end, sinkStart, sinkEnd, kind: 'private-material-network' });
  for (let i = 0; i < tokens.length; i++) {
    if (!id(i) || v(i + 1) !== '(') continue;
    const close = s.pairs.get(i + 1), prev = v(i - 1), receiver = id(i - 2);
    if (close === undefined || close - i > 512) continue;
    const start = tokens[i].start, end = tokens[close].end;
    if (v(i) === 'fetch' && (prev === '.' ? receiver && ['window', 'globalThis'].includes(receiver) && global(i - 2, receiver)
        : global(i, 'fetch'))) {
      const [url, options] = s.args(i + 1), fn = owner(i);
      if (options && literalDestination(s, url.start, url.end)) {
        const mask = networkPayload(s, options.start, options.end, fn), sink = { sinkStart: start, sinkEnd: end };
        if (mask & PRIVATE_MATERIAL) return signal(start, end, sink);
        if (mask && fn !== undefined) summaries.set(fn, { mask: mask | (summaries.get(fn)?.mask ?? 0), ...sink });
      }
    }
    if (v(close + 1) === '{' || ['function', 'class', '?'].includes(prev) ||
        prev === '.' && (!receiver || ['.', '?'].includes(v(i - 3)))) continue;
    calls.push({ i, end, key: prev === '.' ? receiver + '.' + v(i) : v(i) });
  }
  for (let hop = 0; hop < 3 && summaries.size; hop++) {
    let changed = false;
    const prior = new Map(summaries);
    for (const { i, end, key } of calls) {
      const target = s.functionForCall(key, i), sink = target && target.nameIndex !== i && prior.get(target.id);
      if (!sink) continue;
      const fn = owner(i), mask = s.args(i + 1).slice(0, 16).reduce((bits, arg, pos) =>
        sink.mask & (1 << pos) ? bits | secretValue(s, arg.start, arg.end, fn) : bits, 0);
      if (mask & PRIVATE_MATERIAL) return signal(tokens[i].start, end, sink);
      if (!mask || fn === undefined || !(mask & ~(summaries.get(fn)?.mask ?? 0))) continue;
      summaries.set(fn, { ...sink, mask: mask | (summaries.get(fn)?.mask ?? 0) });
      changed = true;
    }
    if (!changed) break;
  }
}

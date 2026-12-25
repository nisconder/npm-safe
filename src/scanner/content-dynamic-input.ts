import { candidate, rule, violation, Kind, Level, type ScanFinding } from './content-rule.js';
import { inspect, type Inspection, type Range, type Tokens } from './source-inspection.js';
import { embeddedProgram } from './embedded-program.js';
import { returnedInput } from './dynamic-input-return.js';

export const DYNAMIC_INPUT_RULE = rule('dynamic-input', 'Network or decrypted input used as JavaScript',
  Level.High, Kind.CodeObfuscation,
  'A response body or a decrypted embedded string flows into eval or an immediately invoked Function.');

export const hasDynamicInputCandidate = candidate(/\b(?:eval|Function)\s*(?:\(|\/)/, /request|fetch|createDecipheriv/);

type Source = NonNullable<ScanFinding['dynamicInput']>['source'];

/** The third parameter of a direct request callback carries the body. */
function requestBodies(s: Inspection) {
  const ids = new Set<number>(), { v, id, enabled } = s;
  let budget = 80;
  for (let i = 0; i < s.tokens.length - 1; i++) {
    if (!id(i) || v(i - 1) === '.' || !enabled(i)) continue;
    const method = v(i + 1) === '.' ? v(i + 2) : '', open = i + (method ? 3 : 1), end = s.pairs.get(open);
    if (v(open) !== '(' || end === undefined || end - open > 2048 ||
        method && !['get', 'post', 'put', 'patch', 'del', 'delete'].includes(method)) continue;
    const fn = s.functionsByEnd.get(end - 1);
    if (!fn?.parameters[2]) continue;
    if (--budget < 0) break;
    if (s.moduleAt(i, method) !== 'request') continue;
    const r = s.init(i);
    if (!r || v(r.start + 2) !== 'request' || !enabled(r.start)) continue;
    const args = s.args(open);
    if ([2, 3].includes(args.length) && args.every(a => a.start < a.end) && s.handler(args.at(-1)!) === fn &&
        fn.parameters.filter(p => p === fn.parameters[2]).length === 1) ids.add(fn.id);
  }
  return ids;
}

export function findDynamicInput(content: string, path: string, tokens: Tokens, limit?: number): ScanFinding | undefined {
  if (tokens.length > 8192) return;
  const forwarded = returnedInput(content, path, tokens, limit);
  if (forwarded) return violation(DYNAMIC_INPUT_RULE,
    'Running this file can pass decrypted embedded text from a local helper to a JavaScript execution site. Automatic activation is unverified.',
    'Verify the origin of the embedded input and whether this file is used.',
    { filePath: path, lineNumber: forwarded.lineNumber, dynamicInput: { source: 'embedded-ciphertext', sink: forwarded.sink } });
  const s = inspect(content, tokens, ['require', 'JSON', 'eval', 'Function', 'fetch'], true);
  const { v, id, is, enabled, global, pairs } = s;
  let callbacks: Set<number> | undefined, budget = 384, sites = 48;
  function trace({ start: i, end }: Range, response = false, depth = 0): Source | undefined {
    if (--budget < 0 || depth > 12 || i >= end || end - i > 256 || !enabled(i)) return;
    while (v(i) === '(' && pairs.get(i) === end - 1) { i++; end--; }
    if (end <= i) return;
    if (id(i) && end === i + 1) {
      const b = s.bound(i), p = b?.parameter;
      if (!b || s.mutated(v(i), i)) return;
      if (p) {
        if (!response && p.position === 2 && !b.values.length &&
            (callbacks ??= requestBodies(s)).has(p.functionId)) return 'request-body';
        return;
      }
      const r = s.init(i);
      if (r && r.end <= i && ['const', 'let', 'var'].includes(v(b.values[0].at - 1))) return trace(r, response, depth + 1);
    }
    if (response) {
      if (is(i, 'await', 'fetch', '(') && global(i + 1, 'fetch') && pairs.get(i + 2) === end - 1 && end > i + 4) return 'fetch-text';
      return;
    }
    if (v(i) === 'await' && end - i >= 6 && is(end - 4, '.', 'text', '(') && pairs.get(end - 2) === end - 1)
      return trace({ start: i + 1, end: end - 4 }, true, depth + 1);
    if (is(i, 'JSON', '.', 'parse', '(') && global(i, 'JSON') && pairs.get(i + 3) === end - 1) {
      const args = s.args(i + 3);
      return args.length === 1 ? trace(args[0], false, depth + 1) : undefined;
    }
    if (content.includes('createDecipheriv') && embeddedProgram(s, { start: i, end })) return 'embedded-ciphertext';
  }
  for (let i = 0; i < tokens.length - 2; i++) {
    const sink = id(i);
    if (sink !== 'eval' && sink !== 'Function' || v(i + 1) !== '(' || ['.', 'function', 'class', '?'].includes(v(i - 1)) ||
        !enabled(i) || !global(i, sink)) continue;
    if (--sites < 0) break;
    const close = pairs.get(i + 1);
    if (close === undefined || close - i > 256 || v(close + 1) === '{') continue;
    const args = s.args(i + 1);
    if (sink === 'eval' ? v(i - 1) === 'new' || args.length !== 1 : v(close + 1) !== '(' ||
        !pairs.has(close + 1) || args.slice(0, -1).some(a => s.one(a) === undefined)) continue;
    const source = trace(args.at(-1)!);
    if (source) return violation(DYNAMIC_INPUT_RULE, source === 'embedded-ciphertext'
      ? 'Decrypted embedded text is used as JavaScript.' : 'A network response body is used as JavaScript.',
      'Review the source and integrity of the code before installing this package.',
      { filePath: path, lineNumber: s.line(i), dynamicInput: { source, sink } });
  }
}

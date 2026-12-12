import { functionExpression } from './content-install-history.js';
import { embeddedProgram } from './embedded-program.js';
import { hostReferenceCheck, type GlobalCheck } from './host-identity-values.js';
import { requiredModuleAt, secretSyntax, type SecretSyntax } from './secret-flow-syntax.js';
import { singleAssignedValue } from './secret-flow-value.js';
import { topLevelRanges, type BindingRange } from './source-binding-patterns.js';
import type { SourceToken } from './source-tokens.js';
import { executablePositions } from './startup-control-flow.js';
import { FindingCategory, Severity, type ScanFinding } from './types.js';

export const DYNAMIC_INPUT_RULE = {
  id: 'content-dynamic-input', name: 'Network or decrypted input used as JavaScript',
  description: 'A response body or a decrypted embedded string flows into eval or an immediately invoked Function.',
  severity: Severity.High, category: FindingCategory.CodeObfuscation,
} as const;

export function hasDynamicInputCandidate(content: string): boolean {
  return /\b(?:eval|Function)\s*(?:\(|\/)/.test(content) &&
    (content.includes('request') || content.includes('fetch') || content.includes('createDecipheriv'));
}

type Source = NonNullable<ScanFinding['dynamicInput']>['source'];
type Enabled = (i: number) => boolean;

/** Index only direct callback arguments of an unmodified request import.
 * Its third parameter is the body. Other callback parameters carry no tag. */
function requestBodies(s: SecretSyntax, global: GlobalCheck, enabled: Enabled): Set<number> {
  const { tokens: t, pairs } = s;
  const ids = new Set<number>();
  const functions = new Map(s.functions.map(fn => [fn.end, fn]));
  let budget = 80;
  for (let i = 0; i < t.length - 1; i++) {
    if (t[i].kind !== 'identifier' || t[i-1]?.value === '.' || !enabled(i)) continue;
    const method = t[i+1].value === '.' ? t[i+2]?.value : '';
    if (method && !['get','post','put','patch','del','delete'].includes(method)) continue;
    const open = i + (method ? 3 : 1);
    if (t[open]?.value !== '(') continue;
    const close = pairs.get(open);
    if (close === undefined || close - open > 2048) continue;
    const fn = functions.get(close - 1);
    if (!fn || fn.parameters.length < 3 || !fn.parameters[2]) continue;
    if (--budget < 0) break;
    if (requiredModuleAt(s, i, method, global) !== 'request') continue;
    const init = singleAssignedValue(s, t[i].value, i);
    if (!init || t[init.start+2].value !== 'request' || !enabled(init.start)) continue;
    const args = topLevelRanges(t, pairs, open + 1, close);
    const cb = args.at(-1)!;
    if (args.length < 2 || args.length > 3 || args.some(arg => arg.start === arg.end) ||
        !functionExpression(s, cb.start, cb.end, fn)) continue;
    const params = fn.parameters;
    if (params.filter(x => x === params[2]).length === 1) ids.add(fn.id);
  }
  return ids;
}

function sourceTrace(s: SecretSyntax, global: GlobalCheck, enabled: Enabled) {
  const { tokens: t, pairs } = s;
  let callbacks: Set<number> | undefined;
  let budget = 384;

  function trace(range: BindingRange, response = false, depth = 0): Source | undefined {
    if (--budget < 0 || depth > 12) return;
    let { start, end } = range;
    if (start >= end || end - start > 256 || !enabled(start)) return;
    while (t[start]?.value === '(' && pairs.get(start) === end - 1) { start++; end--; }
    if (end <= start) return;
    const name = t[start].value;
    const next = (from: number, to: number, asResponse = false) =>
      trace({ start: from, end: to }, asResponse, depth + 1);
    if (t[start].kind === 'identifier' && end === start + 1) {
      const binding = s.binding(name, start);
      if (!binding || s.mutated(name, start)) return;
      if (binding.parameter) {
        if (response || binding.parameter.position !== 2 || binding.values.length) return;
        callbacks ??= requestBodies(s, global, enabled);
        return callbacks.has(binding.parameter.functionId) ? 'request-body' : undefined;
      }
      const init = singleAssignedValue(s, name, start);
      if (init && init.end <= start && ['const','let','var'].includes(t[binding.values[0].at-1]?.value)) {
        return next(init.start, init.end, response);
      }
    }
    if (response) {
      if (name === 'await' && t[start+1]?.value === 'fetch' && global(start+1, 'fetch') &&
          t[start+2]?.value === '(' && pairs.get(start+2) === end-1 && end > start+4) return 'fetch-text';
      return;
    }
    if (name === 'await' && end - start >= 6 && t[end-4].value === '.' && t[end-3].value === 'text' &&
        t[end-2].value === '(' && pairs.get(end-2) === end-1) return next(start+1, end-4, true);
    if (name === 'JSON' && global(start, 'JSON') && t[start+1]?.value === '.' && t[start+2]?.value === 'parse' &&
        t[start+3]?.value === '(' && pairs.get(start+3) === end-1) {
      const args = topLevelRanges(t, pairs, start+4, end-1);
      if (args.length === 1) return next(args[0].start, args[0].end);
      return;
    }
    if (s.content.includes('createDecipheriv') &&
        embeddedProgram(s, { start, end }, global, enabled)) return 'embedded-ciphertext';
  }
  return trace;
}

/** A source capability alone is insufficient. Verify the actual code argument. */
export function findDynamicInput(content: string, path: string, tokens: readonly SourceToken[]): ScanFinding | undefined {
  if (tokens.length > 8192) return;
  const s = secretSyntax(content, tokens);
  const global = hostReferenceCheck(s, ['require', 'JSON', 'eval', 'Function', 'fetch']);
  const enabled = executablePositions(s);
  const trace = sourceTrace(s, global, enabled);
  let sites = 48;
  for (let i = 0; i < tokens.length - 2; i++) {
    const sink = tokens[i].value;
    if (tokens[i].kind !== 'identifier' || (sink !== 'eval' && sink !== 'Function') ||
        tokens[i+1].value !== '(' || ['.', 'function', 'class', '?'].includes(tokens[i-1]?.value) ||
        !enabled(i) || !global(i, sink)) continue;
    if (--sites < 0) break;
    const close = s.pairs.get(i+1);
    if (close === undefined || close - i > 256 || tokens[close+1]?.value === '{') continue;
    if (sink === 'Function' && (tokens[close+1]?.value !== '(' || !s.pairs.has(close+1))) continue;
    if (sink === 'eval' && tokens[i-1]?.value === 'new') continue;
    const args = topLevelRanges(tokens, s.pairs, i+2, close);
    if (sink === 'eval' && args.length !== 1) continue;
    if (sink === 'Function' && !args.slice(0,-1).every(a => a.end === a.start + 1 && tokens[a.start].kind === 'string')) continue;
    const source = trace(args.at(-1)!);
    if (!source) continue;
    const rule = DYNAMIC_INPUT_RULE;
    return {
      ruleId: rule.id, ruleName: rule.name, severity: rule.severity, category: rule.category,
      filePath: path, lineNumber: content.slice(0, tokens[i].start).split(/\r\n|[\r\n\u2028\u2029]/).length,
      dynamicInput: { source, sink },
      message: source === 'embedded-ciphertext' ?
        'Decrypted embedded text is used as JavaScript.' : 'A network response body is used as JavaScript.',
      recommendation: 'Review the source and integrity of the code before installing this package.',
    };
  }
}

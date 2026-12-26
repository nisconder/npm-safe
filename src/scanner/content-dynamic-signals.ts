import { delimiterPairs } from './network-flow-expression.js';
import { view, type BindingRange as Range } from './source-binding-patterns.js';
import { globalReferenceCheck } from './source-bindings.js';
import { secretSyntax, type SecretSyntax } from './secret-flow-syntax.js';
import { lineAt, type Tokens } from './source-tokens.js';

// Test only the start of each run so a near miss does not retry each suffix.
// Existence can be decided after 160 characters.
const ENCODED_VALUE = /(?:^|[^A-Za-z0-9+/])[A-Za-z0-9+/]{160}/;
// Emoji and ideographs can each have a selector. A contiguous run has no
// intervening base characters and can carry data hidden from a source viewer.
const SELECTOR_RUN = /[\uFE00-\uFE0F\u{E0100}-\u{E01EF}]{32}/u;
// Search remaining hints together so an early match can stop the scan.
const ENCODED_HINT = new RegExp([
  /[\\%]|atob|Buffer|fromCharCode/.source, ENCODED_VALUE.source, SELECTOR_RUN.source,
].join('|'), 'u');
const ENCODED_ESCAPES = /(?:\\x[0-9a-fA-F]{2}){12,}|(?:\\u[0-9a-fA-F]{4}){8,}/;
// Templates remain opaque to the lexer. Accept only an entire literal made
// of selectors, so neither interpolation nor source-like text is inspected.
const SELECTOR_TEMPLATE = /^`[\uFE00-\uFE0F\u{E0100}-\u{E01EF}]{32,}`$/u;
const ENCODING = /^(?:base64|base64url|hex)$/i;
export function hasDynamicExecutionCandidate(content: string): boolean {
  if (!content.includes('eval') && !content.includes('Function')) return false;
  // Addition and concatenation are frequent enough to check with a native string search.
  return content.includes('+') || ENCODED_HINT.test(content);
}

// A folded string may span comments, so raw escapes must belong to one complete literal.
function quoted(raw: string) {
  if (!['"', "'"].includes(raw[0])) return false;
  for (let i = 1; i < raw.length; i++) {
    if (raw[i] === '\\') i++;
    else if (raw[i] === raw[0]) return i === raw.length - 1;
  }
  return false;
}

function evidence(text: string, s: ReturnType<typeof view>, { start, end }: Range) {
  const { tokens, v, is, pairs, ranges } = s;
  let selectors = false;
  for (let i = start; i < end; i++) {
    const t = tokens[i];
    if (t.kind === 'string' || t.kind === 'opaque') {
      const raw = text.slice(t.start, t.end), literal = quoted(raw), value = t.kind === 'string' ? t.value : '';
      if (ENCODED_VALUE.test(value) || literal && (ENCODED_VALUE.test(raw) || ENCODED_ESCAPES.test(raw))) return 'encoded';
      if (end === start + 1 && literal && raw.length >= 258) {
        let size = 0;
        for (const _ of raw.slice(1, -1).matchAll(/%[0-9a-f]{2}/gi)) if ((size += 6) >= raw.length - 2) return 'packed';
      }
      selectors ||= SELECTOR_RUN.test(value) || literal && SELECTOR_RUN.test(raw) || t.kind === 'opaque' && SELECTOR_TEMPLATE.test(raw);
    }
    if (t.kind !== 'identifier' || ['.', '?'].includes(v(i - 1))) continue;
    if (is(i, 'atob', '(') || is(i, 'String', '.', 'fromCharCode', '(')) return 'encoded';
    const close = pairs.get(i + 3);
    if (!is(i, 'Buffer', '.', 'from', '(') || close === undefined || close >= end) continue;
    const encoding = ranges(i + 4, close)[1];
    if (encoding && encoding.end === encoding.start + 1 && ENCODING.test(s.str(encoding.start) ?? '')) return 'encoded';
  }
  if (selectors) return 'selectors';
}

/** Follow a single unshadowed local only when its entire value is a built-in decoder's UTF-8 text. */
function decoded(s: SecretSyntax, use: number, sink: string, global: ReturnType<typeof globalReferenceCheck>) {
  const { tokens, id, v, str, is, pairs } = s, name = v(use), b = s.binding(name, use);
  if (!b || b.parameter || b.values.length !== 1) return false;
  const { at, start, end, scope } = b.values[0], close = pairs.get(start + 3);
  if (at >= use || v(at - 1) !== 'const' || !s.visible(scope, use) || s.owner(at) !== s.owner(use) || end - start > 256 ||
      !id(start) || !is(start, 'Buffer', '.', 'from', '(') || !global(start, 'Buffer') || close === undefined ||
      !is(close + 1, '.', 'toString', '(') || pairs.get(close + 3) !== end - 1) return false;
  const args = s.ranges(start + 4, close), enc = args[1];
  if (args.length !== 2 || enc.end !== enc.start + 1 || !ENCODING.test(str(enc.start) ?? '') ||
      !(end === close + 5 || end === close + 6 && /^utf-?8$/i.test(str(close + 4) ?? ''))) return false;
  if (tokens.slice(end, use).some(t => t.kind === 'identifier' && t.value === name)) {
    const rest = tokens.slice(at + 1);
    if (!globalReferenceCheck(rest, delimiterPairs(rest), [name])(use - at - 1, name)) return false;
  }
  return !tokens.some(({ value: word }, i) => id(i) && (word === 'Buffer' || word === sink) && global(i, word) &&
    v(i - 1) !== 'typeof' && (word === sink ? v(i + 1) !== '(' : !(v(i + 1) === '.' && id(i + 2) && v(i + 3) === '(')));
}

export function findDynamicExecution(text: string, tokens: Tokens): { line: number; snippet: string } | null {
  const s = view(tokens, delimiterPairs(tokens)), { id, v, pairs } = s;
  let global: ReturnType<typeof globalReferenceCheck> | undefined;
  for (let i = 0; i < tokens.length; i++) {
    const sink = id(i);
    if (!sink || !['eval', 'Function'].includes(sink) || v(i + 1) !== '(' || ['function', 'class', '.', '?'].includes(v(i - 1))) continue;
    const close = pairs.get(i + 1);
    if (close === undefined || close - i > 256 || v(close + 1) === '{' &&
        !/[\r\n\u2028\u2029]/.test(text.slice(tokens[close].end, tokens[close + 1].start))) continue;
    const body = s.ranges(i + 2, close).filter(r => r.end > r.start).at(sink === 'eval' ? 0 : -1);
    if (!body) continue;
    const kind = evidence(text, s, body);
    if (kind !== 'encoded') {
      if (!kind && (body.end !== body.start + 1 || !id(body.start) || tokens.length > 4096 ||
          !text.includes('Buffer') || !text.includes('toString'))) continue;
      global ??= globalReferenceCheck(tokens, pairs, ['eval', 'Function', 'Buffer']);
      if (!global(i, sink) || !kind && !decoded(secretSyntax(text, tokens), body.start, sink, global)) continue;
    }
    const token = tokens[i], a = text.lastIndexOf('\n', token.start - 1) + 1, b = text.indexOf('\n', token.end);
    return { line: lineAt(text, token.start), snippet: text.slice(a, b < 0 ? undefined : b).trim().slice(0, 240) };
  }
  return null;
}

import type { SourceToken } from './source-tokens.js';
import { delimiterPairs } from './network-flow-expression.js';
import { topLevelRanges } from './source-binding-patterns.js';
import { globalReferenceCheck } from './source-bindings.js';
import { secretSyntax, type SecretSyntax } from './secret-flow-syntax.js';

// Emoji and ideographs can each have a selector. A contiguous run has no
// intervening base characters and can carry data hidden from a source viewer.
const ENCODED_VALUE = /[A-Za-z0-9+/]{160,}/;
const SELECTOR_RUN = /[\uFE00-\uFE0F\u{E0100}-\u{E01EF}]{32}/u;
const ENCODED_ESCAPES = /(?:\\x[0-9a-fA-F]{2}){12,}|(?:\\u[0-9a-fA-F]{4}){8,}/;
// Templates remain opaque to the lexer. Accept only an entire literal made
// of selectors, so neither interpolation nor source-like text is inspected.
const SELECTOR_TEMPLATE = /^`[\uFE00-\uFE0F\u{E0100}-\u{E01EF}]{32,}`$/u;

function singleQuotedLiteral(raw: string): boolean {
  const quote = raw[0];
  if (quote !== '"' && quote !== "'") return false;
  for (let index = 1; index < raw.length; index++) {
    if (raw[index] === '\\') index++;
    else if (raw[index] === quote) return index === raw.length - 1;
  }
  return false;
}

/** Cheap necessary-condition gate; only argument-local evidence can emit a finding. */
export function hasDynamicExecutionCandidate(content: string): boolean {
  return (content.includes('eval') || content.includes('Function')) &&
    (ENCODED_VALUE.test(content) || SELECTOR_RUN.test(content) || ['atob', 'fromCharCode', 'Buffer', '+', '\\', '%'].some(part => content.includes(part)));
}

function percentPackedProgram(value: string): boolean {
  if (value.length < 256) return false;
  let encodedChars = 0;
  for (const _ of value.matchAll(/%[0-9a-f]{2}/gi)) {
    encodedChars += 3;
    if (encodedChars * 2 >= value.length) return true;
  }
  return false;
}

function encodedArgument(
  content: string,
  tokens: readonly SourceToken[],
  pairs: ReadonlyMap<number, number>,
  start: number,
  end: number,
): 'encoded' | 'selectors' | 'percent-packed' | undefined {
  let selectors = false;
  for (let index = start; index < end; index++) {
    const token = tokens[index];
    if (token.kind === 'string' || token.kind === 'opaque') {
      // Folded literals may span comments. Inspect raw escapes only in a single
      // quoted literal; comments and template expressions supply no evidence.
      const raw = content.slice(token.start, token.end);
      const quoted = singleQuotedLiteral(raw);
      if ((token.kind === 'string' && ENCODED_VALUE.test(token.value)) ||
        (quoted && (ENCODED_VALUE.test(raw) || ENCODED_ESCAPES.test(raw)))) return 'encoded';
      if (end === start + 1 && quoted && percentPackedProgram(raw.slice(1, -1))) return 'percent-packed';
      selectors ||= (token.kind === 'string' && SELECTOR_RUN.test(token.value)) ||
        (quoted && SELECTOR_RUN.test(raw)) || (token.kind === 'opaque' && SELECTOR_TEMPLATE.test(raw));
    }
    if (token.kind !== 'identifier' || ['.', '?'].includes(tokens[index - 1]?.value)) continue;
    if (token.value === 'atob' && tokens[index + 1]?.value === '(') return 'encoded';
    if (tokens[index + 1]?.value !== '.' || tokens[index + 3]?.value !== '(') continue;
    if (token.value === 'String' && tokens[index + 2]?.value === 'fromCharCode') return 'encoded';
    if (token.value !== 'Buffer' || tokens[index + 2]?.value !== 'from') continue;
    const close = pairs.get(index + 3);
    if (close === undefined || close >= end) continue;
    const args = topLevelRanges(tokens, pairs, index + 4, close);
    const encoding = args[1];
    if (encoding && encoding.end === encoding.start + 1 && tokens[encoding.start].kind === 'string' &&
      /^(?:base64|base64url|hex)$/i.test(tokens[encoding.start].value)) return 'encoded';
  }
  return selectors ? 'selectors' : undefined;
}

/** Follow one local constant only when its entire value is a built-in decoder's UTF-8 text. */
function isDecodedConstant(
  scope: SecretSyntax,
  use: number,
  sink: string,
  isGlobal: (at: number, name: string) => boolean,
): boolean {
  const {tokens, pairs} = scope;
  const binding = scope.binding(tokens[use].value, use);
  if (!binding || binding.parameter || binding.values.length !== 1) return false;
  const {at, start, end, scope: declarationScope} = binding.values[0];
  if (at >= use || tokens[at - 1]?.value !== 'const' || !scope.visible(declarationScope, use) ||
      scope.owner(at) !== scope.owner(use) || end - start > 256) return false;
  if (tokens[start]?.kind !== 'identifier' || tokens[start].value !== 'Buffer' || !isGlobal(start, 'Buffer') ||
      tokens[start + 1]?.value !== '.' || tokens[start + 2]?.value !== 'from' || tokens[start + 3]?.value !== '(') return false;
  const close = pairs.get(start + 3);
  if (close === undefined || tokens[close + 1]?.value !== '.' || tokens[close + 2]?.value !== 'toString' ||
      tokens[close + 3]?.value !== '(' || pairs.get(close + 3) !== end - 1) return false;
  const args = topLevelRanges(tokens, pairs, start + 4, close);
  if (args.length !== 2 || args[1].end !== args[1].start + 1) return false;
  const encoding = tokens[args[1].start], output = tokens[close + 4];
  if (encoding.kind !== 'string' || !/^(?:base64|base64url|hex)$/i.test(encoding.value) ||
      !(end === close + 5 || (end === close + 6 && output.kind === 'string' && /^utf-?8$/i.test(output.value)))) return false;
  // A loop or catch may shadow the constant without assigning another value.
  const name = tokens[use].value;
  if (tokens.slice(end, use).some(t => t.kind === 'identifier' && t.value === name)) {
    const afterDeclaration = tokens.slice(at + 1);
    const visible = globalReferenceCheck(afterDeclaration, delimiterPairs(afterDeclaration), [name]);
    if (!visible(use - at - 1, name)) return false;
  }
  // An alias, replacement or property write can change which decoder is called.
  return !tokens.some((token, i) => {
    if (token.kind !== 'identifier' || (token.value !== 'Buffer' && token.value !== sink) ||
        !isGlobal(i, token.value) || tokens[i - 1]?.value === 'typeof') return false;
    return token.value === sink ? tokens[i + 1]?.value !== '(' :
      !(tokens[i + 1]?.value === '.' && tokens[i + 2]?.kind === 'identifier' && tokens[i + 3]?.value === '(');
  });
}

/** Recognize an encoded code-body argument directly or through one immutable decoder binding. */
export function findDynamicExecution(
  content: string,
  tokens: readonly SourceToken[],
): { line: number; snippet: string } | null {
  const pairs = delimiterPairs(tokens);
  let isGlobal: ReturnType<typeof globalReferenceCheck> | undefined;
  let bindings: SecretSyntax | undefined;
  for (let index = 0; index < tokens.length; index++) {
    const token = tokens[index];
    if (token.kind !== 'identifier' || !['eval', 'Function'].includes(token.value)) continue;
    if (tokens[index + 1]?.value !== '(' || ['function', 'class', '.', '?'].includes(tokens[index - 1]?.value)) continue;
    const close = pairs.get(index + 1);
    if (close === undefined || close - index > 256) continue;
    // A newline may terminate a call before an independent statement block.
    if (tokens[close + 1]?.value === '{' &&
      !/[\r\n\u2028\u2029]/.test(content.slice(tokens[close].end, tokens[close + 1].start))) continue;
    const args = topLevelRanges(tokens, pairs, index + 2, close).filter(arg => arg.end > arg.start);
    const body = token.value === 'eval' ? args[0] : args.at(-1);
    if (!body) continue;
    const evidence = encodedArgument(content, tokens, pairs, body.start, body.end);
    if (!evidence) {
      if (body.end !== body.start + 1 || tokens[body.start].kind !== 'identifier' ||
          tokens.length > 4096 || !content.includes('Buffer') || !content.includes('toString')) continue;
      isGlobal ??= globalReferenceCheck(tokens, pairs, ['eval', 'Function', 'Buffer']);
      if (!isGlobal(index, token.value)) continue;
      bindings ??= secretSyntax(content, tokens);
      if (!isDecodedConstant(bindings, body.start, token.value, isGlobal)) continue;
    }
    if (evidence === 'selectors' || evidence === 'percent-packed') {
      isGlobal ??= globalReferenceCheck(tokens, pairs, ['eval', 'Function', 'Buffer']);
      if (!isGlobal(index, token.value)) continue;
    }
    const lineStart = content.lastIndexOf('\n', token.start - 1) + 1;
    const lineEnd = content.indexOf('\n', token.end);
    return {
      line: content.slice(0, token.start).split(/\r?\n/).length,
      snippet: content.slice(lineStart, lineEnd < 0 ? content.length : lineEnd).trim().slice(0, 240),
    };
  }
  return null;
}

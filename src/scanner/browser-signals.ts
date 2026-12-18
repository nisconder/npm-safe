import { lineAt, tokenizeSource, type Tokens } from './source-tokens.js';
import { globalReferenceCheck } from './source-bindings.js';
import { view } from './source-binding-patterns.js';
import { delimiterPairs } from './network-flow-expression.js';
import { Kind, Level, type ScanFinding } from './content-rule.js';

function addressFamilies(tokens: Tokens): number {
  let ethereum = false, bitcoin = false;
  for (const token of tokens) {
    if (token.kind !== 'regexp') continue;
    // Match executable regular-expression literals, not address examples in text.
    ethereum ||= /0x\[(?=[^\]]*(?:a-f|A-F))(?=[^\]]*(?:0-9|\\d))[^\]]+\]\{40\}/.test(token.value);
    bitcoin ||= /bc1\[[^\]]+\]\{\d{2,}(?:,\d+)?\}/i.test(token.value)
      || /[13]\[[^\]]*(?:a-k|A-H)[^\]]+\]\{2[5-9],3[0-9]\}/.test(token.value);
  }
  return Number(ethereum) + Number(bitcoin);
}

/** Report co-occurring interception capabilities without inferring a transfer. */
export function scanBrowserContent(content: string, filePath: string, tokens: Tokens = tokenizeSource(content)): ScanFinding[] {
  if (addressFamilies(tokens) < 2) return [];
  const { pairs, id, is, v } = view(tokens, delimiterPairs(tokens)), global = globalReferenceCheck(tokens, pairs);
  const qualified = (i: number) => ['window', 'globalThis'].includes(v(i)) && v(i + 1) === '.';
  function body(i: number) {
    if (v(i) !== '=') return;
    i += v(i + 1) === 'async' ? 2 : 1;
    const fn = id(i) === 'function';
    if (fn) i += id(i + 1) ? 2 : 1;
    if (v(i) === '(' && pairs.has(i)) i = pairs.get(i)! + 1;
    else if (!fn && id(i)) i++;
    else return;
    if (!fn && !is(i, '=', '>')) return;
    const start = fn ? i : i + 2, end = pairs.get(start);
    if (v(start) === '{' && end !== undefined) return { start, end };
  }
  const responses = new Uint32Array(tokens.length + 1);
  for (let i = 0; i < tokens.length; i++) {
    responses[i + 1] = responses[i];
    if (id(i) !== 'new') continue;
    const next = i + (qualified(i + 1) ? 3 : 1);
    if (id(next) === 'Response' && v(next + 1) === '(' && global(i + 1, v(i + 1))) responses[i + 1]++;
  }
  let offset: number | undefined, xhr = false;
  for (let i = 0; i < tokens.length; i++) {
    if (!id(i) || !global(i, v(i)) || !qualified(i) && ['.', '?'].includes(v(i - 1))) continue;
    const target = qualified(i) ? i + 2 : i;
    if (id(target) === 'fetch') {
      const r = body(target + 1);
      if (r && responses[r.end] > responses[r.start]) offset = tokens[i].start;
    }
    if (id(target) !== 'XMLHttpRequest') continue;
    let j = target + 1, count = 0;
    for (; count < 8; count++) {
      if (v(j) === '.' && id(j + 1)) j += 2;
      else if (v(j) === '[' && pairs.has(j)) j = pairs.get(j)! + 1;
      else break;
    }
    if (count >= 2 && body(j)) xhr = true;
  }
  if (offset === undefined || !xhr) return [];
  return [{ ruleId: 'content-browser-interception', ruleName: 'Browser response interception with payment-address matching',
    severity: Level.Critical, category: Kind.SuspiciousDep, filePath, lineNumber: lineAt(content, offset),
    message: `Source replaces fetch with a response-reconstructing function, replaces XMLHttpRequest methods, and matches multiple cryptocurrency address formats in ${filePath}.`,
    codeSnippet: content.slice(offset).split(/\r?\n/, 1)[0].slice(0, 240),
    recommendation: 'Review response rewriting and payment-address transformations before installation; this static conjunction does not establish data flow or confirmed theft.',
  }];
}

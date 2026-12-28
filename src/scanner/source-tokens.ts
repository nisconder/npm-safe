/** Bounded, non-evaluating lexical view. Offsets always address the original source. */
export interface SourceToken {
  readonly kind: 'identifier' | 'string' | 'punctuation' | 'number' | 'regexp' | 'opaque';
  readonly value: string; readonly start: number; readonly end: number; readonly concealed?: boolean;
}
export type Tokens = readonly SourceToken[];
export interface SourceTokenization { readonly tokens: Tokens; readonly rawTokenCount: number; readonly truncated: boolean }
export interface SourceTokenLimits { readonly maxSourceChars?: number; readonly maxTokens?: number }
export const MAX_SOURCE_CHARS = 4 * 1024 * 1024, MAX_SOURCE_TOKENS = 1_600_000;
const MAX_LITERAL = 4096, ESCAPES: Record<string, string> = { n: '\n', r: '\r', t: '\t', b: '\b', f: '\f', v: '\v', '0': '\0' };
const prefixes = new Set('return throw case yield await void typeof delete else do instanceof in of'.split(' '));
const controls = new Set(['if', 'while', 'for', 'with', 'catch', 'switch']);
const newline = /[\n\r\u2028\u2029]/;
const word = /[\w$]+/y, number = /[\da-f.ox_]+/iy;
const enum Char { Other, Space, WordStart, Digit }
const ascii = new Uint8Array(128);
for (let i = 0; i < ascii.length; i++) {
  const ch = String.fromCharCode(i);
  ascii[i] = /\s/.test(ch) ? Char.Space : /[a-z_$]/i.test(ch) ? Char.WordStart : /\d/.test(ch) ? Char.Digit : Char.Other;
}
// Only whitespace can match a non-ASCII code unit in these three character classes.
function classify(text: string, i: number): Char {
  const code = text.charCodeAt(i);
  return code < 128 ? ascii[code] : /\s/.test(text[i]) ? Char.Space : Char.Other;
}
function wordEnd(text: string, start: number): number {
  // Scan short identifiers directly and leave long runs to the native regexp engine.
  const stop = Math.min(text.length, start + 8);
  for (let i = start + 1; i < stop; i++) {
    const type = ascii[text.charCodeAt(i)];
    if (type !== Char.WordStart && type !== Char.Digit) return i;
  }
  return stop === text.length ? stop : until(text, stop, word);
}
/** Count line breaks without materializing all the lines preceding a finding. */
export function lineAt(text: string, offset: number, all = false) {
  const before = text.slice(0, offset), breaks = all ? /\r\n|[\r\n\u2028\u2029]/g : /\n/g;
  let n = 1;
  while (breaks.test(before)) n++;
  return n;
}
function until(text: string, start: number, re: RegExp) {
  re.lastIndex = start;
  return re.test(text) ? re.lastIndex : start;
}

function quoted(text: string, start: number): SourceToken {
  const quote = text[start], close = text.indexOf(quote, start + 1);
  let i = start + 1, value = '', concealed = false, valid = true;
  if (close >= 0 && !/[\\\r\n]/.test(text.slice(i, close))) {
    valid = close - i <= MAX_LITERAL;
    if (valid) value = text.slice(i, close);
    i = close;
  }
  while (i < text.length) {
    let ch = text[i++];
    if (ch === quote) return { kind: valid ? 'string' : 'opaque', value: valid ? value : '', start, end: i, concealed };
    if (ch === '\n' || ch === '\r') break;
    if (ch === '\\') {
      ch = text[i++];
      if (ch === '\n' || ch === '\r') { if (ch === '\r' && text[i] === '\n') i++; continue; }
      if (!ch || /[1-9]/.test(ch) || ch === '0' && /\d/.test(text[i] ?? '')) valid = false;
      else if (ch === 'x' || ch === 'u') {
        concealed = true;
        if (!valid) continue;
        const braced = ch === 'u' && text[i] === '{', width = ch === 'x' ? 2 : 4;
        const match = braced ? /^\{([\da-f]{1,6})\}/i.exec(text.slice(i, i + 8)) : null;
        const hex = braced ? match?.[1] ?? '' : text.slice(i, i + width);
        const code = /^[\da-f]+$/i.test(hex) ? parseInt(hex, 16) : -1;
        if (!braced && hex.length !== width || code < 0 || code > 0x10ffff) valid = false;
        else { ch = String.fromCodePoint(code); i += match?.[0].length ?? width; }
      } else {
        if (!(ch in ESCAPES) && !['\\', '"', "'"].includes(ch)) concealed = true;
        ch = ESCAPES[ch] ?? ch;
      }
    }
    if (valid && value.length + ch.length <= MAX_LITERAL) value += ch;
    else valid = false;
  }
  return { kind: 'opaque', value: '', start, end: i };
}

function regexp(text: string, start: number): SourceToken {
  let group = false, end = start + 1;
  for (; end < text.length; end++) {
    const ch = text[end];
    if (newline.test(ch)) break;
    if (ch === '\\') end++;
    else if (ch === '[') group = true;
    else if (ch === ']') group = false;
    else if (ch === '/' && !group) {
      end = until(text, end + 1, /[a-z]+/iy);
      if (end - start <= MAX_LITERAL) return { kind: 'regexp', value: text.slice(start, end), start, end };
      break;
    }
  }
  return { kind: 'opaque', value: '', start, end: Math.min(text.length, end) };
}
function comment(text: string, i: number) {
  if (text[i] === '#' || text[i + 1] === '/') return until(text, i + 2, /[^\r\n\u2028\u2029]+/y);
  const end = text.indexOf('*/', i + 2);
  return end < 0 ? text.length : end + 2;
}

/** Skip nested interpolations without treating their text as executable tokens. */
function template(text: string, start: number, depth = 0): number {
  if (depth >= 16) return text.length;
  let braces = 0, operand = false, control = false, property = false;
  const heads: boolean[] = [];
  for (let i = start + 1; i < text.length; i++) {
    const ch = text[i], next = text[i + 1];
    if (ch === '\\') { i++; continue; }
    if (!braces) {
      if (ch === '`') return i + 1;
      if (ch === '$' && next === '{') { i++; braces++; operand = control = property = false; }
      continue;
    }
    const type = classify(text, i);
    if (type === Char.Space) continue;
    if (ch === '/' && (next === '/' || next === '*')) { i = comment(text, i) - 1; continue; }
    if (type === Char.WordStart) {
      const end = wordEnd(text, i), key = text.slice(i, end);
      control = !property && controls.has(key);
      operand = property || !prefixes.has(key);
      property = false;
      i = end - 1;
      continue;
    }
    if (ch === '(' && heads.push(control) > 512) return text.length;
    control = false;
    property = ch === '.';
    if (ch === '"' || ch === "'" || ch === '`' || ch === '/' && !operand) {
      const end = ch === '`' ? template(text, i, depth + 1) : (ch === '/' ? regexp : quoted)(text, i).end;
      i = end - 1;
      operand = true;
      continue;
    }
    if (operand && (ch === '+' || ch === '-') && ch === next) { i++; continue; }
    operand = type === Char.Digit || ch === ']' || ch === ')' && !heads.pop();
    if (ch === '{') braces++;
    if (ch === '}') braces--;
  }
  return text.length;
}

export function boundedSourceLimit(value: number | undefined, max: number): number {
  return value === undefined || !Number.isFinite(value) ? max : Math.max(0, Math.min(max, Math.floor(value)));
}
export function tokenizeSourceDetailed(content: string, limits: SourceTokenLimits = {}): SourceTokenization {
  const text = content.slice(0, boundedSourceLimit(limits.maxSourceChars, MAX_SOURCE_CHARS));
  const max = boundedSourceLimit(limits.maxTokens, MAX_SOURCE_TOKENS), tokens: SourceToken[] = [], heads: boolean[] = [];
  let afterHead = false, i = 0, rawTokenCount = 0;
  while (i < text.length && rawTokenCount < max) {
    const type = classify(text, i);
    if (type === Char.Space) { i++; continue; }
    const ch = text[i];
    if (!i && ch === '#' && text[i + 1] === '!' || ch === '/' && (text[i + 1] === '/' || text[i + 1] === '*')) {
      i = comment(text, i); continue;
    }
    const prev = tokens.at(-1), prior = tokens.at(-2);
    let token: SourceToken;
    if (ch === '"' || ch === "'") token = quoted(text, i);
    else if (ch === '`') token = { kind: 'opaque', value: '', start: i, end: template(text, i) };
    else if (ch === '/' && (!prev || afterHead || prev.kind === 'punctuation' && '=(:,[!&|?{;~^+*-<>%}'.includes(prev.value)
      || prev.kind === 'identifier' && prefixes.has(prev.value))) token = regexp(text, i);
    else {
      const kind = type === Char.WordStart ? 'identifier' : type === Char.Digit ? 'number' : 'punctuation';
      const end = kind === 'punctuation' ? i + 1 : kind === 'number' ? until(text, i, number) : wordEnd(text, i);
      token = { kind, value: end === i + 1 ? ch : text.slice(i, end), start: i, end };
    }
    if (ch === '(') {
      const head = prev?.value === 'await' && prior?.value === 'for' ? prior : prev;
      heads.push(head?.kind === 'identifier' && controls.has(head.value) && prior?.value !== '.');
    }
    afterHead = ch === ')' && !!heads.pop();
    if (token.kind === 'string' && prev?.value === '+' && prior?.kind === 'string' && prior.value.length + token.value.length <= MAX_LITERAL) {
      tokens.pop();
      tokens[tokens.length - 1] = { ...prior, value: prior.value + token.value, end: token.end, concealed: true };
    } else tokens.push(token);
    i = token.end;
    rawTokenCount++;
  }
  return { tokens, rawTokenCount, truncated: content.length > text.length || i < text.length };
}
export const tokenizeSource = (text: string): Tokens => tokenizeSourceDetailed(text).tokens;

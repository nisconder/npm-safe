import * as crypto from 'node:crypto';
import { isUtf8 } from 'node:buffer';
import { boundedSourceLimit, tokenizeSourceDetailed, type SourceToken, type SourceTokenization, type Tokens } from './source-tokens.js';
export const REFERENCE_WINDOW = 12, REFERENCE_MIN_ANCHORS = 32, REFERENCE_MAX_ANCHORS = 64;
export const REFERENCE_MAX_BYTES = 256 * 1024, REFERENCE_MAX_TOKENS = 50_000;
// Early Node 21 releases lack the one-shot API available in Node 20.12 and 21.7+.
export const sha256 = (data: string | Uint8Array) => typeof crypto.hash === 'function'
  ? crypto.hash('sha256', data, 'hex') : crypto.createHash('sha256').update(data).digest('hex');
export function referenceInput(bytes: Buffer, text: string, lexical: SourceTokenization | undefined,
  maxTokens: number | undefined, ceiling = REFERENCE_MAX_TOKENS) {
  if (bytes.length > REFERENCE_MAX_BYTES || !isUtf8(bytes)) return;
  const limit = boundedSourceLimit(maxTokens, ceiling);
  const { truncated, rawTokenCount, tokens } = lexical ?? tokenizeSourceDetailed(text, { maxTokens: limit });
  if (truncated || rawTokenCount > limit || rawTokenCount === limit && (tokens.at(-1)?.end ?? 0) < text.length) return;
  return tokens;
}
const keywords = ('require import export from const let var function class async await return new this if else ' +
  'try catch finally throw for while switch case break true false null undefined void typeof in of instanceof').split(' ');
const api = ('eval Function atob btoa Buffer JSON from toString stringify parse charCodeAt fromCharCode ' +
  'createDecipheriv readFileSync readFile writeFileSync writeFile createWriteStream createReadStream unlinkSync readdirSync ' +
  'exec execSync execFile execFileSync spawn spawnSync fork process env argv cwd userInfo hostname homedir networkInterfaces ' +
  'platform get request post fetch XMLHttpRequest send end write pipe connect listen resolve resolve4 lookup getaddrinfo ' +
  'child_process fs http https dns net tls os url path crypto axios node-fetch requests').split(' ');
const identifiers = new Map(keywords.map(name => [name, 'k' + name]));
const strings = new Map<string, string>();
const semantic = new Set(['url', 'eutf8', 'eutf-8', 'ebase64', 'ehex']);
for (const name of api) {
  // API names take precedence over keywords, notably "from".
  const identifier = 'a' + name, literal = 's' + name;
  identifiers.set(name, identifier);
  strings.set(name, literal);
  semantic.add(identifier).add(literal);
}

// Punctuation and generic identifier/string markers are single characters.
function isSemantic(value: string): boolean { return value.length > 1 && semantic.has(value); }

function atom(token: SourceToken): string {
  if (token.kind === 'identifier') return identifiers.get(token.value) ?? 'i';
  if (token.kind === 'string') {
    const name = token.value.startsWith('node:') ? token.value.slice(5) : token.value;
    const retained = strings.get(name);
    if (retained) return retained;
    if (/^https?:\/\//i.test(token.value)) return 'url';
    if (/^(?:base64|hex|utf-?8)$/i.test(token.value)) return 'e' + token.value.toLowerCase();
    return 's';
  }
  return token.kind === 'punctuation' ? token.value : token.kind;
}

const isSeparator = (token: SourceToken) => token.kind === 'punctuation' && token.value === ';';
// Sampling decides only whether an exact count is worth the extra pass.
// The allocated size always covers every retained token.
function referenceCapacity(tokens: Tokens): number {
  const count = tokens.length;
  if (count < 1024) return count;
  const stride = Math.ceil(count / 16);
  let separators = 0;
  for (let i = 0; i < count; i += stride) if (isSeparator(tokens[i])) separators++;
  if (separators < 8) return count;
  let retained = 0;
  for (const token of tokens) if (!isSeparator(token)) retained++;
  return retained;
}

export function referenceTokens(tokens: Tokens): { atoms: string[]; offsets: number[] } | undefined {
  if (tokens.length < REFERENCE_WINDOW || tokens.length > REFERENCE_MAX_TOKENS) return;
  const size = referenceCapacity(tokens);
  if (size < REFERENCE_WINDOW) return;
  const atoms = new Array<string>(size), offsets = new Array<number>(size);
  const distinct = new Set<string>();
  let n = 0;
  for (const token of tokens) {
    if (isSeparator(token)) continue;
    const value = atom(token);
    atoms[n] = value;
    offsets[n++] = token.start;
    if (distinct.size < 3 && isSemantic(value)) distinct.add(value);
  }
  if (distinct.size < 3 || n < REFERENCE_WINDOW) return;
  atoms.length = offsets.length = n;
  return { atoms, offsets };
}

// The rolling key is only a prefilter. Every accepted window also passes a SHA-256 check.
const multiplier = 31;
let oldestWeight = 1;
for (let i = 1; i < REFERENCE_WINDOW; i++) oldestWeight = Math.imul(oldestWeight, multiplier);
function atomCode(value: string): number {
  let code = 0;
  for (let i = 0; i < value.length; i++) code = Math.imul(code, 33) + value.charCodeAt(i) | 0;
  return code;
}

/** Visit source windows containing a retained API or encoding. Stop when the callback returns false. */
export function visitReferenceWindows(atoms: readonly string[], visit: (key: number, position: number) => boolean): void {
  let rolling = 0, next = 0;
  const codes = new Int32Array(REFERENCE_WINDOW);
  for (let cue = 0; cue < atoms.length; cue++) {
    if (!isSemantic(atoms[cue])) continue;
    // A cue at i supports windows ending at i through i + REFERENCE_WINDOW - 1.
    // Continue overlapping ranges, or rebuild the first window after a gap.
    if (cue > next) {
      next = Math.max(0, cue + 1 - REFERENCE_WINDOW);
      rolling = 0;
      codes.fill(0);
    }
    const end = Math.min(cue + REFERENCE_WINDOW, atoms.length);
    while (next < end) {
      const slot = next % REFERENCE_WINDOW;
      rolling -= Math.imul(codes[slot], oldestWeight);
      codes[slot] = atomCode(atoms[next]);
      rolling = (Math.imul(rolling, multiplier) + codes[slot]) >>> 0;
      next++;
      if (next >= REFERENCE_WINDOW && next > cue && !visit(rolling, next - REFERENCE_WINDOW)) return;
    }
  }
}

export function referenceWindowDigest(atoms: readonly string[], start: number): string {
  return sha256(atoms.slice(start, start + REFERENCE_WINDOW).join('\0')).slice(0, 24);
}

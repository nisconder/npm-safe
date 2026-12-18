import { createHash } from 'node:crypto';
import { isUtf8 } from 'node:buffer';
import { boundedSourceLimit, tokenizeSourceDetailed, type SourceToken, type SourceTokenization, type Tokens } from './source-tokens.js';
export const REFERENCE_WINDOW = 12, REFERENCE_MIN_ANCHORS = 32, REFERENCE_MAX_ANCHORS = 64;
export const REFERENCE_MAX_BYTES = 256 * 1024, REFERENCE_MAX_TOKENS = 50_000;
export const sha256 = (data: string | Uint8Array) => createHash('sha256').update(data).digest('hex');
export function referenceInput(bytes: Buffer, text: string, lexical: SourceTokenization | undefined,
  maxTokens: number | undefined, ceiling = REFERENCE_MAX_TOKENS) {
  if (bytes.length > REFERENCE_MAX_BYTES || !isUtf8(bytes)) return;
  const limit = boundedSourceLimit(maxTokens, ceiling);
  const { truncated, rawTokenCount, tokens } = lexical ?? tokenizeSourceDetailed(text, { maxTokens: limit });
  if (truncated || rawTokenCount > limit || rawTokenCount === limit && (tokens.at(-1)?.end ?? 0) < text.length) return;
  return tokens;
}
const keywords = new Set(('require import export from const let var function class async await return new this if else ' +
  'try catch finally throw for while switch case break true false null undefined void typeof in of instanceof').split(' '));
const api = new Set(('eval Function atob btoa Buffer JSON from toString stringify parse charCodeAt fromCharCode ' +
  'createDecipheriv readFileSync readFile writeFileSync writeFile createWriteStream createReadStream unlinkSync readdirSync ' +
  'exec execSync execFile execFileSync spawn spawnSync fork process env argv cwd userInfo hostname homedir networkInterfaces ' +
  'platform get request post fetch XMLHttpRequest send end write pipe connect listen resolve resolve4 lookup getaddrinfo ' +
  'child_process fs http https dns net tls os url path crypto axios node-fetch requests').split(' '));
const semantic = new Set(['url', 'eutf8', 'eutf-8', 'ebase64', 'ehex', ...[...api].flatMap(name => ['a' + name, 's' + name])]);

function atom(token: SourceToken): string {
  if (token.kind === 'identifier') {
    if (api.has(token.value)) return 'a' + token.value;
    return keywords.has(token.value) ? 'k' + token.value : 'i';
  }
  if (token.kind === 'string') {
    const name = token.value.startsWith('node:') ? token.value.slice(5) : token.value;
    if (api.has(name)) return 's' + name;
    if (/^https?:\/\//i.test(token.value)) return 'url';
    if (/^(?:base64|hex|utf-?8)$/i.test(token.value)) return 'e' + token.value.toLowerCase();
    return 's';
  }
  return token.kind === 'punctuation' ? token.value : token.kind;
}

export function referenceTokens(tokens: Tokens): { atoms: string[]; offsets: number[] } | undefined {
  if (tokens.length > REFERENCE_MAX_TOKENS) return;
  const atoms: string[] = [], offsets: number[] = [], distinct = new Set<string>();
  for (const token of tokens) {
    if (token.kind === 'punctuation' && token.value === ';') continue;
    const value = atom(token);
    atoms.push(value);
    offsets.push(token.start);
    if (semantic.has(value)) distinct.add(value);
  }
  if (distinct.size >= 3 && atoms.length >= REFERENCE_WINDOW) return { atoms, offsets };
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
  let rolling = 0, recognized = 0;
  const codes = new Int32Array(REFERENCE_WINDOW);
  for (let i = 0; i < atoms.length; i++) {
    const slot = i % REFERENCE_WINDOW;
    if (i >= REFERENCE_WINDOW) {
      rolling -= Math.imul(codes[slot], oldestWeight);
      if (semantic.has(atoms[i - REFERENCE_WINDOW])) recognized--;
    }
    const value = atoms[i];
    codes[slot] = atomCode(value);
    rolling = (Math.imul(rolling, multiplier) + codes[slot]) >>> 0;
    if (semantic.has(value)) recognized++;
    if (i + 1 >= REFERENCE_WINDOW && recognized && !visit(rolling, i + 1 - REFERENCE_WINDOW)) return;
  }
}

export function referenceWindowDigest(atoms: readonly string[], start: number): string {
  return sha256(atoms.slice(start, start + REFERENCE_WINDOW).join('\0')).slice(0, 24);
}

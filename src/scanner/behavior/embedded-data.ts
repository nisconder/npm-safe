import { parse } from 'acorn';
import { TextDecoder } from 'node:util';
import { AnalysisLimit } from './program.js';
import type { Location } from './types.js';

// The original spelling is held only by the abstract interpreter. Avoid
// decoding ordinary resources. No decoded bytes or AST become part of a flow.
export interface LiteralData { readonly text: string; readonly at: Location }
export interface Decoding { readonly source: LiteralData; readonly decode: Location }
export type Embedded = { readonly kind: 'literal'; readonly source: LiteralData }
  | (Decoding & { readonly kind: 'bytes'; valid: boolean })
  | (Decoding & { readonly kind: 'object-url'; valid: boolean })
  | (Decoding & { readonly kind: 'text' | 'escaped' | 'data-url' });

const MIN_BYTES = 256;
const MAX_CHARACTERS = 65536;

export function encodedLiteral(text: string, at: Location): Embedded | undefined {
  if (text.length < 344 || text.length > MAX_CHARACTERS || text.length % 4 || /[^A-Za-z0-9+/=]/.test(text)) return;
  return { kind: 'literal', source: { text, at } };
}

function windowsImage(bytes: Buffer): boolean {
  if (bytes.length < 512 || bytes.readUInt16LE(0) !== 0x5a4d) return false;
  const pe = bytes.readUInt32LE(0x3c);
  if (pe < 64 || pe > 4096 || pe + 26 > bytes.length || bytes.readUInt32LE(pe) !== 0x4550) return false;
  const read = (offset: number) => bytes.readUInt16LE(pe + offset);
  const machine = read(4), sections = read(6), size = read(20), flags = read(22), format = read(24);
  if (!(flags & 2) || flags & 0x2000 || sections < 1 || sections > 96 ||
      pe + 24 + size + 40 * sections > bytes.length) return false;
  return machine === 0x14c ? format === 0x10b && size >= 96 :
    (machine === 0x8664 || machine === 0xaa64) && format === 0x20b && size >= 112;
}

function javascript(bytes: Buffer): boolean {
  let left = 4096;
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    if (/[\x00-\x08\x0b\x0e-\x1f\x7f]/.test(text)) return false;
    const tree = parse(text, {
      ecmaVersion: 'latest', sourceType: 'module',
      onToken: () => { if (--left < 0) throw new AnalysisLimit(); },
    });
    return tree.body.some(node => node.type !== 'EmptyStatement');
  } catch (error) {
    if (error instanceof AnalysisLimit || error instanceof RangeError) throw new AnalysisLimit();
    return false;
  }
}

/** Bounded independently of source token counts. Validate only at a linked
 * sink. A canonical spelling is required even though Buffer tolerates junk. */
export class EmbeddedChecks {
  private characters = 128 * 1024;
  private attempts = 8;
  private readonly checks = { pe: new WeakMap<LiteralData, boolean>(), javascript: new WeakMap<LiteralData, boolean>() };

  accepts(source: LiteralData, kind: 'pe' | 'javascript'): boolean {
    const { text } = source, checked = this.checks[kind], previous = checked.get(source);
    if (previous !== undefined) return previous;
    if (--this.attempts < 0 || (this.characters -= text.length) < 0) throw new AnalysisLimit();
    const bytes = Buffer.from(text, 'base64');
    const ok = bytes.length >= MIN_BYTES && bytes.toString('base64') === text &&
      (kind === 'pe' ? windowsImage(bytes) : javascript(bytes));
    checked.set(source, ok);
    return ok;
  }
}

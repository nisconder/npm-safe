import { EmbeddedChecks, type Decoding, type Embedded } from './embedded-data.js';
import type { Calls } from './calls.js';
import type { Location } from './types.js';
import { empty, symbol, type Value } from './values.js';

type FileKey = string | Value;
type Bytes = Extract<Embedded, { kind: 'bytes' }>;
export interface EmbeddedStream {
  readonly file: FileKey; readonly epoch: number; valid: boolean; ended: boolean;
  chunk?: { bytes: Bytes; at: Location };
}
export type ImageWrite = Readonly<{ file: FileKey; bytes: Bytes; write: Location; rename?: Location }>;

/** A local path is compared by reference, never by just the filename.
 * Restrict its components even when the caller uses a command string. */
export function executablePath(args: Value[]): boolean | undefined {
  if (!args.length || !args.every(v => v.localDirectory || v.executablePath !== undefined ||
      v.text !== undefined && /^[\w.\\/-]*$/.test(v.text))) return;
  return /^(?:[\w.\\/-]*[\\/])?[\w.-]+\.exe$/i.test(args.at(-1)?.text ?? '');
}

const isPath = (v: Value): FileKey | undefined => v.symbol === 'local-path' && v.executablePath !== undefined ? v :
  v.text && v.text.length <= 512 && !/[\0\r\n]/.test(v.text) ? v.text : undefined;
const executable = (v: Value) => v.symbol === 'local-path' ? v.executablePath === true
  : !!v.text && /^(?:[a-z]:[\\/]|[\\/]|\.[\\/])[\w.\\/-]+\.exe$/i.test(v.text);
const encoded = (value?: Value) => value?.embedded?.kind === 'bytes' && value.embedded.valid
  ? value.embedded : undefined;
const mutation = /^(?:(?:fs(?:[./]promises)?\.)?(?:write|writeFile|createWriteStream|rename|rm|unlink|rmdir|appendFile|truncate|open|copyFile|cp|link|symlink)(?:Sync)?|(?:process\.)?chdir)$/;

export function moduleAddress(values: Value[]): Value | undefined {
  const parts = values.filter(v => v.text !== '');
  if (parts.length !== 2 || !/^data:(?:text|application)\/javascript(?:;charset=utf-?8)?,$/i.test(parts[0].text ?? '')) return;
  const data = parts[1].embedded;
  if (data?.kind === 'escaped') return { embedded: { ...data, kind: 'data-url' } };
}

/** One generation of file writes per entry. An asynchronous write is usable
 * only inside its completion callback. Conflicting operations cancel it. */
export class EmbeddedActivation {
  private readonly checks = new EmbeddedChecks();
  private epoch = 0;
  private image?: ImageWrite;
  private intact = true;
  constructor(private readonly installer: boolean) {}
  mutate(value: Value): void {
    if (value.symbol && /^(?:global|Buffer|URL|node-buffer|node-url|(?:Buffer|URL)\.prototype)$/.test(value.symbol))
      this.intact = false;
  }
  // Keep the original literal internal, never the decoded text or URL.
  decode({ symbol: name, bound }: Value, args: Value[], loc: Location, direct: boolean): Value | undefined {
    if (!this.intact) return;
    const data = args[0]?.embedded, receiver = encoded(bound), n = args.length;
    if (name === 'URL' && !direct && data?.kind === 'data-url' && (n === 1 || n === 2 && args[1].symbol === 'import-meta-url'))
      return { ...symbol('data-url'), embedded: { ...data, kind: 'object-url', valid: true } };
    if (!direct) return;
    if (name === 'Buffer.from' && data?.kind === 'literal' && n === 2 && /^base64$/i.test(args[1].text ?? ''))
      return { ...symbol('buffer'), embedded: { kind: 'bytes', valid: true, source: data.source, decode: loc } };
    if (name === 'buffer.toString' && receiver && (!n || n === 1 && /^utf-?8$/i.test(args[0].text ?? '')))
      return { embedded: { kind: 'text', source: receiver.source, decode: receiver.decode } };
    if (name === 'encodeURIComponent' && data?.kind === 'text' && n === 1) return { embedded: { ...data, kind: 'escaped' } };
  }
  module(value: Value): Decoding | undefined {
    if (!this.intact) return;
    const data = value.embedded;
    if (data && (data.kind === 'data-url' || data.kind === 'object-url' && data.valid)
        && this.checks.accepts(data.source, 'javascript')) return data;
  }
  invalidate(): void { this.epoch++; this.image = undefined; }
  possibleMutation(method: string | undefined): void {
    if (!method || mutation.test(method)) this.invalidate();
  }
  private ready(data: ImageWrite, callback: Value, calls: Calls, stream?: EmbeddedStream): void {
    if (!callback.closure) return;
    const epoch = this.epoch;
    calls.schedule?.(callback, [{ truth: false }], visit => {
      if (epoch !== this.epoch || !data.bytes.valid || stream && !stream.valid) return;
      this.image = data;
      try { visit(); } finally { this.image = undefined; }
    });
  }
  private streamCall(stream: EmbeddedStream, name: string, args: Value[], loc: Location, calls: Calls): void {
    if (!stream.valid || stream.epoch !== this.epoch || stream.ended) {
      stream.valid = false;
      return;
    }
    const bytes = encoded(args[0]);
    if (name === 'image-stream.write' && bytes && !stream.chunk && args.length === 1) {
      stream.chunk = { bytes, at: loc };
      return;
    }
    stream.ended = true;
    if (name !== 'image-stream.end') return;
    const chunk = stream.chunk && args.length === 1 ? stream.chunk
      : !stream.chunk && bytes && args.length === 2 ? { bytes, at: loc } : undefined;
    if (!chunk || !chunk.bytes.valid) return;
    this.ready({ file: stream.file, bytes: chunk.bytes, write: chunk.at }, args.at(-1)!, calls, stream);
  }
  call(callee: Value, args: Value[], loc: Location, calls: Calls): Value | undefined {
    if (!this.installer || !this.intact) return;
    const { symbol: name, bound } = callee;
    if (!name) return;
    if (bound?.stream) {
      this.streamCall(bound.stream, name, args, loc, calls);
      return empty;
    }
    const [file = empty, next = empty, callback = empty] = args;
    if (mutation.test(name)) {
      const previous = this.image;
      this.invalidate();
      const path = isPath(file);
      if (!path) return;
      if (name === 'fs.createWriteStream' && args.length === 1)
        return { ...symbol('image-stream'), stream: { file: path, valid: true, epoch: this.epoch, ended: false } };
      const bytes = encoded(next), to = isPath(next);
      const change = /^fs\.writeFile(?:Sync)?$/.test(name) && bytes ? { file: path, bytes, write: loc }
        : /^fs\.rename(?:Sync)?$/.test(name) && previous?.file === path && !previous.rename && previous.bytes.valid &&
          to && to !== path ? { ...previous, file: to, rename: loc } : undefined;
      if (!change) return;
      if (name.endsWith('Sync')) {
        if (args.length === 2) this.image = change;
      } else if (args.length === 3) this.ready(change, callback, calls);
      return;
    }
    const image = this.image;
    if (!image || !image.bytes.valid || isPath(file) !== image.file || !executable(file)) return;
    if (!/^child_process\.(?:exec|execFile|spawn)(?:Sync)?$/.test(name)) return;
    const simple = args.length === 1 || args.length === 2 &&
      (next.closure && (name === 'child_process.exec' || name === 'child_process.execFile')
       || next.sequence?.valid && !next.sequence.partial && !/^child_process\.exec(?:Sync)?$/.test(name));
    if (simple && this.checks.accepts(image.bytes.source, 'pe')) calls.launch?.(image);
  }
}

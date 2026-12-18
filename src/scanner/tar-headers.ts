import { createHash } from 'node:crypto';

const readStr = (buf: Buffer, at: number, length: number) =>
  buf.subarray(at, at + length).toString('utf8').split('\0', 1)[0];

export function tarSize(header: Buffer, source = true): number {
  if (header[124] & 0x80) throw new Error(source ? 'Unsupported base-256 TAR size' : 'base-256 tar sizes are not supported');
  const raw = readStr(header, 124, 12).trim();
  if (raw && !/^[0-7]+$/.test(raw)) throw new Error(source ? 'Invalid TAR size' : 'invalid tar entry size');
  // A 12-octal-digit field cannot overflow Number.MAX_SAFE_INTEGER.
  return raw ? Number.parseInt(raw, 8) : 0;
}

export function checksum(header: Buffer): boolean {
  const raw = readStr(header, 148, 8).trim();
  if (!/^[0-7]+$/.test(raw)) return false;
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 32 : header[i];
  return sum === Number.parseInt(raw, 8);
}

/** PAX lengths count bytes, including the length prefix and trailing newline. */
function parsePax(data: Buffer): Record<string, string> {
  const result: Record<string, string> = {};
  for (let offset = 0; offset < data.length;) {
    const space = data.indexOf(32, offset);
    if (space < 0 || space - offset > 10) throw new Error('Invalid PAX record');
    const digits = data.toString('latin1', offset, space);
    const end = offset + Number(digits);
    if (!/^\d+$/.test(digits) || end <= space + 2 || end > data.length || data[end - 1] !== 10) {
      throw new Error('Invalid PAX record length');
    }
    const pair = data.toString('utf8', space + 1, end - 1);
    const equal = pair.indexOf('=');
    if (equal < 1) throw new Error('Invalid PAX attribute');
    const key = pair.slice(0, equal);
    if (key === 'path' || key === 'linkpath' || key === 'size') result[key] = pair.slice(equal + 1);
    offset = end;
  }
  return result;
}

/** GNU names and local PAX fields apply to just the next member. Global PAX fields persist. */
export const extendedHeader = (type: string) => ['x', 'g', 'L', 'K'].includes(type);
export class TarNames {
  private readonly global: Record<string, string> = {};
  private next: Record<string, string> = {};
  finish() {
    if (Object.keys(this.next).length) throw new Error('Dangling extended TAR metadata');
  }
  member(header: Buffer, data: Buffer, size: number, type: string) {
    if (type === 'x' || type === 'g') {
      if (size > 65536) throw new Error('PAX metadata limit exceeded');
      Object.assign(type === 'g' ? this.global : this.next, parsePax(data));
      return;
    }
    if (type === 'L' || type === 'K') {
      if (size > 4097) throw new Error('GNU long path limit exceeded');
      this.next[type === 'L' ? 'path' : 'linkpath'] = readStr(data, 0, size);
      return;
    }
    const attrs = { ...this.global, ...this.next };
    this.next = {};
    if (attrs.size !== undefined && (!/^\d+$/.test(attrs.size) || +attrs.size !== size))
      throw new Error('PAX size disagrees with TAR header');
    const prefix = readStr(header, 345, 155);
    const path = attrs.path ?? (prefix ? prefix + '/' : '') + readStr(header, 0, 100);
    const link = attrs.linkpath ?? readStr(header, 157, 100);
    if (!path || path.includes('\0') || link.includes('\0')) throw new Error('Invalid TAR path or link');
    return { path, link };
  }
}

type Digest = { integrity?: string; shasum?: string };
export function integrityResult(archive: Buffer, { integrity = '', shasum = '' }: Digest) {
  const hashes = (integrity ?? '').split(/\s+/).map(v => /^(sha(?:1|256|384|512))-([A-Za-z0-9+/=]+)$/.exec(v));
  for (const alg of ['sha512', 'sha384', 'sha256', 'sha1']) {
    const candidates = hashes.filter(m => m?.[1] === alg);
    if (!candidates.length) continue;
    const digest = createHash(alg).update(archive).digest('base64');
    const verified = candidates.some(m => m![2] === digest);
    return { verified, mismatch: !verified, strong: verified && alg !== 'sha1', field: 'integrity' };
  }
  const known = /^[a-f\d]{40}$/i.test(shasum);
  const verified = known && createHash('sha1').update(archive).digest('hex') === shasum.toLowerCase();
  return { verified, mismatch: known && !verified, strong: false, field: 'shasum' };
}

export function verifyIntegrity(archive: Buffer, options: Digest): void {
  const { mismatch, field } = integrityResult(archive, options);
  if (mismatch) throw new Error('Published ' + field + ' mismatch');
}

/** Recognize executable *headers*, without loading code or following offsets
 * outside the retained prefix. Size is the unpadded size from the TAR header. */
export type ExecutableFormat = 'ELF' | 'Mach-O' | 'PE';

function elf(b: Buffer, size: number): boolean {
  const wide = b[4] === 2, header = wide ? 64 : 52, entry = wide ? 56 : 32;
  if (b.length < header || (!wide && b[4] !== 1) || (b[5] !== 1 && b[5] !== 2) || b[6] !== 1) return false;
  const little = b[5] === 1;
  const word = (i: number) => little ? b.readUInt16LE(i) : b.readUInt16BE(i);
  const dword = (i: number) => little ? b.readUInt32LE(i) : b.readUInt32BE(i);
  const offset = wide ? Number(little ? b.readBigUInt64LE(32) : b.readBigUInt64BE(32)) : dword(28);
  const count = word(wide ? 56 : 44), kind = word(16);
  // ET_EXEC or position-independent ET_DYN with a declared entry point.
  return (kind === 2 || kind === 3) && word(18) !== 0 && dword(20) === 1 &&
    (dword(24) !== 0 || wide && dword(28) !== 0) &&
    word(wide ? 52 : 40) === header && word(wide ? 54 : 42) === entry &&
    count > 0 && count !== 0xffff && offset >= header && offset + count * entry <= size;
}

function mach(b: Buffer, size: number, little: boolean, wide: boolean): boolean {
  const header = wide ? 32 : 28;
  if (b.length < header) return false;
  const read = (i: number) => little ? b.readUInt32LE(i) : b.readUInt32BE(i);
  const count = read(16), commands = read(20);
  // MH_EXECUTE only. In particular, do not match objects or dynamic libraries.
  return read(4) !== 0 && read(12) === 2 && count > 0 && commands >= count * 8 && header + commands <= size;
}

function pe(b: Buffer, size: number): boolean {
  if (b.length < 64) return false;
  const offset = b.readUInt32LE(60);
  if (offset < 64 || offset + 44 > Math.min(b.length, 4096) || b.readUInt32LE(offset) !== 0x4550) return false;
  const word = (i: number) => b.readUInt16LE(offset + i);
  const sections = word(6), optional = word(20), characteristics = word(22), magic = word(24);
  return word(4) !== 0 && sections > 0 && sections <= 96 && (characteristics & 0x2002) === 2 &&
    (magic === 0x10b && optional >= 96 || magic === 0x20b && optional >= 112) &&
    b.readUInt32LE(offset + 40) !== 0 && offset + 24 + optional + 40 * sections <= size;
}

export function executableHeader(data: Buffer, size: number, available = 4096): ExecutableFormat | undefined {
  if (data.length < 28 || data.length > size || available < 28) return;
  const magic = data.readUInt32BE(0);
  const prefix = () => data.length > available ? data.subarray(0, available) : data;
  switch (magic) {
    case 0x7f454c46: return elf(prefix(), size) ? 'ELF' : undefined;
    case 0xfeedface: case 0xfeedfacf: case 0xcefaedfe: case 0xcffaedfe:
      return mach(prefix(), size, magic === 0xcefaedfe || magic === 0xcffaedfe,
        magic === 0xfeedfacf || magic === 0xcffaedfe) ? 'Mach-O' : undefined;
    default: return magic >>> 16 === 0x4d5a && pe(prefix(), size) ? 'PE' : undefined;
  }
}

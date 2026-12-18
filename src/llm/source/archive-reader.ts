import { errorMessage } from '../../json.js';
import { gunzipSync } from 'node:zlib';
import { TarNames, tarSize, checksum, verifyIntegrity } from '../../scanner/tar-headers.js';
import type { SourceArchive, SourceArchiveOptions, SourceCoverageStatus, SourceOmission } from './types.js';
/** Bounded TAR/GZIP reads only. No extraction, imports, lifecycle or payload execution. */
export const ARCHIVE_LIMITS = Object.freeze({
  compressedBytes: 20 * 1024 * 1024, unpackedBytes: 50 * 1024 * 1024,
  entries: 5000, fileBytes: 4 * 1024 * 1024, textBytes: 8 * 1024 * 1024,
});
export function limit(value: number | undefined, maximum: number): number {
  if (value === undefined) return maximum;
  if (!Number.isSafeInteger(value) || value < 0) throw new Error('Limits must be nonnegative safe integers');
  return Math.min(value, maximum);
}
function safePath(value: string): string {
  const path = value.replace(/\\/g, '/').replace(/^\.\//, '');
  if (!path || path.length > 4096 || path.includes('\0') || path.startsWith('/') ||
      /^[a-zA-Z]:/.test(path) || path.split('/').includes('..')) throw new Error('Unsafe archive path or link');
  return path;
}
export function readSourceArchive(archive: Buffer, options: SourceArchiveOptions = {}): SourceArchive {
  const entries: SourceArchive['entries'] = [], skipped: SourceOmission[] = [];
  let [entryCount, unpackedBytes] = [0, 0];
  const result = (status: SourceCoverageStatus, reason?: string): SourceArchive => ({
    status, reason, archiveBytes: Buffer.isBuffer(archive) ? archive.length : 0,
    unpackedBytes, entryCount, entries, skipped, reasons: [],
  });
  try {
    if (!Buffer.isBuffer(archive)) throw new Error('Archive must be a Buffer');
    if (archive.length > limit(options.maxArchiveBytes, ARCHIVE_LIMITS.compressedBytes)) {
      return result('partial', 'Compressed archive byte limit exceeded');
    }
    verifyIntegrity(archive, options);
    const maxUnpacked = limit(options.maxUnpackedBytes, ARCHIVE_LIMITS.unpackedBytes);
    let tar: Buffer;
    try { tar = gunzipSync(archive, { maxOutputLength: Math.max(1, maxUnpacked) }); }
    catch (err) {
      if (err instanceof Error && 'code' in err && err.code === 'ERR_BUFFER_TOO_LARGE') {
        return result('partial', 'Unpacked archive byte limit exceeded');
      }
      throw err;
    }
    if (tar.length > maxUnpacked) return result('partial', 'Unpacked archive byte limit exceeded');
    unpackedBytes = tar.length;
    const seen = new Set<string>(), names = new TarNames();
    let [offset, terminated] = [0, false];
    while (offset + 512 <= tar.length) {
      const header = tar.subarray(offset, offset + 512);
      if (header.every(byte => byte === 0)) { terminated = true; break; }
      if (!checksum(header)) throw new Error('TAR header checksum mismatch');
      if (++entryCount > limit(options.maxEntries, ARCHIVE_LIMITS.entries)) return result('partial', 'Archive entry limit exceeded');
      const length = tarSize(header);
      if (offset + 512 + length > tar.length) throw new Error('TAR entry exceeds archive bounds');
      const data = tar.subarray(offset + 512, offset + 512 + length);
      offset += 512 + Math.ceil(length / 512) * 512;
      if (offset > tar.length) throw new Error('Truncated TAR entry padding');
      const type = String.fromCharCode(header[156]), member = names.member(header, data, length, type);
      if (!member) continue;
      const path = safePath(member.path);
      if (type === '1' || type === '2') {
        safePath(member.link);
        skipped.push({ path, reason: 'Archive links are not followed' });
      } else if (['0', '\0', '7'].includes(type)) {
        if (seen.has(path)) throw new Error('Duplicate archive member path');
        seen.add(path);
        entries.push({ path, data });
      } else if (type !== '5') skipped.push({ path, reason: 'Unsupported archive member type' });
    }
    names.finish();
    const trailing = offset < tar.length && tar.subarray(offset).some(b => b !== 0);
    if (trailing || (!terminated && offset < tar.length)) throw new Error('Truncated or non-zero trailing TAR data');
    entries.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
    return result('complete');
  } catch (error) {
    return result('failed', errorMessage(error));
  }
}

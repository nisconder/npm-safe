import { isUtf8 } from 'node:buffer';
import type { SourceDecodedPreview, SourceEvidence, SourceEvidenceFile, SourcePacket } from './types.js';

export const PREVIEW_LIMITS = Object.freeze({ chars: 6000, minBlockBytes: 144, targetBlockBytes: 240, quoteChars: 2000 });

/** A complete view of strict standard Base64, decoded exactly once as inert text. */
function decodePreview(file: SourceEvidenceFile, fileIndex: number, budget: number): SourceDecodedPreview | undefined {
  const [excerpt] = file.excerpts;
  if (!budget || !file.complete || file.excerpts.length !== 1 || excerpt.startOffset !== 0 ||
      excerpt.endOffset !== file.totalChars || !excerpt.text) return;
  const source = excerpt.text;
  const compact = source.replace(/[\t\n\r ]/g, '');
  if (!compact.length || compact.length % 4 || !/^[A-Za-z0-9+/]+={0,2}$/.test(compact)) return;
  const bytes = Buffer.from(compact, 'base64');
  if (bytes.toString('base64') !== compact || !isUtf8(bytes)) return;
  const text = bytes.toString('utf8');
  if (text.length > budget || !text.trim() || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/.test(text)) return;

  const positions: number[] = [];
  for (let i = 0; i < source.length; i++) if (!/[\t\n\r ]/.test(source[i])) positions.push(i);
  const blocks: SourceDecodedPreview['blocks'] = [];
  let byteStart = 0, byteEnd = 0, charStart = 0, charEnd = 0;
  // Iterate Unicode scalar values so no block splits a UTF-8 sequence or UTF-16 surrogate pair.
  for (const character of text) {
    byteEnd += Buffer.byteLength(character); charEnd += character.length;
    const length = byteEnd - byteStart;
    if (charEnd < text.length && length < PREVIEW_LIMITS.targetBlockBytes &&
        (length < PREVIEW_LIMITS.minBlockBytes || character !== '\n')) continue;
    const startOffset = positions[4 * Math.floor(byteStart / 3)];
    const endOffset = positions[4 * Math.ceil(byteEnd / 3) - 1] + 1;
    if (endOffset - startOffset > PREVIEW_LIMITS.quoteChars) return;
    blocks.push({ id: `b${fileIndex + 1}.${blocks.length + 1}`, startOffset, endOffset, byteStart, text: text.slice(charStart, charEnd) });
    byteStart = byteEnd; charStart = charEnd;
  }
  return { path: file.path, encoding: 'base64-utf8', blocks };
}

export function collectDecodedPreviews(files: readonly SourceEvidenceFile[], eligible: ReadonlySet<string>, remaining: number) {
  const decodedPreviews: SourceDecodedPreview[] = [];
  const budget = Math.min(remaining, PREVIEW_LIMITS.chars);
  let previewChars = 0;
  for (const [index, file] of files.entries()) {
    if (!eligible.has(file.path)) continue;
    const preview = decodePreview(file, index, budget - previewChars);
    if (preview) {
      decodedPreviews.push(preview);
      previewChars += preview.blocks.reduce((sum, block) => sum + block.text.length, 0);
    }
  }
  return { decodedPreviews, previewChars };
}

const record = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value);

/** Only the exact one-field reference to a block sent in this packet can substitute for a literal source citation. */
export function expandPreviewEvidence(review: unknown, packet: SourcePacket): unknown {
  if (!packet.decodedPreviews?.length || !record(review) || !Array.isArray(review.findings) || review.findings.length > 12) return review;
  const anchors = new Map<string, SourceEvidence>();
  for (const {path, blocks} of packet.decodedPreviews) {
    const file = packet.files.find(candidate => candidate.path === path);
    const excerpt = file?.excerpts[0];
    if (!file?.complete || !excerpt || excerpt.startOffset !== 0 || excerpt.endOffset !== file.totalChars) continue;
    for (const {id, startOffset, endOffset} of blocks)
      anchors.set(id, { path, startOffset, endOffset, quote: excerpt.text.slice(startOffset, endOffset) });
  }
  return { ...review, findings: review.findings.map(finding => {
    if (!record(finding) || !Array.isArray(finding.evidence) || finding.evidence.length > 12) return finding;
    return { ...finding, evidence: finding.evidence.map(item => {
      if (!record(item) || Object.keys(item).length !== 1 || typeof item.previewId !== 'string') return item;
      return anchors.get(item.previewId) ?? item;
    }) };
  }) };
}

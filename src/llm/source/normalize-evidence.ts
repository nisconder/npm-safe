import { inspectReviewStructure, isRecord, isSafeInt, matchesExcerpt, validateReview } from './review-contract.js';
import type { SourceEvidenceFile, SourceExcerpt, SourcePacket, SourceReview } from './types.js';

export const EVIDENCE_OFFSET_POLICY = 'unique-exact-quote-v1';
/** Coordinates only: never retain or echo rejected model text in the audit. */
export interface SourceEvidenceOffsetCorrection {
  readonly findingIndex: number; readonly evidenceIndex: number;
  readonly originalStartOffset: number; readonly originalEndOffset: number;
  readonly startOffset: number; readonly endOffset: number;
}
function suppliedExcerpts(file: SourceEvidenceFile): SourceExcerpt[] {
  if (!isSafeInt(file.totalChars) || !Array.isArray(file.excerpts)) return [];
  return file.excerpts.filter(e => isRecord(e) && isSafeInt(e.startOffset) && isSafeInt(e.endOffset) &&
    e.endOffset > e.startOffset && e.endOffset <= file.totalChars &&
    typeof e.text === 'string' && e.text.length === e.endOffset - e.startOffset);
}
function disambiguatedQuoteOffset(
  excerpts: readonly SourceExcerpt[], quote: string, originalStart: number,
): number | undefined {
  let first: number | undefined, ambiguous = false;
  for (const { startOffset, text } of excerpts) {
    for (let i = text.indexOf(quote); i >= 0; i = text.indexOf(quote, i + 1)) {
      const offset = startOffset + i;
      if (offset === originalStart) return offset;
      first ??= offset;
      if (offset !== first) ambiguous = true;
    }
  }
  return ambiguous ? undefined : first;
}
/** Relocate an exact quote within supplied file excerpts when unique or disambiguated by original start. */
export function normalizeReviewEvidenceOffsets(
  review: unknown, bundle: SourcePacket,
): { review: unknown; corrections: SourceEvidenceOffsetCorrection[] } {
  const unchanged = { review, corrections: [] as SourceEvidenceOffsetCorrection[] };
  if (inspectReviewStructure(review).length || !Array.isArray(bundle?.files)) return unchanged;
  const byPath = new Map<string, SourceEvidenceFile | null>();
  for (const file of bundle.files) {
    if (file && typeof file.path === 'string') byPath.set(file.path, byPath.has(file.path) ? null : file);
  }
  const candidate = structuredClone(review) as SourceReview;
  const corrections: SourceEvidenceOffsetCorrection[] = [];
  for (const [findingIndex, finding] of candidate.findings.entries()) {
    for (const [evidenceIndex, ev] of finding.evidence.entries()) {
      const file = byPath.get(ev.path);
      if (!file) return unchanged;
      const excerpts = suppliedExcerpts(file);
      const validSpan = ev.endOffset - ev.startOffset === ev.quote.length;
      if (validSpan && matchesExcerpt(excerpts, ev.startOffset, ev.endOffset, ev.quote)) continue;
      const startOffset = disambiguatedQuoteOffset(excerpts, ev.quote, ev.startOffset);
      if (startOffset === undefined) return unchanged;
      const endOffset = startOffset + ev.quote.length;
      corrections.push({
        findingIndex, evidenceIndex,
        originalStartOffset: ev.startOffset, originalEndOffset: ev.endOffset, startOffset, endOffset,
      });
      ev.startOffset = startOffset;
      ev.endOffset = endOffset;
    }
  }
  return validateReview(candidate, bundle, bundle.caseId).valid ? { review: candidate, corrections } : unchanged;
}

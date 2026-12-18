import { referenceTokens, visitReferenceWindows, referenceWindowDigest, REFERENCE_MAX_ANCHORS } from './source-reference-tokens.js';
import type { Tokens } from './source-tokens.js';
export type SourceReference = Readonly<{
  sha256: string; release: string; advisory: string; tokens: number; anchors: readonly number[];
}>;
type ReferenceCatalog = Readonly<{ anchors: readonly string[]; references: readonly SourceReference[] }>;
export type SourceReferenceMatch = Readonly<{ reference: SourceReference; matchedAnchors: number; offset: number }>;
function append<K, T>(map: Map<K, T[]>, key: K, value: T) {
  const entries = map.get(key);
  if (entries) entries.push(value);
  else map.set(key, [value]);
}
/** The catalog selects up to 64 distinct windows per reviewed snippet. */
export class SourceReferenceMatcher {
  private readonly rollingKeys = new Set<number>();
  private readonly owners = new Map<string, { reference: number; slot: number }[]>();

  constructor(private readonly catalog: ReferenceCatalog) {
    for (const key of catalog.anchors) this.rollingKeys.add(Number.parseInt(key.slice(0, 8), 16));
    catalog.references.forEach((row, reference) => row.anchors.forEach((index, slot) =>
      append(this.owners, catalog.anchors[index].slice(8), { reference, slot })));
  }
  find(tokens: Tokens): SourceReferenceMatch | undefined {
    const view = referenceTokens(tokens);
    if (!view) return;
    const hits = new Map<number, number[]>();
    let votes = 0;
    visitReferenceWindows(view.atoms, (key, position) => {
      if (!this.rollingKeys.has(key)) return true;
      const owners = this.owners.get(referenceWindowDigest(view.atoms, position));
      if (!owners) return true;
      if ((votes += owners.length) > 150_000) return false;
      // One integer per hit represents the token position and local anchor slot.
      for (const { reference, slot } of owners) append(hits, reference, position * REFERENCE_MAX_ANCHORS + slot);
      return true;
    });
    if (votes > 150_000) return;
    for (const [id, positions] of hits) {
      const reference = this.catalog.references[id], required = Math.ceil(reference.anchors.length * 0.86);
      if (positions.length < required) continue;
      const maxSpan = Math.ceil(reference.tokens * 1.6), frequencies = new Uint32Array(reference.anchors.length);
      const position = (hit: number) => Math.floor(hit / REFERENCE_MAX_ANCHORS);
      let left = 0, distinct = 0;
      for (const hit of positions) {
        if (frequencies[hit % REFERENCE_MAX_ANCHORS]++ === 0) distinct++;
        while (position(hit) - position(positions[left]) > maxSpan)
          if (--frequencies[positions[left++] % REFERENCE_MAX_ANCHORS] === 0) distinct--;
        if (distinct >= required) return { reference, matchedAnchors: distinct, offset: view.offsets[position(positions[left])] };
      }
    }
  }
}

import { referenceTokens, visitReferenceWindows, referenceWindowDigest, REFERENCE_MAX_ANCHORS } from './source-reference-tokens.js';
import type { SourceToken } from './source-tokens.js';

export interface SourceReference {
  readonly sha256: string;
  readonly release: string;
  readonly advisory: string;
  readonly tokens: number;
  readonly anchors: readonly number[];
}

interface ReferenceCatalog {
  readonly anchors: readonly string[];
  readonly references: readonly SourceReference[];
}

export interface SourceReferenceMatch {
  readonly reference: SourceReference;
  readonly matchedAnchors: number;
  readonly offset: number;
}

/** The catalog selects up to 64 distinct windows per reviewed snippet. */
export class SourceReferenceMatcher {
  private readonly rollingKeys = new Set<number>();
  private readonly owners = new Map<string, { reference: number; slot: number }[]>();

  constructor(private readonly catalog: ReferenceCatalog) {
    for (const key of catalog.anchors) this.rollingKeys.add(Number.parseInt(key.slice(0, 8), 16));
    for (const [reference, row] of catalog.references.entries()) {
      for (const [slot, index] of row.anchors.entries()) {
        const digest = catalog.anchors[index].slice(8);
        const owners = this.owners.get(digest);
        if (owners) owners.push({ reference, slot });
        else this.owners.set(digest, [{ reference, slot }]);
      }
    }
  }

  find(tokens: readonly SourceToken[]): SourceReferenceMatch | undefined {
    const view = referenceTokens(tokens);
    if (!view) return;
    const hits = new Map<number, number[]>();
    let votes = 0;
    visitReferenceWindows(view.atoms, (key, position) => {
      if (!this.rollingKeys.has(key)) return true;
      const owners = this.owners.get(referenceWindowDigest(view.atoms, position));
      if (!owners) return true;
      votes += owners.length;
      if (votes > 150_000) return false;
      for (const { reference, slot } of owners) {
        // Encode the token position and the reference-local slot in one integer per hit.
        const hit = position * REFERENCE_MAX_ANCHORS + slot;
        const found = hits.get(reference);
        if (found) found.push(hit);
        else hits.set(reference, [hit]);
      }
      return true;
    });
    if (votes > 150_000) return;
    for (const [id, positions] of hits) {
      const reference = this.catalog.references[id];
      const required = Math.ceil(reference.anchors.length * 0.86);
      if (positions.length < required) continue;
      const maxSpan = Math.ceil(reference.tokens * 1.6);
      const frequencies = new Uint32Array(reference.anchors.length);
      let left = 0, distinct = 0;
      for (const hit of positions) {
        const position = Math.floor(hit / REFERENCE_MAX_ANCHORS);
        if (frequencies[hit % REFERENCE_MAX_ANCHORS]++ === 0) distinct++;
        while (position - Math.floor(positions[left] / REFERENCE_MAX_ANCHORS) > maxSpan) {
          if (--frequencies[positions[left++] % REFERENCE_MAX_ANCHORS] === 0) distinct--;
        }
        if (distinct >= required) {
          return { reference, matchedAnchors: distinct, offset: view.offsets[Math.floor(positions[left] / REFERENCE_MAX_ANCHORS)] };
        }
      }
    }
  }
}

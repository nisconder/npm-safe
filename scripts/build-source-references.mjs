/** Build the offline catalog from reviewed JSONL on stdin. No input source is executed or included in the catalog. */
import { createHash } from 'node:crypto';
import { createInterface } from 'node:readline';
import { tokenizeSourceDetailed } from '../dist/scanner/source-tokens.js';
import {
  referenceTokens, referenceWindowDigest, visitReferenceWindows,
  REFERENCE_MIN_ANCHORS, REFERENCE_MAX_ANCHORS, REFERENCE_MAX_BYTES, REFERENCE_MAX_TOKENS,
} from '../dist/scanner/source-reference-tokens.js';

const sha256 = text => createHash('sha256').update(text).digest('hex');
const windows = new Map();
const references = new Map();
let provenance;
for await (const line of createInterface({ input: process.stdin, crlfDelay: Infinity })) {
  if (!line.trim()) continue;
  const row = JSON.parse(line);
  if (!provenance) {
    if (!row.dataset || !/^[a-f0-9]{64}$/.test(row.verifiedRecordsSha256) ||
        !/^[a-f0-9]{64}$/.test(row.advisoryReceiptsSha256)) throw new Error('Missing reference provenance');
    provenance = { dataset: row.dataset, verifiedRecordsSha256: row.verifiedRecordsSha256,
      advisoryReceiptsSha256: row.advisoryReceiptsSha256 };
    continue;
  }
  if (typeof row.source !== 'string' || sha256(row.source) !== row.sha256 || !row.release || !row.advisory ||
      references.has(row.sha256)) throw new Error('Invalid or duplicate reviewed reference');
  if (Buffer.byteLength(row.source) > REFERENCE_MAX_BYTES) continue;
  const lexical = tokenizeSourceDetailed(row.source, { maxTokens: REFERENCE_MAX_TOKENS });
  const view = !lexical.truncated && referenceTokens(lexical.tokens);
  if (!view) continue;
  const distinct = new Map();
  visitReferenceWindows(view.atoms, (key, position) => {
    distinct.set(referenceWindowDigest(view.atoms, position), key);
    return true;
  });
  const selected = [...distinct.keys()].sort().slice(0, REFERENCE_MAX_ANCHORS);
  if (selected.length < REFERENCE_MIN_ANCHORS) continue;
  for (const digest of selected) windows.set(digest, distinct.get(digest));
  references.set(row.sha256, { sha256: row.sha256, release: row.release, advisory: row.advisory,
    tokens: view.atoms.length, anchors: selected });
}
if (!provenance || !references.size) throw new Error('No usable reviewed source references');
const ordered = [...windows.keys()].sort();
const indices = new Map(ordered.map((h, i) => [h, i]));
const anchors = ordered.map(h => windows.get(h).toString(16).padStart(8, '0') + h);
const rows = [...references.values()].sort((a, b) => a.sha256.localeCompare(b.sha256)).map(r =>
  ({ ...r, anchors: r.anchors.map(h => indices.get(h)) }));
const revision = sha256(JSON.stringify({ anchors, references: rows }));
const lines = list => list.map(value => '    ' + JSON.stringify(value)).join(',\n');
process.stdout.write('{\n  "schema": 1,\n  "revision": ' + JSON.stringify(revision) +
  ',\n  "provenance": ' + JSON.stringify(provenance) + ',\n  "anchors": [\n' + lines(anchors) +
  '\n  ],\n  "references": [\n' + lines(rows) + '\n  ]\n}\n');

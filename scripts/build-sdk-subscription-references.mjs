import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createInterface } from 'node:readline';
import { isSdkReferencePath, SDK_BYTE_LIMIT, SDK_TOKEN_LIMIT, sdkReferenceView, sdkWindows } from '../dist/scanner/sdk-reference-windows.js';
import { REFERENCE_WINDOW, referenceWindowDigest } from '../dist/scanner/source-reference-tokens.js';
import { tokenizeSourceDetailed } from '../dist/scanner/source-tokens.js';

// Read ordered, externally verified advisory sources followed by upstream comparison sources.
// The first JSONL record contains the provenance of the verified archive and advisory receipts.
const sha256 = value => createHash('sha256').update(value).digest('hex');
const regions = [], wanted = new Set(), upstream = new Set();
const seenPositive = new Set(), seenUpstream = new Set();
let provenance, startedUpstream = false, comparisonEligibleUniqueFiles = 0;

for await (const line of createInterface({ input: process.stdin, crlfDelay: Infinity })) {
  const row = JSON.parse(line);
  if (!provenance) {
    assert.ok(row.provenance?.upstream && row.provenance.historicalCutoff, 'Missing provenance header');
    provenance = row.provenance;
    for (const key of ['supportSelectionSha256', 'sourceReceiptsSha256', 'comparisonSelectionSha256', 'comparisonReceiptsSha256']) {
      assert.match(provenance[key], /^[a-f0-9]{64}$/);
    }
    continue;
  }
  assert.equal(sha256(row.source), row.sha256, 'Source differs from its receipt');
  assert.equal(Buffer.byteLength(row.source), row.bytes);
  const comparison = row.role === 'upstream calibration';
  if (comparison) startedUpstream = true;
  else {
    assert.ok(!startedUpstream && ['pre-cutoff', 'additional development'].includes(row.role));
    assert.ok(row.name && row.version && row.path);
    assert.match(row.advisory, /^MAL-\d{4}-\d+$/);
  }
  const seen = comparison ? seenUpstream : seenPositive;
  if (seen.has(row.sha256)) continue;
  seen.add(row.sha256);
  if (row.bytes > SDK_BYTE_LIMIT || (!comparison && !isSdkReferencePath(row.path))) continue;
  const lexical = tokenizeSourceDetailed(row.source, { maxTokens: SDK_TOKEN_LIMIT });
  const view = !lexical.truncated && sdkReferenceView(lexical.tokens);
  if (!view) continue;
  if (comparison) {
    comparisonEligibleUniqueFiles++;
    for (let i = 0; i + REFERENCE_WINDOW <= view.atoms.length; i++) {
      const digest = referenceWindowDigest(view.atoms, i);
      if (wanted.has(digest)) upstream.add(digest);
    }
    continue;
  }
  const cache = new Map();
  for (const marker of view.markers) {
    const core = sdkWindows(view, marker.index, true, cache);
    const context = sdkWindows(view, marker.index, false, cache);
    for (const window of [...core, ...context]) wanted.add(window.digest);
    regions.push({ release: row.name + '@' + row.version, advisory: row.advisory, sha256: row.sha256,
      sourceLine: row.source.slice(0, view.offsets[marker.index]).split(/\r\n|[\r\n\u2028\u2029]/).length,
      epoch: row.role, marker: marker.kind, core, context });
  }
}
assert.ok(provenance && startedUpstream && regions.length);
assert.equal(comparisonEligibleUniqueFiles, provenance.comparisonEligibleUniqueFiles);

function distinct(windows) {
  const first = new Map();
  for (const window of windows) {
    if (!upstream.has(window.digest) && !first.has(window.digest)) first.set(window.digest, window);
  }
  return [...first.values()];
}

function spread(windows, limit) {
  if (windows.length <= limit) return windows;
  return Array.from({ length: limit }, (_, i) => windows[Math.floor(i * (windows.length - 1) / (limit - 1))]);
}

const references = [], signatures = new Set();
for (const { core: operation, context, ...metadata } of regions) {
  const core = distinct(operation).map(w => w.digest).sort();
  const near = new Set(core);
  const far = distinct(context).filter(w => !near.has(w.digest));
  const cues = far.filter(w => w.cue);
  if (core.length < 4 || far.length < 12 || far.at(-1).position - far[0].position < 36 || cues.length < 3) continue;
  const selected = new Map([...spread(cues, 12), ...spread(far, 20)].map(w => [w.digest, w]));
  const surround = [...selected.keys()].sort();
  const signature = JSON.stringify([metadata.marker, core, surround]);
  if (signatures.has(signature)) continue;
  signatures.add(signature);
  const secondary = surround.filter(h => selected.get(h).cue);
  references.push({ ...metadata, core, surround, secondary });
}
assert.ok(references.length);
const revision = sha256(JSON.stringify(references));
process.stdout.write(JSON.stringify({ schema: 1, revision, provenance, references }, null, 2) + '\n');

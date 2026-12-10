import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, it } from 'node:test';
import catalog from '../src/scanner/data/npm-source-references.json' with { type: 'json' };
import { InstallHookEntries } from '../src/scanner/install-hook-entries.js';
import { SourceReferenceMatcher } from '../src/scanner/source-reference-matcher.js';
import { referenceTokens, visitReferenceWindows } from '../src/scanner/source-reference-tokens.js';
import { tokenizeSourceDetailed } from '../src/scanner/source-tokens.js';

const fixture = [
  "const paths = require('node:path');",
  "const system = require('node:os');",
  'function display(item) {',
  '  const label = paths.basename(item);',
  '  const folder = paths.dirname(item);',
  '  const data = JSON.stringify({ label, folder, platform: system.platform() });',
  "  return Buffer.from(data, 'utf8').toString('base64');",
  '}',
  'module.exports = { display };',
].join('\n');
const hash = (s: string) => createHash('sha256').update(s).digest('hex');
const tokens = (s: string) => tokenizeSourceDetailed(s).tokens;

// Independently recompute each complete window instead of using the rolling update under test.
function fixtureCatalog(source: string) {
  const view = referenceTokens(tokens(source))!;
  const keys = new Map<string, number>();
  for (let i = 0; i + 12 <= view.atoms.length; i++) {
    const window = view.atoms.slice(i, i + 12);
    if (!window.some(x => /^(?:a\w+|s(?:os|path)|e(?:utf8|base64))$/.test(x))) continue;
    let rolling = 0;
    for (const atom of window) {
      let code = 0;
      for (let j = 0; j < atom.length; j++) code = Math.imul(code, 33) + atom.charCodeAt(j) | 0;
      rolling = Math.imul(rolling, 31) + code >>> 0;
    }
    keys.set(hash(window.join('\0')).slice(0, 24), rolling);
  }
  const chosen = [...keys.keys()].sort().slice(0, 64);
  assert.ok(chosen.length >= 32);
  return { anchors: chosen.map(h => keys.get(h)!.toString(16).padStart(8, '0') + h),
    references: [{ sha256: hash(source), release: 'display-fixture@1.0.0', advisory: 'test',
      tokens: view.atoms.length, anchors: chosen.map((_, i) => i) }] };
}

describe('source reference windows', () => {
  const sample = fixtureCatalog(fixture);
  const matcher = new SourceReferenceMatcher(sample);

  it('finds a local region despite ordinary identifier, comment and formatting changes', () => {
    const body = fixture.replaceAll('item', 'fileName').replaceAll('paths', 'filePaths').replaceAll(';', '');
    const other = '\n// displayed as text\n' + body;
    const hit = matcher.find(tokens(other));
    assert.ok(hit);
    assert.equal(hit.reference.release, 'display-fixture@1.0.0');
    assert.ok(hit.matchedAnchors >= Math.ceil(sample.anchors.length * 0.86));
    assert.ok(hit.offset >= other.indexOf('const'));
    assert.ok(matcher.find(tokens(fixture)));
  });

  it('rejects detached windows, repeated boilerplate and code quoted as inert text', () => {
    const separated = fixture.split('\n').join('\n' + 'placeholder(); '.repeat(64) + '\n');
    for (const candidate of [separated, fixture.split('\n').slice(0, 2).join('\n').repeat(100),
      'const documentation = ' + JSON.stringify(fixture), '/* ' + fixture + ' */']) {
      assert.equal(matcher.find(tokens(candidate)), undefined);
    }
  });

  it('requires a digest match following the rolling lookup and enforces the token bound', () => {
    const wrong = { ...sample, anchors: sample.anchors.map((a, i) => a.slice(0, 8) + i.toString(16).padStart(24, '0')) };
    assert.equal(new SourceReferenceMatcher(wrong).find(tokens(fixture)), undefined);
    assert.equal(matcher.find(Array.from({ length: 50_001 }, () => tokens('x')[0])), undefined);
    const positions: number[] = [];
    visitReferenceWindows(referenceTokens(tokens(fixture))!.atoms, (_, p) => { positions.push(p); return positions.length < 2; });
    assert.equal(positions.length, 2);
  });
});

describe('published source reference catalog', () => {
  it('authenticates the revision, anchor table and evidence coordinates', () => {
    assert.equal(hash(JSON.stringify({ anchors: catalog.anchors, references: catalog.references })), catalog.revision);
    assert.equal(catalog.schema, 1);
    assert.equal(catalog.anchors.length, new Set(catalog.anchors).size);
    assert.ok(catalog.anchors.every(a => /^[0-9a-f]{32}$/.test(a)));
    assert.equal(new Set(catalog.references.map(r => r.sha256)).size, catalog.references.length);
    for (const ref of catalog.references) {
      assert.match(ref.sha256, /^[a-f0-9]{64}$/);
      assert.ok(ref.release && ref.advisory);
      assert.ok(ref.anchors.length >= 32 && ref.anchors.length <= 64);
      assert.equal(new Set(ref.anchors).size, ref.anchors.length);
      assert.ok(ref.anchors.every(a => Number.isInteger(a) && a >= 0 && a < catalog.anchors.length));
    }
  });

  it('only attributes unique regular files under a valid, single archive root', () => {
    const entries = new InstallHookEntries();
    entries.observeEntry('pkg/lib/file.js', '0');
    entries.observeEntry('pkg/package.json', '0');
    entries.readManifest('pkg/package.json', '[]');
    assert.equal(entries.ownsRegularFile('pkg/lib/file.js'), false);
    entries.readManifest('pkg/package.json', '{"name":"fixture"}');
    assert.ok(entries.ownsRegularFile('pkg/lib/file.js'));
    entries.observeEntry('pkg/lib/file.js', '0');
    assert.equal(entries.ownsRegularFile('pkg/lib/file.js'), false);
    entries.observeEntry('pkg/other.js', '0');
    entries.observeEntry('outside/other.js', '0');
    assert.equal(entries.ownsRegularFile('pkg/other.js'), false);
  });
});

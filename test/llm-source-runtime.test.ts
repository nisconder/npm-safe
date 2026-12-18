import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { createHash } from 'node:crypto';
import { gzipSync, gunzipSync } from 'node:zlib';
import { readSourceArchive } from '../src/llm/source/archive-reader.js';
import { collectSourceBundle } from '../src/llm/source/source-bundle.js';
import { collectSourceSupplement, combineSourceEvidence, validateSourceRequest, SourceRequestValidationError } from '../src/llm/source/source-supplement.js';
import { validateReview } from '../src/llm/source/review-contract.js';
import { reviewPackageSource } from '../src/llm/source-review.js';
import type { SourcePacket, SourceReview, SourceRequest } from '../src/llm/source/types.js';

/** Inert archive fixtures are read as bytes only, never installed or evaluated. */
function tarball(entries: {path: string; text?: string; type?: string; link?: string}[]): Buffer {
  const chunks: Buffer[] = [];
  for (const entry of entries) {
    const data = Buffer.from(entry.text ?? ''), header = Buffer.alloc(512);
    header.write(entry.path, 0, 100); header.write('0000644\0', 100, 8);
    header.write(data.length.toString(8).padStart(11, '0') + '\0', 124, 12);
    header.fill(32, 148, 156); header[156] = (entry.type ?? '0').charCodeAt(0);
    if (entry.link) header.write(entry.link, 157, 100);
    header.write('ustar\0', 257, 6);
    header.write(header.reduce((a, b) => a + b, 0).toString(8).padStart(6, '0') + '\0 ', 148, 8);
    chunks.push(header, data, Buffer.alloc((512 - data.length % 512) % 512));
  }
  return gzipSync(Buffer.concat([...chunks, Buffer.alloc(1024)]));
}
const packet = (archive: Buffer, budget = 40000): SourcePacket => ({
  ...collectSourceBundle(archive, {main: 'index.js'}, {maxSourceChars: budget}), caseId: 'case-inert-fixture',
});
const review = (input: SourcePacket): SourceReview => ({schemaVersion: 1, caseId: input.caseId,
  verdict: 'benign', confidence: 0.5, summary: 'No harmful behavior in this supplied fixture.', findings: [],
  limitations: ['Only supplied source was reviewed.'],
});

const modules = "const fs = require('node:fs'); const path = require('node:path');\n";
const readText = "fs.readFileSync(path.join(__dirname, 'labels.txt'), 'utf8')";
const decoder = "Buffer.from(labels, 'base64').toString('utf8')";
const fixtureLoader = modules + 'const labels = ' + readText + ';\nconst display = ' + decoder + ';';
const previewFixture = (content: string, loader = fixtureLoader) => tarball([
  {path: 'package/index.js', text: loader}, {path: 'package/labels.txt', text: content},
]);

describe('production source evidence runtime', () => {
  it('rejects archive traversal, escaping links, duplicate paths and checksum/trailer corruption', () => {
    for (const entries of [
      [{path: '../escape.js'}], [{path: '/absolute.js'}], [{path: 'C:/drive.js'}],
      [{path: 'package/link', type: '2', link: '../../escape'}],
      [{path: 'package/a.js'}, {path: 'package/a.js'}],
    ]) assert.equal(readSourceArchive(tarball(entries)).status, 'failed');
    const original = gunzipSync(tarball([{path: 'package/index.js', text: 'const x=1;'}]));
    const header = Buffer.from(original); header[0] ^= 1;
    const tail = Buffer.from(original); tail[tail.length - 1] = 1;
    for (const malformed of [header, tail]) {
      const bundle = collectSourceBundle(gzipSync(malformed));
      assert.equal(bundle.coverage.archiveInspection.status, 'failed');
      assert.equal(bundle.files.length, 0);
    }
  });

  it('checks strongest supplied integrity and manifest-level fallback before providing source', () => {
    const archive = tarball([{path: 'package/index.js', text: 'const value=1;'}]);
    const integrity = 'sha512-' + createHash('sha512').update(archive).digest('base64');
    assert.equal(collectSourceBundle(archive, {dist: {integrity}}).coverage.archiveInspection.status, 'complete');
    assert.equal(collectSourceBundle(archive, {integrity}).coverage.archiveInspection.status, 'complete');
    assert.equal(collectSourceBundle(archive, {dist: {integrity: 'sha512-AAAA'}}).coverage.archiveInspection.status, 'failed');
    assert.equal(collectSourceBundle(archive, {shasum: '0'.repeat(40)}).coverage.archiveInspection.status, 'failed');
    const weak = 'sha1-' + createHash('sha1').update(archive).digest('base64');
    assert.equal(readSourceArchive(archive, {integrity: weak + ' sha512-AAAA'}).status, 'failed');
  });

  it('keeps decompression, member and source budgets visible and cannot raise hard caps', () => {
    const archive = tarball([{path: 'package/index.js', text: ' '.repeat(100000)}]);
    assert.equal(readSourceArchive(archive, {maxUnpackedBytes: 1024}).status, 'partial');
    assert.equal(readSourceArchive(archive, {maxArchiveBytes: 1}).status, 'partial');
    assert.equal(readSourceArchive(archive, {maxEntries: 0}).status, 'partial');
    assert.equal(collectSourceBundle(archive, {}, {maxFileBytes: 64}).coverage.sourceCoverage, 'partial');
    const tooLarge = tarball([{path: 'package/index.js', text: ' '.repeat(4 * 1024 * 1024 + 1)}]);
    const bundle = collectSourceBundle(tooLarge, {}, {maxFileBytes: 16 * 1024 * 1024});
    assert.equal(bundle.coverage.sourceCoverage, 'partial'); assert.equal(bundle.files.length, 0);
    assert.throws(() => collectSourceBundle(archive, {}, {maxSourceChars: -1}), /nonnegative/);
    assert.equal(collectSourceBundle(tarball([{path: 'package/addon.node', text: 'inert binary placeholder'}])).coverage.sourceCoverage, 'partial');
  });

  it('prioritizes runtime entries and reachable execution context ahead of type declarations', () => {
    const entries = [{path: 'package/package.json', text: '{"main":"index.js"}'},
      {path: 'package/index.js', text: 'require("./decoder");'},
      {path: 'package/decoder.js', text: 'const encoded="' + '\u{E0100}'.repeat(12) + '"; eval("void 0");'},
      ...Array.from({length: 25}, (_, index) => ({path: `package/types-${index}.d.ts`, text: 'export declare function fetch(): void;'})),
      ...Array.from({length: 20}, (_, index) => ({path: `package/http-${index}.js`, text: 'const examples="fetch https readFile process.env spawn exec";'}))];
    const manifest = {main: 'index.js', exports: {types: entries.filter(entry => entry.path.endsWith('.d.ts')).map(entry => './' + entry.path.slice(8))}};
    const bundle = collectSourceBundle(tarball(entries), manifest);
    assert.deepEqual(bundle.files.slice(0, 3).map(file => file.path), ['package/package.json', 'package/index.js', 'package/decoder.js']);
    assert.deepEqual(bundle, collectSourceBundle(tarball([...entries].reverse()), manifest));
    assert.ok(!Object.hasOwn(bundle, 'verdict'));
  });

  it('supports root manifests and redistributes budgets while retaining original UTF-16 spans', () => {
    const long = '// 🌐\r\n' + 'const value=1;\n'.repeat(800);
    const archive = tarball([{path: 'package.json', text: '{"main":"index.js"}'},
      {path: 'index.js', text: 'require("./large");'}, {path: 'large.js', text: long}]);
    const bundle = collectSourceBundle(archive, {main: 'index.js'}, {maxSourceChars: 1000});
    assert.deepEqual(bundle.selection.declaredEntries, ['index.js']);
    assert.equal(bundle.coverage.shownChars, 1000);
    const file = bundle.files.find(file => file.path === 'large.js')!;
    assert.ok(file.shownChars > 900);
    for (const excerpt of file.excerpts) assert.equal(long.slice(excerpt.startOffset, excerpt.endOffset), excerpt.text);
    assert.equal(file.excerpts[0].startLine, 1);
    assert.equal(file.excerpts.at(-1)!.endOffset, long.length);
  });

  it('indexes original text read by a reachable module, including benign config and resource data', () => {
    const config = '{"greeting":"🌐"}', data = 'plain text; require("./not-a-module")';
    const archive = tarball([
      {path: 'package/package.json', text: '{"main":"index.js"}'},
      {path: 'package/index.js', text: 'import "./lib/read.mjs";'},
      {path: 'package/lib/read.mjs', text: [
        'fs.readFileSync(path.join(__dirname, "..", "data", "notes.txt"), "utf8");',
        'fs.readFile(new URL("../data/settings.json", import.meta.url));',
        '// fs.readFileSync(path.join(__dirname, "ignore.txt"));',
        'const example = \'require("./ghost.json")\';',
      ].join('\n')},
      {path: 'package/data/notes.txt', text: data}, {path: 'package/data/settings.json', text: config},
      {path: 'package/lib/ignore.txt', text: 'unrelated document'},
    ]);
    const input = packet(archive);
    assert.equal(input.coverage.sourceCoverage, 'complete');
    assert.equal(input.coverage.omittedCount, 0);
    assert.ok(!input.sourceIndex.some(file => file.path.endsWith('ignore.txt')));
    for (const [path, text] of [['package/data/notes.txt', data], ['package/data/settings.json', config]]) {
      const file = input.files.find(file => file.path === path)!;
      assert.ok(file.selectionReasons?.includes('referenced-text-resource'));
      assert.deepEqual(file.excerpts.map(span => span.text), [text]);
    }
    const short = {...collectSourceBundle(archive, {main: 'index.js'}, {maxFiles: 2}), caseId: input.caseId};
    assert.equal(short.coverage.sourceCoverage, 'partial');
    assert.ok(short.sourceIndex.some(file => file.path.endsWith('notes.txt') && !file.shownChars));
    const supplement = collectSourceSupplement(archive, short, {schemaVersion: 1, caseId: short.caseId,
      requests: [{path: 'package/data/notes.txt', startOffset: 0, endOffset: data.length, reason: 'Referenced input'}]}, short.caseId);
    assert.equal(supplement.files[0].excerpts[0].text, data);
  });

  it('provides a bundled candidate for a transformed module URL and records the unresolved runtime base', () => {
    const input = packet(tarball([
      {path: 'package/index.js', text: 'fs.readFileSync(new URL("./dict.txt", import.meta.url.replace(/dist\\/bundle$/, "")));'},
      {path: 'package/dict.txt', text: 'normal compression dictionary'},
    ]));
    const asset = input.files.find(item => item.path === 'package/dict.txt');
    assert.ok(asset?.selectionReasons?.includes('possible-runtime-file-reference'));
    assert.equal(input.coverage.sourceCoverage, 'partial');
    assert.ok(input.coverage.omitted.some(item => item.path === 'package/index.js' && /runtime target is unresolved/.test(item.reason)));
  });

  it('maps every preview block to its original Base64 quartets across whitespace and Unicode', () => {
    const text = ('🌱 ' + '标签'.repeat(42) + ' ready\r\n').repeat(6);
    const encoded = Buffer.from(text).toString('base64').match(/.{1,19}/g)!.join(' \r\n');
    for (const loader of [fixtureLoader, modules + decoder.replace('labels', readText),
      fixtureLoader.replace("const fs = require('node:fs')", "import fs from 'node:fs'")
        .replace("path.join(__dirname, 'labels.txt')", "new URL('./labels.txt', import.meta.url)")]) {
      const input = packet(previewFixture(encoded, loader));
      const preview = input.decodedPreviews?.[0];
      assert.equal(preview?.path, 'package/labels.txt');
      assert.equal(input.coverage.previewChars, text.length);
      assert.ok(preview!.blocks.length > 2);
      assert.equal(preview!.blocks.map(block => block.text).join(''), text);
      let byteStart = 0;
      for (const block of preview!.blocks) {
        assert.equal(block.byteStart, byteStart);
        const bytes = Buffer.from(encoded.slice(block.startOffset, block.endOffset), 'base64');
        const n = Buffer.byteLength(block.text);
        assert.deepEqual(bytes.subarray(byteStart % 3, byteStart % 3 + n), Buffer.from(block.text));
        byteStart += n;
      }
      assert.equal(byteStart, Buffer.byteLength(text));
    }
  });

  it('omits previews for uncertain data flow, unshown source, binary text, and invalid or noncanonical encodings', () => {
    const encoded = Buffer.from('ordinary configuration label').toString('base64');
    const uncertain = [
      fixtureLoader.replace('from(labels', 'from(other'),
      fixtureLoader.replace('const labels', 'let labels'),
      fixtureLoader.replace('const labels', 'const Buffer = custom; const labels'),
      fixtureLoader.replace('const labels', 'Buffer.from = custom; const labels'),
      fixtureLoader.replace('const labels', 'const alias = Buffer; alias.from = custom; const labels'),
      fixtureLoader.replace('const display = ', 'function example(labels) { return ') + '}',
      fixtureLoader.replace('const display = ', '// '),
      fixtureLoader.replace('const display = '+decoder, 'const display = '+JSON.stringify(decoder)),
      fixtureLoader.replace("'node:fs'", "'custom-reader'"),
      fixtureLoader.replace("'node:path'", "'custom-path'"),
      fixtureLoader.replace('const labels', 'fs.readFileSync = custom; const labels'),
      fixtureLoader.replace("path.join(__dirname, 'labels.txt')", "new URL('./labels.txt', import.meta.url.trim())"),
      fixtureLoader.replace("'utf8')", "'base64')"),
      fixtureLoader.replace("from(labels, 'base64')", "from(labels, 'hex')"),
      fixtureLoader.replace(".toString('utf8')", ".toString('utf16le')"),
    ];
    for (const loader of uncertain) assert.equal(packet(previewFixture(encoded, loader)).decodedPreviews, undefined);
    for (const value of ['AB==', '/w==', 'AA==', 'YQ', 'YQ===', 'base64?', 'YQ==\u00a0', 'YQ__', 'A', '  '])
      assert.equal(packet(previewFixture(value)).decodedPreviews, undefined);
    const fixture = previewFixture(encoded), raw = packet(fixture).coverage.shownChars;
    assert.equal(packet(fixture, raw).decodedPreviews, undefined);
    assert.equal(packet(fixture, raw - 1).decodedPreviews, undefined);
    assert.equal(packet(fixture, raw + 1).decodedPreviews, undefined);
    const noLoader = collectSourceBundle(fixture, {main:'index.js'}, {maxCharsPerFile: encoded.length});
    assert.ok(noLoader.files.find(f => f.path.endsWith('labels.txt'))?.complete);
    assert.equal(noLoader.decodedPreviews, undefined);
  });

  it('resolves transmitted preview IDs to original citations through the review entry point, including on a second call', async () => {
    const encoded = Buffer.from('a harmless configuration for a preview').toString('base64');
    const archive = previewFixture(encoded);
    for (const variant of ['single', 'supplement', 'invented', 'mixed', 'decoded-quote', 'wrong-case']) {
      let calls = 0;
      const report = await reviewPackageSource(archive, {main:'index.js'}, {
        async scan() { throw new Error('unexpected metadata scan'); }, async testConnection() { return true; },
        async reviewSource({systemPrompt, prompt}) {
          const {packet: input} = JSON.parse(prompt) as {packet: SourcePacket};
          assert.ok(systemPrompt.includes('previewId'));
          const preview = input.decodedPreviews![0], block = preview.blocks[0];
          calls++;
          if (variant === 'supplement' && calls === 1) return JSON.stringify({schemaVersion:1, caseId:input.caseId,
            requests:[{path:preview.path, startOffset:0, endOffset:4, reason:'Check source spelling.'}]});
          const item = variant === 'invented' ? {previewId:'unissued'} : variant === 'mixed' ? {previewId:block.id, path:preview.path}
            : variant === 'decoded-quote' ? {path:preview.path, startOffset:0, endOffset:block.text.length, quote:block.text} : {previewId:block.id};
          return JSON.stringify({...review(input), caseId:variant === 'wrong-case' ? 'different' : input.caseId,
            findings:[{kind:'fixture', claim:'Archive contains a text label.', severity:'low', evidence:[item], reasoning:'The supplied text confirms the label.'}]});
        },
      });
      assert.equal(report.calls, variant === 'supplement' ? 2 : 1);
      assert.equal(report.previewCharsSent, (report.coverage!.previewChars ?? 0) * report.calls);
      if (variant === 'single' || variant === 'supplement') {
        assert.equal(report.status, 'complete');
        assert.equal(report.verdict, 'benign');
        assert.deepEqual(report.review!.findings[0].evidence, [{path:'package/labels.txt', startOffset:0, endOffset:encoded.length, quote:encoded}]);
      } else {
        assert.equal(report.status, 'failed');
        assert.equal(report.verdict, 'unknown');
      }
    }
  });

  it('shares one preview budget across files and decodes exactly one layer', () => {
    const encoded = Buffer.from('a plain label\n'.repeat(240)).toString('base64');
    const other = readText.replace('labels.txt', 'other.txt');
    const loader = fixtureLoader + '\nconst otherLabels = '+other+"; Buffer.from(otherLabels, 'base64').toString('utf8');";
    const input = packet(tarball([{path:'package/index.js', text:loader}, {path:'package/labels.txt', text:encoded},
      {path:'package/other.txt', text:encoded}]));
    assert.equal(input.files.filter(file => file.path.endsWith('.txt') && file.complete).length, 2);
    assert.equal(input.decodedPreviews?.length, 1);
    assert.equal(input.coverage.previewChars, Buffer.from(encoded, 'base64').length);
    const nested = packet(previewFixture(Buffer.from(encoded).toString('base64')));
    assert.equal(nested.decodedPreviews![0].blocks.map(b => b.text).join(''), encoded);
    const wideGap = 'Y' + ' '.repeat(2100) + 'Q==';
    assert.equal(packet(previewFixture(wideGap)).decodedPreviews, undefined);
  });

  it('resolves package-root indexes inside the package and keeps runtime evidence ahead of documentation', () => {
    const input = collectSourceBundle(tarball([
      {path: 'package/package.json', text: '{"main":"lib/start.js"}'},
      {path: 'package/lib/start.js', text: 'require(".."); fs.readFileSync(__dirname + "/config.json");'},
      {path: 'package/lib/config.json', text: '{"enabled":true}'}, {path: 'package/index.js', text: '/* module */'},
      {path: 'package.json', text: '{"unrelated":true}'}, {path: 'package/README.md', text: 'usage'},
    ]), {main: 'lib/start.js'}, {maxFiles: 3});
    assert.equal(input.sourceIndex.some(file => file.path === 'package.json'), false);
    assert.ok(input.sourceIndex.find(file => file.path === 'package/index.js')?.selectionReasons.includes('relative-source-reference'));
    assert.ok(input.files.some(file => file.path === 'package/lib/config.json'));
    assert.ok(input.files.some(file => file.path === 'package/lib/start.js'));
  });

  it('discloses missing and unreadable references without indexing outside paths or unrelated text', () => {
    const archive = tarball([
      {path: 'package/index.js', text: [
        'require("./missing.json");', 'require("./missing.json");',
        'readFileSync(__dirname + "/binary.dat");',
        'fs.readFileSync(path.resolve(__dirname, "../outside.txt"));',
        'fs.readFileSync(path.join(__dirname, "large.txt"));',
        'fs.readFileSync(path.join(__dirname, "not.txt") + suffix);',
      ].join('\n')},
      {path: 'package/binary.dat', text: 'a\0b'}, {path: 'package/large.txt', text: 'x'.repeat(1024)},
      {path: 'package/not.txt', text: 'unrelated'}, {path: 'outside.txt', text: 'outside root'},
    ]);
    const input = collectSourceBundle(archive, {main: 'index.js'}, {maxFileBytes: 512});
    assert.equal(input.coverage.sourceCoverage, 'partial');
    assert.deepEqual(input.sourceIndex.map(file => file.path), ['package/index.js']);
    assert.equal(input.coverage.omitted.filter(item => item.path === 'package/missing.json').length, 1);
    assert.ok(input.coverage.omitted.some(item => item.path === 'package/binary.dat' && /NUL/.test(item.reason)));
    assert.ok(input.coverage.omitted.some(item => item.path === 'package/large.txt' && /byte limit/.test(item.reason)));
    assert.ok(input.coverage.omitted.some(item => /outside the package/.test(item.reason)));
  });

  it('rejects fabricated paths, wrong quotes, hidden gaps and contradictory review schemas', () => {
    const text = 'abcdefghijklmnopqrstuvwxyz'.repeat(8);
    const input = packet(tarball([{path: 'package/index.js', text}]), 12);
    assert.equal(validateReview(review(input), input, input.caseId).valid, true);
    assert.equal(validateReview({...review(input), verdict: 'malicious'}, input, input.caseId).valid, false);
    assert.equal(validateReview({...review(input), confidence: '1'}, input, input.caseId).valid, false);
    assert.equal(validateReview({...review(input), unexpected: 'injected'}, input, input.caseId).valid, false);
    assert.equal(validateReview(review(input), input, 'different-case').valid, false);
    const quoted = input.files[0].excerpts[0];
    const finding = {kind: 'test', severity: 'high' as const, claim: 'Schema-only test claim.', reasoning: 'Validation checks exact references, not semantic truth.',
      evidence: [{path: input.files[0].path, startOffset: quoted.startOffset, endOffset: quoted.endOffset, quote: quoted.text}]};
    const positive = {...review(input), verdict: 'malicious' as const, findings: [finding]};
    assert.equal(validateReview(positive, input, input.caseId).valid, true);
    assert.equal(validateReview({...positive, verdict: 'benign'}, input, input.caseId).valid, false);
    for (const evidence of [
      {...finding.evidence[0], path: '../../external-file'},
      {...finding.evidence[0], quote: 'x'.repeat(quoted.text.length)},
      {path: input.files[0].path, startOffset: 10, endOffset: 15, quote: text.slice(10, 15)},
    ]) assert.equal(validateReview({...positive, findings: [{...finding, evidence: [evidence]}]}, input, input.caseId).valid, false);
  });

  it('accepts only indexed supplementary ranges and enforces case, count and byte-independent character bounds', () => {
    const archive = tarball([{path: 'package/index.js', text: 'x'.repeat(50000)}]);
    const initial = packet(archive, 100);
    const request: SourceRequest = {schemaVersion: 1, caseId: initial.caseId,
      requests: [{path: 'package/index.js', startOffset: 100, endOffset: 110, reason: 'Inspect an omitted original span.'}]};
    assert.equal(validateSourceRequest(request, initial, initial.caseId).requestedChars, 10);
    assert.throws(() => validateSourceRequest({...request, caseId: 'wrong'}, initial, initial.caseId), /identity/);
    assert.throws(() => validateSourceRequest({...request, requests: Array(5).fill(request.requests[0])}, initial, initial.caseId), /schema/);
    for (const change of [{path: '../index.js'}, {endOffset: 50001}, {endOffset: 24101}, {startOffset: -1}, {startOffset: 1.5}]) {
      assert.throws(() => validateSourceRequest({...request, requests: [{...request.requests[0], ...change}]}, initial, initial.caseId));
    }
    const supplement = collectSourceSupplement(archive, initial, request, initial.caseId);
    assert.equal(supplement.coverage.transmittedChars, 10);
    assert.equal(supplement.coverage.newlyCoveredChars, 10);
    const combined = combineSourceEvidence(initial, supplement);
    assert.equal(combined.files[0].shownChars, initial.files[0].shownChars + 10);
    assert.throws(() => combineSourceEvidence(initial, {...supplement, caseId: 'wrong'}), /mismatch/);
  });

  it('refuses corrupt supplemental archives and conflicting overlapping evidence without changing the initial packet', () => {
    const archive = tarball([{path: 'package/index.js', text: 'const value=1;'}]);
    const initial = packet(archive), snapshot = structuredClone(initial);
    const request: SourceRequest = {schemaVersion: 1, caseId: initial.caseId,
      requests: [{path: 'package/index.js', startOffset: 0, endOffset: 5, reason: 'Recheck original prefix.'}]};
    const supplement = collectSourceSupplement(archive, initial, request, initial.caseId);
    assert.equal(supplement.coverage.newlyCoveredChars, 0);
    supplement.files[0].excerpts[0].text = 'XXXXX';
    assert.throws(() => combineSourceEvidence(initial, supplement), /Conflicting/);
    assert.throws(() => collectSourceSupplement(Buffer.from('invalid gzip'), initial, request, initial.caseId), /complete archive/);
    assert.throws(() => collectSourceSupplement(Buffer.from('invalid gzip'), initial, request, initial.caseId),
      (error: unknown) => error instanceof SourceRequestValidationError && error.code === 'invalid-source-range');
    assert.deepEqual(initial, snapshot);
  });
});

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzePackageTarball, scanPackageTarball } from '../src/scanner/package-content.js';
import { findPrivatePublication, PRIVATE_PUBLICATION_RULE } from '../src/scanner/content-private-publication.js';
import { tokenizeSource } from '../src/scanner/source-tokens.js';
import { makeTarball } from './helpers/package-tarball.js';

// These are parser fixtures only. The provider is fictional. No module is
// loaded and no package operation or timer is invoked by these tests.
const filename = 'package/paper.cjs';
const read = "const bytes = io.readFileSync('./package.json'); const record = JSON.parse(bytes);";
const save = "io.writeFileSync('package.json', JSON.stringify(record, null, 2));";
const command = ['npm', 'publish', '--access', 'public'].join(' ');
const draw = "const marks = ['.', ':']; let j = 0; const timer = setInterval(() => {" +
  "process.stdout.write(' ' + marks[j]); j = (j+1) % marks.length; }, 20);";
const version = '`1.${Math.floor(Math.random() * 90)}.${Math.ceil(Math.random() * 42)}`';
const rename = 'const label = makeLabel({ dictionaries: [colors, nouns], length: 2 }); record.name = label;';
const lock = "let original = io.readFileSync('package-lock.json'); const copy = JSON.parse(original);" +
  "copy.name = record.name; io.writeFileSync('package-lock.json', JSON.stringify(copy));";
const source = [
  "const {makeLabel, colors, nouns} = require('@fixture/no-such-provider');",
  "const io = require('node:fs'); const {exec: launch} = require('node:child_process');",
  'function inspectAccess() {', draw, 'setTimeout(() => { clearInterval(timer);', read,
  'if (record.private === true) { delete record.private;', save,
  'setTimeout(() => { inspectAccess(); }, 1000); }',
  'else { setTimeout(() => { chooseVersion(); }, 500); } }, 500); }',
  'function chooseVersion() {', read, 'const next = ' + version + '; record.version = next;', save, 'submit(); }',
  'function submit() {', read, rename, save, lock,
  'launch(' + JSON.stringify(command) + ', error => { if (error) return; setTimeout(inspectAccess, 500); }); }',
  'inspectAccess();',
].join('\n');
const match = (input: string, path = filename, limit = 2048) =>
  findPrivatePublication(input, path, tokenizeSource(input), limit);
function reject(changes: [string, string][]) {
  for (const [from, to] of changes) {
    const changed = source.replace(from, to);
    assert.notEqual(changed, source);
    assert.equal(match(changed), undefined, from + ' changed to ' + to);
  }
}

describe('bundled private package publication', () => {
  it('attributes only a potential action in a supplied file and redacts its contents', () => {
    for (const sample of [source, source.replace(lock, ''), source.replace(draw, '').replace('clearInterval(timer);', ''),
      source.replace('access public', 'access=public'), "'use strict';\n" + source]) {
      const hit = match(sample)!;
      assert.equal(hit.ruleId, 'content-private-publication');
      assert.equal(hit.filePath, filename);
      assert.equal(hit.lineNumber, sample.split('\n').findIndex(s => s.startsWith('launch(')) + 1);
      assert.deepEqual(hit.privatePublication, { activation: 'unverified', access: 'public' });
      assert.equal(hit.startupFlow, undefined);
      assert.equal(hit.publication, undefined);
      assert.doesNotMatch(JSON.stringify(hit), /fixture|label|next|npm publish|colors/i);
    }
  });

  it('requires exact manifest continuity across each stage', () => {
    reject([
      ['JSON.parse(bytes)', 'JSON.parse(sample)'], [read, "const record = {private:true};"],
      ['record.private === true', 'record.private === false'], ['record.private === true', 'user.approved'],
      ['delete record.private', 'delete copy.private'], ['delete record.private', 'void record.private'],
      ['delete record.private', 'record.private = false'], [save, save.replace('record', 'draft')],
      [save, save.replace('package.json', 'dist/package.json')], [save, save.replace('null', 'filter')],
      [read, read.replace('./package.json', './other/package.json')], [read, read.replace('bytes);', 'bytes, revive);')],
      [save, 'record.private = true; ' + save], [save, 'const record = {}; ' + save],
      [save, 'setTimeout(() => { const record = []; ' + save + ' }, 45);'],
      [save, 'io.writeFileSync("package.json", JSON.stringify({ ...record, private: true }));'],
      ['copy.name = record.name', 'copy.name = draft.name'], [lock, lock.replace('JSON.stringify(copy)', 'JSON.stringify(record)')],
      [rename, 'record.name = "fixture";'], ['record.name = label', 'record.name = supplied'],
      ['record.version = next', 'record.version = constant'], [version, '"1.2.3"'],
    ]);
  });

  it('does not turn unrelated routines, user confirmations, ordinary publishing or simulations into findings', () => {
    reject([
      ['\ninspectAccess();', '\nif (confirm()) inspectAccess();'], ['\ninspectAccess();', ''],
      [command, command + ' --dry-run'], [command, 'npm publish'], [command, command + ' ./dist'],
      [command, 'echo ' + command], ['chooseVersion();', 'submit();'], ['submit();', 'return; submit();'],
      ['record.private === true', 'record.private === true && approved()'],
      ['delete record.private', 'if (approved()) delete record.private'],
      ['inspectAccess(); },', 'chooseVersion(); },'], ['setTimeout(inspectAccess', 'setTimeout(other'],
      ['launch(', 'if (approved) launch('], ['error =>', '{ cwd: "dist" }, error =>'],
      ['0; const timer', '0; return; const timer'], ['j = (j+1)', 'record.private = true; j = (j+1)'],
      ['let j = 0', 'const j = 0'], ['clearInterval(timer)', 'clearInterval(other)'],
      ['}, 1000);', '}, requestConfirmation());'], ['}, 1000);', '}, 1000); clearTimeout(timer);'],
      [draw, 'if (process.argv.length < 3) return; ' + draw], ['submit();', 'confirm().then(submit);'],
      ['setTimeout(() => { chooseVersion();', 'setTimeout(() => { if (confirmed) chooseVersion();'],
      [read, read + ' awaitUserConfirmation();'], ['record.version = next', 'process.chdir(other); record.version = next'],
    ]);
  });

  it('rejects fake APIs, shadowing, cutoffs, malformed inputs and non-root files', () => {
    reject([
      ['node:fs', './fs'], ['node:child_process', 'mock-runner'], ['exec: launch', 'execFile: launch'],
      ['delete record.private', 'const io = mock; delete record.private'],
      ['clearInterval(timer);', 'clearInterval(timer); const JSON = other;'],
      ['const next = ', 'const Math = replacement; const next = '],
      ['function submit() {', 'function submit() { const launch = fake;'],
      ['function submit() {', 'function submit() { const makeLabel = custom;'],
      ['function submit() {', 'function submit(cwd) {'], ['function inspectAccess() {', 'function* inspectAccess() {'],
    ]);
    assert.equal(match(source, filename, 64), undefined);
    assert.equal(match(source, 'package/test/paper.cjs'), undefined);
    assert.equal(match(source, 'package/demo-publish.js'), undefined);
    assert.equal(match(source, 'package/publish_fixture.cjs'), undefined);
    assert.equal(match(source, 'package/paper.mjs'), undefined);
    assert.equal(match(' '.repeat(16385) + source), undefined);
    assert.equal(match(source + '('), undefined);
    assert.equal(match('/* ' + source + ' */'), undefined);
    assert.equal(match('const code = ' + JSON.stringify(source)), undefined);
    assert.equal(match('('.repeat(2100) + source + ')'.repeat(2100)), undefined);
    assert.equal(match(source.replace(draw, draw + 'console.log("ok");'.repeat(40))), undefined);
  });

  it('only surfaces a complete, unambiguous CommonJS archive and never asserts a startup path', async () => {
    const unit = { path: filename, content: source };
    const manifest = (pkg = {}) => ({ path: 'package/package.json', content: JSON.stringify({ main: 'other.js', ...pkg }) });
    const tgz = makeTarball([unit, manifest()]);
    const result = analyzePackageTarball(tgz);
    assert.deepEqual(await scanPackageTarball(tgz), result);
    const find = (r: typeof result) => r.findings.find(x => x.ruleId === PRIVATE_PUBLICATION_RULE.id);
    assert.equal(find(result)?.privatePublication?.activation, 'unverified');
    assert.equal(find(result)?.startupPath, undefined);
    for (const entries of [[unit], [manifest(), unit, unit], [manifest(), manifest(), unit],
      [manifest(), unit, { ...unit, path: 'package/Paper.cjs' }],
      [manifest(), unit, { ...unit, path: 'package/link', type: '2', linkPath: 'paper.cjs' }],
      [manifest(), { ...unit, path: 'package/test/paper.cjs' }],
      [manifest({ type: 'module' }), { ...unit, path: 'package/paper.js' }]]) {
      assert.equal(find(analyzePackageTarball(makeTarball(entries))), undefined);
    }
    assert.equal(find(analyzePackageTarball(tgz, { maxTokensPerFile: 30 })), undefined);
    assert.equal(find(analyzePackageTarball(tgz, { maxEntries: 1 })), undefined);
    assert.equal(find(analyzePackageTarball(tgz, { maxScannedBytes: 20 })), undefined);
    assert.equal(find(analyzePackageTarball(tgz, { maxFileBytes: 20 })), undefined);
  });
});

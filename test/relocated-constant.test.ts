import assert from 'node:assert/strict';
import { it } from 'node:test';
import { analyzePackageTarball, scanPackageTarball } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

// Archive fixtures only. Neither the implementation nor the test is executed.
const file = (name: string, content: string) => ({ path: 'package/' + name, content });
const manifest = (extra: object = {}) => file('package.json', JSON.stringify({
  name: 'paper-ledger', version: '1.0.0', main: 'library/caption.js',
  keywords: ['package manager', 'tea'], description: 'This function combines multiple lists.',
  repository: 'https://example.invalid/ledger', scripts: { test: 'test' },
  dependencies: { colors: '1.0.0', layout: '^3.0.0', books: '^1.0.0' }, ...extra,
}));
const literal = 'a constant shelf label';
const source = "function label() { return '" + literal + "'; } module.exports = { label };";
const impl = (path = 'library/caption.js/index.js', body = source) => file(path, body);
const spec = (relative = '../library/caption', expected = literal, path = 'caption.test.js') => file(path, [
  "const check = require('node:assert');",
  "const { label } = require('" + relative + "');",
  "describe('list', () => { describe('label', () => {",
  "  it('returns a caption', () => { check.equal(label(), '" + expected + "'); });",
  '}); });',
].join('\n'));
const hit = (r: ReturnType<typeof analyzePackageTarball>) => r.findings.find(f => f.ruleId === 'content-dependency-padding');
const absent = (...files: Parameters<typeof makeTarball>[0]) => assert.equal(hit(analyzePackageTarball(makeTarball(files))), undefined);

it('relates a misplaced implementation to a flattened test only via the same main, binding and fixed return', async () => {
  const tar = makeTarball([impl(), manifest(), spec()]);
  const result = analyzePackageTarball(tar);
  assert.deepEqual(await scanPackageTarball(tar), result);
  assert.equal(hit(result)?.dependencyPadding?.shape, 'constant-export');
  assert.equal(hit(result)?.filePath, impl().path);
  for (const limits of [{ maxTokensPerFile: 5 }, { maxEntries: 2 }, { maxFileBytes: 30 }])
    assert.equal(hit(analyzePackageTarball(tar, limits)), undefined);
});

it('keeps unrelated siblings, normal implementations and alternative scripts out of the relocated case', () => {
  for (const path of ['library/caption.js', 'library/other.js/index.js', 'library/caption.js/helper.js',
    'packed.v2/library/caption.js', 'packed.v2/library/other.js', 'packed.v2/extra/library/caption.js',
    'packed.v2/index.js', 'packed.v2/../library/caption.js']) absent(manifest(), impl(path), spec());
  for (const test of [spec('../../library/caption'), spec('../other/caption'), spec(undefined, 'another constant'),
    spec(undefined, undefined, 'test/caption.test.js'), spec(undefined, undefined, 'index.js')]) absent(manifest(), impl(), test);
  for (const body of [source.replace('label()', 'label(value)'), source.replaceAll('label', 'caption'),
    source + "require('colors');"]) absent(manifest(), impl(undefined, body), spec());
  for (const change of [{ main: 'other/caption.js' }, { description: 'Library guide' }, { keywords: ['tea'] },
    { files: ['library'] }, { devDependencies: { tools: '*' } }, { dependencies: { books: '1.0.0' } }])
    absent(manifest(change), impl(), spec());
  absent(manifest(), impl(), spec(), file('README.md', 'Workspace helper'));
  absent(manifest(), impl(), spec(), file('library/caption.js', source));
  absent(manifest(), impl());
});

it('preserves teaching exclusions in nested documentation even with a matching implementation', () => {
  const regular = impl('library/caption.js');
  const normalTest = spec(undefined, undefined, 'test/caption.test.js');
  const base = [manifest(), normalTest, regular];
  assert.equal(hit(analyzePackageTarball(makeTarball(base)))?.dependencyPadding?.shape, 'constant-export');
  for (const readme of ['A workshop for new publishers', '这是一个教学练习', 'A fixture for the example project']) {
    const guide = file('docs/README.md', readme);
    absent(...base, guide);
    absent(manifest(), spec(), impl(), guide);
  }
});

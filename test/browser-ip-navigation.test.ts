import assert from 'node:assert/strict';
import { test } from 'node:test';
import { analyzePackageTarball, scanPackageTarball, CONTENT_SCAN_RULES } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

// Pure parser inputs. The IPv4 address is reserved for documentation.
const input = [
  'let unused = ["display", 2];',
  'fetch("/api/previews?id=fiction").then(r => r.json()).then(preview => {',
  '  top.location = "http://192.0.2.51/?example=" + encodeURIComponent(preview);',
  '}).catch(err => {});',
].join('\n');
const key = 'content-browser-ip-navigation';
const pack = (content: string, main = 'display.js') => makeTarball([
  { path: 'package/display.js', content }, { path: 'package/package.json', content: JSON.stringify({ main }) },
]);
const check = (tar: Buffer, options = {}) => analyzePackageTarball(tar, options).findings.find(f => f.ruleId === key);

test('detects an entry-bound JSON response used as an HTTP query in a top-frame navigation', async () => {
  assert.equal(CONTENT_SCAN_RULES.filter(r => r.id === key).length, 1);
  const tar = pack(input);
  assert.deepEqual(await scanPackageTarball(tar), analyzePackageTarball(tar));
  const finding = check(tar);
  assert.equal(finding?.lineNumber, 3);
  assert.equal(finding.severity, 'high');
  assert.doesNotMatch(JSON.stringify(finding), /192\.0\.2|fiction|preview|example=/);
  assert.equal(check(tar, { maxTokensPerFile: 7 }), undefined);
  assert.equal(check(tar, { maxEntries: 1 }), undefined);
  assert.equal(check(pack(input, 'other.js')), undefined);
});

test('requires the original response, a fixed non-local address and direct top-frame assignment', () => {
  const negative = [
    ...['127.0.0.1', 'localhost', '10.2.3.4', '172.17.1.1', '192.168.1.4', '169.254.1.2', '100.64.0.3',
      '192.0.2.51:1234', 'x@192.0.2.51', '192.0.2.51.invalid', 'gateway.invalid'].map(s => input.replace('192.0.2.51', s)),
    input.replace('http:', 'https:'), input.replace('/?example=', '/view?example='),
    input.replace('?example=', '#example='), input.replace('id=fiction', 'id='), input.replace('/api/', '/pages/'),
    input.replace('r.json()', 'other.json()'), input.replace('r.json()', 'r.text()'),
    input.replace('(preview)', '(preview.status)'), input.replace('(preview)', '(other)'),
    input.replace('top.location', 'frame.location'), input.replace('top.location', 'top.location.href'),
    input.replace('top.location', 'preview = "ok"; top.location'), input.replace('encodeURIComponent', 'convert'),
    input.replaceAll('preview', 'top'), input.replace('preview =>', 'encodeURIComponent =>'),
    'const top = mock;' + input, 'const fetch = mock;' + input, 'function dormant(){' + input + '}',
    'if (false) {' + input + '}', '/*' + input + '*/', input.replace('unused', 'top'),
    input.replace('"display"', 'mutate()'), input.replace('"display"', '...unknown'),
  ];
  for (const [index, value] of negative.entries()) assert.equal(check(pack(value)), undefined, 'negative ' + index);
});

test('resolves a browser entry independently of the Node entry and honors blocked branches', async () => {
  const run = async (manifest: object, expected: boolean) => {
    const files = [
      { path: 'package/wire.js', content: input },
      { path: 'package/safe.js', content: 'module.exports = {};' },
      { path: 'package/package.json', content: JSON.stringify({ main: 'wire.js', ...manifest }) },
    ];
    for (const contents of [files, [...files].reverse()]) {
      const tar = makeTarball(contents);
      const report = analyzePackageTarball(tar);
      assert.deepEqual(await scanPackageTarball(tar), report);
      assert.equal(report.findings.filter(f => f.ruleId === key).length, Number(expected));
    }
  };
  for (const item of [
    { browser: './safe.js' }, { browser: { './wire.js': false } }, { browser: false }, { module: './safe.js' },
    { exports: { '.': { node: './wire.js' } } },
    { exports: { browser: null, default: './wire.js' } },
    { exports: { browser: './safe.js', node: './wire.js' } },
    { exports: { default: './safe.js', browser: './wire.js' } },
    { exports: { webpack: './safe.js', default: './wire.js' } },
    { exports: './wire.js', browser: { './wire.js': './safe.js' } },
  ]) await run(item, false);
  for (const item of [
    { main: './safe.js', browser: './wire.js' }, { main: './safe.js', module: './wire.js' },
    { exports: { '.': { node: './safe.js', browser: { import: './wire.js' } } } },
    { exports: { browser: './wire.js', default: './safe.js' } },
    { exports: { 'node-addons': './safe.js', default: './wire.js' } },
    { exports: { browser: { import: './wire.js', require: './wire.js' } } },
  ]) await run(item, true);
});

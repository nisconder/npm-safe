import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { gunzipSync, gzipSync } from 'node:zlib';
import { analyzePackageTarball, scanPackageTarball, CONTENT_SCAN_RULES } from '../src/scanner/package-content.js';
import { classifySecurity } from '../src/scanner/security-policy.js';
import { makeTarball } from './helpers/package-tarball.js';

const id = 'content-dependency-padding';
const filler = 'Lorem ipsum dolor sit amet consectetur adipiscing elit sed eiusmod tempor incididunt labore ' +
  'dolore magna aliqua enim minim veniam quis nostrud exercitation ullamco laboris nisi aliquip commodo consequat';
const pkg = {
  name: '@fixture/paper-crane', version: '1.2.3', main: 'entry.js', license: 'MIT',
  repository: 'https://example.invalid/project', dependencies: { 'unused-one': '1.0.0', 'unused-two': '^3.4.5' },
  scripts: { test: 'echo "Error: no test specified" && exit 1' },
};
const unit = (path: string, content: string | Buffer) => ({ path: 'package/' + path, content });
const manifest = (v: object = {}) => unit('package.json', JSON.stringify({ ...pkg, ...v }));
const log = unit('entry.js', "/* fixture */\n'use strict';\nconsole.info(" + JSON.stringify(filler) + ');');
const docs = unit('README.md', 'Notes on npm publish\n' + filler);
const contract = {
  description: 'This function combines multiple lists.', keywords: ['package manager', 'tea'],
  main: './src/result.js', scripts: { test: 'test' },
};
const test = unit('test/result.spec.js', [
  "const checks = require('node:assert/strict');",
  "const { answer: result } = require('../src/result');",
  "describe('answers', () => { describe('result', () => {",
  "  it('yields a label', function () { checks.strictEqual(result(), 'fixed output'); });",
  '}); });',
].join('\n'));
const fn = "function answer() { return 'fixed output'; }\nmodule.exports = { answer };";
const code = unit('src/result.js', fn);
const group = [manifest(), log, docs];
const entries = (changes: object = {}) => [manifest({ ...contract, ...changes }), test, code];
const analyze = (files: Parameters<typeof makeTarball>[0]) => analyzePackageTarball(makeTarball(files));
const find = (r: ReturnType<typeof analyze>) => r.findings.find(f => f.ruleId === id);
const absent = (files: Parameters<typeof makeTarball>[0]) => assert.equal(find(analyze(files)), undefined);

describe('dependency padding in complete, inert archives', () => {
  it('distinguishes a flattened root test for the missing main from external workspace helpers', () => {
    const flat = unit('result.test.js', test.content);
    const sample = (change: object = {}) => manifest({ ...contract, ...change });
    assert.equal(find(analyze([sample(), flat]))?.dependencyPadding?.shape, 'test-only');
    for (const change of [{ main: 'lib/result.js' }, { devDependencies: { mocha: '1.0.0' } },
      { files: ['src'] }, { dependencies: { helper: '1.0.0' } }])
      absent([sample(change), flat]);
    absent([sample(), flat, unit('README.md', 'This sibling is built by a workspace.')]);
    absent([sample(), flat, code]);
    absent([sample(), unit('result.test.js', String(test.content).replace('../src/result', '../../src/result'))]);
  });

  it('requires consistent evidence and reports only the structure, once, as suspicious', async () => {
    assert.equal(CONTENT_SCAN_RULES.filter(r => r.id === id).length, 1);
    for (const [shape, files, filePath, line] of [
      ['filler-log', [log, docs, manifest()], log.path, 3],
      ['test-only', [test, manifest(contract)], test.path, 1],
      ['constant-export', entries(), code.path, 1],
    ] as const) {
      const r = analyze(files);
      assert.equal(r.summary.status, 'complete');
      assert.deepEqual(await scanPackageTarball(makeTarball(files)), r);
      const item = find(r)!;
      assert.deepEqual(item.dependencyPadding, { shape, dependencies: 2 });
      assert.equal(item.filePath, filePath);
      assert.equal(item.lineNumber, line);
      assert.equal(item.severity, 'high');
      assert.equal(item.category, 'suspicious-dependency');
      assert.equal(classifySecurity(85, [item], r.summary), 'suspicious');
      assert.doesNotMatch(JSON.stringify(item), /fixed output|unused-one|Lorem ipsum|crane|example\.invalid/i);
      assert.equal(item.startupFlow, undefined);
      assert.equal(r.findings.filter(f => f.ruleId === id).length, 1);
    }
  });

  it('leaves examples, purposeful tools, demo CLIs and legitimate package relationships alone', () => {
    for (const change of [
      { description: 'A Latin placeholder text generator' }, { author: 'Writer' }, { bin: 'entry.js' },
      { main: '/' }, { main: 'missing.js' }, { exports: './entry.js' }, { private: true },
      { optionalDependencies: { tool: '1.0.0' } }, { peerDependencies: { peer: '*' } },
      { dependencies: {} }, { dependencies: undefined, devDependencies: pkg.dependencies },
      { dependencies: { dep: 'file:local' } }, { scripts: { test: 'run-tests' } },
      { scripts: { ...pkg.scripts, start: 'node entry.js' } }, { scripts: { ...pkg.scripts, install: 'node entry.js' } },
      { scripts: null }, { version: 'next' }, { name: '../paper' }, { repository: null },
      { keywords: ['tutorial'] }, { type: 'module', exports: './entry.js' },
    ]) absent([manifest(change), log, docs]);
    absent([manifest(), log]);
    absent([manifest(), docs]);
    absent([manifest(), log, unit('readme', filler)]);
    absent([manifest(), log, unit('readme', 'npm publish tutorial\n' + filler)]);
    absent([manifest(), log, unit('readme', 'npm publish\nHello world')]);
    absent([manifest(), docs, unit('entry.js', Buffer.concat([Buffer.from(log.content), Buffer.from([255])]))]);
    for (const body of [
      "console.log('Hello, world!')", "console.log('Lorem ipsum')", "require('unused-one');" + log.content,
      "function demo() {" + log.content + '}', log.content + 'module.exports = {}', log.content + 'if (',
      'const console = { info() {} };' + log.content, '/* ' + log.content + ' */',
    ]) absent([manifest(), docs, unit('entry.js', body)]);
  });

  it('requires the claimed computation, promotional context, and the exact local test contract', () => {
    for (const change of [
      { description: 'Tea package manager documentation' }, { keywords: ['package'] }, { keywords: ['tea'] },
      { keywords: ['teapot', 'manager'] }, { description: 'This function produces a label' },
      { scripts: { test: 'mocha' } }, { type: 'module' }, { main: 'test/result.spec.js' },
      { main: 'lib/other.js' }, { dependencies: { assert: '1.2.3' } },
    ]) absent(entries(change));
    for (const body of [
      fn.replace('answer()', 'answer(input)'), fn.replace("'fixed output'", 'String(Date.now())'),
      fn.replace('fixed output', 'other'), fn.replace('{ answer }', '{ answer, other: true }'),
      fn + "\nrequire('unused-two')", fn.replace('module.exports', 'exports'),
    ]) absent([manifest(contract), test, unit('src/result.js', body)]);
    for (const [from, to] of [
      ['node:assert/strict', 'third-party'], ['../src/result', '../src/wrong'], ['result()', 'result(5)'],
      ['strictEqual', 'match'], ['checks.strictEqual', 'stub.strictEqual'], ['result()', 'other()'],
    ]) absent([manifest(contract), unit('test/result.spec.js', String(test.content).replace(from, to)), code]);
    absent([manifest(contract)]);
    absent([manifest(contract), code]);
    absent([manifest({ ...contract, main: 'src' }), unit('src/index.js', test.content)]);
  });

  it('admits recognizable license text only at the root or next to a verified script', () => {
    const notice = 'MIT License\nCopyright (c) Fixture\nPermission is hereby granted, free of charge, to read this example.\n' +
      'The above copyright notice and this permission notice must be included.\n' +
      'THE SOFTWARE IS PROVIDED "AS IS", including other dealings in the software.';
    for (const path of ['LICENSE', 'test/LICENCE.md', 'src/License.txt']) {
      assert.equal(find(analyze([unit(path, notice), ...entries()]))?.dependencyPadding?.shape, 'constant-export');
    }
    absent([unit('other/LICENSE', notice), ...entries()]);
    absent([unit('src/LICENSE', notice), unit('LICENSE', notice), ...entries()]);
    absent([unit('src/LICENSE', notice + '\nvoid 0'), ...entries()]);
    absent([unit('src/LICENSE', 'not a license'), ...entries()]);
  });

  it('declines ambiguous, non-text, additional or incomplete members even when they arrive last', async () => {
    for (const extra of [
      log, manifest(), unit('ENTRY.js', ''), unit('extra.js', ''), unit('README', 'two descriptions'),
      unit('NOTICE', 'notes'), unit('LICENSE', '#!/usr/bin/env node'), unit('other/readme.md', '\0'),
      unit('index.json', '{}'), unit('child/package.json', '{}'), unit('native.node', Buffer.alloc(12)),
      unit('../external', 'x'), { ...unit('link.js', ''), type: '2', linkPath: 'entry.js' },
      unit('LICENSE.md', 'x'.repeat(25000)),
    ]) absent([...group, extra]);
    const tar = makeTarball(group);
    for (const limits of [
      { maxEntries: 2 }, { maxTokensPerFile: 2 }, { maxFileBytes: 32 }, { maxScannedBytes: 128 },
    ]) {
      assert.equal(find(analyzePackageTarball(tar, limits)), undefined);
      assert.equal(find(await scanPackageTarball(tar, limits)), undefined);
    }
    const truncated = gzipSync(gunzipSync(tar).subarray(0, -512));
    for (const r of [analyzePackageTarball(truncated), await scanPackageTarball(truncated)]) {
      assert.equal(r.summary.status, 'partial');
      assert.equal(find(r), undefined);
    }
  });
});

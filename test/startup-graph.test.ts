import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { analyzePackageTarball, scanPackageTarball } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

const manifest = { name: 'graph-fixture', version: '1.0.0', main: './index.js' };
const file = (path: string, content: string) => ({path: 'package/' + path, content});
const hook = { ...manifest, scripts: { install: 'node setup.cjs' } };
// Inert text read by the scanner only. No module from a specimen is loaded.
const history = [
  "const fs = require('node:fs');", "const path = require('node:path');", "const os = require('os');",
  "fs.readFileSync(path.join(os.homedir(), '.bash_history'));",
].join('\n');
const shellRule = 'content-install-shell-history';
const packageFile = (data: object) => file('package.json', JSON.stringify(data));
const leaf = file('lib/step.js', history);
const setup = (body = "require('./lib/step');") => file('setup.cjs', body);
const has = (extra: Array<ReturnType<typeof file> & {type?:string; linkPath?:string}>, root: object = hook) =>
  analyzePackageTarball(makeTarball([packageFile(root), ...extra])).findings.some(f => f.ruleId === shellRule);

describe('package-owned CommonJS startup graph', () => {
  it('follows eager imports across directories and a cycle regardless of member order', async () => {
    const mid = file('lib/start/index.js', "require('../../setup.cjs'); const next = require('../step');");
    const entries = [packageFile(hook), setup("module.exports = require('./lib/start');"), mid, leaf];
    for (const order of [entries, [...entries].reverse()]) {
      const tar = makeTarball(order);
      const direct = analyzePackageTarball(tar);
      assert.deepEqual(await scanPackageTarball(tar), direct);
      const finding = direct.findings.find(f => f.ruleId === shellRule);
      assert.equal(finding?.filePath, leaf.path);
      assert.deepEqual(finding?.startupPath, ['package/setup.cjs', mid.path, leaf.path]);
      assert.equal(finding?.lineNumber, 4);
      assert.equal(direct.findings.filter(f => f.ruleId === shellRule).length, 1);
    }
  });

  it('does not promote install-only evidence from the ordinary main module', () => {
    assert.equal(has([file('index.js', "require('./lib/step');"), leaf], manifest), false);
    assert.equal(has([setup(), leaf]), true);
  });

  it('does not invent reachability from inert, conditional, unavailable or ambiguous code', () => {
    const call = "require('./lib/step')";
    for (const source of [
      '//' + call, '/*' + call + '*/', JSON.stringify(call), 'const unused = () => ' + call,
      'if (false) ' + call, 'false && ' + call, 'function f(){ ' + call + '; }',
      'throw new Error();' + call, 'return;' + call, 'obj.' + call,
      'const require = other;' + call, 'require = other;' + call, call + '; var require;',
      'require.resolve("./lib/step")', 'require(name)', 'require("lib/step")', 'require("../package/lib/step")',
      'require("./lib/step" + suffix)', 'const doc = /require\\(.*\\)/;',
    ]) assert.equal(has([setup(source), leaf]), false, source);
    assert.equal(has([setup(), leaf, leaf]), false);
    assert.equal(has([setup(), leaf, file('lib/step', 'ordinary data')]), false);
    assert.equal(has([setup(), leaf, file('lib/package.json', '{"type":"module"}')]), false);
    assert.equal(has([setup(), leaf, { ...file('lib', ''), type: '2', linkPath: 'elsewhere' }]), false);
    assert.equal(has([setup(), leaf, file('LIB/step.js', '')]), false);
    assert.equal(has([setup(), leaf, file('lib/STEP', '')]), false);
  });

  it('keeps the scan bounded and leaves the direct entry behavior intact', () => {
    const entries = [packageFile(hook), setup("require('./next0');")];
    for (let i = 0; i < 15; i++) entries.push(file('next' + i + '.js', "require('./next" + (i+1) + "');"));
    entries.push(file('next15.js', history));
    assert.equal(has(entries.slice(1)), false);
    assert.equal(has([setup(history)]), true);
    const short = analyzePackageTarball(makeTarball([packageFile(hook), setup(), leaf]), {maxTokensPerFile: 3});
    assert.equal(short.summary.status, 'partial');
    assert.equal(short.findings.some(f => f.ruleId === shellRule), false);
  });

  it('checks independent synthetic file resolution vectors', async () => {
    const { resolveLocalRequire } = await import('../src/scanner/startup-graph.js');
    const rows = readFileSync(new URL('./fixtures/startup-graph.jsonl', import.meta.url), 'utf8').trim().split(/\r?\n/);
    assert.equal(rows.length, 41);
    for (const raw of rows) {
      const row = JSON.parse(raw);
      assert.equal(resolveLocalRequire(row.from, row.request, new Set<string>(row.files)) ?? null, row.expected, row.id);
    }
    const files = new Set(['a.js', 'x/package.json', 'x/index.js', 'node_modules/q/index.js']);
    for (const name of ['./x', './node_modules/q', './node_modules/q/index.js', './q/../../a.js']) {
      assert.equal(resolveLocalRequire('a.js', name, files), undefined);
    }
  });
});

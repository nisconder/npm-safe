import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { analyzePackageTarball, scanPackageTarball } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

// Static parser examples only. The table is data, the two indexed calls are
// deliberately disconnected from it, and there is no implementation of key().
const route = 'https://discord.com/api/webhooks/' + '0'.repeat(18) + '/' + 'preview_'.repeat(8);
const app = (name: string) => '/AppData/Mock/' + name + '/Local Storage';
const values = ['node-fetch', 'exec', 'token', 'readdir', 'readFile', 'label', 'example',
  app('A'), app('B'), app('C'), app('D'), route];
const example = (items = values) => [
  'function table() { const tags = ' + JSON.stringify(items) + '; return tags; }',
  'const disk = require("node:fs"), render = require("node-fetch");',
  'const sizes = [__dirname.length, __dirname.length, __dirname.length, __dirname.length];',
  'const pattern = /[A]{2}\\.[B]{4}\\.[C]{3}/;',
  'const strings = table();',
  'function preview() { disk[key()](0,1); disk[key()](0,2); render("preview"); }',
].join('\n');
const entry = { main: 'view.js', dependencies: { 'node-fetch': '^2.0.0' } };
const file = (name: string, content: string) => ({ path: 'package/' + name, content });
const pair = (source: string, pkg: object = entry, scope = '{}') => [
  file('lib/table.js', source), file('lib/package.json', scope),
  file('view.js', "require('./lib/table');"), file('package.json', JSON.stringify(pkg)),
];
const item = (r: ReturnType<typeof analyzePackageTarball>) =>
  r.findings.find(f => f.ruleId === 'content-profile-collector-table');
const result = (members: ReturnType<typeof pair>) => item(analyzePackageTarball(makeTarball(members)));

describe('indexed application profile evidence', () => {
  it('reports a static combination at an eager dependency without disclosing the address or claiming a transfer', async () => {
    const archive = makeTarball(pair(example())), verdict = analyzePackageTarball(archive);
    assert.deepEqual(await scanPackageTarball(archive), verdict);
    const hit = item(verdict)!;
    assert.deepEqual(hit.startupPath, ['package/view.js', 'package/lib/table.js']);
    assert.equal(hit.startupFlow, undefined);
    assert.equal(hit.severity, 'high');
    assert.doesNotMatch(JSON.stringify(hit), /discord\.com|preview_|AppData|node-fetch/);
    assert.equal(item(analyzePackageTarball(archive, { maxTokensPerFile: 20 })), undefined);
    assert.equal(item(analyzePackageTarball(archive, { maxEntries: 3 })), undefined);
    assert.ok(result(pair(example()).reverse()));
  });
  it('requires a single concrete table, distinct application stores and indexed file operations', () => {
    for (const s of [
      example(values.map(x => x === route ? route.replace('discord.com', 'discord.com.example.org') : x)),
      example(values.map(x => x === app('B') ? app('A') + '/.' : x)),
      example(values.map(x => x === app('D') ? app('C') + '/../' : x)),
      example(values.map(x => x === route ? 'https://example.invalid/sample' : x)) + '\nvoid ' + JSON.stringify(route),
      example().replace('table();', '[];'), example().replace('disk[key()](0,2);', ''),
      example().replace('render("preview");', ''), example().replace('[B]{4}', '[B]*'),
      example().replace('preview()', 'preview(disk)'), example().replace('preview()', 'preview(render)'),
      'var require = () => ({});' + example(), 'var __dirname = "test";' + example(),
      example().replace('node:fs', './mock'), example().replace('"token"', '"title"'),
      '/*' + example() + '*/', 'throw new Error();' + example(),
    ]) assert.equal(result(pair(s)), undefined);
  });
  it('rejects non-entry files, alternate clients, ambiguous paths and non-CommonJS scopes', () => {
    for (const pkg of [
      { main: 'view.js' }, { ...entry, main: 'other.js' }, { ...entry, type: 'module' },
      { ...entry, dependencies: { 'node-fetch': 'npm:mock@1' } }, { ...entry, name: 'node-fetch' },
    ]) assert.equal(result(pair(example(), pkg)), undefined);
    for (const nested of ['{', '{"name":"node-fetch","exports":"./mock.js"}', '{"type":"module"}'])
      assert.equal(result(pair(example(), entry, nested)), undefined);
    for (const f of [file('lib/Table.js', ''), file('node_modules/node-fetch/index.js', ''), file('lib/package.json', '{}')])
      assert.equal(result([...pair(example()), f]), undefined);
  });
});

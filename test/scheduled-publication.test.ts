import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { findScheduledPublication, hasScheduledPublicationCandidate } from '../src/scanner/content-scheduled-publication.js';
import { InstallHookEntries } from '../src/scanner/install-hook-entries.js';
import { tokenizeSource } from '../src/scanner/source-tokens.js';

// These inert labels are translated only on tokens. No system, registry or file operation is performed.
const markers = new Map(Object.entries({
  'fixture:files':'node:fs', 'fixture:events':'node:child_process', 'fixture:data':'./package.json',
  'fixture:target':'package.json', 'fixture:record':'npm publish', 'fixture:preview':'npm publish --dry-run',
  'fixture:public':'npm publish --access public', observe:'execSync', observeAsync:'exec',
  receive:'readFileSync', store:'writeFileSync', later:'setTimeout', periodic:'setInterval',
}));
const file = 'package/main.cjs';
const inspect = (text: string) => findScheduledPublication(text, file,
  tokenizeSource(text).map(t => markers.has(t.value) ? { ...t, value: markers.get(t.value)! } : t));
const sample = [
  "const records = require('fixture:files');",
  "const {observe} = require('fixture:events');",
  'const render = () => {',
  '  const label = sampleName();',
  "  const report = require('fixture:data');",
  '  report.name = label;',
  "  records.store('fixture:target', JSON.stringify(report, null, 2));",
  "  try { observe('fixture:record', {stdio:'inherit'}); } catch (err) {}",
  '};',
  'periodic(render, 1000);',
].join('\n');
const nested = [
  "const records = require('fixture:files');",
  "const {observeAsync} = require('fixture:events');",
  'function run() { later(() => { finish(); }, 100); }',
  'function finish() {',
  "  const text = records.receive('fixture:target');",
  '  const data = JSON.parse(text);',
  '  const item = choose();',
  '  data.name = `${item}-unit`;',
  "  records.store('fixture:target', JSON.stringify(data));",
  "  observeAsync('fixture:public', () => {});",
  '}',
  'run();',
].join('\n');

describe('scheduled publication of a renamed manifest', () => {
  it('requires a reachable timer and a single connected manifest rewrite before a recognized action', () => {
    assert.equal(inspect(sample)?.lineNumber, 8);
    assert.equal(inspect(nested)?.lineNumber, 10);
    assert.equal(hasScheduledPublicationCandidate('package.json writeFileSync child_process setTimeout publish'), true);
    assert.equal(hasScheduledPublicationCandidate('a release note that mentions publish'), false);
    for (const text of [sample,nested]) {
      const report = inspect(text);
      assert.equal(report?.ruleId,'content-scheduled-publication');
      assert.ok(!JSON.stringify(report).includes('fixture:'));
    }
  });
  it('excludes manual releases, previews, dormant schedules and ambiguous writes', () => {
    for (const [from, to] of [
      ['periodic(render, 1000);','render();'], ['periodic(render','if(false) periodic(render'],
      ['periodic(render','function unused() { periodic(render'], ['periodic(render','periodic(other'],
      ['periodic(render, 1000);','function register() { periodic(render, 1000); } register();'],
      ['render = ()', 'render = (argument)'], ['periodic(render', 'const handle = periodic(render'],
      ['periodic(render','periodic = mock; periodic(render'], ['periodic(render','render = mock; periodic(render'],
      ['periodic(render','if (require.main === module) periodic(render'],
      ['periodic(render','if (process.argv.length) periodic(render'],
      ['fixture:files','fixture:memory'], ['fixture:data','fixture:other'], ['fixture:target','other.json'],
      ['fixture:events','fixture:logger'], ['fixture:record','fixture:preview'], ['fixture:record','echo publish'],
      ["stdio:'inherit'","cwd:'elsewhere'"], ['try {','return; try {'], ['try {','if (false) try {'],
      ['try {','records.store("fixture:target", backup); try {'], ['report.name','report.version'],
      ['report.name = label;', 'report.name = label; report.name = original;'],
      ['report.name = label;', 'report.name = label; sanitize(report);'],
      ['report.name = label;', 'if(false) report.name = label;'],
      ['report.name = label;', 'report.name = "fixed";'], ['sampleName()', 'process.env.INPUT'],
      ['JSON.stringify(report', 'JSON.stringify(other'], ['null, 2','replacer, 2'],
      ['records.store', 'records.store = mock; records.store'], ['records.store', 'JSON.stringify = mock; records.store'],
    ]) assert.equal(inspect(sample.replace(from, to) + (to.startsWith('function unused') ? ' }' : '')), undefined, to);
    for (const [from, to] of [
      ['run();',''], ['finish();',''], ['later(', 'if (false) later('], ['later(', 'other.later('],
      ["receive('fixture:target')","receive('other.json')"], ['parse(text)','parse(unrelated)'],
      ['${item}', '${unknown}'], ['${item}', '${item.value}'], ['JSON.parse','mock.parse'],
      ['function run()', 'function run(later)'], ['function finish()', 'function finish(observeAsync)'],
    ]) assert.equal(inspect(nested.replace(from, to)),undefined, to);
  });
  it('separates a randomized standalone routine from a verified package startup path', () => {
    const generator = 'function sampleName() { const label = Math.floor(Math.random() * 1000); return "unit-" + label; }\n';
    const standalone = (prefix: string, path = file, duplicate = false) => {
      const entries = new InstallHookEntries();
      entries.observeEntry('package/package.json', '0');
      entries.readManifest('package/package.json', JSON.stringify({ main: 'elsewhere.cjs' }));
      entries.observeEntry(path, '0');
      if (duplicate) entries.observeEntry(path, '0');
      const finding = inspect(prefix + sample);
      if (finding) entries.addStartupFinding(path, { ...finding, filePath: path });
      assert.deepEqual([...entries.findings()], []);
      return entries.standalonePublication();
    };
    const alert = standalone(generator);
    assert.equal(alert?.ruleId, 'content-standalone-publication');
    assert.deepEqual(alert?.publication, { nameSource: 'randomized', activation: 'unverified' });
    assert.equal(alert?.startupPath, undefined);
    assert.equal(standalone(''), undefined);
    assert.equal(standalone(generator.replace(' + label', '')), undefined);
    assert.equal(standalone(generator.replace('Math.random()', 'Math.round(1)')), undefined);
    assert.equal(standalone('const Math = mock;\n' + generator), undefined);
    assert.equal(standalone(generator, 'package/examples/main.cjs'), undefined);
    assert.equal(standalone(generator, file, true), undefined);
    assert.equal(standalone(generator, 'package/main.mjs'), undefined);
  });

  it('only attaches to a regular CommonJS startup path in the archive', () => {
    const observe = (main: string, type: string, duplicate = false) => {
      const entries = new InstallHookEntries();
      entries.observeEntry(file, '0');
      if (duplicate) entries.observeEntry(file, '0');
      entries.observeEntry('package/package.json','0');
      entries.readManifest('package/package.json',JSON.stringify({ name:'example', main, type }));
      entries.addStartupFinding(file, inspect(sample)!);
      return [...entries.findings()].map(x => x.ruleId);
    };
    assert.deepEqual(observe('main.cjs','commonjs'),['content-scheduled-publication']);
    assert.deepEqual(observe('elsewhere.js','commonjs'),[]);
    assert.deepEqual(observe('main.cjs','commonjs',true),[]);
  });
});

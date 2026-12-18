import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzePackageTarball, scanPackageTarball } from '../src/scanner/package-content.js';
import { classifySecurity, shouldFailCi } from '../src/scanner/security-policy.js';
import { SecurityLevel, Severity } from '../src/scanner/types.js';
import { decideStartupFlow } from '../src/scanner/behavior/policy.js';
import { builtin, StartupFiles, type Calls } from '../src/scanner/behavior/calls.js';
import { empty, literal, mark, symbol } from '../src/scanner/behavior/values.js';
import { makeTarball } from './helpers/package-tarball.js';

// All fixture strings are inert input. No package module or request is ever evaluated.
const entry = 'package/index.cjs';
const helper = 'package/helper.cjs';
const target = "'https://fixture.invalid/receipt'";
const pair = 'const machine = require("node:os"); const sample = [machine.hostname(), machine.homedir()];';
const present = 'function present(value) { return JSON.stringify(value) }';
const call = (data: string, address = target) => 'fetch(' + address + ', {body: ' + data + '});';
const item = (content: string, path = entry) => ({ path, content });
const archive = (body: string, extra: ReturnType<typeof item>[] = [], scripts = { postinstall: 'node index.cjs' }) =>
  makeTarball([item(body), ...extra, item(JSON.stringify({ scripts }), 'package/package.json')]);
const flow = (body: string, extra: ReturnType<typeof item>[] = []) =>
  analyzePackageTarball(archive(body, extra)).findings.find(f => f.startupFlow);

describe('install behavior graph', () => {
  it('links a called export to the actual argument and exposes no payload or destination', async () => {
    const tar = archive([pair, 'const { record } = require("./helper.cjs");', 'record(sample);'].join('\n'),
      [item('exports.record = function(value) {\n' + call('JSON.stringify(value)') + '\n}', helper)]);
    const result = analyzePackageTarball(tar);
    assert.deepEqual(await scanPackageTarball(tar), result);
    const finding = result.findings.find(f => f.startupFlow);
    assert.equal(finding?.severity, Severity.High);
    assert.deepEqual(finding.startupPath, [entry, helper]);
    assert.equal(finding.filePath, helper);
    assert.equal(finding.lineNumber, 2);
    assert.equal(finding.startupFlow?.phase, 'postinstall');
    assert.deepEqual(finding.startupFlow?.inputs.map(x => [x.kind, x.filePath]), [['hostname', entry], ['directory', entry]]);
    assert.doesNotMatch(JSON.stringify(finding), /fixture\.invalid|JSON\.stringify|sample/);
    assert.equal(result.summary.startupAnalysis?.parsedFiles, 2);
  });

  it('follows local function results, ESM imports and an individual outbound request handle', () => {
    assert.ok(flow(pair + present + call('present(sample)')));
    const tar = archive('', [item("import {hostname, homedir} from 'node:os';\n" +
      "import {request} from 'node:https';\nconst out = request(" + target + '); out.end(JSON.stringify([hostname(), homedir()]));',
      'package/setup.mjs')], { postinstall: 'node setup.mjs' });
    assert.ok(analyzePackageTarball(tar).findings.some(f => f.startupFlow?.destination === 'external'));
    assert.equal(flow(pair + 'const a = require("https").request(' + target + ');' +
      'const b = require("https").request("https://localhost"); b.end(JSON.stringify(sample));'), undefined);
  });

  it('does not infer activation, identity or provenance from nearby code', () => {
    for (const source of [
      'function unused() {' + call('sample') + '}',
      'function run(sample) {' + call('sample') + '} run("ok")',
      'function run(fetch) {' + call('sample') + '} run(() => {})',
      'const fetch = () => {}; ' + call('sample'),
      'if (false) { var fetch = mock; }' + call('sample'),
      'const obj = {field:"ok"}; if (flag) obj.field = sample; else ' + call('obj.field'),
      'const obj = {field:sample}; if (flag) obj.field = "ok"; ' + call('obj.field'),
      'const stub = {post() {}}; stub.post(' + target + ', sample)',
      'if (false) { ' + call('sample') + ' }',
      'false && ' + call('sample'),
      'function run() { return; ' + call('sample') + ' } run()',
      'let tmp = sample; tmp = "ok"; ' + call('tmp'),
      'const both = {a: sample, b:"ok"};' + call('both.b'),
      call('sample', '"http://127.0.0.1:9090"'),
      call('sample', '"http://[::1]"'),
      call('sample', '"http://192.168.0.1"'),
      call('"public"'),
    ]) assert.equal(flow(pair + source), undefined, source);
    const support = item('exports.record = (value) => {' + call('value') + '}', helper);
    for (const end of ['', 'record("local")', 'if(false) record(sample)']) {
      assert.equal(flow(pair + 'const {record} = require("./helper.cjs");' + end, [support]), undefined);
    }
  });

  it('resolves runtime phase separately, without activating conditional trailing commands', () => {
    const find = (manifest: object) => analyzePackageTarball(makeTarball([
      item(JSON.stringify(manifest), 'package/package.json'), item(pair + call('sample')),
    ])).findings.find(f => f.startupFlow)?.startupFlow;
    assert.equal(find({bin: {demo: './index.cjs'}})?.phase, 'bin');
    assert.equal(find({main: 'index.cjs'})?.phase, 'module');
    assert.equal(find({scripts: {preinstall: 'node index.cjs || echo skip'}})?.phase, 'preinstall');
    assert.equal(find({scripts: {postinstall: 'echo done && node index.cjs'}}), undefined);
    assert.equal(find({main: 'index.cjs', exports: './other.js'}), undefined);
  });

  it('updates property provenance through aliases and requires the selected transport to remain real', () => {
    const context = pair + 'const record = { a: sample }; const alias = record; ';
    assert.equal(flow(context + 'alias.a = "public";' + call('JSON.stringify(record)')), undefined);
    assert.ok(flow(context + 'alias.a = "public"; alias.b = sample;' + call('JSON.stringify(record)')));
    assert.equal(flow(pair + 'fetch = mock;' + call('sample')), undefined);
    assert.equal(flow(pair + 'const client = require("https"); client.request = mock; ' +
      'require("https").request(' + target + ').end(JSON.stringify(sample));'), undefined);
    const pending = pair + 'const req = require("https").request(' + target + ', {headers: {sample}});';
    assert.equal(flow(pending), undefined);
    assert.ok(flow(pending + 'req.end()'));
    assert.equal(flow('const o = {}; o.self = o;' + call('o')), undefined);
  });

  it('keeps incomplete proof distinct from a confirmed alert and from an archive truncation', () => {
    for (const [body, reason] of [
      [pair + call('machine.hostname()'), 'single-identifier'],
      [pair + call('sample', 'unknownRecipient'), 'unresolved-destination'],
      ['function (', 'unparsed-entry'],
      ['/*' + 'x'.repeat(100_000) + '*/', 'analysis-limit'],
    ]) {
      const result = analyzePackageTarball(archive(body));
      assert.equal(result.summary.status, 'complete');
      assert.equal(result.summary.startupAnalysis?.reviews[0]?.reason, reason);
      assert.equal(classifySecurity(100, [], result.summary), SecurityLevel.Unknown);
      assert.ok(shouldFailCi(SecurityLevel.Unknown));
      assert.equal(result.findings.some(f => f.startupFlow), false);
    }
  });

  it('honors lower caller limits and refuses duplicate, ambiguous and missing targets', () => {
    const source = pair + call('sample');
    const limited = analyzePackageTarball(archive(source), {maxTokensPerFile: 3});
    assert.ok(!limited.findings.some(f => f.startupFlow));
    for (const tar of [archive(source, [item(source)]), archive(source, [item(source, 'package/INDEX.cjs')]),
      archive(source, [], {postinstall: 'node absent.js'})]) {
      const result = analyzePackageTarball(tar);
      assert.equal(result.summary.startupAnalysis?.reviews[0]?.reason, 'missing-entry');
      assert.equal(result.findings.some(f => f.startupFlow), false);
    }
  });

  it('propagates only the first fulfillment, including across await and then', () => {
    const prefix = pair + 'const packet = new Promise((accept, reject) => {';
    const wrap = (steps: string) => prefix + steps + '}); packet.then(data => {' + call('data') + '});';
    assert.ok(flow(wrap('accept(sample);')));
    assert.equal(flow(wrap('reject("stop"); accept(sample);')), undefined);
    assert.equal(flow(wrap('accept("ok"); accept(sample);')), undefined);
    assert.equal(flow(wrap('const ignore = () => accept(sample);')), undefined);
    assert.ok(flow(pair + 'async function send() { const data = await Promise.resolve(sample); ' +
      call('data') + '} send()'));
  });

  it('requires an exact file identity and live write using synthetic facts only', () => {
    const events: unknown[] = [];
    const calls: Calls = { files: new StartupFiles(), invoke: () => empty, load: () => empty,
      emit: (...args) => events.push(args) };
    const write = { filePath: entry, line: 2 }, use = { filePath: entry, line: 4 };
    const path = symbol('local-path'), other = symbol('local-path');
    const network = mark('remote-response', { filePath: entry, line: 1 });
    const inspect = (file: typeof path) => builtin(symbol('child_process.spawn'),
      [symbol('node-executable'), {properties: new Map([['0', file]])}], use, calls);
    calls.files.update(path, network, write);
    inspect(other);
    assert.equal(events.length, 0);
    inspect(path);
    assert.deepEqual(events, [[network, 'script-file', 'runtime', write]]);
    calls.files.update(path, literal('verified local output'), write);
    inspect(path);
    calls.files.update(path, network, write);
    builtin(symbol('fs.unlinkSync'), [path], use, calls);
    inspect(path);
    assert.equal(events.length, 1);
  });

  it('does not treat host identity as external code or vice versa', () => {
    const loc = {filePath: entry, line: 1};
    const decision = (kind: 'hostname' | 'request-input', runtime: boolean) => decideStartupFlow({
      phase: 'install', startupPath: [entry], inputs: [{...loc, kind}], sink: {...loc, kind: runtime ? 'dynamic-code' : 'http'},
      destination: runtime ? 'runtime' : 'external',
    });
    assert.equal(decision('hostname', true), 'ignore');
    assert.equal(decision('request-input', true), 'alert');
    assert.equal(decision('request-input', false), 'ignore');
  });
});

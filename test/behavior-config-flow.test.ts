import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzePackageTarball, scanPackageTarball } from '../src/scanner/package-content.js';
import { inspectEncodedField } from '../src/scanner/behavior/encoded-config.js';
import { Severity } from '../src/scanner/types.js';
import { makeTarball } from './helpers/package-tarball.js';

type Item = Parameters<typeof makeTarball>[0][number];
const inert = 'fixture text 方块';
const asJson = (encoding: 'base64' | 'hex' | 'base64url' = 'hex') =>
  JSON.stringify({ fixtureKey: Buffer.from(inert).toString(encoding), unrelated: false });
const rule = 'content-startup-decoded-config';
const entry = 'package/setup.cjs';
const path = 'package/details.json';
const hook = 'node setup.cjs';
const imports = 'const fs=require("node:fs"), cp=require("node:child_process");\n';
const read = 'const raw=fs.readFileSync("./details.json","utf8");\n';
const parse = 'const cfg=JSON.parse(raw);\n';
const decode = 'const bytes=Buffer.from(cfg.fixtureKey,"hex");\n';
const sink = 'cp.exec(bytes.toString("utf8"))';
const body = read + parse + decode + sink;

function archive(source: string, files: readonly Item[] = [{ path, content: asJson() }],
  manifest: object = { scripts: { install: hook } }) {
  return makeTarball([...files, { path: entry, content: imports + source },
    { path: 'package/package.json', content: JSON.stringify(manifest) }]);
}
const finding = (...args: Parameters<typeof archive>) =>
  analyzePackageTarball(archive(...args)).findings.find(f => f.ruleId === rule);

describe('bundled JSON text passed to an interpreter', () => {
  it('records only the bounded read, decode and sink facts in both scanning modes', async () => {
    const tar = archive(body);
    const report = analyzePackageTarball(tar);
    assert.deepEqual(await scanPackageTarball(tar), report);
    const alert = report.findings.find(f => f.ruleId === rule);
    assert.equal(alert?.severity, Severity.High);
    assert.deepEqual(alert.startupFlow, {
      phase: 'install', startupPath: [entry], destination: 'runtime',
      inputs: [{ kind: 'encoded-config', filePath: entry, line: 2 }],
      decode: { encoding: 'hex', filePath: entry, line: 4 },
      sink: { kind: 'command', filePath: entry, line: 5 },
    });
    const wire = JSON.stringify(alert);
    for (const word of ['fixtureKey', 'details.json', inert, Buffer.from(inert).toString('hex')]) {
      assert.ok(!wire.includes(word), word);
    }
  });

  it('accepts a successful asynchronous read and a linked helper through stable aliases', () => {
    for (const encoding of ['hex', 'base64', 'base64url'] as const) {
      const source = 'const consume=require("./sink.cjs");\n' +
        'const {readFile:open}=fs; open("details.json","utf-8",(err,raw)=>{\n' +
        'if(err) return; const {fixtureKey:field}=JSON.parse(raw);\n' +
        'const data=Buffer.from(field,"' + encoding.toUpperCase() + '");\nconsume(data.toString());})';
      const files = [{ path, content: asJson(encoding) },
        { path: 'package/sink.cjs', content: imports + 'module.exports=cmd=>cp.execSync(cmd)' }];
      const flow = finding(source, files, { scripts: { preinstall: hook } })?.startupFlow;
      assert.equal(flow?.phase, 'preinstall');
      assert.equal(flow.decode?.encoding, encoding);
      assert.equal(flow.sink.filePath, 'package/sink.cjs');
      assert.deepEqual(flow.startupPath, [entry, 'package/sink.cjs']);
    }
    assert.equal(finding(body.replace(sink, 'eval(bytes.toString())'))?.startupFlow?.sink.kind, 'dynamic-code');
    assert.ok(finding(body.replace(sink, 'cp.spawn("sh",["-c",bytes.toString()])')));
    assert.ok(finding(body.replace('./details.json', 'data/details.json'),
      [{ path: 'package/data/details.json', content: asJson() }], { scripts: { postinstall: hook } }));
  });

  it('rejects another file, arbitrary JSON, ambiguous names, ambiguous package roots and symbolic links', () => {
    const good = { path, content: asJson() };
    for (const files of [
      [], [good, good], [{ ...good, path: 'package/private/details.json' }],
      [good, { ...good, path: 'package/DETAILS.json' }], [good, { ...good, path: 'other/details.json' }],
      [{ ...good, type: '2', linkPath: 'file.json' }], [{ ...good, type: '1', linkPath: 'file.json' }],
      [{ ...good, content: asJson().replace('fixtureKey', 'different') }],
      [{ ...good, content: JSON.stringify({ fixtureKey: inert }) }],
      [{ ...good, content: '{"fixtureKey":"61","\\u0066ixtureKey":"62"}' }],
      [{ ...good, content: asJson() + ' '.repeat(65_537) }],
    ]) assert.equal(finding(body, files), undefined);
    for (const key of ['/details.json', '../details.json', 'data/../details.json', 'node_modules/details.json',
      'C:/details.json', 'http://host.invalid/details.json', '././details.json', 'DETAILS.json']) {
      assert.equal(finding(body.replace('./details.json', key)), undefined, key);
    }
    const nested = body.replace('./details.json', 'data/details.json');
    assert.equal(finding(nested, [{ ...good, path: 'package/data/details.json' },
      { path: 'package/data', type: '2', content: '', linkPath: 'elsewhere' }]), undefined);
  });

  it('keeps promised input separate from result values and stops at unconditional exits', () => {
    for (const api of ['fs.promises', 'require("node:fs/promises")']) {
      const start = 'const pending=' + api + '.readFile("details.json","utf8");';
      const awaited = 'const raw=await pending;' + parse + decode + sink;
      assert.ok(finding(start + 'async function main(){' + awaited + '} main()'));
      assert.ok(finding(start + 'pending.then(raw=>{' + parse + decode + sink + '})'));
      assert.equal(finding(start + 'const raw=pending;' + parse + decode + sink), undefined);
      assert.equal(finding(start + 'async function main(){' + awaited + '}'), undefined);
    }
    assert.equal(finding(read + parse + decode + 'process.exit();' + sink), undefined);
    assert.equal(finding('fs.readFile("details.json","utf8",(err,raw)=>{' + parse + decode + sink +
      '});process.exit(0)'), undefined);
    assert.ok(finding('if(false) process.exit(0);' + body));
    assert.ok(finding('const process={exit(){}}; process.exit();' + body));
  });

  it('requires a direct install entry with a known working directory and no previous hook', () => {
    for (const m of [{ main: 'setup.cjs' }, { bin: 'setup.cjs' }, { scripts: { test: hook } },
      { scripts: { preinstall: 'prepare', install: hook } }, { scripts: { install: 'cd src && ' + hook } }]) {
      assert.equal(finding(body, undefined, m), undefined);
    }
    assert.equal(finding(body, [{ path, content: asJson() }, { path: 'package/binding.gyp', content: '{}' }],
      { scripts: { postinstall: hook } }), undefined);
  });

  it('does not promote data without a complete read, exact decode and actual invocation', () => {
    for (const source of [
      read, read + parse, read + parse + decode, read + parse + decode + 'console.log(bytes.toString())',
      body.replace(sink, 'cp.exec("local")'), body.replace(sink, 'cp.exec(bytes)'),
      body.replace(sink, 'cp.execFile("print", [bytes.toString()])'),
      body.replace(sink, 'cp.spawn("echo", [bytes.toString()])'),
      body.replace(sink, 'const later=()=>cp.exec(bytes.toString())'),
      body.replace(sink, 'if(other) cp.exec(bytes.toString())'),
      body.replace(sink, 'const toText=bytes.toString; cp.exec(toText())'),
      body.replace('"hex"', '"base64"'), body.replace('"hex"', 'codec'),
      body.replace('"utf8"', '"latin1"'), body.replace('"utf8"))', '"hex"))'),
      body.replace('toString("utf8")', 'toString("utf8",1)'),
      body.replace('cfg.fixtureKey', 'cfg.unknown'), body.replace('JSON.parse(raw)', 'JSON.parse(raw, edit)'),
      body.replace('JSON.parse(raw)', 'parser(raw)'), body.replace('fs.readFileSync', 'fake.readFileSync'),
      body.replace('Buffer.from', 'fake.from'), body.replace('cp.exec', 'mock.exec'),
      'function later(){' + body + '}', 'const JSON={parse:()=>({})};' + body,
      'const Buffer={from:()=>""};' + body, 'cp.exec=()=>{};' + body,
    ]) assert.equal(finding(source), undefined, source);
  });

  it('invalidates stale reads, changed properties and modified bytes even through aliases', () => {
    for (const source of [
      ...['process.chdir("src")', 'fs.renameSync("new","details.json")',
        'fs.writeFileSync("details.json","{}")', 'fs.promises.unlink("details.json")',
        'if(flag) fs.rmSync("details.json")', 'const w=fs.writeFileSync;if(flag)w("details.json","x")']
        .map(code => code + ';\n' + body),
      read + parse + 'const other=cfg;other.fixtureKey="clear";' + decode + sink,
      read + parse + 'if(flag)cfg.fixtureKey="other";' + decode + sink,
      read + parse + 'Object.assign(cfg,{fixtureKey:"hi"});' + decode + sink,
      read + parse + 'if(flag) Object.assign(cfg,patch);' + decode + sink,
      read + parse + 'flag && Object.assign(cfg,patch);' + decode + sink,
      read + parse + 'flag ? delete cfg.fixtureKey : null;' + decode + sink,
      read + parse + 'Reflect.set(cfg,"fixtureKey","other");' + decode + sink,
      read + parse + 'delete cfg.fixtureKey;' + decode + sink,
      read + parse + 'cfg.fixtureKey++;' + decode + sink,
      read + parse + 'if(flag) delete cfg.fixtureKey;' + decode + sink,
      read + parse + 'unknownFunction(cfg);' + decode + sink,
      'Buffer.from=custom;' + body, 'JSON.parse=custom;' + body,
      'const alter=Buffer; alter.from=custom;' + body,
      'Object.assign(Buffer,{from:custom});' + body,
      read + parse + decode + 'Buffer.prototype.toString=custom;' + sink,
      'if(flag) JSON.parse=custom;' + body,
      read + parse + decode + 'const other=bytes;other[0]=0;' + sink,
      read + parse + decode + 'bytes.fill(0);' + sink,
      read + parse + decode + 'bytes[1]++;' + sink,
      read + parse + decode + 'if(flag) bytes.fill(0);' + sink,
      read + parse + decode + 'const copy={read:bytes.toString};cp.exec(copy.read());',
      read + parse + decode + 'unknownFunction(bytes);' + sink,
      read + parse + decode + 'bytes.toString=()=>inert;' + sink,
      'fs.readFile("details.json","utf8",(err,raw)=>{' + parse + decode + sink + '});fs.unlinkSync("details.json")',
    ]) assert.equal(finding(source), undefined, source);
  });

  it('stops repeated decoding at the shared entry budget', () => {
    const repeated = read + parse + 'Buffer.from(cfg.fixtureKey,"hex");'.repeat(16) + decode + sink;
    const report = analyzePackageTarball(archive(repeated));
    assert.equal(report.findings.some(f => f.ruleId === rule), false);
    assert.equal(report.summary.startupAnalysis?.reviews[0]?.reason, 'analysis-limit');
  });
});

it('cross-checks canonical encodings against Node and probes truncated JSON without executing input', () => {
  for (let n = 1; n <= 90; ++n) {
    const bytes = Buffer.from('π'.repeat(n) + String.fromCodePoint(0x10000 + n) + 'x'.repeat(n % 3));
    for (const encoding of ['hex', 'base64', 'base64url'] as const) {
      const input = JSON.stringify({ extra: [n, true, null, { escaped: '"\\{}' }], x: bytes.toString(encoding) });
      assert.deepEqual(inspectEncodedField(input, 'x', encoding), { encoding, bytes: bytes.length });
      for (const pos of [1, 9, input.length >>> 1, input.length - 1]) {
        assert.equal(inspectEncodedField(input.slice(0, pos), 'x', encoding), undefined);
      }
    }
  }
});

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzePackageTarball, scanPackageTarball } from '../src/scanner/package-content.js';
import { decideStartupFlow } from '../src/scanner/behavior/policy.js';
import { Severity } from '../src/scanner/types.js';
import { makeTarball } from './helpers/package-tarball.js';
import { imageHeader, imageExample, importExample, moduleLiteral, moduleText } from './helpers/embedded-fixture.js';

const rule = 'content-startup-embedded-code';
const filePath = 'package/check.mjs';
const hook = { scripts: { install: 'node check.mjs' } };
const entry = { main: 'check.mjs' };
const bin = { bin: 'check.mjs' };
const at = (line: number) => ({ filePath, line });
const archive = (source: string, manifest: object = hook) => makeTarball([
  { path: 'package/package.json', content: JSON.stringify(manifest) }, { path: filePath, content: source },
]);
const report = (source: string, manifest?: object) => analyzePackageTarball(archive(source, manifest));
const flow = (source: string, manifest?: object) => report(source, manifest).findings.find(x => x.ruleId === rule)?.startupFlow;
const code = (bytes: Buffer) => importExample.replace(moduleLiteral, bytes.toString('base64'));
const imports = 'import fs from "fs"; import cp from "node:child_process";\n';
const head = imports + 'const bytes=Buffer.from("' + imageHeader().toString('base64') + '","base64");\n' +
  'const dest="./fixture.exe", temp="./fixture.tmp";\n';
const write = 'fs.writeFileSync(dest,bytes);';
const launch = 'cp.execFile(dest);';
const stream = 'const out=fs.createWriteStream(dest);';
const stop = 'out.end(()=>{' + launch + '});';
const rejected = (sources: string[]) => sources.forEach((source, i) => {
  assert.equal(flow(source), undefined, 'counterexample ' + i);
});

describe('embedded startup evidence', () => {
  it('records only the format, route and package locations in sync and async scans', async () => {
    for (const source of [imageExample, importExample]) {
      const result = report(source);
      assert.deepEqual(await scanPackageTarball(archive(source)), result);
      const finding = result.findings.find(x => x.ruleId === rule);
      assert.equal(finding?.severity, Severity.High);
      const pe = source === imageExample;
      assert.deepEqual(finding.startupFlow, {
        phase: 'install', startupPath: [filePath], destination: 'runtime',
        inputs: [{ ...at(pe ? 2 : 1), kind: 'encoded-literal' }],
        decode: { ...at(pe ? 3 : 2), encoding: 'base64' },
        ...(pe ? { write: at(5), embedded: { format: 'pe', via: 'process', rename: at(7) } }
          : { embedded: { format: 'javascript', via: 'data-import' } }),
        sink: pe ? { ...at(9), kind: 'command' } : { ...at(4), kind: 'dynamic-code' },
      });
      assert.doesNotMatch(JSON.stringify(finding), /fixture|TVqA|ZXhw|data:|示例|child_process/);
    }
  });

  it('checks the phase and requires coherent evidence before assigning a high severity', () => {
    const js = flow(importExample, entry)!;
    const pe = flow(imageExample)!;
    assert.equal(js.phase, 'module');
    assert.equal(decideStartupFlow(js), 'alert');
    assert.equal(decideStartupFlow(pe), 'alert');
    for (const source of [imageExample, importExample]) {
      assert.equal(flow(source, bin), undefined);
      assert.equal(flow(source, {}), undefined);
    }
    assert.equal(flow(imageExample, entry), undefined);
    assert.equal(flow(imageExample, { scripts: { preinstall: 'node other.js', install: 'node check.mjs' } }), undefined);
    for (const wrong of [
      { ...pe, write: undefined }, { ...js, write: at(1) }, { ...pe, sink: js.sink },
      { ...pe, decode: undefined }, { ...js, embedded: undefined }, { ...js, inputs: [] },
      { ...pe, inputs: [...pe.inputs, ...js.inputs] },
    ]) assert.equal(decideStartupFlow(wrong), 'ignore');
  });

  it('matches a URL constructed from one validated JS module, including stable ESM imports', () => {
    for (const address of ['new URL(address)', 'new URL(address,import.meta.url)', 'address']) {
      const source = 'import { Buffer } from "node:buffer";import {URL} from "url";\n' +
        importExample.replace('import(address);', 'const ref=' + address + ';async function ready(){await import(ref)}ready()');
      assert.equal(flow(source, entry)?.embedded?.format, 'javascript');
    }
    const linked = makeTarball([
      { path: 'package/package.json', content: JSON.stringify(entry) },
      { path: filePath, content: 'import {address} from "./helper.mjs";\nimport(address)' },
      { path: 'package/helper.mjs', content: importExample.replace('import(address);', 'export {address};') },
    ]);
    const evidence = analyzePackageTarball(linked).findings.find(x => x.ruleId === rule)?.startupFlow;
    assert.equal(evidence?.decode?.filePath, 'package/helper.mjs');
    assert.equal(evidence?.sink.filePath, filePath);
  });

  it('rejects corrupt, tiny, noncanonical and non-module data even if it can be decoded partially', () => {
    rejected([
      code(Buffer.from('export default 1;')), code(Buffer.alloc(300, 255)), code(Buffer.alloc(360, 0)),
      code(Buffer.from('/* comment only */'.padEnd(340))), code(Buffer.from('export ='.padEnd(340))),
      code(Buffer.from(';'.repeat(800))), code(Buffer.from(moduleText + '\u0001')),
      code(Buffer.from('export default 1;'.padEnd(49153))),
      importExample.replace(moduleLiteral, moduleLiteral.slice(0, 5) + '!' + moduleLiteral.slice(6)),
      importExample.replace(moduleLiteral, moduleLiteral.slice(0, -1)),
      importExample.replace(moduleLiteral, moduleLiteral + '===='),
      importExample.replace('utf-8', 'latin1'), importExample.replace('base64', 'hex'),
      importExample.replace('"base64"', '"base64",1'),
    ]);
    assert.equal(flow(code(Buffer.from('export default 1;'.padEnd(49152))))?.embedded?.format, 'javascript');
  });

  it('does not import through stale aliases, uncalled code or a different URL', () => {
    const addr = (body: string) => importExample.replace('import(address);', body);
    const convert = (body: string) => importExample.replace('const content=Buffer.from(encoded,"base64")',
      'const bytes=Buffer.from(encoded,"base64");' + body + 'const content=bytes');
    rejected([
      ...['return;', 'function unused(){import(address)}', 'if(false) import(address)',
        'process.exit();import(address)', 'import(other)', 'import(address+"extra")', 'URL(address);',
        'import(URL(address))', 'import(new URL(address,other))', 'const u=new URL(address);u.href=other;import(u)',
        'const u=new URL(address);const a=u;mutate(a);import(u)', 'import(address,{with:{type:"json"}})',
        'const u=new URL(address);if(flag) u.href=other;import(u)', 'import(new URL(address,"?"))',
      ].map(addr),
      ...['const a=bytes;a[0]=42;', 'bytes.fill(0);', 'consume(bytes);', 'if(flag) bytes[42]=4;',
        'Buffer.prototype.toString=other;', 'bytes.toString=other;', 'Object.assign(bytes,{});',
      ].map(convert),
      'const Buffer={from:()=>fake};' + importExample,
      'const encodeURIComponent=other;' + importExample,
      'globalThis.Buffer=other;' + importExample,
      'Buffer.from=other;' + importExample,
      importExample.replace('text/javascript', 'text/plain'),
      importExample.replace('encodeURIComponent', 'encodeURI'),
      importExample.replace('encodeURIComponent(content)', 'content'),
      importExample.replace('encodeURIComponent(content)', 'encodeURIComponent(another)'),
      importExample.replace('toString("utf-8")', 'toString("utf-8",4)'),
    ]);
  });

  it('accepts header families, exact aliases and one completed write or move', () => {
    const shaped = head.replace('const dest="./fixture.exe"', 'const dest=p.join(os.homedir(),"bin","fixture.exe")');
    for (const machine of [0x14c, 0x8664, 0xaa64]) {
      const text = imageHeader(machine).toString('base64');
      assert.equal(flow(head.replace(imageHeader().toString('base64'), text) + write + launch)?.embedded?.format, 'pe');
    }
    for (const body of [
      write + 'const a=dest;cp.exec(a,()=>{});',
      write + 'cp.spawnSync(dest,[]);',
      'fs.writeFile(dest,bytes,e=>{if(e) return;' + launch + '});',
      'fs.writeFileSync(temp,bytes);fs.renameSync(temp,dest);' + launch,
      stream + 'out.end(bytes,()=>{' + launch + '});',
      stream + 'const second=out;second.write(bytes);' + stop,
      'const {writeFileSync:save}=fs; save(dest,bytes);cp.execFileSync(dest);',
    ]) {
      const source = 'import os from "os";import p from "path";' + shaped + body;
      assert.equal(flow(source)?.embedded?.format, 'pe', body);
    }
  });

  it('requires complete, consistent PE headers and a bounded section table', () => {
    const fixture = imageHeader();
    const damaged = [[0, 0], [60, 1], [60, 511], [60, 0xfffffffe], [128, 0], [132, 0],
      [134, 0], [134, 7], [134, 97], [148, 2], [148, 400], [150, 0], [150, 0x2002], [152, 0x10b]];
    for (const [offset, x] of damaged) {
      const bytes = Buffer.from(fixture);
      if (offset === 60) bytes.writeUInt32LE(x, offset);
      else bytes.writeUInt16LE(x, offset);
      const source = head.replace(fixture.toString('base64'), bytes.toString('base64'));
      assert.equal(flow(source + write + launch), undefined, 'header offset ' + offset);
    }
    rejected([fixture.subarray(0, 511), Buffer.alloc(512), Buffer.from(moduleText)]
      .map(bytes => head.replace(fixture.toString('base64'), bytes.toString('base64')) + write + launch));
  });

  it('ignores unrelated files, competing writes, asynchronous races and error-only branches', () => {
    rejected([
      write, launch, launch + write, write + 'cp.exec(temp);', write + 'cp.exec(dest+" -v");',
      write + 'fs.unlinkSync(dest);' + launch, write + 'fs.promises.truncate(dest);' + launch,
      write + 'if(flag) fs.truncateSync(dest);' + launch,
      write + 'fs.writeFileSync(dest,"other");' + launch,
      write + 'process.chdir("other");' + launch, write + 'process.exit();' + launch,
      write + 'fs.renameSync(dest,temp);' + launch,
      write + 'fs.renameSync(dest,temp);fs.renameSync(temp,dest);' + launch,
      'fs.writeFileSync(temp,bytes);fs.rename(temp,dest,()=>{});' + launch,
      'fs.writeFile(dest,bytes,()=>{});' + launch,
      'fs.writeFile(dest,bytes,e=>{if(e) ' + launch + '});',
      'fs.writeFile(dest,bytes,()=>{' + launch + '});fs.unlinkSync(dest);',
      'fs.writeFile(dest,bytes,()=>{' + launch + '});process.exit();',
      'fs.writeFileSync(dest,bytes,{flag:"a"});' + launch, 'fs.appendFileSync(dest,bytes);' + launch,
      'fs.writeFileSync(dest,other);' + launch, 'fs.writeFileSync=other;' + write + launch,
      'const alter=bytes;alter[1]=0;' + write + launch,
      stream + stop, stream + 'out.write(bytes);' + launch,
      stream + 'out.write(bytes);out.write(bytes);' + stop,
      stream + 'out.write(other);' + stop, stream + 'out.write(bytes);out.end();' + launch,
      stream + 'out.write(bytes);out.destroy();' + stop,
      stream + 'out.write(bytes);' + stop + 'out.destroy();',
      stream + 'out.write(bytes);' + stop + 'fs.createWriteStream(dest);',
      stream + 'out.write(bytes);' + stop + 'bytes.fill(1);',
      stream + 'const fn=out.write;fn(bytes);' + stop,
      stream + 'out.write(bytes);out.end(()=>{if(false) ' + launch + '});',
      stream + 'out.write(bytes);if(cond) out.write(other);' + stop,
    ].map(body => head + body));
    rejected(['fixture.txt', './x.exe -z', './x&y.exe'].map(name => head.replace('./fixture.exe', name) + write + launch));
    const dynamic = 'import path from "node:path";' + head.replace('"./fixture.exe"', 'path.join(other,"x.exe")');
    assert.equal(flow(dynamic + write + launch), undefined);
  });

  it('bounds the decoded grammar, charges attempts at sinks only and caches by literal identity', () => {
    const reason = (input: string) => report(input).summary.startupAnalysis?.reviews[0]?.reason;
    assert.equal(reason(code(Buffer.from('1;'.repeat(2500)))), 'analysis-limit');
    const invalid = code(Buffer.alloc(300, 1));
    const first = Array.from({ length: 8 }, () => '{' + invalid + '}').join('');
    assert.equal(reason(first + importExample), 'analysis-limit');
    assert.equal(reason(first.replaceAll('import(address);', '') + importExample), undefined);
    assert.equal(reason(invalid + 'import(address);'.repeat(30)), undefined);
  });
});

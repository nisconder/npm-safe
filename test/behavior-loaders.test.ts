import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzePackageTarball, scanPackageTarball } from '../src/scanner/package-content.js';
import { importExample } from './helpers/embedded-fixture.js';
import { makeTarball } from './helpers/package-tarball.js';

type Files = Record<string, string>;
const moduleEntry = 'main.mjs', common = 'main.cjs';
const marker = 'function mark(){\n' + importExample + '\n}';
const helper = marker + ';export const inspect=x=>{if(x===1)mark()};export default inspect';
const cjs = marker + ';module.exports=x=>{if(x===1)mark()}';
function archive(body: string, files: Files, entry = moduleEntry, manifest: object = { main: entry }) {
  return makeTarball(Object.entries({ 'package.json': JSON.stringify(manifest), [entry]: body, ...files })
    .map(([name, content]) => ({ path:'package/' + name, content })));
}
const scan = (...args: Parameters<typeof archive>) => analyzePackageTarball(archive(...args));
const flow = (report: ReturnType<typeof scan>) =>
  report.findings.find(f => f.ruleId === 'content-startup-embedded-code')?.startupFlow;

describe('archive-only module loaders', () => {
  it('waits for a local module, runs its initialization once, and calls only the selected export', async () => {
    const code = 'const ns=await import("./lib/a.mjs"); await ns.inspect(1)';
    const files = { 'lib/a.mjs': helper };
    const bytes = archive(code, files, moduleEntry, { scripts:{install:'node main.mjs'} });
    const report = analyzePackageTarball(bytes);
    assert.deepEqual(await scanPackageTarball(bytes), report);
    assert.equal(report.summary.startupAnalysis?.parsedFiles, 2);
    const f = flow(report)!;
    assert.deepEqual(f.startupPath, ['package/main.mjs', 'package/lib/a.mjs']);
    assert.equal(f.phase, 'install');
    assert.equal(f.inputs[0].filePath, 'package/lib/a.mjs');
    assert.doesNotMatch(JSON.stringify(f), /constant|base64,|inspect|data:text/);
    for (const entry of [moduleEntry, common]) {
      for (const use of ['ns.inspect(1)', 'ns.default(1)', 'const {inspect:i}=ns;i(1)']) {
        const run = 'import("./lib/a.mjs").then(ns=>{' + use + '})';
        assert.ok(flow(scan(run, files, entry)));
        assert.equal(flow(scan(run.replace('(1)', '(0)'), files, entry)), undefined);
      }
      assert.ok(flow(scan('import("./lib/a.mjs")', {'lib/a.mjs': importExample}, entry)));
      assert.equal(flow(scan('import("./lib/a.mjs")', files, entry)), undefined);
      assert.equal(flow(scan('import("./lib/a.mjs");process.exit(0)', {'lib/a.mjs': importExample}, entry)), undefined);
    }
    const twice = 'const [a,b]=await Promise.all([import("./lib/a.mjs"),import("./lib/a.mjs")]);if(a===b)a.inspect(1)';
    assert.ok(flow(scan(twice, files)));
    const waiting = 'const a=import("./lib/a.mjs"),b=import("./lib/./a.mjs");' +
      'const [x,y]=await Promise.all([a,b]);if(a!==b&&x===y)y.inspect(1)';
    assert.ok(flow(scan(waiting,{ 'lib/a.mjs':'await new Promise(ok=>setImmediate(ok));' + helper })));
  });

  it('preserves fulfillment order, exception paths and module scope across asynchronous imports', () => {
    const files = { 'x.mjs': 'export const v=await Promise.resolve(1);' };
    const load = marker + ';let x=0;import("./x.mjs").then(ns=>{if(ns.v===x)mark()});';
    assert.ok(flow(scan(load + 'x=1', files)));
    assert.equal(flow(scan(load + 'x=2', files)), undefined);
    assert.equal(flow(scan(load + 'x=1', { 'x.mjs': 'throw 1' })), undefined);
    assert.ok(flow(scan(marker + ';import("./x.mjs").catch(v=>{if(v===1)mark()})', { 'x.mjs': 'throw 1' })));
    assert.equal(flow(scan(marker + ';import("./x.mjs").then(mark)', { 'x.mjs':'let =' })), undefined);
    assert.equal(flow(scan(marker + ';import("./x.mjs").then(mark)', {})), undefined);
    assert.equal(flow(scan('const hidden=1;import("./x.mjs")', { 'x.mjs':marker+';if(hidden)mark()' })), undefined);
  });

  it('allows a CommonJS default and namespace default without inventing named exports', () => {
    const files = { 'worker.cjs': cjs };
    for (const body of [
      'import use from "./worker.cjs";use(1)',
      'import * as w from "./worker.cjs";w.default(1)',
      'const {default:use}=await import("./worker.cjs");use(1)',
      'import("./worker.cjs").then(({default:f})=>f(1))',
      'import {use} from "./bridge.mjs";use(1)',
    ]) {
      const all = { ...files,'bridge.mjs':'export {default as use} from "./worker.cjs"' };
      assert.ok(flow(scan(body, all)), body);
      assert.equal(flow(scan(body.replace('(1)','(0)'), all)), undefined);
    }
    for (const body of ['import {use} from "./worker.cjs";use(1)','import * as w from "./worker.cjs";w.use(1)',
      'const w=await import("./worker.cjs");w(1)']) {
      assert.equal(flow(scan(body, { 'worker.cjs': cjs + ';module.exports.use=module.exports' })), undefined);
    }
  });

  it('resolves star exports conservatively and gives an explicit export precedence', () => {
    const entry = 'import {inspect} from "./bridge.mjs"; inspect(1)';
    const flags = (bridge: string, body = entry) => flow(scan(body,
      { 'bridge.mjs':bridge, 'a.mjs':helper, 'b.mjs':'export const inspect=()=>{};' }));
    const star = 'export * from "./a.mjs";';
    assert.ok(flags(star));
    assert.ok(flags(star + star));
    assert.ok(flags('export * as all from "./a.mjs";','import {all} from "./bridge.mjs"; all.inspect(1)'));
    assert.equal(flags(star, 'import use from "./bridge.mjs"; use(1)'), undefined);
    assert.equal(flags(star + 'export * from "./other.mjs"'), undefined);
    assert.equal(flags(star + 'export * from "./b.mjs"'), undefined);
    assert.equal(flags(star + 'export const inspect=()=>{}'), undefined);
    assert.ok(flags(star + 'export * from "./b.mjs";export {inspect} from "./a.mjs"'));
  });

  it('keeps the directory of a genuine require passed between modules', () => {
    const files = { 'lib/w.cjs': 'module.exports=r=>r("./worker.cjs")(1)', 'worker.cjs':cjs,
      'lib/worker.cjs': 'module.exports=()=>{}' };
    const direct = 'require("./lib/w.cjs")(require)';
    const create = 'import {createRequire} from "node:module";const r=createRequire(import.meta.url);r("./lib/w.cjs")(r)';
    for (const [entry,body] of [[common,direct],[moduleEntry,create]]) {
      assert.deepEqual(flow(scan(body,files,entry))?.startupPath, ['package/'+entry, 'package/worker.cjs']);
      assert.equal(flow(scan(body,{ ...files,'worker.cjs':'module.exports=()=>{}' },entry)), undefined);
    }
    assert.ok(flow(scan('module.require("./worker.cjs")(1)',files,common)));
    for (const body of ['const r=module.require;r("./worker.cjs")(1)','module.require=mock;module.require("./worker.cjs")(1)',
      'const m=require("node:module");m.require("./worker.cjs")(1)']) assert.equal(flow(scan(body, files, common)), undefined);
    assert.equal(flow(scan(create.replace('import.meta.url','unknown'),files)),undefined);
    assert.equal(flow(scan(create.replace('node:module','./m.mjs'),files)),undefined);
  });

  it('distinguishes require.main in a direct command from a loaded helper or library entry', () => {
    const guarded = marker + ';if(require.main===module)mark()';
    assert.ok(flow(scan(guarded,{},common,{scripts:{postinstall:'node main.cjs'}})));
    assert.equal(flow(scan(guarded,{},common)),undefined);
    assert.ok(flow(scan(guarded.replace('===','!=='),{},common)));
    assert.equal(flow(scan('require("./child.cjs")',{'child.cjs':guarded},common,{scripts:{install:'node main.cjs'}})),undefined);
    const shared = { main:common, scripts:{install:'node main.cjs'} };
    const library = scan(guarded.replace('===','!=='),{},common,shared);
    assert.equal(flow(library)?.phase,'module');
    assert.equal(flow(scan(guarded,{},common,shared))?.phase,'install');
    assert.equal(library.summary.startupAnalysis?.parsedFiles,1);
    const command = scan('if(require.main===module)require("os").hostname()',{},common,{main:common,bin:common});
    assert.deepEqual(command.summary.startupAnalysis?.activities,[{phase:'bin',operation:'host-identity'}]);
  });

  it('never leaves the archive or guesses an ambiguous or extensionless target', () => {
    const files = { 'x.mjs':importExample, 'node_modules/x.mjs':importExample, 'x.js':importExample };
    for (const spec of ['x.mjs','./X.mjs','../package/x.mjs','./x','./x.mjs?abc','./x.mjs#y','./node_modules/x.mjs',
      './x%2emjs','./x.js','file:///x.mjs','/x.mjs','https://fixture.invalid/x.mjs','./x.mjs/']) {
      assert.equal(flow(scan('import("'+spec+'")',files)), undefined, spec);
    }
    for (const code of ['function later(){import("./x.mjs")}','if(false)import("./x.mjs")',
      'import("./x.mjs",{with:{type:"json"}})','import(unknown)']) assert.equal(flow(scan(code,files)),undefined);
    assert.equal(flow(scan('import("./x.mjs")',{...files,'X.mjs':'0'})),undefined);
    const deep = Object.fromEntries(Array.from({length:8},(_,i)=>[i+'.mjs','import("./'+(i+1)+'.mjs")']));
    const result = scan('import("./0.mjs")',deep,moduleEntry,{scripts:{install:'node main.mjs'}});
    assert.equal(result.summary.startupAnalysis?.reviews[0]?.reason,'analysis-limit');
    assert.equal(result.summary.startupAnalysis?.parsedFiles,6);
  });

  it('reuses an initialized module at the depth boundary, without parsing a seventh link', () => {
    const files: Files = { 'w.mjs':helper };
    for (let i=0;i<4;i++) files[i+'.mjs']='import "./'+(i+1)+'.mjs"';
    files['4.mjs']='import {inspect} from "./w.mjs"; inspect(1)';
    const result = scan('import "./w.mjs";import "./0.mjs"', files);
    assert.deepEqual(flow(result)?.startupPath, ['package/main.mjs','package/w.mjs']);
    assert.equal(result.summary.startupAnalysis?.deferredRuntimePaths,0);
    assert.equal(scan('import "./0.mjs"',files).summary.startupAnalysis?.deferredRuntimePaths,1);
  });
});

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzePackageTarball, scanPackageTarball } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

// Inert scanner inputs. Only the presence of a local host-identity activity
// indicates which path the abstract interpreter reached.
const moduleMarker = 'import os from "node:os"; function mark(){os.hostname()}';
type Files = Record<string, string>;
function moduleChain(): Files {
  const files: Files = {};
  for (let i = 0; i < 4; i++) files[`level${i}.mjs`] = `import "./level${i + 1}.mjs"`;
  return files;
}
function archive(source: string, files: Files = {}, main = 'main.mjs', install = false) {
  const manifest = install ? { scripts: { install: 'node ' + main } } : { main };
  return makeTarball(Object.entries({ 'package.json': JSON.stringify(manifest), [main]: source, ...files })
    .map(([name, content]) => ({ path: 'package/' + name, content })));
}
function check(expected: boolean, source: string, files: Files = {}, main = 'main.mjs', install = false) {
  const report = analyzePackageTarball(archive(source, files, main, install));
  const info = report.summary.startupAnalysis!;
  assert.equal(report.summary.status, 'complete');
  assert.deepEqual(info.reviews, []);
  assert.equal(info.deferredRuntimePaths, 0);
  assert.deepEqual(info.activities, expected ? [{ phase: install ? 'install' : 'module', operation: 'host-identity' }] : [],
    JSON.stringify({ source, files, main, install }));
  return info;
}

describe('R33 startup activation through static module bindings', () => {
  const use = 'import {run} from "./lib.mjs";run()';
  it('links a whole static graph before recording activity in an earlier dependency', () => {
    const files = {
      'first.mjs': moduleMarker + ';mark();export const ok=true',
      'other.mjs': 'export const ok=0',
      'broken.mjs': 'export {missing} from "./other.mjs"',
      'ambiguous.mjs': 'export * from "./first.mjs";export * from "./other.mjs"',
    };
    for (const tail of [
      'import {missing} from "./other.mjs"',
      'import {ok} from "./ambiguous.mjs"',
      'export {missing} from "./other.mjs"',
      'import "./broken.mjs"',
    ]) {
      for (const install of [false, true]) check(false, 'import "./first.mjs";' + tail, files, 'main.mjs', install);
    }
    check(true, 'import "./first.mjs";import {ok} from "./other.mjs"', files);
    check(true, 'import "./first.mjs";import "./other.mjs"', { ...files, 'other.mjs': 'throw Error()' });
  });

  it('rechecks valid dependencies after an unrelated dynamic graph fails to link', () => {
    const files = {
      'good.mjs': moduleMarker + ';mark();export default 1',
      'bad.mjs': 'import {missing} from "./good.mjs"',
    };
    check(false, 'import("./bad.mjs").catch(()=>{})', files);
    check(true, 'import("./bad.mjs").catch(()=>import("./good.mjs"))', files);
    for (const value of ['0', 'function(){}', 'class {}']) {
      check(true, moduleMarker + ';import value from "./value.mjs";mark()', { 'value.mjs': 'export default ' + value });
    }
  });

  it('reuses initialized CommonJS and ESM targets at depth six but never opens a seventh frame', () => {
    for (const ext of ['cjs', 'mjs']) {
      const shared = 'shared.' + ext;
      const files: Files = {
        ...moduleChain(),
        [shared]: ext === 'cjs' ? 'module.exports=1' : 'export default 1',
        'level4.mjs': moduleMarker + ';import value from "./' + shared + '";if(value===1)mark()',
      };

      for (const install of [false, true]) {
        const root = 'import "./level0.mjs"';
        const fresh = analyzePackageTarball(archive(root, files, 'main.mjs', install)).summary.startupAnalysis!;
        assert.equal(fresh.parsedFiles, 6);
        assert.deepEqual(fresh.activities, []);
        assert.equal(fresh.deferredRuntimePaths, install ? 0 : 1);
        assert.deepEqual(fresh.reviews.map(r => r.reason), install ? ['analysis-limit'] : []);
        for (const loaded of [
          'import "./' + shared + '";' + root,
          'await import("./' + shared + '");await import("./level0.mjs")',
        ]) assert.equal(check(true, loaded, files, 'main.mjs', install).parsedFiles, 7);
      }
    }
  });

  it('preserves a nested CommonJS cycle when a deep ESM import reuses its initialized root', () => {
    const files: Files = {
      ...moduleChain(),
      'setup.mjs': 'import "./shared.cjs"',
      'shared.cjs': 'require("./sibling.cjs");module.exports=1',
      'sibling.cjs': 'require("./shared.cjs")',
      'level4.mjs': moduleMarker + ';import value from "./shared.cjs";if(value===1)mark()',
    };

    assert.equal(check(true, 'import "./setup.mjs";import "./level0.mjs"', files).parsedFiles, 9);
  });

  it('uses bound identifiers in nested const patterns, including aliases, defaults and rest', async () => {
    for (const source of [
      'export const {hostname:run}=os',
      'const {name:run=mark}={};export {run}',
      'export const [{methods:[,run]}]=[{methods:[noop,mark]}]',
      'export const [first,...rest]=[noop,mark];export const [run]=rest',
      'const {skip,...others}={skip:noop,include:mark};export const {include:run}=others',
      'export {method as run};const [method]=[await Promise.resolve(mark)]',
    ]) {
      const files = { 'lib.mjs': moduleMarker + ';const noop=()=>{};' + source };
      check(true, use, files);
      check(false, use.replace('run()', 'void run'), files);
    }
    const tar = archive('const {run}=await import("./lib.mjs");run()',
      { 'lib.mjs': moduleMarker + ';export const [run]=[mark]' }, 'main.mjs', true);
    const report = analyzePackageTarball(tar);
    assert.deepEqual(report.summary.startupAnalysis?.activities, [{ phase: 'install', operation: 'host-identity' }]);
    assert.deepEqual(await scanPackageTarball(tar), report);
  });

  it('does not export a property key, a skipped default or a mutable binding as a stable function', () => {
    for (const source of [
      'export const {run:other}={run:mark}',
      'export const {run=mark}={run:()=>{}}',
      'export const [,run]=[mark,()=>{}]',
      'export let [run]=[mark];run=()=>{}',
      'export const {[unknown]:run}={id:mark}',
    ]) check(false, use, { 'lib.mjs': moduleMarker + ';' + source });
  });

  it('merges star re-exports only for a shared original binding', () => {
    const base = {
      'lib.mjs': 'export * from "./left.mjs"; export * from "./right.mjs"',
      'source.mjs': moduleMarker + ';export {mark as run,mark as alias}',
      'left.mjs': 'export * from "./source.mjs"',
    };
    for (const right of [
      'export * from "./source.mjs"',
      'export {alias as run} from "./source.mjs"',
      'import {alias as impl} from "./source.mjs";export {impl as run}',
    ]) assert.equal(check(true, use, { ...base, 'right.mjs': right }).parsedFiles, 5);
    for (const right of [
      moduleMarker + ';export {mark as run}',
      'import {alias} from "./source.mjs";export const run=alias',
      'export * from "./unknown.mjs"',
    ]) check(false, use, { ...base, 'right.mjs': right });
    check(false, use, { ...base, 'right.mjs': base['left.mjs'],
      'lib.mjs': base['lib.mjs'] + ';export const run=()=>{}' });
    check(false, use, { ...base, 'right.mjs': base['left.mjs'] + ';export * from "./other.mjs"',
      'other.mjs': 'export const run=()=>{}' });
    check(true, 'import {api} from "./lib.mjs";api.run()', { ...base,
      'left.mjs': 'export * as api from "./source.mjs"',
      'right.mjs': 'import * as s from "./source.mjs";export {s as api}' });
    const defaults = { ...base, 'left.mjs': 'export {default as run} from "./source.mjs"',
      'right.mjs': 'export {run} from "./source.mjs"' };
    check(true, use, { ...defaults,
      'source.mjs': moduleMarker + ';export default function run(){mark()} export {run}' });
    check(false, use, { ...defaults,
      'source.mjs': moduleMarker + ';export default mark;export {mark as run}' });
  });

  it('charges destructured names against the existing module link budget', () => {
    const fields = Array.from({ length: 129 }, (_, i) => 'f' + i);
    const source = 'export const {' + fields.join(',') + '}={};' + moduleMarker + ';mark()';
    for (const install of [false, true]) {
      const info = analyzePackageTarball(archive(source, {}, 'main.mjs', install)).summary.startupAnalysis!;
      assert.deepEqual(info.activities, []);
      assert.equal(info.deferredRuntimePaths, install ? 0 : 1);
      assert.deepEqual(info.reviews.map(r => r.reason), install ? ['analysis-limit'] : []);
    }
  });

  it('stops an importer only on a known missing or ambiguous ESM binding', () => {
    const files = { 'a.mjs': 'export const value=1', 'b.mjs': 'export const value=2',
      'lib.mjs': 'export * from "./a.mjs";export * from "./b.mjs"' };
    for (const bad of [
      'import {value} from "./lib.mjs"', 'import {missing} from "./a.mjs"',
      'import absent from "./a.mjs"', 'export {value} from "./lib.mjs"',
    ]) {
      check(false, moduleMarker + ';' + bad + ';mark()', files);
      const nested = { ...files, 'broken.mjs': bad };
      check(true, moduleMarker + ';await import("./broken.mjs").catch(e=>{if(e.name==="SyntaxError")mark()})', nested);
      check(false, moduleMarker + ';await import("./broken.mjs").then(mark,()=>{})', nested);
    }
    check(true, moduleMarker + ';import * as ns from "./lib.mjs";mark()', files);
    check(true, moduleMarker + ';import {value} from "./lib.mjs";mark()',
      { ...files, 'b.mjs': 'export {value} from "./a.mjs"' });
    for (const declaration of [
      'export let value=1', 'export var [value]=[1]', 'export class value{}',
      'export let {x:value}={x:1}', 'let value=1;export {value}',
    ]) check(true, moduleMarker + ';import {value} from "./lib.mjs";mark()', { 'lib.mjs': declaration });
    for (const [left, right] of [
      ['export {hostname as value} from "node:os"', 'export {hostname as value} from "node:os"'],
      ['export {default as value} from "./base.mjs"', 'export {Task as value} from "./base.mjs"'],
    ]) check(true, moduleMarker + ';import {value} from "./lib.mjs";mark()', { ...files,
      'a.mjs': left, 'b.mjs': right, 'base.mjs': 'export default class Task{};export {Task}' });
    check(false, moduleMarker + ';await import("./consumer.mjs").catch(mark)', { ...files,
      'a.mjs': 'export {value} from "external"', 'b.mjs': 'export {value} from "external"',
      'consumer.mjs': 'import {value} from "./lib.mjs"' });
    for (const other of ['export * from "./unknown.mjs"', 'export * from "./source.cjs"']) {
      check(false, moduleMarker + ';await import("./consumer.mjs").catch(mark)',
        { 'consumer.mjs': 'import {value} from "./lib.mjs"', 'lib.mjs': other, 'source.cjs': 'exports.value=1' });
    }
  });
});

describe('R33 startup activation after initialization failures', () => {
  it('retries a failed CommonJS initializer while retaining successful dependencies', () => {
    const job = 'try{require("./build.cjs")}catch{}' +
      'try{require("./build.cjs")}catch(e){if(e===2)require("node:os").hostname()}';
    const files = { 'state.cjs': 'module.exports={attempt:0}',
      'build.cjs': 'const state=require("./state.cjs");throw ++state.attempt' };
    for (const install of [true, false]) {
      assert.equal(check(true, job, files, 'main.cjs', install).parsedFiles, 3);
      check(false, job.replace('e===2', 'e===1'), files, 'main.cjs', install);
      check(false, job, { ...files, 'build.cjs': 'module.exports=2' }, 'main.cjs', install);
    }
  });

  it('retains an ESM failure across distinct importers and blocks their dependent statements', () => {
    const files = {
      'first.mjs': 'import "./shared.mjs"',
      'second.mjs': 'import "./shared.mjs";export const ready=true',
      'shared.mjs': 'await Promise.reject("unavailable")',
    };
    const source = moduleMarker + ';await import("./first.mjs").catch(()=>{});await import("./second.mjs")';
    check(true, source + '.catch(e=>{if(e==="unavailable")mark()})', files);
    check(false, source + '.then(mark,()=>{})', files);
    check(true, source + '.then(mark,()=>{})', { ...files, 'shared.mjs': 'await Promise.resolve(1)' });
  });
});

describe('R33 startup activation through promise settlement', () => {
  const source = (code: string) => moduleMarker + ';' + code;
  const methods = ['all', 'allSettled', 'any', 'race'];

  it('rejects on iterator failure without entering a synchronous catch in the caller', () => {
    for (const method of methods) {
      const run = 'function* steps(){yield 1;throw 2}try{Promise.' + method + '(steps())';
      check(true, source(run + '.catch(e=>{if(e===2)mark()})}catch{}'));
      check(false, source(run + '.then(mark,()=>{})}catch{mark()}'));
      check(true, source('Promise.' + method + '(null).catch(e=>{if(e.name==="TypeError")mark()})'));
      check(true, source('await Promise.' + method + '({a:1}).catch(e=>{if(e.name==="TypeError")mark()})'));
      check(false, source('Promise.' + method + '({a:1}).then(mark,()=>{})'));
      check(false, source('Promise.' + method + '({[key]:1}).catch(mark)'));
      check(false, source('Promise.' + method + '(external).catch(mark)'));
    }
  });

  it('distinguishes native await from APIs that call a replaced then method', () => {
    const start = 'const p=Promise.resolve(1);const alias=p;alias.then=()=>{};';
    for (const method of methods) {
      const code = 'Promise.' + method + '([p]).then(mark)';
      check(false, source(start + code));
      check(true, source('const p=Promise.resolve(1);' + code));
      check(false, source('const p=1;Promise.resolve=()=>new Promise(()=>{});' + code));
      check(false, source(start + '(async()=>{await Promise.' + method + '([p]);mark()})()'));
      check(true, source('const p=Promise.resolve(1);p.then=null;Promise.' + method +
        '([p]).catch(e=>{if(e.name==="TypeError")mark()})'));
    }
    for (const code of [
      'new Promise(ok=>ok(p)).then(mark)',
      '(async()=>p)().then(mark)',
      'Promise.resolve().then(()=>p).then(mark)',
      'p.finally(mark)',
      'Promise.reject(0).catch(()=>p).then(mark)',
    ]) check(false, source(start + code));
    check(true, source(start + 'if(await p===1)mark()'));
    check(true, source(start + 'if(await Promise.resolve(p)===1)mark()'));
    check(false, source('const p=Promise.reject(1);p.then=()=>{};p.catch(mark)'));
    for (const init of [start, 'const p=1;Promise.resolve=()=>new Promise(()=>{});']) {
      const report = analyzePackageTarball(archive(source(init + 'await Promise.all([p]);mark()')));
      assert.deepEqual(report.summary.startupAnalysis?.activities, []);
      assert.equal(report.summary.startupAnalysis?.deferredRuntimePaths, 1);
    }
  });

  it('continues iteration past a pending item and honors independent outcomes', () => {
    const start = 'const p=Promise.resolve(0);p.then=()=>{};';
    for (const method of methods) {
      check(true, source(start + 'function* jobs(){yield p;mark();yield 2}Promise.' + method + '(jobs())'));
      check(false, source(start + 'Promise.' + method + '([p]).then(mark,mark)'));
    }
    for (const method of ['race', 'any']) for (const list of ['[p,2]', '[2,p]'])
      check(true, source(start + 'Promise.' + method + '(' + list + ').then(x=>{if(x===2)mark()})'));
    check(true, source(start + 'Promise.all([p,Promise.reject(2)]).catch(x=>{if(x===2)mark()})'));
    check(false, source(start + 'Promise.allSettled([p,2]).then(mark)'));
  });

  it('does not complete a group before iteration ends or count an item twice', () => {
    const start = 'const p=Promise.resolve(0);p.then=ok=>{ok(1);ok(9)};';
    check(true, source(start + 'Promise.all([p,2]).then(([x,y])=>{if(x===1&&y===2)mark()})'));
    check(false, source(start + 'Promise.all([p,new Promise(()=>{})]).then(mark)'));
    check(true, source(start + 'Promise.race([0,p]).then(x=>{if(x===1)mark()})'));
    const fail = 'const p=Promise.resolve(0);p.then=ok=>{ok(1);throw 2};';
    check(true, source(fail + 'Promise.all([p]).catch(x=>{if(x===2)mark()})'));
    check(false, source(fail + 'Promise.race([p]).catch(mark)'));
  });

  it('throws synchronously on a non-callable then and rejects a broken finally cleanup', () => {
    const start = 'const p=Promise.resolve(1);p.then=null;';
    for (const method of ['catch', 'finally']) {
      const call = start + 'try{p.' + method + '(()=>{});';
      check(false, source(call + 'mark()}catch{}'));
      check(true, source(call + '}catch(e){if(e.name==="TypeError")mark()}'));
    }
    check(true, source(start + 'Promise.resolve(1).finally(()=>p).catch(e=>{if(e.name==="TypeError")mark()})'));
  });

  it('adopts inherited and replaced then methods with their receiver and first settlement', () => {
    for (const value of [
      'class Step { id=2; then(done,fail){done(this.id);fail(1)} }const step=new Step()',
      'const step=Promise.resolve(0);step.id=2;step.then=function(done,fail){done(this.id);fail(1)}',
    ]) {
      const chain = value + ';new Promise(ok=>ok(step))';
      check(true, source(chain + '.then(x=>{if(x===2)mark()})'));
      check(false, source(chain + '.then(x=>{if(x!==2)mark()},mark)'));
    }
    check(false, source('class Step {then(){}} Promise.resolve(new Step()).then(mark)'));
    check(true, source('class Step {then(){}} const item=new Step();item.then=null;Promise.resolve(item).then(mark)'));
  });

  it('isolates replacement methods on independent import promises', () => {
    check(true, source('const one=import("./lib.mjs");one.then=()=>{};import("./lib.mjs").then(mark)'),
      { 'lib.mjs': 'export const version=1' });
  });

  it('shares a single module evaluation and assimilates its exported then separately per import', () => {
    const files = { 'count.mjs': 'let count=0;export function then(resolve){resolve(++count)}' };
    const serial = 'await import("./count.mjs");const second=await import("././count.mjs");';
    check(true, source(serial + 'if(second===2)mark()'), files);
    check(false, source(serial + 'if(second===1)mark()'), files);
    const parallel = 'const [a,b]=await Promise.all([import("./count.mjs"),import("./count.mjs")]);';
    check(true, source(parallel + 'if(a+b===3)mark()'), files);
    check(false, source(parallel + 'if(a===b)mark()'), files);
    const failOnce = { 'count.mjs': 'let retry=false;export function then(resolve){if(retry)resolve(2);retry=true;throw 1}' };
    check(true, source('await import("./count.mjs").catch(()=>{});if(await import("./count.mjs")===2)mark()'), failOnce);
  });

  it('reads then accessors once, before advancing the input iterator', () => {
    const run = 'let reads=0;const entry={get then(){reads++; return done=>done(2)}};' +
      'function* steps(){yield entry;yield reads}const task=Promise.all(steps());';
    check(true, source(run + 'if(reads===1)mark()'));
    check(true, source(run + 'task.then(([x,y])=>{if(x===2&&y===1)mark()})'));
    check(false, source(run + 'task.then(([,y])=>{if(y===0)mark()})'));
    const failed = 'Promise.resolve({get then(){throw 1}})';
    check(true, source(failed + '.catch(e=>{if(e===1)mark()})'));
    check(false, source('try{' + failed + '.then(mark,()=>{})}catch{mark()}'));
  });
});

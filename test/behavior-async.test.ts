import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzePackageTarball, scanPackageTarball } from '../src/scanner/package-content.js';
import { importExample } from './helpers/embedded-fixture.js';
import { makeTarball } from './helpers/package-tarball.js';

// Scanner inputs only. hit() contains the existing inert constant-export fixture.
// For each pair the n=1 program reaches it, while the n=0 program does not.
const pairs = {
  'late binding':'let x=!n; Promise.resolve().then(()=>{if(x)hit()});x=n',
  'post registration':'Promise.resolve().then(()=>{if(x)hit()});const x=n',
  'exit':'Promise.resolve(1).then(hit); if(!n)process.exit(0)',
  'separate chain':'let x=!n;Promise.resolve().then(()=>1).then(()=>{if(x)hit()});Promise.resolve().then(()=>x=n)',
  'shared chain':'const p=Promise.resolve(n);let x=false;p.then(v=>{x=v});p.then(()=>{if(x)hit()})',
  'ordinary value':'Promise.resolve(n).then(undefined).then(x=>{if(x)hit()})',
  'throw':'Promise.resolve(n).then(x=>{if(x)throw x;return x}).catch(x=>{if(x)hit()})',
  'reject handler':'Promise.reject(n).then(null,v=>{if(v)hit()})',
  'return promise':'Promise.resolve(n).then(v=>Promise.reject(v)).then(()=>hit(),e=>{if(e)hit()})',
  'first settlement':'new Promise((ok,fail)=>{fail(n);ok(1)}).catch(x=>{if(x)hit()})',
  'executor throws':'new Promise(()=>{throw n}).catch(x=>{if(x)hit()})',
  'settled executor throws':'new Promise(ok=>{ok(n);throw 1}).then(x=>{if(x)hit()},hit)',
  'assimilation':'new Promise(ok=>ok(Promise.resolve(n))).then(x=>{if(x)hit()})',
  'late resolution':'let accept;const p=new Promise(ok=>{accept=ok});p.then(x=>{if(x)hit()});accept(n);accept(1)',
  'callback completion':'new Promise(ok=>setImmediate(ok,n)).then(x=>{if(x)hit()})',
  'pending':'new Promise(ok=>{if(n)ok()}).finally(hit)',
  'finally success':'Promise.resolve(n).finally(()=>1).then(x=>{if(x)hit()})',
  'finally failure':'Promise.reject(n).finally(()=>0).catch(x=>{if(x)hit()})',
  'finally throw':'Promise.resolve(1).finally(()=>{throw n}).then(hit,x=>{if(x)hit()})',
  'finally reject':'Promise.resolve(1).finally(()=>Promise.reject(n)).then(hit,x=>{if(x)hit()})',
  'all':'Promise.all([1,Promise.resolve(n)]).then(([a,b])=>{if(a&&b)hit()})',
  'all fail':'Promise.all([1,Promise.reject(n)]).then(hit,x=>{if(x)hit()})',
  'allSettled':'Promise.allSettled([Promise.reject(n),1]).then(([a,b])=>{if(a.status==="rejected"&&a.reason&&b.value)hit()})',
  'all empty':'Promise.all([]).then(xs=>{if(!xs.length&&n)hit()})',
  'any':'Promise.any([Promise.reject(1),n,1]).then(x=>{if(x)hit()})',
  'race':'Promise.race([Promise.resolve(n),1]).then(x=>{if(x)hit()})',
  'race reject':'Promise.race([Promise.reject(n),1]).then(hit,x=>{if(x)hit()})',
  'resolve nested':'Promise.resolve(Promise.resolve(n)).then(x=>{if(x)hit()})',
  'async rejects':'(async()=>{throw n})().then(hit,x=>{if(x)hit()})',
  'async suspension':'let x=!n;(async()=>{await 1;if(x)hit()})();x=n',
  'async function':'async function run(x){let y=await Promise.resolve(x);if(y)hit()}run(n)',
  'async catch':'(async()=>{try{await Promise.reject(n);hit()}catch(err){if(err)hit()}})()',
  'async multiple':'let x=!n;(async()=>{await 1;await 2;if(x)hit()})();queueMicrotask(()=>x=n)',
  'async then':'(async()=>{const x=await Promise.resolve(n).then(x=>x+1); if(x===2)hit()})()',
  'async array':'(async()=>{const [x,y]=await Promise.all([n,1]);if(x&&y)hit()})()',
  'async nested':'(async()=>{if((await (await Promise.resolve([n]))[0])===1)hit()})()',
  'async pending':'(async()=>{await new Promise(ok=>{if(n)ok()});hit()})()',
  'async loop':'(async()=>{for(const v of [n,0]) if(await Promise.resolve(v))hit()})()',
  'async finally':'(async()=>{try{await Promise.resolve(0)}finally{if(n)hit()}})()',
  'async before await':'let x=n;(async()=>{if(x)hit();await 1})();x=!n',
  'async sync exit':'(async()=>{await 1;hit()})();if(!n)process.exit(0)',
  'micro ordering':'let x=!n;queueMicrotask(()=>x=n);Promise.resolve().then(()=>{if(x)hit()})',
  'micro nested':'let x=!n;Promise.resolve().then(()=>queueMicrotask(()=>{if(x)hit()}));queueMicrotask(()=>x=n)',
  'next tick':'process.nextTick(x=>{if(x)hit()},n)',
  'next tick before timer':'let x=!n;setImmediate(()=>{if(x)hit()});process.nextTick(()=>x=n)',
  'micro before timer':'let x=!n;setImmediate(()=>{if(x)hit()});queueMicrotask(()=>x=n)',
  'timer cancellation':'const id=setTimeout(hit,1);if(!n)clearTimeout(id)',
  'immediate cancellation':'const id=setImmediate(hit);if(!n)clearImmediate(id)',
  'cancel from microtask':'const id=setTimeout(hit,1);Promise.resolve().then(()=>{if(!n)clearTimeout(id)})',
  'timer resolved':'const h=setTimeout(()=>{},1);let x=!n;setImmediate(()=>{if(x)hit()});x=n;clearTimeout(h)',
};

function archive(source: string, extension = 'cjs', install = true) {
  const name = 'entry.' + extension;
  const manifest = install ? { scripts: { postinstall: 'node ' + name } } : { main: name };
  return makeTarball([
    { path: 'package/package.json', content: JSON.stringify(manifest) },
    { path: 'package/' + name, content: 'function hit(){\n' + importExample + '\n}\n' + source },
  ]);
}
const alerted = (report: ReturnType<typeof analyzePackageTarball>) =>
  report.findings.some(f => f.ruleId === 'content-startup-embedded-code');
function check(source: string, expected: boolean, extension = 'cjs', install = true) {
  const result = analyzePackageTarball(archive(source, extension, install));
  const info = result.summary.startupAnalysis!;
  assert.equal(result.summary.status, 'complete');
  assert.equal(info.parsedFiles, 1, source);
  assert.deepEqual(info.reviews, [], source);
  assert.equal(info.deferredRuntimePaths, 0, source);
  assert.equal(alerted(result), expected, source);
}

describe('bounded promise continuations and startup callbacks', () => {
  for (const [name, code] of Object.entries(pairs)) {
    it(name, () => {
      for (const extension of ['cjs', 'mjs']) for (const install of [true, false]) for (const n of [1, 0])
        check('const n=' + n + ';\n' + code, n === 1, extension, install);
    });
  }

  it('drains ticks before a CJS microtask turn but after an ESM microtask turn', () => {
    const code = 'let x=false;queueMicrotask(()=>{if(x)hit()});process.nextTick(()=>x=true)';
    check(code, true);
    check(code, false, 'mjs');
    const nested = 'let x=false;queueMicrotask(()=>{process.nextTick(()=>{if(x)hit()});queueMicrotask(()=>x=true)})';
    for (const ext of ['mjs', 'cjs']) check(nested, true, ext);
  });

  it('tracks the first resolution, including an adopted pending value and an explicit then method', () => {
    for (const code of [
      'const a=Promise.resolve(0);if(Promise.resolve(a)===a)hit()',
      'new Promise(done=>done(new Promise(accept=>setImmediate(accept,1)))).then(x=>{if(x)hit()})',
      'Promise.resolve({x:1,then(ok){ok(this.x)}}).then(n=>{if(n)hit()})',
      'Promise.resolve({then(ok,bad){bad(1);ok(0)}}).catch(n=>{if(n)hit()})',
      'Promise.any([]).catch(e=>{if(e.name==="AggregateError"&&!e.errors.length)hit()})',
      'Promise.all(new Set([Promise.resolve(1),2])).then(([x,y])=>{if(x+y===3)hit()})',
      'Promise.resolve(1).then({}).catch(hit).then(n=>{if(n)hit()})',
      'const p=Promise.resolve(0).then(()=>p);p.catch(hit)',
      'const t=require("node:timers");t.setImmediate(hit)',
    ]) check(code, true);
  });

  it('keeps detached methods, shadowing, unresolved branches and canceled tasks inactive', () => {
    for (const code of [
      'Promise.race([]).finally(hit)', 'Promise.resolve(0).catch(hit)',
      'const p=Promise.reject(0);p.then(hit).catch(()=>{})',
      'Promise.all([new Promise(()=>{}),1]).then(hit)',
      'new Promise((a,b)=>{a(new Promise(()=>{}));b(1)}).catch(hit)',
      'new Promise((a,b)=>{if(external)b(1);a(1)}).then(hit)',
      'Promise.resolve({then(){}}).then(hit)',
      'new Promise(done=>done(0)).then(()=>{throw 1}).then(hit)',
      'async function later(){await 1;hit()}',
      'const p=Promise.resolve(1);p.then=()=>{};p.then(hit)',
      'const p=Promise.resolve(1);const then=p.then;then(hit)',
      'const resolve=Promise.resolve;resolve(1).then(hit)',
      'const Promise={resolve(){return {then(){}}}};Promise.resolve(1).then(hit)',
      'const timer=setTimeout(hit,5);const alias=timer;clearTimeout(alias)',
      'const timer=setInterval(hit,5);clearInterval(timer)',
      'const {setImmediate,clearImmediate}=require("timers");const timer=setImmediate(hit);clearImmediate(timer)',
      'const timer=setImmediate(hit);if(external)clearImmediate(timer)',
      'process.nextTick(()=>process.exit(0));queueMicrotask(hit)',
      'require("https").get("https://fixture.invalid",hit);process.exit(0)',
    ]) check(code, false);
  });

  it('suspends inside expressions, iterator loops and try blocks without repeating side effects', async () => {
    for (const code of [
      'let k=0;const a=[++k,await 1,++k];if(k===2&&a[2]===2)hit()',
      'const x={}; x[await "key"]=await 7; if(x.key===7)hit()',
      'const {a=await 2}={};if(a===2)hit()',
      'for await (const [x] of [Promise.resolve([0]),[1]])if(x)hit()',
      'try{for await(const item of [Promise.reject(1)]){}}catch(e){if(e)hit()}',
      'try { await Promise.reject(2) } catch(e) { if(e===2)hit() }',
      'const f=async()=>{try{return await Promise.reject(1)}finally{return 2}};if(await f()===2)hit()',
      'let value=0;const job=Promise.resolve().then(()=>value=3);await job;if(value===3)hit()',
    ]) check(code, true, 'mjs');
    const tar = archive('const x=await Promise.resolve(1);if(x)hit()', 'mjs');
    assert.deepEqual(await scanPackageTarball(tar), analyzePackageTarball(tar));
  });

  it('never turns interpreter limits into rejected input promises or executes a suspended tail', () => {
    for (const code of [
      'function again(){Promise.resolve().then(again).catch(hit)}again()',
      'function again(){queueMicrotask(again)}again();setImmediate(hit)',
      'const t={then(ok){ok(t)}};Promise.resolve(t).catch(hit)',
      'await new Promise(()=>{});hit()',
      'Promise.all(Array.from("12345678901234567")).then(hit)',
    ]) {
      const result = analyzePackageTarball(archive(code, 'mjs'));
      assert.equal(alerted(result), false, code);
      assert.equal(result.summary.startupAnalysis?.reviews[0]?.reason, 'analysis-limit', code);
    }
  });
});

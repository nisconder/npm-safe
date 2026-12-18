import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzePackageTarball } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';
import { importExample } from './helpers/embedded-fixture.js';

const marker = 'function hit() {\n' + importExample + '\n}\n';
function scan(code: string) {
  return analyzePackageTarball(makeTarball([
    { path: 'package/package.json', content: JSON.stringify({ main: 'case.mjs' }) },
    { path: 'package/case.mjs', content: marker + code },
  ]));
}

const cases = [
  ['parameter defaults and rest', 'function f(v = hit, ...rest) { rest[0] && v() } f(undefined, $)', 'true', 'false'],
  ['object rest', 'const {drop,...rest} = {drop:hit, keep:$}; rest.keep?.()', 'hit', 'null'],
  ['array pattern defaults', 'const [,cb = hit] = [1,$]; cb?.()', 'undefined', 'null'],
  ['computed members', 'let f; ({["run"]:f}={run:$}); f?.()', 'hit', 'null'],
  ['nested receiver', 'const obj = {ok:$, nested() { (()=>this.ok && hit())() }}; obj.nested()', 'true', 'false'],
  ['bound receiver', 'function f(x){if (this.v===x)hit()} const cb=f.bind({v:1}); cb.call({v:0},$)', '1', '0'],
  ['indirect invocation', 'const g = (v,cb) => v && cb(); g.apply(null,[$, hit])', 'true', 'false'],
  ['reflect', 'Reflect.apply((cb, v)=>v && cb(), null, [hit, $])', 'true', 'false'],
  ['arrow lexical arguments', 'function f(){return ()=>arguments[0]?.()} f($)()', 'hit', 'null'],
  ['partial application', 'const g=(v,cb)=>v && cb(); [hit].forEach(g.bind(null,$))', 'true', 'false'],
  ['spread', 'const src=[$,hit]; ((ok, cb)=>ok&&cb())(...src)', 'true', 'false'],
  ['short-circuit', 'const o=$; o?.nested.hit(hit())', '{nested:{hit(){}}}', 'null'],
  ['nullish coalescing', 'const cb = ($) ?? hit; cb()', 'null', '()=>{}'],
  ['default has side effects', 'function f({x=hit()}){} f({x:$})', 'undefined', '0'],
  ['logical write', 'let ready=$; ready ||= hit()', 'false', 'true'],
  ['fallthrough', 'switch($){case 0: break; case 1: case 2: hit(); break; default: break}', '1', '0'],
  ['loop-local bindings', 'const f=[];for(let i=0;i<3;i++) f.push(()=>{if(i===1)hit()}); f[$]()', '1', '2'],
  ['loop jumps', 'for(const [k,v] of Object.entries({a:1,b:2})){if(k==="a")continue;if(v===$)break;hit()}', '1', '2'],
  ['finite while', 'let i = $;while(i-- > 0)if(i===1)hit()', '2', '1'],
  ['do while', 'let i=$;do { if(++i===2)hit() } while(false)', '1', '0'],
  ['find index', 'if([2,4].findIndex(v=>v===4)===$)hit()', '1', '0'],
  ['short circuiting callbacks', '[1,2].some(i=>{ if(i===$)return true; if(i===2)hit() })', '3', '1'],
  ['bounded fold', 'const v=[2,3].reduce((a,b)=>a*b,1); if(v===$)hit()', '6', '5'],
  ['chained transforms', '[1,2,3].filter(i=>i%2===0).flatMap(v=>[v+1]).forEach(v=>{if(v===$)hit()})', '3', '2'],
  ['predicate result', 'if (Array.from([1,2], n=>n+1).every(n=>n<=$))hit()', '3', '2'],
  ['function-local var', 'function f(k){var cb; if(k){var cb=hit} return cb} f($)?.()', 'true', 'false'],
  ['re-entry', 'function recur(i){ if(i===0)return hit(); if(i<0)return; recur(i-1) } recur($)', '3', '-1'],
  ['caught abrupt completion', 'try { if($)throw 2; } catch (v){if(v===2)hit()} finally{}', 'true', 'false'],
  ['early return', 'function f(ok){try{if(!ok)return}finally{} hit()} f($)', 'true', 'false'],
  ['merged records', 'const f=Object.assign({cb:hit}, {cb:$}); f.cb?.()', 'hit', 'null'],
  ['known selection', 'if(Object.values({a:1,b:2}).includes($))hit()', '2', '0'],
  ['presence versus get', 'const obj={get x(){hit()}}; $', 'const {x}=obj', 'Object.keys(obj)'],
  ['deletion bypasses get', 'const obj={get x(){hit()}}; $', 'void obj.x', 'delete obj.x'],
  ['computed get with receiver', 'const obj={ok:$,get ["value"](){return this.ok}};if(({...obj}).value)hit()', 'true','false'],
  ['setter dispatch', 'const obj={set active(x){if(x)hit()}}; obj.active=$', '1','0'],
  ['no implicit read on write', 'const obj={get x(){hit()},set x(v){}}; obj.x $ 1', '+=','='],
  ['derived method', 'class A{m(){if(this.y)hit()}} class B extends A{m(){super.m()}}const b=new B;b.y=$;b.m()', '1','0'],
  ['inherited constructor', 'class A{constructor(x){this.x=x}}class B extends A{get test(){return this.x}}if(new B($).test)hit()', 'true','false'],
  ['explicit super', 'class A{constructor(x){this.x=x}}class B extends A{constructor(){super($)}}if(new B().x)hit()', 'true','false'],
  ['overridden prototype', 'class A{run(){hit()}} class B extends A{};const b=new B;$;b.run()', 'void 0','A.prototype.run=()=>{}'],
  ['class expression', 'const Item=class{static make(){return new Item()} get live(){return $}};if(Item.make().live)hit()', '1','0'],
  ['instanceof', 'class A{};class B extends A{};if(new $() instanceof B)hit()', 'B','A'],
  ['labeled block', 'exit:{if($)break exit;hit()}', 'false','true'],
  ['labeled continue', 'let x=0; outer:for(let i of [0,1]){for(let j of [0]){if(!i)continue outer; x+=1}} if(x===$)hit()', '1','2'],
  ['jump through finally', 'let x=0;out:for(;;){try{break out}finally{x++}} if(x===$)hit()', '1','0'],
  ['get map by identity', 'const k={};const m=new Map([[k,hit]]);m.get($)?.()', 'k','{}'],
  ['map update through alias', 'const m=new Map([[1,hit]]), a=m; a.set(1,$); m.get(1)()', 'hit','()=>{}'],
  ['set uses SameValueZero', 'const m=new Set([NaN,-0,0,Number("NaN"),$]);if(m.size===2)hit()', '0','null'],
  ['set mutation', 'const m=new Set([0]);m.add(1).delete($);if(m.has(0))hit()', '1','0'],
  ['keyed callback', 'new Map([[0,$]]).forEach((v,k)=>{if(!k&&v)hit()})', 'true','false'],
  ['iterated entries', 'for (const [k,v] of new Map([[false,1],[true,2]]))if(k&&v===$)hit()', '2','1'],
  ['numeric conversion', 'const f=Number($);if(Number.isNaN(f)&&f!==f&&Object.is(f,NaN))hit()', '"?"','""'],
  ['fractional math', 'if(Math.min(...[.75,Number($)])===1/2)hit()', '".5"','"1"'],
  ['signed zero', 'if(Object.is(-0,Number($)))hit()', '"-0"','"0"'],
  ['caught message', 'try{throw TypeError($)}catch({message,name}){if(name==="TypeError"&&message==="0")hit()}', '0','null'],
  ['yield input', 'function* g(){const go=yield 1;if(go)hit()}const it=g();it.next();it.next($)', 'true','false'],
  ['yield result', 'function* g(){yield 1;return 2}const it=g(); it.next();const r=it.next(); if(r.done&&r.value===$)hit()', '2','1'],
  ['iterator cancellation', 'function* g(){yield;hit()} const it=g();it.next(); it.$();it.next()', 'next','return'],
  ['iterator alias', 'function* g(){yield 0;hit()} const it=g(), other=$;it.next();other.next()', 'it','g()'],
  ['lazy local hoist', 'function* g(){yield 1;call();function call(){hit()}} const it=g();it.next();$', 'it.next()','it.return()'],
] as const;

describe('bounded synchronous initialization', () => {
  for (const [name, snippet, yes, no] of cases) {
    it(name, () => {
      for (const [value, expected] of [[yes, true], [no, false]] as const) {
        const result = scan(snippet.replace('$', value));
        assert.equal(result.summary.status, 'complete');
        assert.equal(result.summary.startupAnalysis?.parsedFiles, 1);
        assert.equal(result.findings.some(f => f.ruleId === 'content-startup-embedded-code'), expected, name + ' ' + value);
      }
    });
  }

  it('rejects unproven defaults, detached receivers, shadowed names and stale aliases', () => {
    for (const code of [
      'const {x=hit}=external; x?.()',
      'function f(x=hit){x()} f(external)',
      'function f(x=hit){x()}',
      'const obj={ok:true,run(){if(this.ok)hit()}};const cb=obj.run;cb()',
      'const cb=[1].forEach;cb(hit)',
      'const x={cb:hit}; const y=x; Reflect.set(y,"cb",()=>{}); x.cb()',
      'const x={cb:hit}; if(external)x.cb=()=>{};x.cb()',
      'function f(hit){hit()} f(()=>{})',
      'function f(undefined){const cb=undefined ?? hit;cb()} f(()=>{})',
      'const f=()=>hit(); f.call=()=>{}; f.call(null)',
      'const item = {cb:hit,...external}; item.cb()',
      'const cb = null; cb?.(hit())',
      'external?.(hit())',
      'const x={cb:hit};external(x); x.cb?.()',
      'const x={cb:hit}; if(external)Object.assign(x,patch); x.cb?.()',
      'const x=[hit]; external(x); x[0]()',
      'const a=[]; a.every(hit)',
      'const a=[]; a.reduce(hit, 1)',
      'const a=[0]; a.reduce(hit)',
      'const a={get run(){hit()}}; void ("run" in a); Object.hasOwn(a,"run")',
      'const a={get run(){hit()}}; a[key]=null; a.run',
      'const a={get x(){hit()},x:2};void a.x',
      'const a=new Map([[1,hit]]);a.set(external,()=>{});a.get(1)?.()',
      'const a=new Map([[1,hit]]);if(external)a.clear();a.get(1)?.()',
      'const a=new Map([[1,hit]]);const get=a.get;get(1)?.()',
      'const a=new Set([1]);external(a);if(a.size===1)hit()',
      'const Math={max(){return false}};if(Math.max(1,2))hit()',
      'const Number=v=>0;if(Number.isNaN("abc"))hit()',
      'if(Object.is(external,external))hit()',
      'if(new Set([external]).size===1)hit()',
      'function* g(){hit()} const n=g().next;n()',
      'function* g(){hit()} const i=g();i.return();i.next()',
      'function* g(){yield 1;hit()} const i=g();if(external)i.next();i.next()',
      'class A{m(){hit()}} const a=new A;external(a);a.m()',
      'class A{m(){hit()}} const a=new A; if(external)a.m=()=>{};a.m()',
      'class A{m(){hit()}} class B extends A{m(){}} new B().m()',
      'const a=new Map([[0,hit]]);a.get=()=>()=>{};a.get(0)()',
      'function* g(){yield 1;hit()} const i=g();i.next();try{i.throw(1)}catch{}i.next()',
      'function f(){throw 1} f();hit()',
    ]) assert.equal(scan(code).findings.some(f => f.ruleId === 'content-startup-embedded-code'), false, code);
  });
});

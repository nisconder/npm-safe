import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { StartupSources } from '../src/scanner/behavior/archive.js';
import { importExample } from './helpers/embedded-fixture.js';

const file = 'package/sample.mjs';
const directory = new Map([[file,'file'],['package/package.json','file']]);
function inspect(source: string) {
  const sources = new StartupSources();
  sources.observe(file, 'function mark(){\n' + importExample + '\n}\n' + source);
  const { findings, summary } = sources.analyze('package',directory,[['module',file]],()=> 'module');
  return { hit: [...findings].some(f=>f.ruleId === 'content-startup-embedded-code'), ...summary };
}

const cases = [
  ['later element written by callback', 'const a=[0,1];a.map((v,i)=>{if(!i)a[1]=$;else if(v)mark()})', '1','0'],
  ['later element removed by callback', 'const a=[0,mark];a.forEach((v,i)=>{if(!i)$;else v()})','void 0','delete a[1]'],
  ['elision vs present undefined', '[$,0].forEach((v,i)=>{if(!i)mark()})','undefined',''],
  ['index beyond the old length', 'const a=[];a[2]=mark;if(a.length===$)a[2]()','3','2'],
  ['shortened length', 'const a=[mark];a.length=$;a[0]?.()','1','0'],
  ['iterator sees append', 'const a=[1];for(const x of a){if(x===1)a.push($);if(x===2)mark()}','2','3'],
  ['shared cursor', 'const i=[0,1].values();const j=i; $; if(i.next().value)mark()','j.next()','void 0'],
  ['map value overwritten after iterator creation', 'const m=new Map([[1,1]]);const i=m.values();m.set(1,$);if(i.next().value)mark()','1','0'],
  ['generator is consumed once', 'function* g(){yield mark}const i=g();$;[...i][0]?.()','void 0','Array.from(i)'],
  ['default destructuring closes the generator', 'function* g(){yield 0;mark()}const i=g();const [$]=i;i.next()','x,...rest','x'],
  ['a generator return value is not a yielded item', 'function* g(){ $ mark }const [x]=g();x?.()','yield','return'],
  ['break cancels the tail', 'function* g(){yield 1;mark()}for(const x of g()){if($)break}','false','true'],
  ['delegation propagates next input', 'function* g(){const x=yield 1;if(x)mark()}function* f(){yield* g()}const i=f();i.next();i.next($)','1','0'],
  ['short circuit find in reverse', '[1,0].findLast(v=>{if(v)mark();return $})','false','true'],
  ['key order with live getters', 'const obj={get a(){this.b=$;return 0},b:1};if(Object.values(obj)[1])mark()','1','0'],
  ['spread with a deletion', 'const obj={get a(){$;return 1},b:mark};({...obj}).b?.()','void 0','delete this.b'],
  ['object rest after getter', 'const {a,...o}={get a(){this.b=$},b:1};if(o.b)mark()','1','0'],
  ['literal prototype key', 'const obj=Object.fromEntries([["__proto__",$]]);obj["__proto__"]?.()','mark','null'],
  ['update through getter and setter', 'const a={get n(){return $},set n(x){if(x===3)mark()}};a.n++','2','1'],
  ['postincrement uses old value', 'const a={n:2};if(a.n++===$)mark()','2','3'],
  ['constructor receives the new object', 'function T(x){this.k=x}new T($).k?.()','mark','null'],
  ['constructor explicitly returns an object', 'function T(){this.k=mark;return {k:$}}new T().k?.()','mark','null'],
  ['field runs only on construction', 'class A{value=mark()} $','new A','void A'],
  ['derived own initializer follows super', 'class A{v=$}class B extends A{ok=this.v;constructor(){super();this.v=0}}if(new B().ok)mark()','1','0'],
  ['static initializers are ordered', 'class A{static v=$;static{if(this.v)this.x=mark}static v=0}A.x?.()','1','0'],
  ['private slots are per object', 'class T{#v;constructor(v){this.#v=v}get x(){return this.#v}}const a=new T(mark),b=new T(null);$.x?.()','a','b'],
  ['private and public names cannot alias', 'class T{#v=$;get x(){return this.#v}}const t=new T;t["#v"]=mark;t.x?.()','mark','null'],
  ['private names are lexical', 'class A{#x=$;get v(){return this.#x}}class B extends A{#x=mark}new B().v?.()','mark','null'],
  ['native numeric conversion', 'if(Number.isSafeInteger(Math.trunc(Number($))))mark()','"1.5"','"x"'],
  ['unicode code points vs code units', 'if([..."🔸"].length===$)mark()','1','2'],
  ['numeric and lexical comparisons', 'if(($) < "2")mark()','"10"','10'],
] as const;

describe('collection, iterator and class semantics', () => {
  for (const [name, body, yes, no] of cases) it(name, () => {
    for (const [arg, hit] of [[yes, true], [no, false]] as const) {
      const source = body.replace('$', arg), result = inspect(source);
      assert.equal(result.parsedFiles, 1, source);
      assert.equal(result.deferredRuntimePaths, 0, source);
      assert.equal(result.hit, hit, source);
    }
  });
  it('bounds reentry, recursive construction, expanding loops and unresolved writes', () => {
    for (const source of [
      'function* g(){yield* i}const i=g();[...i];mark()',
      'class A{x=new A}new A;mark()',
      'for(;;){}mark()',
      'function* g(){yield 0}const i=g();if(external)i.next();for(const v of i)mark()',
      'const a=[mark];a.length=external;a[0]?.()',
      'const a=[mark];if(external)a.reverse();a[0]?.()',
      'const a=[mark];a[external]=0;a[0]?.()',
      'const t=new Map([[0,mark]]);t.set(external,0);t.values().next().value?.()',
      'const Math={floor(){return 0}};if(Math.floor(1))mark()',
      'const Number={isInteger(){return false}};if(Number.isInteger(1))mark()',
      'const x=Reflect.get({k:mark},external);x?.()',
      'const t=new Set([mark]);const i=t.values();external(i);i.next().value?.()',
    ]) assert.equal(inspect(source).hit, false, source);
  });
});

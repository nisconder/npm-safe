import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzePackageTarball } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

const prelude = [
  'const os=require("node:os"),axios=require("axios");',
  'const a=os.hostname(), b=os.userInfo().username, pair={a,b};',
  'const url="https://example.invalid/demo", post=body=>fetch(url,{method:"POST",body});',
  'const q=new URLSearchParams(pair), u=new URL(url), h=new Headers(pair);',
].join('\n') + '\n';
function check(code: string) {
  const scan = analyzePackageTarball(makeTarball([
    { path:'package/package.json',content:'{"main":"sample.cjs"}' },
    { path:'package/sample.cjs',content:prelude+code },
  ]));
  const info = scan.summary.startupAnalysis!;
  assert.equal(info.parsedFiles,1,code);
  const hit = scan.findings.find(x=>x.ruleId === 'content-startup-data-flow');
  assert.doesNotMatch(JSON.stringify([info,hit]),/example\.invalid|demo|X-Trace|tokenValue/);
  return { info, flow:hit?.startupFlow };
}
function pairs(prefix: string, rows: [string,string][]) {
  for (const [yes,no] of rows) {
    const a = check(prefix+yes), b = check(prefix+no);
    assert.deepEqual(a.flow?.inputs.map(x=>x.kind).sort(),['account','hostname'],yes);
    assert.equal(b.flow,undefined,no);
    assert.equal(a.info.deferredRuntimePaths + b.info.deferredRuntimePaths,0,yes+' / '+no);
  }
}

describe('request parameters and live aliases', () => {
  it('tracks string form fields on fetch and separates plain object conversions', () => {
    pairs('const p=new FormData(),ref=p;ref.append("k",a);p.append("k",b);',[
      ['post(p)','ref.set("k",b);post(p)'],
      ['post(p.getAll("k").join(","))','post(p.get("k"))'],
      ['post(new URLSearchParams(p))','post(String(p))'],
      ['post(Array.from(p.values()).join())','post(JSON.stringify(p))'],
      ['post(JSON.stringify([...p]))','post(JSON.stringify({p}))'],
      ['ref.delete("K");post(p)','ref.delete("k");post(p)'],
      ['p.append("y","ok");if(p.has("k"))post(p)','if(p.has("K"))post(p)'],
      ['const x=p.getAll("k");p.set("k",a);post(x.join())','ref.delete(key);post(p)'],
      ['queueMicrotask(()=>post(p))','queueMicrotask(()=>post(p));p.set("k",b)'],
      ['post(p);ref.delete("k")','if(flag)ref.delete("k");post(p)'],
      ['post(p)','p.append("third","plain","filename");post(p)'],
      ['post(p)','const send=p.append; const x=new FormData();send("k",a);x.append("y",b);post(x)'],
    ]);
    pairs('const {FormData:F,fetch:send}=require("undici");const p=new F();p.set("a",a);p.set("b",b);',[
      ['send(url,{method:"POST",body:p})','send(url,{method:"GET",body:p})'],
      ['send(url,{method:"PUT",body:p})','send(url,{method:"head",body:p})'],
      ['post(p)','post(new FormData(pair))'],
    ]);
  });

  it('folds headers before iteration and observes later mutations through live cursors', () => {
    pairs('h.append("A",b);',[
      ['post(h.values().next().value)','post(h.keys().next().value)'],
      ['const [first]=h;post(first[1])','const [first]=h;post(first[0])'],
      ['post(new URLSearchParams(h))','post(JSON.stringify(h))'],
      ['const i=h.values();post(i.next().value)','const i=h.values();h.set("a",a);post(i.next().value)'],
      ['const out=[];h.forEach(v=>out.push(v));post(out.join())','h.delete("A");post(Array.from(h.values()).join())'],
    ]);
    pairs('const p=new Headers([["Set-Cookie",a],["set-cookie",b]]);',[
      ['post(Array.from(p.values()).join())','post(p.values().next().value)'],
    ]);
  });

  it('does not decide presence after an unresolved conditional query deletion', () => {
    const src='q.delete("a","maybe");';
    for (const gate of ['q.size===1','!q.has("a")','q.get("a")===null','q.toString()===""'])
      assert.equal(check(src+'if('+gate+')post(JSON.stringify(pair))').flow,undefined,gate);
    assert.ok(check(src+'q.set("a",a);if(q.has("a"))post(q)').flow);
  });

  it('tracks URLSearchParams snapshots, duplicate keys and active fields', () => {
    pairs('const ref=q;',[
      ['ref.set("x","fixed");post(q)','ref.set("a","fixed");post(q)'],
      ['ref.append("b","fixed");post(q.toString())','ref.delete("b");post(q.toString())'],
      ['const c=new URLSearchParams(q);ref.delete("a");post(c)','const c=new URLSearchParams(q);ref.delete("a");post(q)'],
      ['const x=q.toString();ref.delete("b");post(x)','ref.delete("b");const x=q.toString();post(x)'],
      ['pair.a="public";post(q)','pair.a="public";post(new URLSearchParams(pair))'],
      ['ref.delete("unrelated");axios.get(url,{params:q})','ref.delete("a");axios.get(url,{params:q})'],
      ['q.set("c","X");q.delete("c","Y");if(q.has("c","X"))post(q)','q.set("c","X");q.delete("c","X");if(q.has("c"))post(q)'],
      ['q.set("b",b);if(q.size===2)post(q)','q.append("b",b);if(q.size===2)post(q)'],
      ['post(String(q))','post(JSON.stringify(q))'],
      ['const {URLSearchParams:P}=require("node:url");post(new P(pair))','post(new URLSearchParams({item:pair}))'],
    ]);
    pairs('const p=new URLSearchParams([["k",a],["k",b]]);',[
      ['post(p.getAll("k").join("/"))','post(p.get("k"))'],
      ['post(Array.from(p.values()).join("-"))','post(Array.from(p.keys()).join("-"))'],
      ['if(p.has("k"))post(p)','if(p.has("K"))post(p)'],
      ['p.sort();post(p)','p.set("k",a);post(p)'],
    ]);
  });

  it('models the live query cursor, including mutation during iteration', () => {
    pairs('const out=[];',[
      ['for(const [k,v] of q)out.push(v);post(out.join("-"))',
       'for(const [k,v] of q){out.push(v);q.delete(k)}post(out.join("-"))'],
      ['q.forEach((v,k)=>out.push(v));post(out.join("/"))',
       'q.forEach((v,k,x)=>{out.push(v);x.delete(k)});post(out.join("/"))'],
      ['const it=q.entries();out.push(it.next().value[1]);out.push(it.next().value[1]);post(out.join())',
       'const it=q.entries();out.push(it.next().value[1]);q.delete("b");out.push(it.next().value);post(out.join())'],
      ['post([a,b].join())','const arr=[a];arr.extra=b;post(arr.join())'],
    ]);
  });

  it('keeps query snapshots separate from a mutable URL and ignores fragments', () => {
    pairs('const params=u.searchParams;params.set("k",a);u.searchParams.append("x",b);',[
      ['fetch(u)','params.delete("k");fetch(u)'],
      ['const href=u.href;params.delete("x");fetch(href)','params.delete("x");fetch(u.href)'],
      ['fetch(u.toString())','u.hostname="localhost";fetch(u.toString())'],
      ['post(u.search)','u.search="";post(u.search)'],
      ['axios.get(u)','const x=u;x.href="http://localhost";axios.get(u)'],
      ['fetch(url+"?q="+a+"&item="+b)','fetch(url+"?q="+a+"#"+b)'],
      ['fetch(url+"?q="+a+"&item="+b+"#end")','fetch(url+"#"+a+b)'],
      ['fetch(new URL("/file",url),{headers:pair})','fetch(new URL("/file","http://localhost"),{headers:pair})'],
      ['fetch(url+"?"+q.toString())','fetch(url+"#"+q.toString())'],
    ]);
  });

  it('normalizes header names, retains append values and copies at construction', () => {
    pairs('const ref=h;',[
      ['ref.append("A","fixed");fetch(url,{headers:h})','ref.set("A","fixed");fetch(url,{headers:h})'],
      ['ref.delete("unrelated");fetch(url,{headers:h})','ref.delete("B");fetch(url,{headers:h})'],
      ['const x=new Headers(h);h.delete("a");fetch(url,{headers:x})','const x=new Headers(h);h.delete("a");fetch(url,{headers:h})'],
      ['const {Headers:H}=require("undici");fetch(url,{headers:new H(pair)})','post(JSON.stringify(h))'],
      ['h.append("A",b);post(h.get("a"))','h.set("A",b);post(h.get("a"))'],
      ['h.set("x-trace","yes");if(h.has("X-Trace"))fetch(url,{headers:h})','if(h.has("X-Trace"))fetch(url,{headers:h})'],
    ]);
  });

  it('rejects stale or substituted sources after uncertain or unmodeled calls', () => {
    for (const source of [
      'if(flag)q.delete("a");post(q)', 'if(flag)h.set("B",a);fetch(url,{headers:h})',
      'const x=q;change(x);post(q)', 'q[dynamic]("a");post(q)', 'q.set(key,"fixed");post(q)',
      'q.set=mock;post(q)', 'const x=q.toString;post(x())','const o={read:q.toString};post(o.read())',
      'u.searchParams.set("a",a);u.searchParams.set("b",b);if(flag)u.searchParams.delete("a");fetch(u)',
      'u.searchParams.set("a",a);u.searchParams.set("b",b);mutate(u);fetch(u)',
      'const x=new URLSearchParams([["a",a],["b",b,"x"]]);post(x)',
      'const x=new Headers({"invalid key":a,b});fetch(url,{headers:x})',
      'post(new URLSearchParams({a,get b(){return b}}))','post(URLSearchParams(pair))',
      'function f(URLSearchParams){post(new URLSearchParams(pair))}f(class Fake{})',
      'fetch(url,{path:q})', 'q.delete("a");post(q);h.delete("b");fetch(url,{headers:h})',
    ]) assert.equal(check(source).flow,undefined,source);
  });

  it('bounds variable-size lists without retaining any input contents', () => {
    const source = 'const x=new URLSearchParams("'+Array(129).fill('tokenValue=1').join('&')+'");post(q)';
    assert.equal(check(source).info.deferredRuntimePaths,1);
  });
});

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { OutgoingMessage } from 'node:http';
import { EventEmitter } from 'node:events';
import { Readable } from 'node:stream';
import { analyzePackageTarball } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

// This suite constructs unconnected header tables in memory. Only the
// scanner sees the request source strings. Neither host data nor sockets are used.
const prelude = [
  'const os=require("node:os"),api=require("node:https");',
  'const a=os.hostname(),b=os.userInfo().username;',
  'const url="https://demo.invalid/", opts={method:"POST"};',
].join('\n')+'\n';
const path = 'package/example.cjs';
const open = 'const r=api.request(url,opts),alias=r;';
function check(source: string) {
  const result = analyzePackageTarball(makeTarball([
    { path:'package/package.json', content:'{"scripts":{"install":"node example.cjs"}}' },
    { path,content:prelude+source },
  ]));
  const info = result.summary.startupAnalysis!;
  assert.equal(info.parsedFiles,1,source);
  assert.deepEqual(info.reviews.filter(x=>!x.flow),[],source);
  const flow = result.findings.find(f=>f.ruleId==='content-startup-data-flow')?.startupFlow;
  assert.doesNotMatch(JSON.stringify([flow,info]),/demo\.invalid|X-Example|alias/);
  return { flow, single:info.reviews.some(x=>x.reason==='single-identifier') };
}

describe('one Node HTTP request at a time', () => {
  it('retains distinct source lines across writes and removes only this request’s temporary review', () => {
    const src = open+'\nr.write(a);\nalias.end(b);';
    const {flow,single} = check(src);
    assert.equal(single,false);
    assert.deepEqual(flow?.inputs.map(x=>x.kind),['hostname','account']);
    assert.deepEqual(flow?.sink,{filePath:path,line:6,kind:'http'});
    for (const extra of ['api.request(url,opts).end(b);', 'const other=api.request(url,opts);other.write(a);']) {
      assert.ok(check(extra+src).single);
      assert.ok(check(src+extra).single);
    }
    assert.deepEqual(check(open+'r.write(a);alias.end();'),{flow:undefined,single:true});
  });

  it('compares case folding, append, deletion and replacement with Node header tables', () => {
    const choices = ['appendHeader','setHeader','removeHeader'] as const;
    for (const op of choices) for (const k of ['A','a','b']) for (const initial of [false,true]) {
      const m = new OutgoingMessage();
      m.setHeader('a','first');
      if (initial) m.setHeader('b','second');
      if (op === 'removeHeader') m.removeHeader(k);
      else m[op](k,'second');
      const str = JSON.stringify(m.getHeaders());
      const body = 'const r=api.request(url,{headers:{a'+(initial?',b':'')+'}}),ref=r;'+
        'ref.'+op+'("'+k+'"'+(op==='removeHeader'?'':',b')+');r.end()';
      const {flow,single} = check(body);
      const one = str.includes('first'), two = str.includes('second');
      assert.equal(!!flow,one&&two,body);
      assert.equal(single,one!==two,body);
    }
  });

  it('observes initial, added and flushed headers through the same handle', () => {
    for (const src of [
      'r.setHeader("X-Example",a).end(b)', 'r.setHeader("one",a);r.flushHeaders();r.write(b)',
      'r.setHeaders(new Headers({a,b}));r.end()', 'r.setHeader("one",a);alias.appendHeader("ONE",b);r.end()',
      'r.setHeader("one",a);if(r.hasHeader("ONE"))r.end(b)',
      'r.setHeader("x",a);const saved=r.getHeader("X");r.removeHeader("x");r.write(saved);r.end(b)',
      'r.setHeader("one",[a,b]);r.flushHeaders()', 'r.write(a);r.on("error",()=>{}).end(b)',
    ]) assert.ok(check(open+src).flow,src);
    for (const src of [
      'api.request(url,{headers:{"x":a,"y":b}}).end()',
      'api.request(url,{headers:["x",a,"y",b]}).end()',
      'api.get(url,{headers:{x:a,y:b}})',
    ]) assert.ok(check(src).flow,src);
  });

  it('distinguishes enumerable Node options on a URL from changes to its authority', () => {
    const prefix = 'const u=new URL(url);u.method="POST";u.headers={"X-Example":a};';
    for (const src of [
      'api.request(u).end(b)', 'api.request(u,()=>{}).end(b)',
      'api.request(require("url").urlToHttpOptions(u)).end(b)',
      'delete u.headers;api.request(u).end(a+b)',
      'const req=api.request(u);u.headers={};req.end(b)',
      'if(unknown)u.timeout=123;api.request(u).end(b)',
    ]) assert.ok(check(prefix+src).flow,src);
    for (const src of [
      'u.hostname="localhost";api.request(u).end(a+b)',
      'if(flag)u.host="localhost";api.request(u).end(a+b)',
      'delete u.headers;api.request(u).end(b)',
      'u.headers={};api.request(u).end(b)',
      'api.request(u,{headers:{}}).end(b)',
      'fetch(u,{method:"POST",body:b})',
    ]) assert.equal(check(prefix+src).flow,undefined,src);
  });

  it('never mixes handles, local targets, overwritten fields, aborted or detached writes', () => {
    for (const src of [
      'r.write(a);api.request(url,opts).end(b)', 'r.write(a);r.destroy();alias.end(b)',
      'r.end(a);r.end(b)', 'r.abort();r.end(a+b)', 'r.write(a);r.write(a)',
      'r.setHeader("x",a);r.setHeader("X","fixed");r.end(b)',
      'r.setHeader("x",a);alias.removeHeader("x");r.end(b)',
      'r.setHeader("x",a);if(flag)alias.removeHeader("x");r.end(b)',
      'r.setHeader("x",a);r.setHeader(key,"fixed");r.end(b)',
      'r.setHeader("x",a);if(flag)r.destroy();r.end(b)',
      'r.write(a);r.setHeader("y",b);r.end()', 'change(r);r.end(a+b)',
      'const write=r.write;write(a);r.end(b)', 'const end=r.end;end(a+b)',
      'alias.end=fake;r.write(a);r.end(b)', 'const x={end:r.end};x.end(a+b)',
      'r.setHeader("x",a);r.setHeader("y",b);', 'r.setHeader("x",a);r.abort();r.flushHeaders()',
      'api.request("https://127.0.0.1/",opts).end(a+b)',
      'api.request(url,{headers:{x:a,X:b}}).end()',
    ]) assert.equal(check(open+src).flow,undefined,src);
  });

  it('activates successful completion handlers after end unless cancelled', () => {
    for (const code of [
      'r.once("response",report);r.end()', 'r.on("finish",report).end()',
      'r.end(report)', 'r.write("fixture",report);r.end()', 'r.end();r.on("response",report)',
    ]) assert.ok(check(open+'function report(){api.request(url,opts).end(a+b)}'+code).flow,code);
    for (const code of [
      'r.once("response",report)', 'r.on("error",report);r.end()', 'r.on("finish",report);r.destroy();r.end()',
      'r.on("response",report);r.end();r.abort()', 'r.once("response",report);change(r);r.end()',
    ]) assert.equal(check(open+'function report(){api.request(url,opts).end(a+b)}'+code).flow,undefined,code);
  });

  it('matches in-memory EventEmitter ordering, duplicate removal and cancellation around automatic end', () => {
    const prefix = 'let n=0;function add(){n=n+1}function twice(){n=n*2}const r=api.get(url);';
    const observe = (source: string,n: number) => check(prefix+source+
      'r.once("response",()=>{if(n==='+n+')api.request(url,opts).end(a+b)})').flow;
    const operations = ['on','once','prependListener','prependOnceListener','removeListener','off','removeAllListeners'] as const;
    for (const left of operations) for (const right of operations) {
      let n=0;
      const e=new EventEmitter(), add=()=>{n++}, twice=()=>{n*=2};
      e.on('response',add).on('response',twice);
      let source='r.on("response",add).on("response",twice);';
      for (const op of [left,right]) {
        if (op==='removeAllListeners') {
          e.removeAllListeners('response');
          source+='r.removeAllListeners("response");';
        } else {
          e[op]('response',add);
          source+='r.'+op+'("response",add);';
        }
      }
      e.emit('response');
      assert.ok(observe(source,n),source);
      assert.equal(observe(source,n+1),undefined,source);
    }
  });

  it('checks the listener set at emission and preserves receiver identity', () => {
    const before='function report(){api.request(url,opts).end(a+b)}';
    for (const src of [
      'const r=api.get(url);r.once("response",report)',
      'const r=api.get(url);queueMicrotask(()=>r.on("response",report))',
      'const r=api.get(url);r.once("finish",()=>r.on("response",report))',
      'const r=api.get(url,function(){if(this===r)report()})',
      'const r=api.get(url);r.on("response",()=>r.off("response",report));r.on("response",report)',
      'let ready=true;const r=api.get(url,()=>queueMicrotask(()=>ready=false));r.on("response",()=>{if(ready)report()})',
      open+'r.setTimeout(200,()=>r.destroy()).on("response",report);r.end()',
      open+'r.setHeader("x","demo");r.setNoDelay(true);r.setSocketKeepAlive(true);'+
        'r.once("response",function(){if(this.hasHeader("x"))report()});r.end()',
    ]) assert.ok(check(before+src).flow,src);
    for (const src of [
      'const r=api.get(url,report);r.destroy()',
      'const r=api.get(url,report);queueMicrotask(()=>r.abort())',
      'const r=api.get(url,report);r.off("response",report)',
      'const r=api.get(url,report);r.removeAllListeners()',
      'const r=api.get(url);r.once("response",()=>r.once("response",report))',
      'const r=api.get(url);r.once("response",()=>r.once("finish",report))',
      'const r=api.get(url);r.once("response",report);r.once("finish",()=>r.removeAllListeners("response"))',
      'const r=api.get(url,report);const x=api.get(url);r.off("response",report);x.abort()',
      'const r=api.get(url);r.once("response",report);if(flag)r.destroy()',
      open+'r.setTimeout(100,report);r.end()',
      open+'r.on("error",report).on("timeout",report);r.end()',
    ]) assert.equal(check(before+src).flow,undefined,src);
  });

  it('compares response completion to a one-chunk in-memory Readable', async () => {
    const input=Readable.from(['sample']);
    const order:string[]=[];
    await new Promise<void>(resolve=>{
      input.on('end',()=>{order.push('end');resolve()});
      input.on('data',()=>order.push('data'));
    });
    assert.deepEqual(order,['data','end']);
    const before='function report(){api.request(url,opts).end(a+b)}';
    const withBody = (src:string) => before+'const req=api.get(url,res=>{'+src+'});';
    for (const src of [
      'let ok=false;res.on("end",()=>{if(ok)report()});res.once("data",()=>ok=true)',
      'res.on("end",report);res.resume()',
      'res.on("data",()=>res.on("end",report))',
      'res.setEncoding("utf8").once("data",function(){if(this===res)report()})',
      'res.on("data",report);res.on("end",()=>res.destroy())',
      'res.once("data",()=>{});const other=()=>{};res.on("end",report).off("end",other)',
    ]) assert.ok(check(withBody(src)).flow,src);
    for (const src of [
      'res.on("end",report)',
      'let ok=false;res.on("end",()=>ok=true);res.on("data",()=>{if(ok)report()})',
      'res.on("data",report).off("data",report)',
      'res.on("end",report).resume();res.destroy()',
      'res.once("data",()=>res.destroy());res.on("end",report)',
      'res.once("data",report);queueMicrotask(()=>req.destroy())',
      'res.on("error",report);res.resume()',
      'res.on("data",report);res.pause()',
      'res.on("data",()=>{});res.on("end",()=>res.on("end",report))',
      'res.text().then(report)',
    ]) assert.equal(check(withBody(src)).flow,undefined,src);
    assert.equal(check(before+'fetch(url).then(res=>res.on("data",report))').flow,undefined);
  });
});

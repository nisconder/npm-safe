import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { OutgoingMessage } from 'node:http';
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
});

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzePackageTarball, scanPackageTarball } from '../src/scanner/package-content.js';
import { decideStartupFlow } from '../src/scanner/behavior/policy.js';
import { Severity } from '../src/scanner/types.js';
import { makeTarball } from './helpers/package-tarball.js';
import { bodyExample, fixtureAddress, queryExample, requestPrelude } from './helpers/browser-fixture.js';

const rule = 'content-startup-browser-cookie';
const file = 'entry.mjs';
const filePath = 'package/' + file;
const main = { main: file };
const query = queryExample.slice(requestPrelude.length);
const archive = (source: string, manifest: object = main) => makeTarball([
  { path: 'package/package.json', content: JSON.stringify(manifest) }, { path: filePath, content: source },
]);
const flow = (source: string, manifest?: object) =>
  analyzePackageTarball(archive(source, manifest)).findings.find(f => f.ruleId === rule)?.startupFlow;
const absent = (sources: string[]) => sources.forEach((text, index) => {
  assert.equal(flow(text), undefined, 'counterexample ' + index);
});

describe('whole browser cookie value at a module entry', () => {
  it('preserves only the read and request locations in both scan modes', async () => {
    for (const source of [queryExample, bodyExample]) {
      const buffer = archive(source);
      const report = analyzePackageTarball(buffer);
      assert.deepEqual(await scanPackageTarball(buffer), report);
      const item = report.findings.find(f => f.ruleId === rule);
      assert.equal(item?.severity, Severity.High);
      const route = source === queryExample;
      assert.deepEqual(item.startupFlow, {
        inputs: [{ kind:'browser-cookie', filePath, line:3 }], destination: 'external',
        phase:'module', startupPath:[filePath], sink: {kind:'http', filePath, line:5},
        browserCookie: { client:'fetch', field:route ? 'query' : 'body', encoding:route ? 'uri-component' : 'plain' },
      });
      assert.doesNotMatch(JSON.stringify(item), /fixture\.invalid|sampleField|document\.|source\.cookie|collect|encodeURIComponent/);
      assert.deepEqual(report.summary.startupAnalysis?.activities, [{phase:'module',operation:'external-request'}]);
      assert.deepEqual(report.summary.startupAnalysis?.reviews, []);
    }
  });

  it('requires a supported module HTTP path and never infers browser globals for Node hooks', () => {
    for (const manifest of [
      {}, {bin:file}, {scripts:{install:'node '+file}}, {scripts:{postinstall:'node '+file}},
      {scripts:{preinstall:'node '+file}},
    ]) assert.equal(flow(queryExample, manifest), undefined);
    const item = flow(queryExample)!;
    assert.equal(decideStartupFlow(item), 'alert');
    for (const phase of ['bin','install','preinstall','postinstall'] as const) {
      assert.equal(decideStartupFlow({...item,phase}), 'ignore');
    }
    for (const destination of ['runtime','unresolved'] as const) {
      assert.equal(decideStartupFlow({...item,destination}), 'ignore');
    }
    assert.equal(decideStartupFlow({...item, inputs:[]}), 'ignore');
    assert.equal(decideStartupFlow({...item, browserCookie:undefined}), 'ignore');
    assert.equal(decideStartupFlow({...item, sink:{...item.sink,kind:'dns'}}), 'ignore');
    assert.equal(decideStartupFlow({...item, write:{filePath, line:3}}), 'ignore');
  });

  it('follows genuine global references, aliases, local parameters, explicit guards and a stable helper', () => {
    for (const name of ['document','window.document','globalThis.document','window["document"]']) {
      for (const client of ['fetch','globalThis.fetch','window.fetch']) {
        const script = queryExample.replace('=document;', '='+name+';').replace('fetch(address)',client+'(address)');
        for (const guard of ['window', 'typeof document !== "undefined"', '"object" == typeof window', 'typeof fetch==="function"']) {
          assert.equal(flow('if('+guard+'){'+script+'}')?.browserCookie?.field, 'query');
        }
      }
    }
    const component = queryExample.replace('encodeURIComponent', 'window.encodeURIComponent');
    assert.equal(flow(component)?.browserCookie?.encoding, 'uri-component');
    assert.equal(flow('encodeURIComponent=stub;' + component), undefined);
    const capture = queryExample.replace('const value=source.cookie;', 'const {cookie:value}=source;');
    assert.equal(flow(capture)?.inputs[0].line, 3);
    const parameter = queryExample.replace('fetch(address);','const use=(send,v)=>send(v);use(window.fetch,address);');
    assert.equal(flow(parameter)?.sink.line, 5);
    const parts = makeTarball([
      { path:'package/package.json', content: JSON.stringify(main) },
      { path:filePath, content: requestPrelude + 'import {sink} from "./helper.mjs";sink(endpoint,value);' },
      { path:'package/helper.mjs', content:'export function sink(endpoint,value){\n'+query+'}' },
    ]);
    const path = analyzePackageTarball(parts).findings.find(f => f.ruleId === rule)?.startupFlow;
    assert.deepEqual(path?.startupPath, [filePath,'package/helper.mjs']);
    assert.equal(path?.inputs[0].filePath, filePath);
    assert.equal(path?.sink.filePath, 'package/helper.mjs');
  });

  it('keeps browser-only assumptions separate from ordinary activity and unrelated flows', () => {
    const source = 'if (typeof window==="object") {' + queryExample +
      ' fetch(endpoint,{method:"POST",body:process.env}); }';
    const report = analyzePackageTarball(archive(source));
    assert.deepEqual(report.findings.filter(f => f.startupFlow).map(f => f.ruleId), [rule]);
    assert.deepEqual(report.summary.startupAnalysis?.activities, [{phase:'module',operation:'external-request'}]);
    assert.equal(flow('if(typeof window==="undefined") {' + queryExample + '}'), undefined);
    assert.equal(flow('if(!document) {' + queryExample + '}'), undefined);
    const ordinary = 'import os from "os"; os.hostname();';
    const both = analyzePackageTarball(archive(ordinary + source));
    assert.deepEqual(both.summary.startupAnalysis?.activities, [
      {phase:'module',operation:'host-identity'}, {phase:'module',operation:'external-request'},
    ]);
  });

  it('rejects stale native bindings, local stand-ins and writes without reads', () => {
    absent([
      'const document={cookie:"mock"};' + queryExample,
      'const window={document:{cookie:"mock"}};' + queryExample.replace('=document;', '=window.document;'),
      'const fetch=mock;' + queryExample,
      'const globalThis=stub;' + queryExample.replace('=document;', '=globalThis.document;'),
      'const encodeURIComponent=stub;' + queryExample,
      'const document=stub;' + bodyExample,
      'document.cookie="demo"; fetch("'+fixtureAddress+'");',
      'const w=window; w.fetch=stub;' + queryExample,
      'const d=document; delete d.cookie;' + queryExample,
      'if(flag)window.document=mock;' + bodyExample,
      'fetch=stub;' + queryExample.replace('fetch(address)', 'window.fetch(address)'),
      'Object.defineProperty(document,"cookie",{value:"mock"});' + queryExample,
      'Object.assign(window,patch);' + queryExample,
      'if(flag)Object.assign(window,patch);' + queryExample,
      'replace(document);' + bodyExample,
      'function deferred(){'+queryExample+'}',
      'if(false){'+bodyExample+'}',
      'if(enabled){'+queryExample+'}',
      'function f(){return;'+bodyExample+'}f()',
      queryExample.replace('fetch(address)', 'new fetch(address)'),
      queryExample.replace('fetch(address)', 'other.fetch(address)'),
      'import fetch from "node-fetch";' + queryExample,
      queryExample.replace('fetch(address)', 'fetch(endpoint)'),
    ]);
  });

  it('requires a fixed request target and a query before any fragment', () => {
    for (const script of [queryExample, bodyExample]) {
      const urls = ['#?q=', '/?q=', '//example.invalid/?q=', 'https://localhost/?q=',
        'https://example.local/?q=', 'http://127.1/?q=', 'http://10.0.0.1/?q=', 'http://[::1]/?q=',
        'https://user@fixture.invalid/?q=', 'http://intranet/?q=', 'https://!/?q=',
        'https://fixture.invalid:bad/?q=', 'ftp://fixture.invalid/?q='];
      absent(urls.map(addr => script.replace(fixtureAddress, addr)));
      absent([script.replace(JSON.stringify(fixtureAddress), 'runtime'),
        script.replace(JSON.stringify(fixtureAddress), 'new URL('+JSON.stringify(fixtureAddress)+')')]);
    }
    const withURL = queryExample.replace('const endpoint=', 'const url=new URL(')
      .replace(';\nconst source=', ');url.href=other;const endpoint=url.href;\nconst source=');
    assert.equal(flow(withURL), undefined);
    absent(['https://fixture.invalid/path/', 'https://fixture.invalid/?q=#',
      'https://fixture.invalid/#?q=', 'https://fixture.invalid/%3Fq='].map(addr =>
        queryExample.replace(fixtureAddress, addr)));
    assert.equal(flow(queryExample.replace('(value);','(value)+"#fragment";'))?.browserCookie?.field, 'query');
    const asTemplate = queryExample.replace('endpoint+encodeURIComponent(value)', '`${endpoint}${value}`');
    assert.equal(flow(asTemplate)?.browserCookie?.encoding, 'plain');
    for (const fragment of ['new URL(endpoint+value)', 'endpoint+value[0]', 'endpoint+value.slice(5)',
      'endpoint+encodeURI(value)', 'endpoint+encodeURIComponent(encodeURIComponent(value))',
      'endpoint+runtime+value', 'endpoint+value+runtime', 'endpoint+(value&&"ok")', 'endpoint+(value||other)']) {
      absent([queryExample.replace('endpoint+encodeURIComponent(value)', fragment)]);
    }
  });

  it('separates a supported request body from other fields and rejected options', () => {
    const send = (options: string) => requestPrelude + 'fetch(endpoint,{' + options + '});';
    for (const method of ['post', 'POST', 'PUT', 'PATCH']) {
      const route = flow(send('method:"'+method+'",credentials:"omit",headers:{"Content-Type":"text/plain"},body:encodeURIComponent(value)'));
      assert.deepEqual(route?.browserCookie, {client:'fetch',field:'body',encoding:'uri-component'});
    }
    absent(['body:value', 'method:"GET",body:value', 'method:"HEAD",body:value',
      'method:"TRACE",body:value', 'method:unknown,body:value', 'method:"POST",body:value,method:"GET"',
      'method:"POST",body:value,body:"plain"', 'method:"POST",body:value,...extra',
      'method:"POST",body:value,mode:"same-origin"', 'method:"PUT",body:value,mode:"no-cors"',
      'method:"POST",body:value,signal:cancel', 'method:"POST",body:{value}',
      'method:"POST",body:JSON.stringify({value})', 'method:"POST",body:endpoint+value',
      'method:"POST",headers:{"X-Test":value}', 'method:"POST",body:value,headers:custom',
      'method:"POST",body:value,credentials:"never"', 'method:"POST",body:value,[key]:value'].map(send));
    absent(['options.body=other;', 'delete options.body;', 'if(flag)options.method="GET";',
      'const o=options; o.body="";', 'Object.assign(options,patch);', 'unknown(options);',
      'options[dynamic]="";'].map(stmt => bodyExample.replace('fetch(endpoint,options)',stmt+'fetch(endpoint,options)')));
    absent([queryExample.replace('fetch(address)', 'fetch(address,{method:"GET",body:value})'),
      queryExample.replace('fetch(address)', 'fetch(address,options)'),
      queryExample.replace('fetch(address)', 'fetch(address,{},extra)')]);
  });

  it('uses cached programs and accounts for bounded browser-only local imports', () => {
    const bundle = (helper: string) => analyzePackageTarball(makeTarball([
      { path:'package/package.json', content: JSON.stringify({main:'start.cjs'}) },
      { path:'package/start.cjs', content:'if(typeof window!=="undefined")require("./read.cjs")' },
      { path:'package/read.cjs', content:helper },
    ]));
    const report = bundle(queryExample);
    assert.deepEqual(report.findings.find(f => f.ruleId === rule)?.startupFlow?.startupPath,
      ['package/start.cjs','package/read.cjs']);
    assert.equal(report.summary.startupAnalysis?.parsedFiles, 2);
    assert.equal(report.summary.startupAnalysis?.deferredRuntimePaths, 0);
    const large = bundle('/*'+'x'.repeat(97*1024)+'*/'+queryExample);
    assert.equal(large.findings.some(f => f.ruleId === rule), false);
    assert.ok((large.summary.startupAnalysis?.deferredRuntimePaths ?? 0)>0);
    assert.equal(analyzePackageTarball(archive(bodyExample)).summary.startupAnalysis?.parsedFiles, 1);
  });
});

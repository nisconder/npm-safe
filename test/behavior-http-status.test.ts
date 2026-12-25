import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { formatStartupFlow } from '../src/cli/review-options.js';
import { analyzePackageTarball, scanPackageTarball } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

// Static fixture strings only. No sample is evaluated or imported.
const filePath='package/check.mjs', address='"https://status.fixture.invalid/"';
const one='const r=await fetch('+address+');\n', read='const text=await r.text();\n';
const node=(guard:string, tail='') =>
  'import {get} from "node:https";\n'+
  'const text=await new Promise((done,fail)=>{\n'+
  '  const request=get('+address+',r=>{\n'+
  '    '+guard+'\n'+
  '    let data=""; r.on("data",part=>{data+=part});\n'+
  '    r.on("end",()=>done(data)); r.on("error",fail);\n'+
  '  }).on("error",fail);'+tail+'\n'+
  '});\nFunction(text);';
function inspect(code:string) {
  const archive=makeTarball([
    {path:'package/package.json',content:'{"bin":"check.mjs"}'},
    {path:filePath,content:code},
  ]);
  const result=analyzePackageTarball(archive);
  const flows=result.findings.flatMap(x=>x.startupFlow?[x.startupFlow]:[]);
  assert.equal(result.summary.startupAnalysis?.parsedFiles,1,code);
  assert.doesNotMatch(JSON.stringify([flows,result.summary.startupAnalysis]),/fixture\.invalid|\.statusCode|Function\(/);
  return {result,archive,flows,first:flows[0]};
}
describe('isolated HTTP success scenario',()=>{
  it('keeps rejection from the failure branch out of the successful response continuation',async()=>{
    const sample=inspect(node('if(r.statusCode===301 || r.statusCode===302) return fail(); if(r.statusCode!==200) return fail();'));
    assert.equal(sample.flows.length,1);
    assert.deepEqual(sample.first.responseStatus,{filePath,line:4,code:200});
    assert.deepEqual(sample.first.inputs,[{kind:'remote-response',filePath,line:3}]);
    assert.deepEqual(sample.first.sink,{filePath,line:9,kind:'dynamic-code'});
    assert.match(formatStartupFlow(sample.first),/HTTP 200.*check\.mjs:4/);
    assert.deepEqual(await scanPackageTarball(sample.archive),sample.result);
  });
  it('keeps response identity through repeated property reads, aliases and destructuring',()=>{
    for (const code of [
      'if(r.ok) Function(text)', 'if(r.status===200) Function(text)',
      'if(r.status>=200 && r.status<300) Function(text)',
      'const {status:s}=r;if(s===200 && r.ok) Function(text)',
      'const a=r; if(a["ok"] && a.status===200) Function(text)',
      'if(Reflect.get(r,"ok")) Function(text)',
    ]) assert.deepEqual(inspect(one+read+code).first?.responseStatus,{filePath,line:3,code:200},code);
  });
  it('keeps plain evidence and never promotes cancellation, failure handlers or a consumed body',()=>{
    for (const code of [
      node('if(r.statusCode!==200) return fail();','request.destroy();'),
      node('if(r.statusCode===200) return fail(); else return fail();'),
      node('if(r.statusCode!==200) return fail(); r.destroy();'),
      node('if(r.statusCode!==200) return fail(); done("inert");'),
      one+read+'if(!r.ok) Function(text)', one+read+'if(r.status===404) Function(text)',
      one+read+'if(r.ok && !r.ok) Function(text)', one+read+'if(r.ok) Function(await r.text())',
      one+read+'if(r.ok && externalFlag) Function(text)',
      one+read+'if(r.ok) Function("public")',
      one+read+'if(r.statusCode===200) Function(text)',
      one+read+'if(r.ok) {function unused(){ Function(text) }}',
      one+read+'if(r.ok) process.exit(0); else Function(text)',
      one+read+'if(r.ok) {const t=""; Function(t)}',
    ]) assert.deepEqual(inspect(code).flows,[],code);
    assert.equal(inspect(one+read+'log(r.ok); Function(text)').first.responseStatus,undefined);
  });
  it('never authorizes a different response, even at the same source location',()=>{
    const pair='const load=()=>fetch('+address+');const a=await load(),b=await load();\n';
    for (const code of [
      'if(a.ok) Function(await b.text())','if(b.status===200) Function(await a.text())',
      'if(a.ok && b.ok) Function(await a.text())',
    ]) assert.deepEqual(inspect(pair+code).flows,[],code);
    const second=inspect(pair+'log(a.ok); if(b.ok) Function(await b.text())').first;
    assert.equal(second?.responseStatus?.code,200);
    assert.equal(second?.inputs.length,1);
  });
  it('limits scenarios per entry, and never imports unrelated activities or reviews',()=>{
    const pair='const a=await fetch('+address+'),b=await fetch('+address+');\n';
    assert.deepEqual(inspect(pair+one+read+'log(a.ok,b.ok);if(r.ok) Function(text)').flows,[]);
    const other=inspect('import * as fs from "node:fs";'+one+'if(r.ok) { fs.writeFileSync("out","text") }');
    assert.deepEqual(other.result.summary.startupAnalysis?.activities,[{phase:'bin',operation:'external-request'}]);
    assert.deepEqual(other.result.summary.startupAnalysis?.reviews,[]);
  });
});

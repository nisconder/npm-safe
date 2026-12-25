import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { builtin, StartupFiles, type Calls } from '../src/scanner/behavior/calls.js';
import { StartupJobs } from '../src/scanner/behavior/jobs.js';
import { StartupPromises } from '../src/scanner/behavior/promises.js';
import { array, empty, literal, mark, property, symbol, type Value } from '../src/scanner/behavior/values.js';
import { analyzePackageTarball } from '../src/scanner/package-content.js';
import { importExample } from './helpers/embedded-fixture.js';
import { makeTarball } from './helpers/package-tarball.js';

// Abstract identities only. No paths are opened, no HTTP requests run and no
// child processes are started. Source fixtures only reach an inert marker.
const at = {filePath:'package/sample.cjs',line:2}, write = {...at,line:8};
const bytes = mark('remote-response',at), dest = literal('./sample.txt');
const response = (): Value => ({...symbol('response'),...bytes,nodeResponse:{valid:true}});
function state() {
  const files = new StartupFiles(), jobs = new StartupJobs(), events: unknown[] = [];
  const invoke: Calls['invoke'] = (fn,args) => { fn.settle?.run(args[0]); return empty; };
  const calls: Calls = {
    direct:true,files,promises:new StartupPromises(jobs,invoke),invoke,load:()=>empty,
    emit:(...args)=>events.push(args),defer:fn=>jobs.schedule(fn),
    schedule:(fn,args,ready)=>jobs.schedule(()=>{
      const visit = () => invoke(fn,args);
      if (ready) ready(visit); else visit();
    }),
  };
  const call = (fn: string | Value,...args: Value[]) => builtin(typeof fn === 'string'?symbol(fn):fn,args,write,calls);
  const use = (file: Value = dest) => call('child_process.spawn',symbol('node-executable'),array([file]));
  const callback: Value = {settle:{run:()=>{use();},invalidate(){}}};
  return {files,call,use,callback,events,run:()=>jobs.run()};
}
const marker = 'function hit(){\n'+importExample+'\n}';
function scan(body: string) {
  const result = analyzePackageTarball(makeTarball([
    {path:'package/package.json',content:'{"scripts":{"install":"node sample.cjs"}}'},
    {path:at.filePath,content:'const fs=require("node:fs"),http=require("node:https"),s=require("node:stream");\n'+
      'const target="./sample.txt";\n'+marker+'\n'+body},
  ]));
  assert.equal(result.summary.startupAnalysis?.parsedFiles,1,body);
  return result.findings.some(x=>x.ruleId==='content-startup-embedded-code');
}
const body = (ops:string) =>
  'http.get("https://example.invalid/sample",reply=>{const file=fs.createWriteStream(target);'+ops+'});';

describe('completed file writes at startup', () => {
  it('makes asynchronous bytes available only after callback or promise completion', () => {
    for (const api of ['fs.writeFile','fs.promises.writeFile','fs/promises.writeFile']) {
      const s = state(), args = api === 'fs.writeFile' ? [s.callback] : [];
      s.call(api,dest,bytes,...args);
      s.use();
      assert.deepEqual(s.events,[]);
      s.run();
      if (!args.length) s.use();
      assert.deepEqual(s.events,[[bytes,'script-file','runtime',write]],api);
      assert.deepEqual(s.call('fs.readFileSync',dest,literal('utf8')).inputs,bytes.inputs);
    }
  });

  it('invalidates a competing write, removal, rename or asynchronous race', () => {
    for (const name of ['fs.unlinkSync','fs.renameSync','fs.appendFile','fs.promises.truncate',
      'fs.writeFileSync','fs.writeFile','fs.promises.writeFile','fs.createWriteStream','process.chdir']) {
      const s=state();
      s.call('fs.writeFile',dest,bytes,s.callback);
      s.call(name,literal('sample.txt'),literal('other'),s.callback);
      s.run();s.use();
      assert.deepEqual(s.events,[],name);
    }
    const s=state(), next=literal('./renamed.txt');
    s.call('fs.writeFileSync',dest,bytes);s.call('fs.renameSync',dest,next);s.use();
    assert.deepEqual(s.events,[]);
    s.call('child_process.fork',next);
    assert.deepEqual(s.events,[[bytes,'script-file','runtime',write]]);
    s.call('fs.writeFileSync',next,literal('local'));s.use(next);
    assert.equal(s.events.length,1);
  });

  it('requires an active response, exact stream and successful completion', () => {
    for (const action of ['keep','destroy','unpipe','overwrite','different','pending','end:false']) {
      const s=state(), input=response(), file=s.call('fs.createWriteStream',dest);
      const options = {shape:{complete:true},properties:new Map([['end',{boolean:false}]])};
      s.call(property(input,'pipe',at),file,...(action==='end:false'?[options]:[]));
      s.use();
      assert.equal(s.events.length,0);
      if (action==='destroy') s.call(property(file,'destroy',at));
      if (action==='unpipe') s.call(property(input,'unpipe',at),file);
      if (action==='overwrite') s.call('fs.writeFileSync',dest,literal('local'));
      if (action!=='pending') s.run();
      s.use(action==='different'?literal('other'):dest);
      assert.equal(s.events.length,Number(action==='keep'),action);
      if (action==='keep') assert.deepEqual(s.events,[[bytes,'script-file','runtime',write]]);
    }
  });

  it('models success callbacks, awaited writes, stream finish, close and both pipeline APIs', () => {
    for (const src of [
      'fs.writeFile(target,"fixture",e=>{if(!e)hit()})',
      'fs.promises.writeFile(target,"fixture").then(hit)',
      '(async()=>{await require("fs/promises").writeFile(target,"fixture","utf8");hit()})()',
      'require("util").promisify(fs.writeFile)(target,"fixture").then(hit)',
      body('file.on("finish",hit);reply.pipe(file)'),
      body('reply.pipe(file).once("close",hit)'),
      body('reply.pipe(file);file.on("finish",()=>file.close(hit))'),
      body('s.pipeline(reply,file,err=>{if(!err)hit()})'),
      body('require("stream/promises").pipeline(reply,file).then(hit)'),
      body('s.promises.pipeline(reply,file).then(hit)'),
    ]) assert.ok(scan(src),src);
  });

  it('does not infer completion from a dormant listener or interrupted transfer', () => {
    for (const src of [
      'fs.writeFile(target,"fixture",err=>{if(err)hit()})',
      'fs.writeFile(target,"fixture",hit);fs.unlinkSync(target)',
      'fs.writeFile(target,"fixture",hit);const {unlinkSync:drop}=fs;if(flag)drop(target)',
      'fs.writeFile(target,"fixture",hit);process.exit(0)',
      'fs.promises.writeFile(target,"fixture").then(hit);fs.unlinkSync(target)',
      'fs.writeFile(target,"fixture",{flag:"a"},hit)',
      body('file.on("finish",hit)'),body('reply.pipe(file);file.on("error",hit)'),
      body('reply.pipe(file);file.destroy();file.on("close",hit)'),
      body('file.once("finish",hit);reply.pipe(file,{end:false})'),
      body('file.on("finish",hit);reply.pipe(file);reply.unpipe(file)'),
      body('s.promises.pipeline(reply,file).then(hit);file.destroy()'),
      body('file.on("finish",hit);if(flag)reply.pipe(file)'),
      body('file.on("finish",hit);reply.pipe(file);fs.writeFileSync(target,"other")'),
      body('file.on("finish",hit);reply.pipe(file);change(file)'),
      body('file.on("finish",hit);fake.pipe(file)'),
      body('file.on("finish",hit);const p=reply.pipe;p(file)'),
      body('s.pipeline(reply,transform,file,hit)'),body('s.pipeline(reply,file,err=>{if(err)hit()})'),
    ]) assert.equal(scan(src),false,src);
  });
});

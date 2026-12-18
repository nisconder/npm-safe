import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { analyzePackageTarball } from '../src/scanner/package-content.js';
import { StaticAnalyzer } from '../src/scanner/static-rules.js';
import { makeTarball } from './helpers/package-tarball.js';

interface Fixture { manifest: Record<string, unknown>; files: Record<string, string> }
function scan({manifest, files}: Fixture) {
  const entries = Object.entries(files).map(([file, content]) => ({path:'package/' + file, content}));
  entries.push({path:'package/package.json',content:JSON.stringify(manifest)});
  return analyzePackageTarball(makeTarball(entries));
}

// String-only fixtures. No module is loaded and no transport exists.
function entry(code: string, files: Record<string, string> = {}, extra = {}) {
  return scan({manifest:{scripts:{install:'node start.mjs'}, ...extra},files:{'start.mjs':code, ...files}});
}
const observer = 'export function observe(x) { fetch(undefined, {body:x}) }';
const readonly = "import os from 'node:os'; export const id = [os.hostname(),os.homedir()]";
const start = "import {id} from './data.mjs'; import {observe} from './sink.mjs'; observe(id)";
const parts = {'data.mjs': readonly,'sink.mjs':observer};
const reason = (result: ReturnType<typeof scan>) => result.summary.startupAnalysis?.reviews[0]?.reason;

describe('archive-only ES module graph', () => {
  it('binds imports across files, retaining the original source and sink locations', () => {
    const r = entry(start, parts);
    const s = r.summary.startupAnalysis!;
    assert.equal(s.parsedFiles, 3);
    assert.equal(reason(r), 'unresolved-destination');
    assert.deepEqual(s.reviews[0].flow?.startupPath, ['package/start.mjs','package/sink.mjs']);
    assert.deepEqual(s.reviews[0].flow?.inputs.map(x => x.filePath), ['package/data.mjs','package/data.mjs']);
  });

  it('resolves namespace, explicitly re-exported aliases and anonymous default functions', () => {
    const r = entry("import * as ns from './bridge.mjs'; ns.take(ns.give())", {
      'bridge.mjs':"export {default as take} from './sink.mjs'; export {get as give} from './data.mjs'",
      'sink.mjs':'export default function(x) { fetch(undefined, {body:x}) }',
      'data.mjs':readonly + '; export const get = () => id;',
    });
    assert.equal(reason(r),'unresolved-destination');
    assert.equal(r.summary.startupAnalysis?.parsedFiles, 4);
  });

  it('follows an explicit .js in a module package, including default and local aliases', () => {
    const r = entry("import a from './data.js'; import {inspect} from './sink.js'; inspect(a)", {
      'data.js':readonly+'; export default id;',
      'sink.js':observer + '; export {observe as inspect}',
    }, {type:'module'});
    assert.equal(reason(r), 'unresolved-destination');
  });

  it('does not guess extensions, load dependencies or leave the archive root', () => {
    for (const spec of ['./data','./dir','../package/data.mjs','./data.mjs?x','./node_modules/data.mjs',
      '/data.mjs','file:///data.mjs','./DATA.mjs','./data.js']) {
      const r = entry(start.replace('./data.mjs',spec), {
        ...parts,'dir/index.mjs':readonly,'node_modules/data.mjs':readonly,'data.js':readonly,
      });
      assert.equal(reason(r), undefined, spec);
      assert.equal(r.summary.startupAnalysis?.parsedFiles, 2, spec);
    }
  });

  it('never substitutes a sibling export, a mutable binding, or an uncalled closure', () => {
    for (const data of [readonly.replace('const id', 'const different'), readonly.replace('const id', 'let id'),
      readonly.replace('const id = ', 'const id = () => ')]) {
      assert.equal(reason(entry(start, {...parts,'data.mjs':data})), undefined);
    }
    assert.equal(reason(entry(start.replace('observe(id)','function later(){observe(id)}'),parts)),undefined);
  });

  it('stops cycles without a partial export and bounds file depth', () => {
    const circular = entry("import './loop.mjs'", {'loop.mjs':"import './start.mjs'"});
    assert.equal(circular.summary.startupAnalysis?.parsedFiles,2);
    const chain = Object.fromEntries(Array.from({length:10},(_,i)=>[i+'.mjs',"import './"+(i+1)+".mjs'"]));
    assert.equal(reason(entry("import './0.mjs'",chain)), 'analysis-limit');
  });
});

describe('bounded asynchronous startup evidence', () => {
  const imports = "import fs from 'node:fs'; import os from 'node:os';";
  const probe = 'function inspect(){fetch(undefined,{body:[os.hostname(),os.homedir()]})}';
  const lookup = 'fs.readFile("fixture.txt", "utf8", (err, data) => { if (err) return; done(); });';
  it('uses initialized bindings and the exact number of successful completion callbacks', () => {
    const x = imports + probe + 'const a = [1,2,3]; a.forEach(()=>{' + lookup + '});' +
      'let count = 0; function done(){ if (++count === a.length) inspect(); }';
    assert.equal(reason(entry(x)), 'unresolved-destination');
    for (const inert of [x.replace('a.length','4'), x.replace('++count','count++'),
      x.replace('a.forEach','[].forEach'), x.replace('a.forEach','a.length=0; a.forEach'),
      x.replace('if (err)','if (!err)'), x.replace('a.forEach', '({forEach(){}}).forEach')]) {
      assert.equal(reason(entry(inert)),undefined);
    }
    const big = x.replace('[1,2,3]', '['+Array.from({length:17},()=>0).join(',')+']');
    assert.equal(reason(entry(big)),undefined);
  });
  it('keeps literal array bounds, honors mutations and limits chained I/O', () => {
    const start = imports + probe;
    assert.equal(reason(entry(start + 'const a=[0]; a.push(1); a.map(x=>x+1).forEach(x=>{if(x===2)inspect()});')),
      'unresolved-destination');
    assert.equal(reason(entry(start + 'const a=[0]; a.forEach((_,i)=>{a.push(1); if(i===1)inspect()});')),undefined);
    assert.equal(reason(entry(imports+'function again(){fs.readFile("fixture.txt", again)} again();')), 'analysis-limit');
  });
  it('retains unrelated fields only when a callback writes to a proven distinct key', () => {
    const code = imports + "import path from 'node:path';" +
      'const record={identity:[os.hostname(),os.homedir()]};'+
      'function collect(name){fs.readFile("fixture.txt", (err, data) => {'+
      'record[name]=data;fetch(undefined,{body:record});});}'+
      'collect(path.basename("src/note.txt"));';
    assert.equal(reason(entry(code)),'unresolved-destination');
    assert.equal(reason(entry(code.replace('note.txt','identity'))),undefined);
    assert.equal(reason(entry(code.replace('"src/note.txt"','unknownName'))),undefined);
  });
  it('only propagates a post-reset suffix through a whole collection, never an assumed index', () => {
    const code = imports + 'let batch = [os.hostname()]; if (unknown) batch=[];'+
      'batch.push(os.homedir());fetch(undefined,{body:batch});';
    assert.equal(reason(entry(code)),undefined);
    const added = code.replace('batch.push(', 'batch.push(os.hostname(),');
    assert.equal(reason(entry(added)),'unresolved-destination');
    assert.equal(reason(entry(added.replace('body:batch','body:batch[0]'))),undefined);
    assert.equal(reason(entry(added.replace('batch=[]','batch=other'))),undefined);
  });
  it('handles a concrete filter with a finite for-of loop and excludes removed elements', () => {
    const code = imports+'const result=[];const cells=[{take:true,v:os.hostname()},{take:true,v:os.homedir()}];'+
      'for (const item of cells.filter(x=>x.take)) result.push(item.v);fetch(undefined,{body:result})';
    assert.equal(reason(entry(code)),'unresolved-destination');
    assert.equal(reason(entry(code.replace('take:true','take:false'))),undefined);
    assert.equal(reason(entry(code.replace('x=>x.take','x=>other'))),undefined);
  });
  it('records only distinct operation categories without changing ratings for isolated activity', () => {
    const x = entry(imports + 'os.hostname();os.hostname();fs.readFileSync("fixture.txt")');
    assert.deepEqual(x.summary.startupAnalysis?.activities,[{phase:'install',operation:'host-identity'}]);
    assert.equal(reason(x),undefined);
    assert.ok(!JSON.stringify(x.summary.startupAnalysis).includes('fixture.txt'));
  });
  it('models output redirection without activating later conditional commands', () => {
    const manifest = {scripts:{install:'node a.cjs >/dev/null 2>&1 && node b.cjs'}};
    const r = scan({manifest,files:{'a.cjs':'0','b.cjs':'this is not js'}});
    assert.equal(r.summary.startupAnalysis?.parsedFiles,1);
    assert.equal(reason(r),undefined);
  });
});

describe('independently authored paired control fixtures', () => {
  for (const [name,count] of [['cross',30],['changes',20],['boundaries',24]] as const) {
    it('avoids alerts in ' + name, () => {
      const lines = readFileSync(new URL('fixtures/paired/' + name + '.jsonl', import.meta.url),'utf8').trim().split('\n');
      assert.equal(lines.length,count);
      const ids = new Set<string>();
      const analyzer = new StaticAnalyzer();
      for (const text of lines) {
        const row = JSON.parse(text);
        assert.ok(row.reason && !ids.has(row.id));
        ids.add(row.id);
        for (const fixture of (name === 'changes' ? [row.before,row.after] : [row]) as Fixture[]) {
          const {findings,summary} = scan(fixture);
          assert.equal(summary.status,'complete',row.id);
          const report = analyzer.analyze('',fixture.manifest,findings,summary);
          assert.ok(['safe','unknown'].includes(report.overallLevel), row.id + ' ' + report.overallLevel);
        }
      }
    });
  }
});

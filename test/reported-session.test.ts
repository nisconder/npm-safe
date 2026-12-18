import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, it } from 'node:test';
import catalog from '../src/scanner/data/reported-session-references.json' with { type: 'json' };
import { indexReportedSessions, ReportedSessionFiles } from '../src/scanner/content-reported-session.js';
import { Severity } from '../src/scanner/types.js';

const digest = (s: string | Buffer) => createHash('sha256').update(s).digest('hex');
const manifest = { name: 'display-fixture', version: '1.0.0', type: 'module', main: 'lib/index.js' };
const fixture = [
  { path: 'lib/text.js', source: "export const title = 'Notes'" },
  { path: 'lib/index.js', source: "export { title } from './text.js'" },
];
const files = fixture.map(f => ({path:f.path, bytes:Buffer.byteLength(f.source), sha256:digest(f.source)}));
const index = indexReportedSessions([{ release:'display-fixture@1', advisory:'fixture', line:1, files,
  routingSha256:digest(JSON.stringify(['module','lib/index.js',null,null,null])) }]);
function feed(m: object = manifest, sources = fixture) {
  const reader = new ReportedSessionFiles(index);
  reader.readRootManifest('package/package.json',JSON.stringify(m));
  for (const f of sources) reader.readSource('package/'+f.path,Buffer.from(f.source));
  return reader;
}

describe('reported default session source files', () => {
  it('matches the complete public entry and its files across package version changes', () => {
    const result = feed({...manifest,name:'renamed-fixture',version:'2.0.0'}).finding(() => true);
    assert.equal(result?.filePath,'package/lib/text.js');
    assert.equal(result.severity,Severity.High);
    assert.deepEqual(result.sourceReference,{release:'display-fixture@1',advisory:'fixture',sha256:files[0].sha256,
      fileSha256:files[0].sha256,exactFile:true,matchedAnchors:2,totalAnchors:2});
  });
  it('requires exact source bytes for every member, including the public entry', () => {
    for (const parts of [fixture.slice(0,1),fixture.slice(1),[fixture[0],{...fixture[1],source:fixture[1].source.replace('text','news')}],
      [{...fixture[0],path:'docs/text.js'},fixture[1]]]) {
      assert.equal(feed(manifest,parts).finding(() => true),undefined);
    }
  });
  it('checks module routing and unique archive ownership for every file', () => {
    for (const m of [{...manifest,main:'alternate.js'},{...manifest,type:'commonjs'},{...manifest,exports:{'.':'./other.js'}}]) {
      assert.equal(feed(m).finding(() => true),undefined);
    }
    for (const p of ['package/package.json',...fixture.map(f=>'package/'+f.path)]) {
      assert.equal(feed().finding(path=>path!==p),undefined);
    }
    const reader=feed();
    reader.observeManifest('package/docs/package.json');
    assert.ok(reader.finding(()=>true));
    reader.observeManifest('package/lib/package.json');
    assert.equal(reader.finding(()=>true),undefined);
  });
  it('binds the cache revision to the reviewed ordered catalogs', () => {
    assert.equal(digest(JSON.stringify(catalog.references)),catalog.revision);
    for (const r of catalog.references) {
      assert.match(r.advisory,/^MAL-\d{4}-\d+$/);
      assert.match(r.recordSha256,/^[a-f0-9]{64}$/);
      assert.ok(r.files.length>=2);
      assert.equal(new Set(r.files.map(f=>f.path)).size,r.files.length);
      assert.ok(r.files.every(f=>f.bytes>0 && /^[a-f0-9]{64}$/.test(f.sha256)));
    }
  });
});

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';

const [dist, index, mode] = process.argv.slice(2);
const indexed = mode === 'indexed';
assert.ok(indexed || mode === 'static');
const sha = (raw, type, enc) => createHash(type).update(raw).digest(enc);
assert.equal(sha(readFileSync(index), 'sha256', 'hex'), 'b8a0a3ad10b087dd7ccb74848281a4da8d0d6685cfbbf3120a93feba1e5057b5');
const { NpmSafeEngine } = await import(pathToFileURL(join(resolve(dist), 'index.js')));
const registryUrl = 'https://registry.npmjs.org';
const tarball = registryUrl + '/-/frozen-registry-input.tgz';
for await (const line of createInterface({input:process.stdin,crlfDelay:Infinity})) {
  const q = JSON.parse(line);
  const bytes = Buffer.from(q.bytes, 'base64');
  assert.equal(sha(bytes, 'sha256', 'hex'), q.archiveSha256);
  assert.equal('sha512-' + sha(bytes, 'sha512', 'base64'), q.manifest.dist.integrity);
  assert.equal(q.manifest.name, q.name);
  assert.equal(q.manifest.version, q.version);
  const manifest = {...q.manifest, dist:{...q.manifest.dist,tarball}};
  const url = registryUrl + '/' + encodeURIComponent(q.name);
  const metadata = {name:q.name, readme:q.readme, description:manifest.description ?? '',
    'dist-tags':{latest:q.version}, versions:{[q.version]:manifest}};
  const reads = [];
  globalThis.fetch = async input => {
    reads.push(String(input));
    if (String(input) === url) return Response.json(metadata);
    if (String(input) === tarball) return new Response(bytes);
    throw Error('Unrecognized fixture URL');
  };
  const work = resolve(import.meta.dirname, 'unused');
  const engine = new NpmSafeEngine({dbPath:':memory:',registryUrl,proxy:'',sourceReview:false,
    llmConfigPath:join(work,'model.json'),rulesConfigPath:join(work,'rules.json'),rulesDir:work,
    malwareIndexPath:indexed ? index : join(work,'index.sqlite')});
  try {
    const r = await engine.checkPackage(q.name, {version:q.version,deep:true,localFirst:indexed,forceRefresh:true});
    assert.equal(r.exists, true);
    assert.equal(r.latestVersion, q.version);
    assert.equal(r.security.sourceReview, undefined);
    assert.equal(r.security.llmScan, undefined);
    assert.deepEqual(reads, [url,tarball]);
    const scan = r.security.staticScan;
    assert.equal(scan.contentScan.integrityVerified, true);
    assert.equal(Boolean(r.security.malwareAdvisories),indexed);
    console.log(JSON.stringify({level:r.security.overallLevel,coverage:scan.contentScan.status,
      ruleHits:scan.findings.filter(f=>f.ruleId==='content-sensitive-network').length,
      rules:scan.findings.map(f=>f.ruleId),advisory:r.security.malwareAdvisories?.status,
      modelCalls:0,tokens:0}));
  } finally { engine.close(); }
}

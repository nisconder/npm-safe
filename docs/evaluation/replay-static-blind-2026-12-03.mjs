/** Replay the frozen holdout using local artifact bytes only. */
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { realpath as resolveLink } from 'node:fs';
import { readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { confusion, loadScanner } from '../../scripts/evaluate-scanner.mjs';

if (process.argv.length !== 3) throw new Error('Usage: node replay-static-blind-2026-12-03.mjs ARTIFACT_DIRECTORY');
const realpath = promisify(resolveLink);
const root = await realpath(process.argv[2]);
const evidence = JSON.parse(await readFile(new URL('./static-blind-2026-12-03.results.json', import.meta.url), 'utf8'));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

async function frozenRecord(name, digest) {
  const url = new URL('./static-blind-2026-12-03.' + name + '.json', import.meta.url);
  const source = (await readFile(url, 'utf8')).replaceAll('\r\n', '\n');
  assert.equal(sha(source), digest, name + ' fingerprint');
  return JSON.parse(source);
}

async function artifact(descriptor, limit) {
  const target = await realpath(path.resolve(root, descriptor.path));
  const relative = path.relative(root, target);
  assert.ok(relative && !path.isAbsolute(relative) && relative !== '..' && !relative.startsWith('..' + path.sep));
  const info = await stat(target);
  assert.ok(info.isFile() && info.size <= limit);
  const bytes = await readFile(target);
  assert.ok(bytes.length <= limit);
  assert.equal(sha(bytes), descriptor.sha256, descriptor.path);
  return bytes;
}

const selection = await frozenRecord('selection', evidence.selectionSha256);
const freeze = await frozenRecord('freeze', evidence.freezeSha256);
assert.equal(freeze.selectionSha256, evidence.selectionSha256);
const identity = row => [row.name, row.version, row.label];
assert.deepEqual(evidence.cases.holdout.map(identity), selection.samples.map(identity));
const scanner = await loadScanner();
// Git may check the same source out with different line endings on Windows.
const repository = fileURLToPath(new URL('../../', import.meta.url));
const normalized = {};
for (const name of Object.keys(scanner.identity.sourceFiles)) {
  normalized[name] = sha((await readFile(path.join(repository, name), 'utf8')).replaceAll('\r\n', '\n'));
}
const fingerprint = sha(JSON.stringify(normalized));
const version = Object.keys(evidence.scannerLfFingerprint).find(key => evidence.scannerLfFingerprint[key] === fingerprint);
assert.ok(version, 'This scanner differs from both frozen revisions.');

const rows = [];
for (const sample of evidence.cases.holdout) {
  if (sample.capture.gitBlob) {
    const original = await artifact({ path: sample.id + '/original.zip', sha256: sample.capture.sha256 }, 32 * 1024 ** 2);
    assert.equal(original.length, sample.capture.bytes);
    const blob = createHash('sha1').update('blob ' + original.length + '\0').update(original).digest('hex');
    assert.equal(blob, sample.capture.gitBlob);
    assert.equal(blob, selection.samples.find(row => row.name === sample.name).blob);
    if (sample.capture.memberInventorySha256) {
      await artifact({ path: sample.id + '/members.json', sha256: sample.capture.memberInventorySha256 }, 8 * 1024 ** 2);
    }
  } else {
    assert.equal(sample.artifacts.tarball.sha256, sample.capture.sha256);
    await artifact({ path: sample.id + '/registry.json', sha256: sample.capture.registryManifestSha256 }, 8 * 1024 ** 2);
  }
  const manifest = JSON.parse(await artifact(sample.artifacts.manifest, 8 * 1024 ** 2));
  const readme = (await artifact(sample.artifacts.readme, 8 * 1024 ** 2)).toString('utf8');
  assert.equal(manifest.name, sample.name);
  assert.equal(manifest.version, sample.version);
  for (const mode of ['metadata', 'deep']) {
    const expected = sample[version][mode];
    if (mode === 'deep' && sample.id === evidence.replay.metadataOnly.id) {
      assert.equal(expected.status, 'failed');
      assert.equal(sample.artifacts.tarball, undefined);
      assert.ok(evidence.replay.metadataOnly.totalZipUncompressedBytes > evidence.replay.metadataOnly.budgetBytes);
      rows.push({ mode, label: sample.label, status: 'failed' });
      continue;
    }
    const report = mode === 'metadata' ? scanner.metadata(readme, manifest)
      : scanner.deep(readme, manifest, await artifact(sample.artifacts.tarball, 20 * 1024 ** 2));
    const status = mode === 'metadata' ? 'complete' : report.contentScan.status;
    const highCriticalAlert = report.findings.some(f =>
      ['high', 'critical'].includes(f.severity) && !['content-scan-incomplete', 'content-scan-unavailable'].includes(f.ruleId));
    assert.deepEqual([status, report.overallLevel, report.score, highCriticalAlert],
      [expected.status, expected.level, expected.score, expected.highCritical], sample.name + ' ' + mode);
    assert.deepEqual(report.findings.map(f => f.ruleId), expected.findings.map(f => f.rule), sample.name + ' rules');
    rows.push({ mode, label: sample.label, status, overallLevel: report.overallLevel, highCriticalAlert });
  }
}
for (const mode of ['metadata', 'deep']) {
  for (const policy of ['productLevel', 'highCritical']) {
    assert.deepEqual(confusion(rows.filter(row => row.mode === mode), policy), evidence.metrics.holdout[version][mode][policy]);
  }
}
console.log('Verified ' + evidence.cases.holdout.length + ' holdout cases against the ' + version + ' snapshot.');

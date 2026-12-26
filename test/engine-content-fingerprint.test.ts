import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { it } from 'node:test';
import { NpmSafeEngine } from '../src/index.js';
import { NpmRegistryClient } from '../src/registry/client.js';
import { SCANNER_CACHE_VERSION } from '../src/scanner/static-rules.js';
import { makeTarball } from './helpers/package-tarball.js';

it('renews an older deep policy once on a plain check and keeps the warm report current', async t => {
  // Version 63 could cache a complete scan without this rule. Rule functions
  // outside the static catalog do not contribute their text to the fingerprint.
  assert.ok(Number(SCANNER_CACHE_VERSION) > 63);
  const dir = mkdtempSync(join(tmpdir(), 'npm-safe-content-policy-'));
  const ruleId = 'content-install-unverified-https';
  const manifest = { name: 'policy-fixture', version: '1.0.0', scripts: { install: 'node setup.js' } };
  // The fixture is inspected solely as text.
  const archive = makeTarball([
    { path: 'package/package.json', content: JSON.stringify(manifest) },
    { path: 'package/setup.js', content: [
      "const client = require('node:https');",
      "const req = client.request({ hostname: 'gateway.fixture.dev',",
      "  headers: { Host: 'preview.fixture.dev' }, rejectUnauthorized: false });",
      'req.end();',
    ].join('\n') },
  ]);
  const dist = { tarball: 'https://registry.npmjs.org/unit.tgz',
    integrity: 'sha512-' + createHash('sha512').update(archive).digest('base64') };
  const metadata = { name: manifest.name, modified: '', 'dist-tags': { latest: manifest.version },
    versions: { [manifest.version]: { ...manifest, dist } } };
  const requests: string[] = [];
  t.mock.method(NpmRegistryClient.prototype, 'getPackageMetadata', async () => {
    requests.push('metadata');
    return metadata;
  });
  t.mock.method(NpmRegistryClient.prototype, 'downloadTarball', async () => {
    requests.push('archive');
    return archive;
  });
  const open = (config: string) => new NpmSafeEngine({
    dbPath: join(dir, 'cache.db'), rulesDir: join(dir, 'plugins'), rulesConfigPath: join(dir, config),
    llmConfigPath: join(dir, 'llm.json'), malwareIndexPath: join(dir, 'index.db'),
  });
  let engine = open('previous.json');
  t.after(() => { engine.close(); rmSync(dir, { recursive: true, force: true }); });
  engine.setRuleEnabled(ruleId, false);
  const prior = (await engine.checkPackage(manifest.name, { deep: true })).security.staticScan!;
  assert.equal(prior.contentScan?.status, 'complete');
  assert.ok(!prior.findings.some(f => f.ruleId === ruleId));
  assert.deepEqual(requests, ['metadata', 'archive']);
  engine.close();
  engine = open('default.json');
  const renewed = (await engine.checkPackage(manifest.name)).security.staticScan!;
  assert.equal(renewed.contentScan?.status, 'complete');
  assert.ok(renewed.findings.some(f => f.ruleId === ruleId));
  assert.notEqual(renewed.scannerFingerprint, prior.scannerFingerprint);
  const warm = (await engine.checkPackage(manifest.name, { deep: true })).security.staticScan!;
  assert.equal(warm.scannerFingerprint, renewed.scannerFingerprint);
  assert.deepEqual(warm.findings, renewed.findings);
  assert.deepEqual(requests, ['metadata', 'archive', 'archive']);
  engine.setRuleEnabled(ruleId, false);
  const disabled = (await engine.checkPackage(manifest.name)).security.staticScan!;
  assert.equal(disabled.scannerFingerprint, prior.scannerFingerprint);
  assert.ok(!disabled.findings.some(f => f.ruleId === ruleId));
  assert.deepEqual(requests, ['metadata', 'archive', 'archive', 'archive']);
});

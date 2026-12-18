import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { InstallHookEntries } from '../src/scanner/install-hook-entries.js';

const helper = 'package/tools/check.js';
const main = 'package/index.js';
const meta = 'package/package.json';
const fixture = { name: 'archive-maintenance-fixture', version: '1.0.0', main: './index.js' };

function facts(fields: Record<string, unknown> = {}, files = [helper, main, meta]) {
  const entries = new InstallHookEntries();
  for (const path of files) {
    entries.observeEntry(path, '0');
    if (path === meta) entries.readManifest(meta, JSON.stringify({ ...fixture, ...fields }));
  }
  return entries.maintenanceFacts(helper);
}

describe('declared maintenance entrypoints', () => {
  it('binds a simple main file regardless of archive order', () => {
    const expected = { hasRootManifest: true, installHooks: [], lifecycleReferencedPaths: [], publicEntrypoints: [main] };
    assert.deepEqual(facts(), expected);
    assert.deepEqual(facts({ scripts: { test: 'node test.js' } }, [meta, main, helper]), expected);
  });

  it('preserves the alert when an entrypoint or install action could be involved', () => {
    for (const key of ['bin', 'exports', 'imports', 'browser', 'module', 'main', 'directories', 'gypfile']) {
      assert.equal(facts({ [key]: './tools/check.js' }), undefined, key);
    }
    for (const key of ['prepare', 'prepublish', 'postprepare', 'preinstall', 'install', 'postinstall', 'dependencies']) {
      assert.equal(facts({ scripts: { [key]: 'node index.js' } }), undefined, key);
    }
    for (const fields of [{ name: '' }, { version: 'latest' }, { main: null }, { scripts: [] }]) {
      assert.equal(facts(fields), undefined);
    }
  });

  it('rejects unresolved, shadowed, nested, or aliased entries', () => {
    for (const missing of [helper, main, meta]) {
      assert.equal(facts({}, [helper, main, meta].filter(file => file !== missing)), undefined);
    }
    for (const extra of [helper, meta, 'package/tools/package.json', 'package/binding.gyp', 'package/ep.json',
      'package/tools/./check.js', 'package/TOOLS/check.js', 'other/package.json']) {
      assert.equal(facts({}, [meta, helper, main, extra]), undefined, extra);
    }
  });
});

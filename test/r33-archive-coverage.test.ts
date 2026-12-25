import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  analyzePackageTarball, DEFAULT_MAX_FILE_BYTES, scanPackageTarball, type PackageContentScanOptions,
} from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

const file = (path: string, content: Buffer | string) => ({ path: 'package/' + path, content });
const manifest = file('package.json', JSON.stringify({ name: 'print-pages', version: '1.0.0', main: 'index.js' }));

async function paired(files: ReturnType<typeof file>[], options: PackageContentScanOptions = {}) {
  const tar = makeTarball(files);
  const result = analyzePackageTarball(tar, options);
  assert.deepEqual(await scanPackageTarball(tar, options), result);
  return result;
}

describe('archive coverage in both scanner entry points', () => {
  it('reports a skipped text member without including its contents in the reason', async () => {
    for (const path of ['index.js', 'index.mjs', 'start.ps1', 'package.json', 'cli']) {
      const entry = file(path, '#!/usr/bin/env node\n\u0000private-marker\u0000text');
      const result = await paired(path === 'package.json' ? [entry] : [manifest, entry]);
      assert.equal(result.summary.status, 'partial', path);
      assert.equal(result.summary.filesSkipped, 1);
      assert.equal(result.summary.truncated, true);
      assert.equal(result.findings.filter(f => f.ruleId === 'content-scan-incomplete').length, 1);
      assert.doesNotMatch(JSON.stringify(result), /private-marker/);
    }
  });

  it('distinguishes readable JavaScript with embedded NULs from skipped binary content', async () => {
    for (const source of [
      'const separator = "\u0000"; module.exports = separator;',
      '/* \u0000 */ module.exports = 1;',
      'const separator = \`\u0000\`;',
    ]) {
      const result = await paired([manifest, file('index.js', source)]);
      assert.equal(result.summary.status, 'complete');
      assert.equal(result.summary.filesScanned, 2);
      assert.equal(result.summary.filesSkipped, 0);
    }
    const budget = await paired([manifest, file('index.js', 'const separator = "\u0000";')], { maxTokensPerFile: 2 });
    assert.equal(budget.summary.status, 'partial');
    const invalid = await paired([manifest, file('index.js', 'const x=1;\u0000\u0000')]);
    assert.equal(invalid.summary.status, 'partial');
    assert.equal(invalid.summary.filesSkipped, 1);
  });

  it('keeps previously verified evidence and does not label ordinary binary assets as unreadable scripts', async () => {
    const files = [manifest, file('index.js', 'module.exports = 1;'), file('assets/icon.png', Buffer.alloc(2048))];
    const normal = await paired(files);
    assert.equal(normal.summary.status, 'complete');
    assert.equal(normal.summary.filesScanned, 2);
    assert.equal(normal.summary.filesSkipped, 1);
    const incomplete = await paired([...files, file('lib/render.wasm', Buffer.alloc(32)), file('other.js', Buffer.alloc(512))]);
    assert.equal(incomplete.summary.status, 'partial');
    assert.ok(incomplete.findings.some(f => f.ruleId === 'content-native-binary'));
    assert.equal(incomplete.summary.filesScanned, 2);
  });

  it('does not silently decode malformed UTF-8 as normal source', async () => {
    const result = await paired([manifest, file('index.js', Buffer.from([0x2f, 0x2f, 0xc3, 0x28]))]);
    assert.equal(result.summary.status, 'partial');
    assert.equal(result.summary.filesSkipped, 1);
    assert.equal(result.summary.filesScanned, 1);
  });

  it('allows callers to reduce but not expand per-file inspection budgets', async () => {
    const large = file('index.js', ' '.repeat(DEFAULT_MAX_FILE_BYTES + 1));
    for (const maxFileBytes of [Infinity, DEFAULT_MAX_FILE_BYTES + 512]) {
      const result = await paired([manifest, large], { maxFileBytes });
      assert.equal(result.summary.status, 'partial');
      assert.equal(result.summary.filesScanned, 1);
    }
    const empty = await paired([manifest], { maxEntries: 0 });
    assert.equal(empty.summary.status, 'partial');
    assert.equal(empty.summary.filesScanned, 0);
  });
});

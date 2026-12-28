import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { gunzipSync, gzipSync } from 'node:zlib';
import { analyzePackageTarball, scanPackageTarball, CONTENT_SCAN_RULES } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

const rule = 'content-missing-dependency-entry';
const deps = { 'paper-one': '', 'paper-two': '', '@shelf/three': '' };
const data = { name: 'page-format', version: '1.0.0', main: './lib/format.cjs',
  description: 'Formats pages', license: 'MIT', dependencies: deps };
const file = (name: string, content = '') => ({ path: 'package/' + name, content });
const manifest = (extra: object = {}) => file('package.json', JSON.stringify({ ...data, ...extra }));
const tar = (extra: object = {}) => makeTarball([manifest(extra)]);
const find = (tgz: Buffer, options = {}) => analyzePackageTarball(tgz, options).findings.find(f => f.ruleId === rule);

describe('manifest-only packages with no declared entry in the archive', () => {
  it('verifies both the missing code and the blank ranges without guessing about the dependencies', async () => {
    assert.equal(CONTENT_SCAN_RULES.filter(r => r.id === rule).length, 1);
    for (const main of ['index.js', 'pkg.mjs', './lib/format.cjs']) {
      const archive = tar({ main, dependencies: { ...deps, additional: '\t ' } });
      assert.deepEqual(await scanPackageTarball(archive), analyzePackageTarball(archive));
      const f = find(archive)!;
      assert.equal(f.severity, 'high');
      assert.equal(f.filePath, 'package/package.json');
      assert.match(f.message, /all 4 runtime dependencies/);
      assert.doesNotMatch(JSON.stringify(f), /@shelf|paper-one|malicious|executed/);
    }
  });

  it('does not infer purpose for collections, teaching packages or other entry points', () => {
    for (const extra of [
      { name: 'project-metapackage' }, { name: 'toolkit' }, { description: 'A collection of linters' },
      { description: '开发依赖集合' }, { description: 'An introductory tutorial' }, { description: '' },
      { main: 'package.json' }, { main: './' }, { main: '../outer.js' }, { main: undefined }, { private: true },
      { exports: './package.json' }, { browser: 'app.js' }, { files: ['data'] }, { types: 'index.d.ts' },
      { scripts: { postinstall: 'echo build' } }, { bin: 'tool' }, { dependencies: { one: '', two: '' } },
      { dependencies: { ...deps, fixed: '1.0.0' } }, { dependencies: { ...deps, optional: '*' } },
      { dependencies: { ...deps, blank: null } }, { dependencies: { ...deps, 'page-format': '' } },
      { dependencies: { ...deps, '../bad': '' } }, { dependencies: { ...deps, extra: 'latest' } },
    ]) assert.equal(find(tar(extra)), undefined, JSON.stringify(extra));
  });

  it('rejects any extra member, wrong ownership, ambiguous JSON or incomplete scans', async () => {
    const base = manifest();
    for (const entry of [file('lib/format.cjs'), file('README.md'), file('index.js'), file('LICENSE'),
      file('asset.bin'), file('package.json'), { ...file('link'), type: '2', linkPath: 'package.json' }]) {
      for (const parts of [[entry, base], [base, entry]]) assert.equal(find(makeTarball(parts)), undefined);
    }
    for (const value of [base.content.replace('{', '{"main":"package.json",'),
      base.content.replace('"paper-one":', '"paper-one":"1.0.0","paper-one":')])
      assert.equal(find(makeTarball([file('package.json', value)])), undefined);
    const archive = tar();
    for (const options of [{ maxScannedBytes: 8 }, { maxFileBytes: 8 }, { maxTokensPerFile: 5 }, { maxEntries: 0 }]) {
      assert.equal(find(archive, options), undefined);
      assert.deepEqual(await scanPackageTarball(archive, options), analyzePackageTarball(archive, options));
    }
    assert.equal(find(gzipSync(gunzipSync(archive).subarray(0, -512))), undefined);
    assert.equal(find(makeTarball([{ path: 'other/package.json', content: base.content }])), undefined);
  });
});

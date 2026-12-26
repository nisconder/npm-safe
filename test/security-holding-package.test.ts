import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { SCANNER_CACHE_VERSION, StaticAnalyzer } from '../src/scanner/static-rules.js';

const analyzer = new StaticAnalyzer(), rule = 'security-holding-package';
const manifest = { name: 'fixture-utility', version: '0.0.1-security', description: 'security holding package' };
const notice = '# Security holding package\n\nA previous release contained malicious code and was removed\nfrom the npm registry.';
const find = (overrides: object = {}, readme = '') =>
  analyzer.analyze(readme, { ...manifest, ...overrides }).findings.filter(f => f.ruleId === rule);

describe('registry holding notice', () => {
  it('corroborates the version and description with the holder repository or a removal notice', () => {
    assert.ok(Number(SCANNER_CACHE_VERSION) > 65);
    assert.equal(analyzer.listRules().filter(r => r.id === rule).length, 1);
    for (const repository of ['npm/security-holder', 'github:npm/security-holder',
      { type: 'git', url: 'git+https://github.com/npm/security-holder.git' }]) {
      const findings = find({ repository }, notice);
      assert.equal(findings.length, 1);
      assert.equal(find({ repository }).length, 1);
      assert.equal(findings[0].severity, 'high');
      assert.equal(findings[0].filePath, 'package.json');
      assert.equal(findings[0].category, 'suspicious-dependency');
      assert.equal(findings[0].codeSnippet, undefined);
      assert.match(findings[0].recommendation!, /previously installed/);
    }
    assert.equal(find({ version: '1.0.3-security.2' }, notice).length, 1);
    assert.equal(analyzer.analyze(notice, manifest).overallLevel, 'suspicious');
  });

  it('ignores isolated wording, security fixes, lookalike URLs and incomplete metadata', () => {
    for (const repository of [undefined, null, {}, 1, 'https://github.com.example.invalid/npm/security-holder',
      'https://example.invalid/npm/security-holder', 'npm/security-holder-utils', 'npm/security-holder#docs']) {
      assert.deepEqual(find({ repository }), []);
    }
    for (const extra of [{ version: '1.0.0' }, { version: '1.0.0-security-fix' }, { version: 'x-security' },
      { description: 'How to publish a security holding package' }, { description: {} }, { version: null }])
      assert.deepEqual(find(extra, notice), []);
    assert.deepEqual(find({}, notice.replace('malicious code', 'an obsolete library')), []);
    assert.deepEqual(find({}, notice.replace('removed', 'downloaded')), []);
    assert.deepEqual(find({}, ' '.repeat(4096) + notice), []);
  });
});

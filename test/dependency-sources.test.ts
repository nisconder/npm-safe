import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { gitReference, MUTABLE_GIT_DEPENDENCY, REMOTE_ARCHIVE_DEPENDENCY, runtimeDependencySources } from '../src/dependency-sources.js';
import { NpmSafeEngine } from '../src/index.js';
import { shouldFailCi } from '../src/scanner/security-policy.js';
import { StaticAnalyzer } from '../src/scanner/static-rules.js';
import { FindingCategory, SecurityLevel, Severity } from '../src/scanner/types.js';
import { makeTarball } from './helpers/package-tarball.js';

const full = 'a'.repeat(40);

describe('direct dependency source evidence', () => {
  it('uses npm resolution for hosts, transports, named refs and full commit IDs', () => {
    for (const spec of ['owner/repo', 'github:owner/repo#stable', 'owner/repo#abc1234',
      'gitlab:group/sub/repo#semver:^1', 'gist:123abc', 'sourcehut:~owner/repo',
      'git+https://example.invalid/group/repo', 'git+ssh://git@example.invalid:group/repo#main',
      'https://github.com/owner/repo/tree/main#' + full]) assert.equal(gitReference(spec), 'unresolved', spec);
    for (const spec of ['owner/repo#' + full, 'git+https://example.invalid/g/r#' + 'b'.repeat(64),
      'github:owner/repo#' + full + '::path:packages/one',
      'https://github.com/owner/repo/tree/' + full + '#main']) assert.equal(gitReference(spec), 'commit', spec);
    for (const spec of ['1.2.3', '^1', '*', 'latest', 'npm:@scope/other@1', '../local', './local',
      'file:../pkg', 'https://github.com/owner/repo/archive/refs/tags/v1.tar.gz',
      'https://registry.npmjs.org/pkg/-/pkg-1.tgz', 'https://example.invalid/archive.tgz',
      'unsupported:invalid']) assert.equal(gitReference(spec), undefined, spec);
  });

  it('follows optional override precedence and ignores development and peer declarations', () => {
    assert.deepEqual(runtimeDependencySources({ dependencies: { first: 'owner/repo', second: '1' },
      optionalDependencies: { first: '^2', third: 'github:x/y' }, devDependencies: { dev: 'x/y' },
      peerDependencies: { peer: 'x/y' } }), [
      { name: 'first', spec: '^2', git: undefined }, { name: 'second', spec: '1', git: undefined },
      { name: 'third', spec: 'github:x/y', git: 'unresolved' },
    ]);
    assert.deepEqual(runtimeDependencySources({ dependencies: null, optionalDependencies: ['x/y'] }), []);
  });

  it('keeps positive evidence actionable and treats a missing revision as a coverage gap', () => {
    const analyzer = new StaticAnalyzer();
    const manifest = { dependencies: { 'git-helper': 'git+https://example.invalid/project/repo#stable' }, bundledDependencies: ['git-helper'] };
    const scan = analyzer.analyze('', manifest);
    assert.equal(scan.score, 100);
    assert.equal(scan.overallLevel, SecurityLevel.Unknown);
    assert.ok(shouldFailCi(scan.overallLevel));
    assert.deepEqual(scan.findings.map(f => f.ruleId), [MUTABLE_GIT_DEPENDENCY]);
    assert.match(scan.findings[0].message, /git-helper/);
    assert.doesNotMatch(scan.findings[0].message, /example\.invalid/);
    for (const [severity, expected] of [[Severity.High, SecurityLevel.Suspicious], [Severity.Critical, SecurityLevel.Dangerous]] as const) {
      const independent = { ruleId: 'test-evidence', ruleName: 'Independent finding', severity,
        category: FindingCategory.Informational, message: 'Fixture' };
      assert.equal(analyzer.analyze('', manifest, [independent]).overallLevel, expected);
    }
    assert.ok(analyzer.unregisterRule(MUTABLE_GIT_DEPENDENCY));
    assert.equal(analyzer.analyze('', manifest).overallLevel, SecurityLevel.Safe);
  });

  it('keeps uninspected remote archives inconclusive and respects npm dependency precedence', () => {
    const analyzer = new StaticAnalyzer();
    const remote = 'https://example.invalid/artifacts/fixture.tgz?key=fixture-query';
    const scan = analyzer.analyze('', { dependencies: { helper: remote } });
    assert.equal(scan.overallLevel, SecurityLevel.Unknown);
    assert.equal(scan.score, 100);
    assert.deepEqual(scan.findings.map(f => f.ruleId), [REMOTE_ARCHIVE_DEPENDENCY]);
    assert.doesNotMatch(JSON.stringify(scan.findings), /example\.invalid|fixture-query/);
    const overridden = { dependencies: { helper: remote }, optionalDependencies: { helper: '^1' }, devDependencies: { dev: remote }, peerDependencies: { peer: remote } };
    assert.equal(analyzer.analyze('', overridden).overallLevel, SecurityLevel.Safe);
    for (const spec of ['1.2.3', 'npm:fixture@^1', 'github:owner/repo#' + full]) {
      assert.equal(analyzer.analyze('', { dependencies: { helper: spec } }).overallLevel, SecurityLevel.Safe);
    }
    const evidence = { ruleId: 'test-evidence', ruleName: 'Independent finding', severity: Severity.High,
      category: FindingCategory.Informational, message: 'Fixture' };
    assert.equal(analyzer.analyze('', { dependencies: { helper: remote } }, [evidence]).overallLevel, SecurityLevel.Suspicious);
  });

  it('shows the same source in an ordinary deep check, a cached check and installation assessment', async () => {
    const temp = mkdtempSync(path.join(os.tmpdir(), 'npm-safe-git-dependency-'));
    const originalFetch = globalThis.fetch;
    const name = 'source-review-fixture', version = '1.0.0';
    const registry = 'https://registry.npmjs.org', archiveUrl = registry + '/-/fixture.tgz';
    const manifest = { name, version, optionalDependencies: {
      helper: 'git+https://user:fixture-only@example.invalid/team/helper#stable',
      archive: 'https://user:fixture-only@example.invalid/helper.tgz?token=fixture-query',
    } };
    const archive = makeTarball([{ path: 'package/package.json', content: JSON.stringify(manifest) },
      { path: 'package/index.js', content: 'export const active = true;\n' }]);
    const dist = { tarball: archiveUrl, integrity: 'sha512-' + createHash('sha512').update(archive).digest('base64') };
    const requests: string[] = [];
    globalThis.fetch = async input => {
      requests.push(String(input));
      if (String(input) === archiveUrl) return new Response(new Uint8Array(archive));
      assert.equal(String(input), registry + '/' + name);
      return Response.json({ name, readme: '', 'dist-tags': { latest: version }, versions: { [version]: { ...manifest, dist } } });
    };
    const engine = new NpmSafeEngine({ dbPath: ':memory:', registryUrl: registry, proxy: '', sourceReview: false,
      rulesDir: path.join(temp, 'plugins'), llmConfigPath: path.join(temp, 'llm.json'), rulesConfigPath: path.join(temp, 'rules.json') });
    try {
      const result = await engine.checkPackage(name, { version, deep: true, localFirst: false, forceRefresh: true });
      assert.equal(result.security.overallLevel, SecurityLevel.Unknown);
      assert.equal(result.security.staticScan?.contentScan?.status, 'complete');
      assert.equal(result.security.staticScan?.contentScan?.integrityVerified, true);
      assert.ok(result.security.staticScan?.findings.some(f => f.ruleId === REMOTE_ARCHIVE_DEPENDENCY));
      const before = requests.length;
      const cached = await engine.checkPackage(name, { version, deep: true, localFirst: false });
      assert.equal(cached.security.overallLevel, SecurityLevel.Unknown);
      assert.equal(requests.length, before);
      const assessment = await engine.assessInstallRisk(name + '@' + version, 'web', 'npm');
      assert.equal(assessment.riskLevel, 'medium');
      const check = assessment.checks.find(c => c.id === 'dependency-specs');
      assert.equal(check?.status, 'warning');
      assert.match(check!.detail, /helper/);
      assert.match(check!.detail, /archive（远程归档）/);
      assert.doesNotMatch(JSON.stringify([result.security, assessment.checks, assessment.findings]), /fixture-only|fixture-query/);
    } finally {
      engine.close(); globalThis.fetch = originalFetch; rmSync(temp, { recursive: true, force: true });
    }
  });
});

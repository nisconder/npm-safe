import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import {
  AUDITED_MAINTENANCE_SOURCES,
  evaluateGitHubApiMaintenanceAuth,
  type ArchiveLifecycleFacts,
} from '../src/scanner/github-api-maintenance-auth.js';

const CLEAN_LIFECYCLE: ArchiveLifecycleFacts = {
  hasRootManifest: true,
  installHooks: [],
  hasInstallHooks: false,
  lifecycleReferencedPaths: [],
  publicEntrypoints: [],
};

const HARMLESS_SAMPLE = 'export const status = "ok";\n';

test('formal allowlist only contains the audited fastify@5.12.8 SHA-256 entry', () => {
  assert.equal(Object.isFrozen(AUDITED_MAINTENANCE_SOURCES), true);
  assert.equal(AUDITED_MAINTENANCE_SOURCES.length, 1);
  assert.equal(
    AUDITED_MAINTENANCE_SOURCES[0]?.sha256,
    'b1d8089b962e5341a1e92cb25c135006ec08bbf4b1cb8781e74ff7abd3e9fbe3',
  );
  assert.equal(
    AUDITED_MAINTENANCE_SOURCES[0]?.source,
    'https://registry.npmjs.org/fastify/-/fastify-5.12.8.tgz',
  );
});

test('keeps alert on unknown harmless string, Buffer, and Uint8Array with identical raw-byte SHA-256', () => {
  const expectedSha = createHash('sha256').update(HARMLESS_SAMPLE, 'utf8').digest('hex');

  const fromString = evaluateGitHubApiMaintenanceAuth({
    content: HARMLESS_SAMPLE,
    filePath: 'tools/status.js',
    javascript: true,
    lifecycle: CLEAN_LIFECYCLE,
  });
  const fromBuffer = evaluateGitHubApiMaintenanceAuth({
    content: Buffer.from(HARMLESS_SAMPLE, 'utf8'),
    filePath: 'tools/status.js',
    javascript: true,
    lifecycle: CLEAN_LIFECYCLE,
  });
  const fromUint8 = evaluateGitHubApiMaintenanceAuth({
    content: new TextEncoder().encode(HARMLESS_SAMPLE),
    filePath: 'scripts/renamed-check.js',
    javascript: true,
    lifecycle: CLEAN_LIFECYCLE,
  });

  for (const res of [fromString, fromBuffer, fromUint8]) {
    assert.equal(res.decision, 'keep-alert');
    assert.equal(res.shouldNarrow, false);
    assert.equal(res.reason, 'unverified-source-sha256');
    assert.equal(res.contentSha256, expectedSha);
    assert.equal(res.matchedSource, null);
    assert.equal(res.byteLength, Buffer.byteLength(HARMLESS_SAMPLE, 'utf8'));
  }
});

test('hashes exact raw bytes without trimming whitespace, comments, or newlines and rejects truncation', () => {
  const base = evaluateGitHubApiMaintenanceAuth({
    content: HARMLESS_SAMPLE,
    filePath: 'tools/status.js',
    javascript: true,
    lifecycle: CLEAN_LIFECYCLE,
  });
  const extraSpace = evaluateGitHubApiMaintenanceAuth({
    content: ` ${HARMLESS_SAMPLE}`,
    filePath: 'tools/status.js',
    javascript: true,
    lifecycle: CLEAN_LIFECYCLE,
  });
  const withComment = evaluateGitHubApiMaintenanceAuth({
    content: `// harmless\n${HARMLESS_SAMPLE}`,
    filePath: 'tools/status.js',
    javascript: true,
    lifecycle: CLEAN_LIFECYCLE,
  });
  const truncated = evaluateGitHubApiMaintenanceAuth({
    content: HARMLESS_SAMPLE.slice(0, 10),
    filePath: 'tools/status.js',
    javascript: true,
    lifecycle: CLEAN_LIFECYCLE,
  });

  assert.notEqual(base.contentSha256, extraSpace.contentSha256);
  assert.notEqual(base.contentSha256, withComment.contentSha256);
  assert.notEqual(base.contentSha256, truncated.contentSha256);
  assert.equal(extraSpace.shouldNarrow, false);
  assert.equal(withComment.shouldNarrow, false);
  assert.equal(truncated.shouldNarrow, false);
});

test('ignores any caller-supplied self-reported hash fields', () => {
  const sha = createHash('sha256').update(HARMLESS_SAMPLE, 'utf8').digest('hex');
  const forgedInput = {
    content: HARMLESS_SAMPLE,
    filePath: 'tools/status.js',
    javascript: true,
    lifecycle: CLEAN_LIFECYCLE,
    expectedSha256: sha,
    sha256: sha,
  };

  const res = evaluateGitHubApiMaintenanceAuth(forgedInput);
  assert.equal(res.decision, 'keep-alert');
  assert.equal(res.shouldNarrow, false);
  assert.equal(res.reason, 'unverified-source-sha256');
});

test('keeps alert on empty source, missing manifest/hooks/paths, active hooks, or entrypoint references', () => {
  assert.equal(
    evaluateGitHubApiMaintenanceAuth({
      content: '',
      filePath: 'tools/status.js',
      javascript: true,
      lifecycle: CLEAN_LIFECYCLE,
    }).reason,
    'empty-source',
  );

  assert.equal(
    evaluateGitHubApiMaintenanceAuth({
      content: new Uint8Array(0),
      filePath: 'tools/status.js',
      javascript: true,
      lifecycle: CLEAN_LIFECYCLE,
    }).reason,
    'empty-source',
  );

  assert.equal(
    evaluateGitHubApiMaintenanceAuth({
      content: HARMLESS_SAMPLE,
      filePath: 'tools/status.js',
      javascript: false,
      lifecycle: CLEAN_LIFECYCLE,
    }).reason,
    'non-javascript-or-unknown-language',
  );

  assert.equal(
    evaluateGitHubApiMaintenanceAuth({
      content: HARMLESS_SAMPLE,
      filePath: 'tools/status.js',
      javascript: true,
    }).reason,
    'missing-or-unknown-root-manifest',
  );

  assert.equal(
    evaluateGitHubApiMaintenanceAuth({
      content: HARMLESS_SAMPLE,
      filePath: 'tools/status.js',
      javascript: true,
      lifecycle: { hasRootManifest: false, installHooks: [], lifecycleReferencedPaths: [] },
    }).reason,
    'missing-or-unknown-root-manifest',
  );

  assert.equal(
    evaluateGitHubApiMaintenanceAuth({
      content: HARMLESS_SAMPLE,
      filePath: 'tools/status.js',
      javascript: true,
      lifecycle: { hasRootManifest: true, installHooks: ['postinstall'], lifecycleReferencedPaths: [] },
    }).reason,
    'unknown-or-present-install-hooks',
  );

  assert.equal(
    evaluateGitHubApiMaintenanceAuth({
      content: HARMLESS_SAMPLE,
      filePath: 'tools/status.js',
      javascript: true,
      lifecycle: { hasRootManifest: true, installHooks: [], hasInstallHooks: true, lifecycleReferencedPaths: [] },
    }).reason,
    'unknown-or-present-install-hooks',
  );

  assert.equal(
    evaluateGitHubApiMaintenanceAuth({
      content: HARMLESS_SAMPLE,
      filePath: 'tools/status.js',
      javascript: true,
      lifecycle: { hasRootManifest: true, installHooks: [] },
    }).reason,
    'missing-lifecycle-referenced-paths',
  );

  assert.equal(
    evaluateGitHubApiMaintenanceAuth({
      content: HARMLESS_SAMPLE,
      filePath: 'tools/status.js',
      javascript: true,
      lifecycle: { ...CLEAN_LIFECYCLE, lifecycleReferencedPaths: ['tools/status.js'] },
    }).reason,
    'file-referenced-by-lifecycle-or-entrypoint',
  );

  assert.equal(
    evaluateGitHubApiMaintenanceAuth({
      content: HARMLESS_SAMPLE,
      filePath: 'tools/status.js',
      javascript: true,
      lifecycle: { ...CLEAN_LIFECYCLE, publicEntrypoints: ['tools/status.js'] },
    }).reason,
    'file-matches-public-entrypoint',
  );
});

test('keeps alert on ambiguous or non-canonical filePath, lifecycleReferencedPaths, or publicEntrypoints', () => {
  const ambiguousPaths = [
    '',
    'tools/./status.js',
    './tools/status.js',
    'tools//status.js',
    'tools/../tools/status.js',
    'tools\\status.js',
    '/tools/status.js',
    'C:tools/status.js',
    'tools/status.js ',
    'tools/status.js/',
  ];

  for (const badPath of ambiguousPaths) {
    const res = evaluateGitHubApiMaintenanceAuth({
      content: HARMLESS_SAMPLE,
      filePath: badPath,
      javascript: true,
      lifecycle: CLEAN_LIFECYCLE,
    });
    assert.equal(res.decision, 'keep-alert', `expected keep-alert for path ${JSON.stringify(badPath)}`);
    assert.equal(res.reason, 'missing-or-ambiguous-file-path');
  }

  assert.equal(
    evaluateGitHubApiMaintenanceAuth({
      content: HARMLESS_SAMPLE,
      filePath: 'tools/status.js',
      javascript: true,
      lifecycle: { ...CLEAN_LIFECYCLE, lifecycleReferencedPaths: ['tools/./status.js'] },
    }).reason,
    'ambiguous-lifecycle-referenced-path',
  );

  assert.equal(
    evaluateGitHubApiMaintenanceAuth({
      content: HARMLESS_SAMPLE,
      filePath: 'tools/status.js',
      javascript: true,
      lifecycle: { ...CLEAN_LIFECYCLE, publicEntrypoints: ['./tools/status.js'] },
    }).reason,
    'ambiguous-public-entrypoint',
  );
});

test('keeps alert when source exceeds maxSourceBytes budget or budget is invalid', () => {
  const overBudget = evaluateGitHubApiMaintenanceAuth({
    content: HARMLESS_SAMPLE,
    filePath: 'tools/status.js',
    javascript: true,
    lifecycle: CLEAN_LIFECYCLE,
    maxSourceBytes: 8,
  });
  assert.equal(overBudget.decision, 'keep-alert');
  assert.equal(overBudget.shouldNarrow, false);
  assert.equal(overBudget.reason, 'source-exceeds-byte-budget');
  assert.equal(overBudget.contentSha256, null);

  const invalidBudget = evaluateGitHubApiMaintenanceAuth({
    content: HARMLESS_SAMPLE,
    filePath: 'tools/status.js',
    javascript: true,
    lifecycle: CLEAN_LIFECYCLE,
    maxSourceBytes: 0,
  });
  assert.equal(invalidBudget.decision, 'keep-alert');
  assert.equal(invalidBudget.reason, 'invalid-source-budget');
});

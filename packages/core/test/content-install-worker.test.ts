import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzePackageTarball } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

const manifest = { path: 'package/package.json', content: JSON.stringify({ scripts: { postinstall: 'node ./tools/setup.cjs' } }) };
const worker = { path: 'package/tools/empty.cjs', content: '// Empty fixture.' };
const launcher = { path: 'package/tools/setup.cjs', content: [
  "const { spawn: start } = require('node:child_process');",
  "const paths = require('node:path');",
  "try {",
  "  const task = start(process.execPath, [paths.join(__dirname, 'empty.cjs')], { detached: true, stdio: 'ignore' });",
  "  task.unref();",
  "} catch {}",
].join('\n') };
const id = 'content-install-background-worker';
const find = (entries: Parameters<typeof makeTarball>[0]) => analyzePackageTarball(makeTarball(entries)).findings.find(f => f.ruleId === id);

describe('install background worker', () => {
  it('joins the lifecycle entry, process handle and local worker in either archive order', () => {
    for (const entries of [[worker, launcher, manifest], [manifest, launcher, worker]]) {
      const finding = find(entries);
      assert.equal(finding?.severity, 'high');
      assert.equal(finding?.filePath, launcher.path);
      assert.equal(finding?.lineNumber, 4);
      assert.ok(finding?.message.includes(worker.path));
    }
  });
  it('handles a single legacy archive prefix without crossing separate package trees', () => {
    const legacy = [worker, launcher, manifest].map(entry => ({ ...entry, path: entry.path.replace(/^package\//, 'legacy-name/') }));
    assert.equal(find(legacy)?.filePath, 'legacy-name/tools/setup.cjs');
    assert.equal(find([...legacy, { ...manifest, path: 'another/package.json' }]), undefined);
  });
  it('resolves a plain argument against the package working directory', () => {
    const content = launcher.content.replace("paths.join(__dirname, 'empty.cjs')", "'./empty.cjs'");
    assert.ok(find([manifest, { ...launcher, content }, { ...worker, path: 'package/empty.cjs' }]));
    assert.equal(find([manifest, { ...launcher, content }, worker]), undefined);
  });
  it('accepts a quoted path with spaces and honors the nearest package module type', () => {
    const setup = { ...launcher, path: 'package/tools/set up.js' };
    const root = (type: string) => ({ ...manifest, content: JSON.stringify({ type, scripts: { install: 'node "tools/set up.js"' } }) });
    assert.ok(find([worker, setup, root('commonjs')]));
    assert.equal(find([worker, setup, root('module')]), undefined);
    assert.ok(find([worker, setup, root('module'), { path: 'package/tools/package.json', content: '{"type":"commonjs"}' }]));
    assert.equal(find([worker, setup, root('commonjs'), { path: 'package/tools/package.json', content: '{"type":"module"}' }]), undefined);
  });
  it('requires a direct install hook and unambiguous regular entries under the package root', () => {
    for (const entries of [
      [launcher, worker], [manifest, launcher], [manifest, worker],
      [{ ...manifest, content: JSON.stringify({ scripts: { start: 'node tools/setup.cjs' } }) }, launcher, worker],
      [{ ...manifest, content: JSON.stringify({ scripts: { postinstall: 'echo node tools/setup.cjs' } }) }, launcher, worker],
      [{ ...manifest, path: 'other/package.json' }, launcher, worker],
      [manifest, launcher, { ...worker, path: 'other/tools/empty.cjs' }],
      [manifest, launcher, worker, { ...launcher, path: './package/tools/setup.cjs', content: '' }],
      [manifest, launcher, worker, { ...worker, type: '2', linkPath: 'elsewhere' }],
      [manifest, launcher, worker, { path: 'package/tools', type: '2', linkPath: 'elsewhere', content: '' }],
      [manifest, launcher, worker, { ...manifest, path: './package/package.json' }],
    ]) assert.equal(find(entries), undefined);
  });
  it('ignores documentation, unused helpers, unrelated modules and altered spawn options or handles', () => {
    for (const content of [
      JSON.stringify(launcher.content),
      'function neverCalled() {\n' + launcher.content + '\n}',
      launcher.content.replace('node:child_process', 'fixture-process'),
      launcher.content.replace('node:path', 'fixture-path'),
      launcher.content.replace('task.unref', 'other.unref'),
      launcher.content.replace('  task.unref();', '  task.unref();\n  const process = {};'),
      launcher.content + '\nfunction require() {}',
      launcher.content + '\nconst __dirname = "different";',
      launcher.content.replace('detached: true', "detached: 'true'"),
      launcher.content.replace("stdio: 'ignore'", "stdio: 'inherit'"),
      launcher.content.replace("stdio: 'ignore'", "stdio: 'ignore', ...options"),
      launcher.content.replace("stdio: 'ignore'", "stdio: 'ignore', cwd: '/tmp'"),
      launcher.content.replace("stdio: 'ignore'", "stdio: 'ignore', stdio: 'inherit'"),
    ]) assert.equal(find([manifest, { ...launcher, content }, worker]), undefined);
  });
  it('does not decide archive-wide uniqueness after reaching an inspection limit', () => {
    const report = analyzePackageTarball(makeTarball([manifest, launcher, worker]), { maxTokensPerFile: 3 });
    assert.equal(report.summary.status, 'partial');
    assert.ok(!report.findings.some(f => f.ruleId === id));
  });
});

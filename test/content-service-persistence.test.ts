import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzePackageTarball } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

// Scanner input only. The program destination is a Symbol and the encoded data is plain fixture text.
const imports = [
  "const fs = require('node:fs');",
  "const { execSync: invoke } = require('node:child_process');",
].join('\n');
const actions = [
  "const text = 'Zml4dHVyZQ==';",
  "const output = Symbol('fixture');",
  "const unit = '/fixture/systemd/user/npm-safe-fixture.service';",
  "fs.writeFileSync(output, Buffer.from(text, 'base64'));",
  'fs.writeFileSync(unit, [`ExecStart=/fixture/missing ${output}`].join("\\n"));',
  "invoke('systemctl --user enable npm-safe-fixture.service');",
].join('\n');
const source = imports + '\n' + actions;

function detect(code: string, scripts: Record<string, string> = { postinstall: 'node ./setup.cjs' }) {
  const archive = makeTarball([
    { path: 'package/setup.cjs', content: code },
    { path: 'package/package.json', content: JSON.stringify({ scripts }) },
  ]);
  return analyzePackageTarball(archive).findings.find(f => f.ruleId === 'content-install-user-service');
}

describe('direct install hook enabling an embedded user service', () => {
  it('joins decoded data, the unit program path and its matching enable request', () => {
    const finding = detect(source);
    assert.equal(finding?.severity, 'high');
    assert.equal(finding.filePath, 'package/setup.cjs');
    assert.equal(finding.lineNumber, source.split('\n').length);
  });

  it('resolves the activation method in a list of builtin imports', () => {
    for (const binding of ['spawn, execSync: invoke', 'execSync: invoke, spawn: start,', 'execSync, spawn']) {
      const code = source.replace('execSync: invoke', binding)
        .replace("invoke('systemctl", binding.includes('invoke') ? "invoke('systemctl" : "execSync('systemctl");
      const finding = detect(code);
      assert.equal(finding?.severity, 'high', binding);
      assert.equal(finding.lineNumber, code.split('\n').length);
    }
  });

  it('requires the actual builtin export at the activation site', () => {
    const multi = imports.replace('execSync: invoke', 'spawn, execSync: invoke');
    for (const preamble of [
      multi.replace('execSync: invoke', 'spawnSync: invoke'),
      multi.replace('execSync: invoke', '[key]: invoke'),
      multi.replace('execSync: invoke', 'execSync: invoke = mock'),
      multi.replace('node:child_process', 'fixture-process'),
      multi.replace("require('node:child_process');", "require('node:child_process') || fixture;"),
    ]) assert.equal(detect(preamble + '\n' + actions), undefined);
    assert.equal(detect(multi + '\ntry { const invoke = () => {};\n' + actions + '\n} catch {}'), undefined);
    assert.equal(detect(multi + '\nfs.writeFileSync = () => {};\n' + actions), undefined);
  });

  it('requires the archived install hook to point to the matching entry', () => {
    assert.equal(detect(source, { postinstall: 'node other.cjs' }), undefined);
    assert.equal(detect(source, { test: 'node ./setup.cjs' }), undefined);
  });

  it('distinguishes related writes and activation from independent operations', () => {
    for (const changed of [
      source.replace('${output}', '${other}'),
      source.replace('enable npm-safe-fixture', 'enable another-fixture'),
      source.replace('--user enable', '--user status'),
      source.replace("'base64'", "'utf8'"),
      source.replace("Buffer.from(text, 'base64')", "Buffer.from(text, 'base64').toString('hex')"),
      source.replace("npm-safe-fixture.service';", "npm-safe-fixture.service' + suffix;"),
      source.replace('/fixture/systemd/user/', '/fixture/documents/'),
      source.replace("const text = 'Zml4dHVyZQ==';", "const text = 'Zml4dHVyZQ==' && input;"),
      source.replace("invoke('systemctl", "fs.writeFileSync(output, 'readme'); invoke('systemctl"),
      source.replace("require('node:fs');", "require('node:fs') && mock;"),
    ]) assert.equal(detect(changed), undefined);
  });

  it('ignores quoted examples, local mocks, and unused helper bodies', () => {
    for (const changed of [
      JSON.stringify(source),
      imports + '\nfunction unused() {\n' + actions + '\n}',
      imports + '\nconst unused = () => {\n' + actions + '\n};',
      source.replace("require('node:child_process')", 'mock'),
      source.replace("require('node:fs')", 'mock'),
    ]) assert.equal(detect(changed), undefined);
  });
});

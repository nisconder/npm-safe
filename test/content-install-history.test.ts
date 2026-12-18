import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzePackageTarball } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

const manifest = { path: 'package/package.json', content: JSON.stringify({ scripts: { install: 'node setup.cjs' } }) };
const imports = [
  "const fs = require('node:fs');",
  "const paths = require('path');",
  "const system = require('os');",
].join('\n');
// These bytes are inspected inside an in-memory tarball. No fixture is executed.
const read = "fs.readFileSync(paths.join(system.homedir(), '.bash_history'));";
function scan(body: string, hook = true) {
  const entries = [{ path: 'package/setup.cjs', content: imports + '\n' + body }];
  if (hook) entries.push(manifest);
  return analyzePackageTarball(makeTarball(entries)).findings.find(finding => finding.ruleId === 'content-install-shell-history');
}

describe('install-time shell history access', () => {
  it('uses a root lifecycle hook, immutable builtin bindings and a reachable read', () => {
    for (const body of [
      read, 'function inspect() { ' + read + ' } inspect();', '(async () => { ' + read + ' })();',
      'function run(cb) { cb(); } run(async () => { ' + read + ' });',
      'function run(cb) { cb(); } run(function named() { ' + read + ' });',
      "const http = require('node:https'); function run(cb) { const req = http.request({}); req.once('error', () => { cb(); }); } run(() => { " + read + ' });',
      "const file = paths.resolve(system.homedir(), '.local', 'share', 'fish', 'fish_history'); fs.readFile(file, () => {});",
    ]) {
      const finding = scan(body);
      assert.equal(finding?.severity, 'high');
      assert.equal(finding?.filePath, 'package/setup.cjs');
      assert.equal(finding?.lineNumber, 4);
    }
    assert.equal(scan(read, false), undefined);
  });

  it('ignores other paths, overwritten builtins, local bindings and uninvoked callbacks', () => {
    for (const body of [
      read.replace('.bash_history', '.bash_history.example'), read.replace('system.homedir()', "'.'"),
      "fs.readFileSync = () => 0; " + read,
      'function inspect(fs) { ' + read + ' } inspect({});',
      'function unused() { ' + read + ' }', 'const unused = () => { ' + read + ' };',
      'function discard(cb) {} discard(() => { ' + read + ' });',
      'function discard(cb) { function unused() { cb(); } } discard(() => { ' + read + ' });',
      'function run(cb) { cb(); } run(false && (() => { ' + read + ' }));',
      'function run(cb) { cb(); } run(false && function() { ' + read + ' });',
      "const http = require('fixture-http'); function run(cb) { const req = http.request({}); req.once('error', () => { cb(); }); } run(() => { " + read + ' });',
      '// ' + read, JSON.stringify(read),
    ]) assert.equal(scan(body), undefined, body);
  });
});

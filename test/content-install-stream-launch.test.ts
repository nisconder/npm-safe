import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzePackageTarball } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

const modules = [
  "const web = require('node:https');",
  "const files = require('node:fs');",
  "const runner = require('node:child_process').execFile;",
  "const url = 'https://example.invalid/fixture.txt';",
].join('\n');
const target = '`${__dirname}/fixture.txt`';
const setup = 'const target = ' + target + ';\nconst output = files.createWriteStream(target);';
const pipe = 'reply.pipe(output);';
const listen = "output.once('finish', () => { output.close(); runner(target); });";
const body = [setup, pipe, listen].join('\n');
const request = (inside: string) => 'web.get(url, (reply) => {\n' + inside + '\n});';
const source = modules + '\n' + request(body);
const inspect = (code: string, script = 'node install.cjs') => {
  const result = analyzePackageTarball(makeTarball([
    { path: 'package/install.cjs', content: code },
    { path: 'package/package.json', content: JSON.stringify({ name: 'fixture', version: '1.0.0',
      scripts: { preinstall: script } }) },
  ]));
  return result.findings.find(finding => finding.ruleId === 'content-install-stream-launch');
};

describe('file launched from an installer download stream', () => {
  it('connects both callbacks, a stable local path and the package hook', () => {
    const match = inspect(source);
    assert.equal(match?.lineNumber, 9);
    assert.equal(match?.filePath, 'package/install.cjs');
    assert.equal(inspect(source, 'node unused.cjs'), undefined);
    assert.ok(inspect(source, 'node ./install.cjs --mode fixture'));
    assert.equal(inspect(source, 'node --require ./install.cjs'), undefined);
    assert.equal(inspect(source, 'echo node ./install.cjs --mode fixture'), undefined);
    assert.ok(inspect(source.replace('runner(target)', 'runner(' + target + ')').replace('.execFile;', '.exec;')));
  });

  it('allows the finish listener to precede the pipe and the stream to precede the request', () => {
    const code = [modules, setup, request([listen, pipe].join('\n'))].join('\n');
    assert.ok(inspect(code));
    assert.ok(inspect(code.replace('runner(target)', "runner(target, ['--version'])")));
  });

  it('follows a directly invoked local helper and ordinary function callbacks', () => {
    const code = modules + '\nfunction check() { ' + request(body).replace('(reply) =>', 'function(reply)')
      .replace('() =>', 'function()') + ' }';
    assert.equal(inspect(code), undefined);
    assert.ok(inspect(code + '\ncheck();'));
  });

  it('requires the same response, file stream, event and executable path', () => {
    for (const [from, to] of [
      [pipe, 'other.pipe(output);'], [pipe, 'reply.pipe(other);'], ["output.once", 'other.once'],
      ["'finish'", "'error'"], ['runner(target)', "runner('./unrelated.txt')"],
      ['runner(target)', "runner('fixture.txt')"], ['runner(target)', "runner(target, {cwd: '/tmp'})"],
      ['runner(target)', 'log(target)'], ['output.close(); runner(target);', 'audit(target); runner(target);'],
      ['runner(target);', 'if (verified(target)) runner(target);'], ['runner(target);', 'function unused() { runner(target); }'],
      ['files.createWriteStream(target)', 'files.createWriteStream(target, { fd: existing })'],
      ['reply.pipe(output)', 'reply.pipe(output, {end: false})'], ['node:https', 'fixture-web'],
      ['node:fs', 'fixture-files'], ['node:child_process', 'fixture-runner'], ['https://example.invalid', 'https://127.0.0.1'],
      ["'node:https'", "'http'"], ['reply.pipe(output);', 'reply.pipe = log; reply.pipe(output);'],
      ['const target =', 'const __dirname = other; const target ='],
      ['runner(target);', "target = './other.txt'; runner(target);"],
    ]) {
      assert.equal(inspect(source.replace(from, to)), undefined, to);
    }
  });
});

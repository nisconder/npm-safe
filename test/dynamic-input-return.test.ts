import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzePackageTarball, scanPackageTarball } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

// Inert scanner text. An unsupported method and dummy inputs are deliberate.
// The archive and its JavaScript are never loaded as programs.
const block = 'X'.repeat(256);
const source = [
  "const library = require('node:crypto');",
  'function readPlaceholder(left, input, right) {',
  "  const reader = library.createDecipheriv('fixture-only', left, right);",
  "  let line = reader.update(input, 'base64', 'utf8');",
  "  line += reader.final('utf8');",
  '  return line;',
  '}',
  "const line = readPlaceholder('dummy', '" + block + "', 'dummy');",
  'new Function(line)();',
].join('\n');
const tar = (text: string, path = 'tool.js') => makeTarball([
  { path: 'package/package.json', content: '{"main":"index.js"}' },
  { path: 'package/index.js', content: 'module.exports = {}' },
  { path: 'package/' + path, content: text },
]);
const item = (r: ReturnType<typeof analyzePackageTarball>) => r.findings.find(f => f.ruleId === 'content-dynamic-input');
function hit(text: string, path?: string) { return item(analyzePackageTarball(tar(text, path))); }

describe('one local return into a JavaScript execution site', () => {
  it('checks an unmodified call and return with no assertion of automatic startup', async () => {
    const tgz = tar(source), report = analyzePackageTarball(tgz);
    assert.deepEqual(await scanPackageTarball(tgz), report);
    const finding = item(report)!;
    assert.deepEqual(finding.dynamicInput, { source: 'embedded-ciphertext', sink: 'Function' });
    assert.equal(finding.filePath, 'package/tool.js');
    assert.equal(finding.lineNumber, 9);
    assert.equal(finding.severity, 'high');
    assert.equal(finding.startupPath, undefined);
    assert.equal(finding.startupFlow, undefined);
    assert.equal(finding.codeSnippet, undefined);
    assert.match(finding.message, /unverified/);
    assert.doesNotMatch(JSON.stringify(finding), /XXXX|dummy|readPlaceholder|fixture-only/);
    assert.ok(hit("'use strict';\n" + source.replace(block, 'X'.repeat(128 * 1024))));
    assert.ok(hit(source.replace('new Function(line)()', 'eval(line)')));
    assert.ok(hit(source.replace('new Function(line)()', "new Function('require', line)(require)")));
    assert.ok(hit(source.replace(block, 'A'.repeat(512)).replace('base64', 'hex')));
  });

  it('rejects unrelated, unreachable, dormant or mutated data paths', () => {
    for (const [from, to] of [
      ["'node:crypto'", "'./crypto'"], ['library = require', 'library = mock'],
      ['function readPlaceholder', 'require = mock; function readPlaceholder'],
      ['left, input', 'library, input'], ['left, input', 'Buffer, input'], ['left, input', 'left, left'],
      ['left, input', 'left, input = alternate'], ['function readPlaceholder', 'async function readPlaceholder'],
      ['function readPlaceholder', 'function* readPlaceholder'], ['createDecipheriv', 'unrelated'],
      ['const reader', 'throw error; const reader'], ['const reader', 'input = other; const reader'],
      ['let line', 'reader.update = stub; let line'], ['reader.update(input', 'reader.update(left'],
      ['reader.update(input', 'other.update(input'], ['reader.final', 'other.final'],
      ['line +=', 'line ='], ['line +=', 'if (false) line +='], ['line +=', 'return local; line +='],
      ['return line', 'return input'], ['return line', 'return line.length'],
      ['const line =', 'const line = changed || '], ['const line = readPlaceholder', 'const line = other'],
      ['const line =', 'readPlaceholder = alternate; const line ='], ['utf8', 'hex'],
      ['new Function(line)()', 'new Function(line)'], ['new Function(line)()', 'new Function(local)()'],
      ['new Function(line)()', 'new Function(line, local)()'], ['new Function(line)()', 'use(JSON.parse(line))'],
      ['new Function(line)()', 'console.log(line); eval(other)'],
      ['new Function', 'if (false) new Function'], ['new Function', 'throw Error(); new Function'],
      ['new Function', 'const Function = stub; new Function'], ['new Function', 'line = local; new Function'],
      ['new Function', 'globalThis.Function = local; new Function'], ['new Function', 'new api.Function'],
      [block, 'short'], [block, 'Z'.repeat(512) + '=!'], [block, 'X'.repeat(525000)],
    ]) {
      const changed = source.replace(from, to);
      assert.notEqual(changed, source);
      assert.equal(hit(changed), undefined, from.slice(0, 32) + ' -> ' + to.slice(0, 32));
    }
    assert.equal(hit('function neverCalled(){\n' + source + '\n}'), undefined);
    assert.equal(hit('/*' + source + '*/'), undefined);
    assert.equal(hit('const example = ' + JSON.stringify(source)), undefined);
    assert.equal(hit(source + '\nfunction eval(){}'), undefined);
    for (const path of ['examples/tool.js', 'fixtures/tool.js', 'docs/tool.js', 'tool.test.js', 'tool.mjs']) {
      assert.equal(hit(source, path), undefined);
    }
  });

  it('requires a local setup result and preserves the exact caller argument binding', () => {
    const setup = source.replace('const reader', "const local = library.scryptSync(left, right, 0);\n  const reader")
      .replace("'fixture-only', left", "'fixture-only', local")
      .replace('new Function(line)()', "new Function('require', line)(require)");
    assert.equal(hit(setup)?.lineNumber, 10);
    for (const [from, to] of [
      ['scryptSync', 'custom'], ['right, 0', 'right'], ['left, right, 0', 'left, sideEffect(), 0'],
      ["'fixture-only', local", "'fixture-only', left"], ["'require', line", "'exports', line"],
      ['(require);', '(other);'], ['(require);', '(require, extra);'],
    ]) assert.equal(hit(setup.replace(from, to)), undefined);
    const template = source.replace("'dummy'", '\x60' + '$' + '{alternate}' + '\x60');
    assert.equal(hit(template), undefined);
    assert.equal(hit(source.replace(block, block.slice(0, 128) + "'+'" + block.slice(128))), undefined);
  });

  it('does not inspect a token prefix or a partial file', async () => {
    const input = tar(source);
    for (const limit of [{ maxTokensPerFile: 1 }, { maxTokensPerFile: 26 },
      { maxFileBytes: 100 }, { maxScannedBytes: 80 }, { maxEntries: 2 }]) {
      const r = analyzePackageTarball(input, limit);
      assert.equal(r.summary.status, 'partial');
      assert.equal(item(r), undefined);
      assert.deepEqual(await scanPackageTarball(input, limit), r);
    }
  });
});

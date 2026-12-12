import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { analyzePackageTarball, scanPackageTarball } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

// Only text in synthetic archives, with no actual endpoints, keys or usable programs.
function input(text: string) {
  return makeTarball([
    { path: 'package/package.json', content: '{}' },
    { path: 'package/index.js', content: text },
  ]);
}
const id = 'content-dynamic-input';
const scan = (text: string) => analyzePackageTarball(input(text)).findings.find(f => f.ruleId === id);
const client = "const receive = require('request');\n";
const cb = (body: string) => client + 'receive(options, function (error, response, data) {\n' + body + '\n});';
const fetchText = "async function check(){ const response = await fetch(location); const value = await response.text(); ";
const placeholder = 'A'.repeat(512);
const encrypted = [
  "const crypto = require('node:crypto');", "const block = '" + placeholder + "';",
  "const decoder = crypto.createDecipheriv(method, key, vector);",
  "let decoded = decoder.update(block, 'base64', 'utf8');", "decoded += decoder.final('utf8');",
].join('\n') + '\n';

describe('bounded JavaScript inputs to dynamic execution', () => {
  it('keeps the independent benign input, mock and template cases quiet', () => {
    const cases = readFileSync(new URL('./fixtures/dynamic-input-controls.jsonl', import.meta.url), 'utf8');
    const ids = new Set<string>();
    for (const line of cases.trim().split(/\r?\n/)) {
      const item = JSON.parse(line);
      assert.ok(item.id && !ids.has(item.id) && item.reason);
      assert.equal(typeof item.source, 'string');
      ids.add(item.id);
      assert.equal(scan(item.source), undefined, item.id);
    }
    assert.equal(ids.size, 28);
  });

  it('locates the response body binding through an inline callback, aliases and JSON parsing', async () => {
    const code = cb('const alias = data; eval(JSON.parse(alias));');
    const finding = scan(code);
    assert.equal(finding?.dynamicInput?.source, 'request-body');
    assert.equal(finding?.dynamicInput?.sink, 'eval');
    assert.equal(finding?.severity, 'high');
    assert.equal(finding?.lineNumber, 3);
    assert.equal(finding?.filePath, 'package/index.js');
    assert.equal(finding?.codeSnippet, undefined);
    assert.ok(scan(client + 'receive.get(url, options, (err, res, text) => eval(text));'));
    assert.ok(scan(cb('new Function("input", data)(fixture);')));
    const tar = input(code);
    assert.deepEqual(await scanPackageTarball(tar), analyzePackageTarball(tar));
    const partial = analyzePackageTarball(tar, { maxTokensPerFile: 15 });
    assert.equal(partial.summary.status, 'partial');
    assert.ok(!partial.findings.some(f => f.ruleId === id));
  });

  it('requires the bound body, real receiver, and active execution target', () => {
    const invoke = 'eval(JSON.parse(data));';
    for (const code of [
      cb('eval(error);'), cb('eval(response);'), cb('JSON.parse(data); eval(local);'),
      cb('data = fixture; ' + invoke), cb('if (false) {' + invoke + '}'),
      cb('return; ' + invoke), cb('other.eval(data);'), cb('Function(data);'),
      cb('function nested(data){' + invoke + '}'), cb('const local = data; (local) => eval(local);'),
      cb('const eval = inspect; ' + invoke), cb('const JSON = custom; ' + invoke),
      cb('JSON.parse = custom; ' + invoke), cb('eval(JSON.parse(data, change));'), cb('eval(data.length);'),
      cb('const alias = data; alias = other; eval(alias);'), cb('eval((data, local));'),
      cb(invoke).replace("'request'", "'client'"), cb(invoke).replace('receive(options','obj.receive(options'),
      cb(invoke).replace('receive(options', 'receive = other; receive(options'),
      cb(invoke).replace('function (error, response, data)', 'function (data)'),
      cb(invoke).replace('receive(options,', 'receive(options, chooser ? handler :'),
      cb(invoke).replace('receive(options', 'if (false) receive(options'),
      'const require = stub;' + cb(invoke), '//' + cb(invoke).replaceAll('\n', ''),
    ]) assert.equal(scan(code), undefined, code);
  });

  it('requires awaited fetch and text conversion on the same unmodified response', () => {
    const code = fetchText + 'eval(value); }';
    assert.equal(scan(code)?.dynamicInput?.source, 'fetch-text');
    assert.ok(scan('async function read(){ eval(await (await fetch(uri)).text()); }'));
    for (const altered of [
      code.replace('await fetch','fetch'), code.replace('await response','response'),
      code.replace('response.text', 'other.text'), code.replace('response.text', 'response.json'),
      code.replace('const value', 'response.text = fake; const value'), code.replace('check()', 'check(fetch)'),
      code.replace('fetch(location)', 'other.fetch(location)'), code.replace('eval(value)', 'eval(response)'),
    ]) assert.equal(scan(altered), undefined, altered);
  });

  it('follows the joined output of a single decoder into an immediately invoked constructor', () => {
    const execute = "const program = decoded; Function('arg', program)(fixture);";
    const finding = scan(encrypted + execute);
    assert.equal(finding?.dynamicInput?.source, 'embedded-ciphertext');
    assert.equal(finding?.dynamicInput?.sink, 'Function');
    assert.doesNotMatch(JSON.stringify(finding), /AAAAA|decoder|fixture/);
    const shifted = 'let program; try {' + encrypted + 'program = decoded; } catch (error) { throw error; }';
    assert.ok(scan(shifted + "new Function('arg', program)(fixture);"));
    assert.ok(scan(encrypted.replace(";\ndecoded +=", " +") + 'eval(decoded);'));
    assert.ok(scan(encrypted.replace(placeholder, 'A'.repeat(16384)) + execute));
    assert.ok(scan(encrypted.replace('base64', 'hex') + execute));
  });

  it('does not infer an execution edge from unrelated encryption, mutation, or a discarded function', () => {
    const run = encrypted + "Function('input', decoded)();";
    for (const code of [
      run.replace(placeholder, 'QQ=='), run.replace('node:crypto', 'sample'),
      run.replace(placeholder, 'X'.repeat(5000) + '#'.repeat(12)), run.replace('utf8', 'hex'),
      run.replace('const block', 'let block').replace('let decoded', 'block = incoming; let decoded'),
      run.replace('decoded +=', 'decoder.final = local; decoded +='),
      run.replace('const decoder', 'crypto.createDecipheriv = local; const decoder'),
      run.replace('createDecipheriv', 'createCipheriv'), run.replace('decoder.final', 'other.final'),
      run.replace('decoder.update', 'unrelated.update'), run.replace('decoded +=', 'decoded ='),
      run.replace('decoded)();', 'decoded);'), run.replace('decoded)();', 'local)();'),
      run.replace("Function('input', decoded)", "Function(decoded, 'return 1')"),
      run.replace("Function('input'", "decoded = example; Function('input'"),
      run.replace('let decoded', 'decoder.update = mock; let decoded'), 'const Function = mock;' + run,
      run.replace("Function('input'", "if(false) Function('input'"),
      run.replace('decoded +=', 'if (ok) decoded +='), run.replace('decoder.update(block', 'decoder.update(userInput'),
    ]) assert.equal(scan(code), undefined, code.slice(-100));
  });
});

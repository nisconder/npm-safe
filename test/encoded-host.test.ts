import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { hostRoutes, type HostRoute } from '../src/scanner/encoded-host-entry.js';
import { forwardsToGet } from '../src/scanner/encoded-host-transport.js';
import { statements } from '../src/scanner/encoded-host-syntax.js';
import { ENCODED_HOST_RULE, EncodedHostCheck } from '../src/scanner/content-encoded-host.js';
import { HookSources } from '../src/scanner/hook-sources.js';
import { analyzePackageTarball, scanPackageTarball } from '../src/scanner/package-content.js';
import { archiveIndex } from '../src/scanner/startup-graph.js';
import { makeTarball } from './helpers/package-tarball.js';

// These disconnected snippets are parsed only. The entry calls a missing method.
// The separate transport has no executable caller and takes no host identifiers.
const source = [
  "const Reader = require('./reader.js');", "const machine = require('node:os');", 'const reader = new Reader();',
  "var site = 'fixture.external-demo.org';",
  "function format(value) { const copy = Buffer.from(value, 'utf8'); return copy.toString('hex'); }",
  "async function inspect(value) { const resource = 'https://' + value + '.' + site; const limit = 8;",
  'const result = await reader.inspect(resource, limit); console.log(result); }',
  'const label = format(machine.hostname());', 'inspect(label);',
].join('\n');
const helper = [
  "const plain = require('http');", "const secure = require('node:https');",
  "let {URL, Url} = require('url');", 'URL = URL ? URL : Url;',
  'class Client {',
  "choose(resource) { const parsed = new URL(resource); return parsed.protocol === 'http:' ? plain : secure; }",
  'check(resource, count) {',
  "if (typeof resource !== 'string') throw new Error(); if (typeof count !== 'number') throw new Error(); }",
  'read(url, count) { this.check(url, count); const adapter = this.choose(url);',
  'return new Promise((resolve, reject) => { return adapter.get(url, response => {}); }).catch(e => {}); }',
  '}', 'module.exports = Client;',
].join('\n');
const route: HostRoute = { specifier: './reader.js', scheme: 'https:', extra: true, method: 'read', field: 'hostname', line: 7 };
const origins = (s: string) => hostRoutes(statements(s) ?? []);
const accepts = (s: string) => forwardsToGet(statements(s) ?? [], route);
const change = (source: string, before: string, after: string) => {
  assert.ok(source.includes(before), before);
  return source.replace(before, () => after);
};
const unit = (path: string, content: string) => ({ path: 'package/' + path, content });
const entries = (cmd = 'node setup.js', sourceText = source, sink = helper) => [
  unit('setup.js', sourceText), unit('reader.js', sink),
  unit('package.json', JSON.stringify({ name: 'local-fixture', version: '1.2.0', scripts: { preinstall: cmd } })),
];

describe('encoded machine identifiers at an installation boundary', () => {
  it('excludes wrapper collisions on either side and preserves the original parse budget', () => {
    for (const name of ['__filename', '__dirname', 'module', 'exports', 'require']) {
      assert.deepEqual(origins(source.replaceAll('machine', name)), []);
      assert.equal(accepts(helper.replaceAll('plain', name)), false);
    }
    assert.equal(statements(';', 1), undefined);
    assert.equal(statements(';', 2)?.length, 1);
    assert.equal(statements(';'.repeat(2047))?.length, 2047);
    assert.equal(statements(';'.repeat(2048)), undefined);
  });

  it('joins only a bound identifier, transparent hex conversion, external authority and actual call', () => {
    assert.deepEqual(origins(source), [{ ...route, method: 'inspect' }]);
    assert.deepEqual(origins(change(source, 'hostname', 'homedir')), [{ ...route, field: 'local-directory', method: 'inspect' }]);
    assert.deepEqual(origins(change(source, "'.' + site", "'.fixture.external-demo.org'")), [{ ...route, method: 'inspect' }]);
    const extra = 'const interfaces = family => { const rows = machine.networkInterfaces(); ' +
      'return Object.keys(rows).reduce((out, key) => out.concat(rows[key].map(item => item.address)), []); };' +
      "const addresses = interfaces('IPv4'); inspect(addresses);";
    assert.deepEqual(origins(change(source, 'inspect(label);', extra + ' inspect(label);')), [{ ...route, method: 'inspect' }]);
    assert.deepEqual(origins(change(source, 'inspect(label);', extra)), []);
    assert.deepEqual(origins(change(source, 'inspect(label);', 'inspect(label);'.repeat(12))), [{ ...route, method: 'inspect' }]);
    for (const [part, altered] of [
      ['Object.keys(rows)', 'Object.keys(unknown)'], ['return Object', 'reader.inspect = mock; return Object'],
      ['item.address', 'item.run()'], ['family =>', 'machine =>'], ['machine.networkInterfaces()', 'machine.unknown()'],
    ]) assert.deepEqual(origins(change(source, 'inspect(label);', change(extra, part, altered) + ' inspect(label);')), [], altered);
  });

  it('does not infer a transfer from aliases, uncalled helpers, shadowing or disconnected values', () => {
    for (const [before, after] of [
      ['inspect(label);', ''], ['inspect(label);', 'if (false) inspect(label);'], ['inspect(label);', 'inspect(site);'],
      ['inspect(label);', 'return; inspect(label);'], ['inspect(label);', "site = 'localhost'; inspect(label);"],
      ['hostname()', 'release()'], ['hostname()', 'hostname(123)'], ['node:os', 'mock-os'],
      ["value, 'utf8'", "'test', 'utf8'"], ['hex', 'base64'], ['copy.toString', 'other.toString'],
      ['function format(value)', 'function format(Buffer)'], ['function format(value)', 'function* format(value)'],
      ['new Reader()', 'new Other()'], ['resource, limit', 'site, limit'],
      ['reader.inspect', 'mock.inspect'], ['const result', 'throw Error(); const result'],
      ['reader.inspect', 'reader?.inspect'], ['inspect(value)', 'inspect(reader)'],
      ['const limit = 8;', "const reader = {}; const limit = 8;"],
      ["'https://'", "'https://elsewhere.invalid/'"], ["'.' + site", "'@' + site"],
      ['external-demo.org', 'localhost'], ['external-demo.org', 'internal'], ['external-demo.org', 'test'],
      ["var site =", 'var Buffer = {}; var site ='], ["var site =", 'const require = x => x; var site ='],
    ]) assert.deepEqual(origins(change(source, before, after)), [], after);
  });

  it('checks method dispatch, the protocol choice and synchronous Promise execution', () => {
    assert.ok(accepts(helper));
    assert.ok(accepts("const h = require('https'); class Reader { read(url, count) { return h.get(url); } } module.exports = Reader;"));
    for (const [before, after] of [
      ['module.exports = Client;', 'module.exports = Other;'], ['class Client {', 'class Client extends Other {'],
      ['class Client {', 'class Client { constructor() {}'], ['read(url, count)', 'static read(url, count)'],
      ['read(url, count)', 'read(secure, count)'], ['read(url, count)', 'read(url, Promise)'],
      ['adapter.get(url', 'adapter.get(count'], ['adapter.get(url', 'adapter.post(url'],
      ['adapter.get(url', 'plain.get(url'], ['this.choose(url)', 'this.choose(count)'],
      ['parsed.protocol', 'parsed.host'], ['new URL(resource)', 'new URL(other)'],
      ['? plain : secure', '? secure : plain'], ['node:https', 'third-party'],
      ['URL ? URL : Url', 'URL ? Url : URL'], ['resolve, reject', 'url, reject'],
      ['let {URL', 'const {URL'], ['const adapter = this.choose(url)', 'const adapter = other.choose(url)'],
      ['resolve, reject', 'resolve, adapter'], ['return adapter.get', 'return; adapter.get'],
      ['return adapter.get', 'if (false) return adapter.get'], ['this.check(url, count);', 'this.reset(url, count);'],
      ["typeof count !== 'number'", "typeof count === 'number'"], ['const adapter =', 'secure.get = other; const adapter ='],
      ['module.exports', 'Client.prototype.read = mock; module.exports'],
    ]) assert.equal(accepts(change(helper, before, after)), false, after);
  });

  it('gates archive work on an exact direct Node hook, complete sources and uniqueness', async () => {
    const register = (cmd: string) => {
      const sources = new HookSources(), check = new EncodedHostCheck(sources.encoded);
      check.install(cmd, 'package');
      sources.observe('package/reader.js', helper);
      sources.observe('package/setup.js', source);
      return check;
    };
    const index = archiveIndex('package', new Map([['package/reader.js', 'file'], ['package/setup.js', 'file']]));
    for (const cmd of ['node setup.js', 'node ./setup.js > /dev/null 2>&1', 'node setup.js 2>/dev/null']) {
      const check = register(cmd);
      assert.equal(check.candidate, true);
      assert.equal(check.finding(index, () => false), undefined);
      assert.equal(check.finding({ ...index, safe: false }, () => true), undefined);
      assert.equal(check.finding(index, () => true), undefined); // distinct method names
    }
    for (const spec of ['../reader.js', './READER.js', './missing.js', './reader.mjs', './node_modules/reader.js']) {
      const sources = new HookSources(), check = new EncodedHostCheck(sources.encoded), visited: string[] = [];
      check.install('node setup.js', 'package');
      sources.observe('package/reader.js', helper);
      sources.observe('package/setup.js', change(source, './reader.js', spec));
      assert.equal(check.finding(index, path => !!visited.push(path)), undefined);
      assert.deepEqual(visited, ['package/setup.js']);
    }
    const invalidSources = new HookSources(), invalidSwitch = new EncodedHostCheck(invalidSources.encoded);
    invalidSwitch.install('node --setup.js', 'package');
    invalidSources.observe('package/reader.js', helper);
    invalidSources.observe('package/--setup.js', source);
    assert.equal(invalidSwitch.candidate, false);
    for (const cmd of ['node ../setup.js', 'echo node setup.js', 'node setup.js && true', 'node --require stub setup.js',
      'node setup.js > result.log', 'node ./node_modules/setup.js', 'node missing.js', 'node setup.js\n', '\u00a0node setup.js']) {
      assert.equal(register(cmd).candidate, false, cmd);
    }
    assert.equal(statements(source, 10), undefined);
    assert.equal(statements('const x = '), undefined);
    const limitedSources = new HookSources(), limited = new EncodedHostCheck(limitedSources.encoded);
    limited.install('node setup.js', 'package');
    limitedSources.observe('package/reader.js', helper);
    limitedSources.observe('package/setup.js', source.padEnd(16385));
    assert.equal(limited.candidate, false);
    for (const files of [entries(), entries().slice(1), entries('node missing.js'), [...entries(), unit('reader.js', 'void 0;')]]) {
      const tar = makeTarball(files), result = analyzePackageTarball(tar);
      assert.deepEqual(await scanPackageTarball(tar), result);
      assert.equal(result.findings.some(f => f.ruleId === ENCODED_HOST_RULE.id), false);
    }
  });
});

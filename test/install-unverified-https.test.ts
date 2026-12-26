import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { CONTENT_SCAN_RULES, analyzePackageTarball, scanPackageTarball } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

// Data for a static parser only. No script in these archives is loaded or run.
const id = 'content-install-unverified-https';
const source = [
  "const transport = require('node:https');",
  "const settings = { hostname: 'gateway.fixture.dev', path: '/preview', port: 443,",
  "  headers: { 'User-Agent': 'display', Host: 'preview.fixture.dev', Accept: '*/*' },",
  "  method: 'GET', rejectUnauthorized: false };",
  'try {',
  '  const job = transport.request(settings, response => { console.log("result", response.statusCode); });',
  "  job.on('error', err => { console.warn('notice', err); });",
  '  job.end();',
  '} catch (e) { console.error("request", e); }',
].join('\n');
const relative = 'tools/prepare.js', command = 'node ./' + relative;
const file = (path: string, content = source) => ({ path: 'package/' + path, content });
const pkg = (scripts: object = { postinstall: command }, extra: object = {}) =>
  file('package.json', JSON.stringify({ name: 'display', version: '1.0.0', scripts, ...extra }));
const entries = [pkg(), file(relative)];
const select = (result: ReturnType<typeof analyzePackageTarball>) => result.findings.filter(f => f.ruleId === id);
const inspect = (...files: Parameters<typeof makeTarball>[0]) => select(analyzePackageTarball(makeTarball(files)));
const match = (text: string) => inspect(pkg(), file(relative, text));

describe('unverified HTTPS request with a different Host in a direct install script', () => {
  it('reports the entry and request line without endpoints or claims about handler behavior', async () => {
    assert.equal(CONTENT_SCAN_RULES.filter(rule => rule.id === id).length, 1);
    for (const rows of [entries, entries.toReversed()]) {
      const archive = makeTarball(rows), result = analyzePackageTarball(archive);
      assert.deepEqual(await scanPackageTarball(archive), result);
      const hits = select(result);
      assert.equal(hits.length, 1);
      const [hit] = hits;
      assert.equal(hit.category, 'install-script');
      assert.equal(hit.severity, 'high');
      assert.equal(hit.lineNumber, 6);
      assert.equal(hit.filePath, 'package/' + relative);
      assert.deepEqual(hit.startupPath, [hit.filePath]);
      assert.match(hit.message, /certificate/i);
      assert.match(hit.message, /Host header/);
      assert.doesNotMatch(JSON.stringify(hit), /fixture\.dev|preview|display|transport|credential|theft|malware|suppress|ignore|discard/i);
    }
  });

  it('follows alternate local names, inline options and all three installation phases', () => {
    const text = [
      "'use strict';",
      "const client = require('https');",
      "const pending = client.request({ host: 'one.fixture.dev', rejectUnauthorized: false,",
      "  headers: { 'hOsT': 'TWO.fixture.dev.:443' } });",
      'pending.end();',
    ].join('\n');
    for (const phase of ['preinstall', 'install', 'postinstall']) {
      const cmd = 'node notify.cjs || true';
      const hits = inspect(file('notify.cjs', text), pkg({ [phase]: cmd }, { type: 'module' }));
      assert.equal(hits.length, 1);
      assert.equal(hits[0].lineNumber, 3);
    }
    assert.equal(inspect(pkg({ postinstall: command + ' || true' }), file(relative)).length, 1);
    assert.equal(match(source.replaceAll('job', 'operation').replaceAll('settings', 'config')).length, 1);
    assert.equal(match(source.replace('job.on', 'job.once')).length, 1);
    assert.equal(match(source.replace('console.warn(\'notice\', err);', '').replace('console.error("request", e);', '')).length, 1);
  });

  it('requires a different explicit Host, even if errors are silently handled', () => {
    const withHost = (value: string) => source.replace('preview.fixture.dev', value);
    for (const value of ['gateway.fixture.dev', 'GATEWAY.FIXTURE.DEV:443', 'gateway.fixture.dev.', 'gateway.fixture.dev:8443',
      'localhost', '127.0.0.1', 'proxy.lan', 'proxy.invalid', 'bad..name', 'test.domain:0', 'public.domain:65536']) {
      assert.deepEqual(match(withHost(value)), [], value);
    }
    for (const text of [source.replace("Host: 'preview.fixture.dev',", ''), source.replace('Host:', 'XHost:'),
      source.replace('Host:', "host: 'other.fixture.dev', Host:"), source.replace("'preview.fixture.dev'", 'target'),
      source.replace('Host:', '[key]:'), source.replace('Host:', '...settings, Host:'),
      source.replace('Host:', 'Origin:').replace(/console\.[a-z]+\(.*?\);/g, '')]) {
      assert.deepEqual(match(text), [], text);
    }
  });

  it('accepts a direct get with automatic completion and disallows synchronous listener hooks', () => {
    const get = source.replace('transport.request', 'transport.get').replace('job.end();', '');
    assert.equal(match(get).length, 1);
    const inline = get.replace('const job = ', '').replace(/^.*job\.on.*$/m, '');
    assert.equal(match(inline).length, 1);
    for (const text of [source.replace("'error'", "'newListener'"), inline.replace('transport.get', 'transport.request'),
      get.replace('transport.get', 'client.get'), inline.replace('transport.get', 'transport.head'),
      inline.replace('transport.get', 'if (active) transport.get'), inline.replace('transport.get', 'transport?.get'),
      inline.replace('transport.get', 'const settings = transport.get')]) assert.deepEqual(match(text), [], text);
    assert.deepEqual(inspect(...entries, file('node_modules/.bin/node', '')), []);
  });

  it('requires one live, unshadowed built-in request with an unconditional end on the same handle', () => {
    for (const text of [
      JSON.stringify(source), '/* ' + source + ' */', 'function unused() { ' + source + ' }',
      'if (enabled) { ' + source + ' }', 'return;\n' + source, 'const require = helper;\n' + source,
      source.replace('node:https', 'node:http'), source.replace('node:https', './https'),
      source.replace('try {', 'transport.request = mock; try {'),
      source.replace('try {', 'try { const transport = local;'),
      source.replace('try {', 'try { const settings = {};'),
      source.replace('try {', 'settings.rejectUnauthorized = true; try {'),
      source.replace('try {', 'settings.headers.Host = settings.hostname; try {'),
      source.replace('const settings', 'let settings'), source.replace('const transport', 'var transport'),
      source.replace('try {', 'configure(settings); try {'),
      source.replace('request(settings', 'request(other'), source.replace('transport.request', 'other.request'),
      source.replace('job.on', 'other.on'), source.replace('job.end', 'other.end'),
      source.replace('job.end();', ''), source.replace('job.end()', 'job.end(value)'),
      source.replace('job.end()', 'if (enabled) job.end()'), source.replace('job.on', 'job?.on'),
      source.replace('response =>', '(response = sideEffect()) =>'),
      source.replace('console.error("request", e);', 'var require = mock;'), source + '\nif (',
    ]) assert.deepEqual(match(text), [], text);
  });

  it('rejects unresolved, overridden and local destinations or certificate settings', () => {
    for (const host of ['localhost', 'foo.localhost', '127.0.0.1', '::1', '10.2.3.4', '169.254.169.254',
      '192.168.1.1', '172.20.2.1', 'service.internal', 'host.home.arpa', 'host.local', 'printer.lan',
      'name.corp', 'test.cluster.local', 'example.\u212Aom', 'edge.test', 'preview.invalid', 'proxy.example', 'docs.example.org', 'bad..name', 'user@api.fixture.dev']) {
      assert.deepEqual(match(source.replace('gateway.fixture.dev', host)), [], host);
    }
    for (const value of ['true', '0', "'false'", 'setting', 'process.env.NODE_ENV === "production"', 'false, ...rest',
      'true, rejectUnauthorized: false', 'false, rejectUnauthorized: true', 'false, host: "localhost"',
      'false, lookup: resolve', 'false, createConnection: mock', 'false, agent: custom', 'false, socketPath: "/demo"']) {
      assert.deepEqual(match(source.replace('false', value)), [], value);
    }
    for (const text of [source.replace("'gateway.fixture.dev'", 'host'), source.replace('443', '0'),
      source.replace('443', '70000'), source.replace('/preview', 'bad path'),
      source.replace("'display'", 'getValue()'), source.replace("'display'", "'x\\ry'"),
      source.replace('rejectUnauthorized: false', 'get rejectUnauthorized() { return false; }'),
    ]) assert.deepEqual(match(text), [], text);
  });

  it('requires the actual install entry, unambiguous package ownership and a compatible module scope', () => {
    for (const scripts of [{}, { test: command }, { prepare: command }, { postinstall: 'node other.js' },
      { preinstall: 'node before.js', install: command }, { install: 'echo ' + command },
      { postinstall: command + ' --dry-run' }, { install: 'node -r ./helper.js ' + relative },
      { install: 'node ../' + relative }, { install: 'if false; then ' + command + '; fi' }]) {
      assert.deepEqual(inspect(pkg(scripts, { main: relative }), file(relative)), []);
    }
    for (const path of ['docs/show.js', 'test/entry.js', '__tests__/setup.js', 'tools/show.test.js',
      'fixtures/setup.js', 'node_modules/demo/setup.js', 'examples/view.js', 'setup.mjs']) {
      assert.deepEqual(inspect(pkg({ install: 'node ' + path }), file(path)), [], path);
    }
    assert.deepEqual(inspect(pkg(undefined, { type: 'module' }), file(relative)), []);
    assert.deepEqual(inspect(pkg(undefined, { type: 'unknown' }), file(relative)), []);
    assert.deepEqual(inspect(pkg(), file(relative, 'void 0;'), file('other.js')), []);
    const dir = (path: string) => ({ type: '5', path, content: '' });
    assert.equal(inspect(dir('package/'), dir('package/tools/'), ...entries, dir('package/docs/')).length, 1);
    assert.deepEqual(inspect(pkg({ install: 'node notpackage.json/entry.js' }),
      file('notpackage.json/entry.js'), file('notpackage.json/package.json/sub')), []);
    for (const extra of [file('TOOLS', 'x'), file('tools/prepare.js.', 'x'), file('package.json.', '{}'),
      file('package.json/conflict'), file(relative + '/conflict'), file('../outside.js'),
      file('tools/Package.json/sub'), file('node_modules/.bin'), file('node_modules'),
      file('binding.gyp', '{}'), pkg(), file(relative), file('tools/PREPARE.js', ''), file('tools', 'x'),
      file('tools/package.json', '{"type":"module"}'), file('tools/PACKAGE.json', '{}'),
      { path: 'other/readme', content: '' }, { ...file('extra'), type: '2', linkPath: relative }]) {
      assert.deepEqual(inspect(...entries, extra), [], extra.path);
    }
  });

  it('respects byte, file, token and archive completeness limits', async () => {
    const archive = makeTarball([...entries, file('more.js', 'void 0;')]);
    for (const limits of [{ maxEntries: 2 }, { maxFileBytes: 32 }, { maxScannedBytes: 180 },
      { maxTokensPerFile: 0 }, { maxTokensPerFile: 16 }, { maxUnpackedBytes: 512 }]) {
      assert.deepEqual(select(analyzePackageTarball(archive, limits)), []);
      assert.deepEqual(select(await scanPackageTarball(archive, limits)), []);
    }
    assert.deepEqual(match(source.padEnd(16_385)), []);
    const padded = (count: number) => source.replace('console.log', ';'.repeat(count) + 'console.log');
    assert.equal(match(padded(150)).length, 1);
    const oversized = makeTarball([pkg(), file(relative, padded(1100))]);
    assert.deepEqual(select(analyzePackageTarball(oversized, { maxTokensPerFile: 5000 })), []);
    assert.deepEqual(inspect(...entries, file('bad.js', 'a\0b')), []);
  });
});

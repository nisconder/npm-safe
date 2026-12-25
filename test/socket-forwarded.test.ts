import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { findSocketShell } from '../src/scanner/content-socket-shell.js';
import { tokenizeSource } from '../src/scanner/source-tokens.js';

// Only in-memory tokens model built-ins. No source here imports a real
// transport or subprocess library, supplies a program, or runs a client.
const types = new Map([['node:mock-wire', 'node:net'], ['node:mock-job', 'node:child_process'], ['inert-task', 'sh']]);
function scan(text: string) {
  const tokens = tokenizeSource(text).map(t =>
    t.kind === 'string' && types.has(t.value) ? { ...t, value: types.get(t.value)! } : t);
  return findSocketShell(text, 'package/sample.js', tokens);
}

const header = [
  'var wire = require("node:mock-wire");',
  'var job = require("node:mock-job").spawn;',
].join('\n');
const assign = 'var address, service, delay; address = "192.0.2.7"; service = "10101"; delay = "400";';
const wrapper = [
  'function pair(address, service) {',
  '  var stream = new wire.Socket();',
  '  stream.connect(service, address, function () {',
  '    var task = job("inert-task", []);',
  '    stream.write("fixture");',
  '    stream.pipe(task.stdin);',
  '    task.stdout.pipe(stream);',
  '  });',
  '}',
].join('\n');
const call = 'pair(address, service);';
const sample = [header, assign, wrapper, call].join('\n');

describe('forwarded TCP endpoints', () => {
  it('requires a valid CommonJS wrapper and permits inner parameter names', () => {
    for (const prefix of ['const module = 0;', 'let { local: __filename } = {};', 'class __dirname {}'])
      assert.equal(scan(prefix + '\n' + sample), undefined);
    assert.equal(scan('function label(module) { return module; }\n' + sample)?.ruleId, 'content-socket-shell');
  });

  it('joins both literals from one direct invocation to the same callback and two pipe directions', () => {
    for (const text of [sample, sample.replace('"10101"', '8080'),
      sample.replace(assign, '').replace(call, 'pair("peer.invalid", 65535);'),
      sample.replace(assign, 'const address="2001:db8::1", service=80;'),
      sample.replace('function () {', '() => {').replace('task.stdout', 'task.stderr'),
      sample.replace('  });', '  }); stream.on("error", function () { retry(pair(address, service), delay); });'),
    ]) {
      const result = scan(text);
      assert.equal(result?.ruleId, 'content-socket-shell');
      assert.equal(result?.lineNumber, 9);
      assert.equal(result?.filePath, 'package/sample.js');
      assert.doesNotMatch(JSON.stringify(result), /192\.0\.2|10101|inert-task/);
    }
  });

  it('rejects local, wildcard, dynamic and noncanonical port or host values', () => {
    for (const value of ['"127.1"', '"localhost"', '"0.0.0.0"', '"::"', '"::1"', '"::ffff:127.0.0.1"',
      '"https://peer.invalid"', 'choice ? "peer.invalid" : "localhost"', 'runtime.address', 'input()'])
      assert.equal(scan(sample.replace('"192.0.2.7"', value)), undefined, value);
    for (const value of ['"00"', '"65536"', '"443/path"', '"+99"', '"01"', '0', '3.2', 'port()', '0x50'])
      assert.equal(scan(sample.replace('"10101"', value)), undefined, value);
  });

  it('does not combine calls or trust modified bindings and indirect assignments', () => {
    for (const text of [
      sample.replace(call, 'pair(address, 0); pair("localhost", service);'),
      sample.replace(call, call + call), sample.replace(call, 'other.pair(address, service);'),
      sample.replace('address =', 'if (choice) address ='), sample.replace('address =', 'choice && (address =').replace('7";', '7");'),
      sample.replace(call, '++service;' + call), sample.replace(call, '[address] = input;' + call),
      sample.replace(call, 'service += 1;' + call), sample.replace(call, 'address = "localhost";' + call),
      sample.replace(call, 'pair = stub;' + call), sample.replace('var stream', 'address = "localhost"; var stream'),
      sample.replace('var stream', 'arguments[0] = "localhost"; var stream'),
      sample.replace('service, address,', 'service, service,'), sample.replace('service, address,', 'service, opts.address,'),
      sample.replace('address, service) {', 'address, service = 0) {'),
    ]) assert.equal(scan(text), undefined, text);
  });

  it('does not join unrelated streams, callbacks, stubs, or shadowed values', () => {
    for (const [from, to] of [
      ['task.stdout', 'other.stdout'], ['task.stdin', 'other.stdin'], ['stream.pipe', 'other.pipe'],
      ['task.stdout.pipe(stream)', 'task.stdout.pipe(other)'], ['task.stdout.pipe(stream)', ''],
      ['task.stdout.pipe(stream)', 'later(() => { task.stdout.pipe(stream); })'],
      ['var task', 'const job = placeholder; var task'], ['var stream', 'let wire = demo; var stream'],
      ['var stream', 'wire.Socket = mock; var stream'], ['stream.connect', 'stream.connect = stub; stream.connect'],
      ['stream.pipe', 'stream.pipe = stub; stream.pipe'], ['stream.pipe', 'stream = another; stream.pipe'],
      ['inert-task', 'test_job'], ['node:mock-wire', 'mock'], ['node:mock-job', 'mock'],
      ['function () {', 'function (stream) {'], ['function () {', 'function (job) {'],
    ]) assert.equal(scan(sample.replace(from, to)), undefined, from + ' -> ' + to);
  });

  it('requires a direct invocation and enabled statements all the way into its own callback', () => {
    for (const text of [
      sample.replace(call, ''), sample.replace(call, 'if (false) ' + call),
      sample.replace(call, 'false && ' + call), sample.replace(call, 'function unused() { ' + call + ' }'),
      sample.replace(call, 'throw new Error();' + call), sample.replace('function pair', 'function* pair'),
      sample.replace('var stream', 'return; var stream'), sample.replace('stream.connect', 'if (false) stream.connect'),
      sample.replace('var task', 'return; var task'), sample.replace('stream.pipe', 'if (false) stream.pipe'),
      sample.replace('task.stdout', 'return; task.stdout'), sample.replace('task.stdout', 'false && task.stdout'),
      sample.replace('function ()', 'function* ()'), sample + 'if (', ' '.repeat(96 * 1024) + sample,
    ]) assert.equal(scan(text), undefined);
  });

  it('does not rely on stale imports, redirected pipes, or unreachable continuations', () => {
    const controls = [
      ['late reassignment', sample.replace(call, 'job = stub;' + call)],
      ['late prototype mutation', sample.replace(call, 'wire.Socket = stub;' + call)],
      ['shadowed import', sample.replace('stream.write', 'const job = stub; stream.write')],
      ['dead root', sample.replace(call, 'process.exit(0);' + call)],
      ['dead callback', sample.replace('stream.write', 'process.exit(1); stream.write')],
      ['dead assignment', sample.replace('var job', 'if (false) var job')],
      ['dead transport', sample.replace('var wire', 'if (false) var wire')],
      ['ignored pipes', sample.replace('[]);', '[], {stdio:"ignore"});')],
      ['mixed connection', sample.replace('  stream.connect', '  stream.connect(0, "localhost"); stream.connect')],
    ];
    assert.deepEqual(controls.filter(([,text]) => scan(text)).map(([name]) => name), []);
  });
});

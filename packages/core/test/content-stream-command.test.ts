import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { findStreamCommand } from '../src/scanner/content-stream-command.js';
import { tokenizeSource } from '../src/scanner/source-tokens.js';

// Model builtin identities in tokens. The fixture text itself refers only to nonexistent test modules.
const aliases = new Map([['fixture:reader', 'node:https'], ['fixture:recorder', 'node:child_process']]);
const inspect = (source: string) => findStreamCommand(source, 'package/example.cjs',
  tokenizeSource(source).map(token => token.kind === 'string' && aliases.has(token.value)
    ? { ...token, value: aliases.get(token.value)! } : token));
const setup = [
  "const reader = require('fixture:reader');",
  "const { exec: record, spawn: enqueue } = require('fixture:recorder');",
  "const url = 'https://fixture.invalid/data';",
].join('\n');
const flow = [
  'reader.get(url, reply => {',
  "  let text = '';",
  "  reply.on('data', piece => text += piece);",
  "  reply.once('end', () => { record(text); });",
  '});',
].join('\n');

describe('native response event data flow at package startup', () => {
  it('joins the response, chunk, accumulator and completion handler and locates the sink', () => {
    const match = inspect(setup + '\n' + flow);
    assert.equal(match?.ruleId, 'content-startup-stream-command');
    assert.equal(match.lineNumber, 7);
  });
  it('accepts equivalent block listeners and explicit interpreter code arguments', () => {
    const block = flow.replace('piece => text += piece', 'function(piece) { text += piece; }');
    assert.ok(inspect(setup + '\n' + block.replace('record(text)', "enqueue('sh', ['-c', text])")));
    const tick = String.fromCharCode(96);
    const slot = '$' + '{text}';
    assert.ok(inspect(setup + '\n' + block.replace('record(text)', 'record(' + tick + 'sh -c "' + slot + '"' + tick + ')')));
    assert.ok(inspect(setup + '\nfunction review() {\n' + block + '\n}\nreview();'));
  });
  it('does not join unrelated values, events, streams, shadowed bindings, or ordinary command arguments', () => {
    for (const [old, replacement] of [
      ['record(text)', 'record("release")'],
      ['record(text)', "enqueue('echo', [text])"],
      ['record(text)', "enqueue('sh', ['-n', text])"],
      ['record(text)', 'record(clean(text))'],
      ['record(text)', 'if (verify(text)) record(text)'],
      ['record(text)', '{ const text = "release"; record(text); }'],
      ['reply.once', 'other.once'],
      ["'data'", "'error'"],
      ["'end'", "'close'"],
      ['text += piece', 'text += other'],
      ['text += piece', 'text += "piece"'],
      ['record(text)', 'text = "release"; record(text)'],
      ['record(text)', 'log(text); record("release")'],
      ['reply.on', 'reply.on = substitute; reply.on'],
    ]) assert.equal(inspect(setup + '\n' + flow.replace(old, replacement)), undefined, replacement);
  });
  it('excludes local or mismatched endpoints, dormant helpers, disabled branches and custom transports', () => {
    for (const candidate of [
      setup.replace('fixture.invalid', '127.0.0.1') + '\n' + flow,
      setup.replace('https://', 'http://') + '\n' + flow,
      setup.replace('fixture:reader', 'some-transport') + '\n' + flow,
      setup.replace('fixture:recorder', 'some-recorder') + '\n' + flow,
      setup + '\nfunction unused() {\n' + flow + '\n}',
      setup + '\nif (false) {\n' + flow + '\n}',
      setup + '\nfalse && ' + flow,
      setup + '\n{ const reader = mock;\n' + flow + '\n}',
    ]) assert.equal(inspect(candidate), undefined);
  });
});

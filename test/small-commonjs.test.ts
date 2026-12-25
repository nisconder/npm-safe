import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { smallProgram } from '../src/scanner/small-commonjs.js';

describe('CommonJS wrapper declarations', () => {
  it('rejects lexical bindings that conflict with the wrapper, including nested patterns', () => {
    for (const source of [
      'const __filename = "note";',
      'let local, __dirname;',
      'class module {}',
      'const { exports } = description;',
      'let { key: [, { nested: require = fallback }] } = description;',
      'const { other, ...module } = description;',
      'const [, ...__filename] = names;',
      'const \\u0072equire = marker;',
    ]) assert.equal(smallProgram(source), undefined, source);
  });

  it('does not treat keys, reads, var declarations or inner scopes as conflicts', () => {
    for (const source of [
      'const { exports: local, [__dirname]: name, key = __filename } = description;',
      'var module; var require;',
      'function preview() { let __filename; }',
      '{ class exports {} }',
      'for (let module of entries) {}',
    ]) assert.ok(smallProgram(source)?.length, source);
  });
});

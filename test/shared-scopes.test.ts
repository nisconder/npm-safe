import assert from 'node:assert/strict';
import { it } from 'node:test';
import { delimiterPairs } from '../src/scanner/network-flow-expression.js';
import { globalReferenceCheck } from '../src/scanner/source-bindings.js';
import { tokenizeSource } from '../src/scanner/source-tokens.js';

it('preserves independent masks with more than eight shadowed names in one program', () => {
  const names = 'require fetch process module exports __dirname Error Function Math Buffer JSON URL setInterval Response'.split(' ');
  const tokens = tokenizeSource(names.map(name => `{ const ${name} = 1; }`).join('\n'));
  const pairs = delimiterPairs(tokens);
  for (const name of names) {
    const check = globalReferenceCheck(tokens, pairs, [name]);
    for (const [index, token] of tokens.entries()) {
      if (token.kind !== 'identifier' || token.value === 'const') continue;
      assert.equal(check(index, name), token.value !== name);
      if (name !== token.value) assert.equal(check(index, token.value), true);
    }
  }
});

it('never shares a strict mutation decision with a consumer that only checks shadowing', () => {
  const tokens = tokenizeSource('const v = Math; Math.floor = other; Math.floor(7);');
  const pairs = delimiterPairs(tokens);
  const at = tokens.findLastIndex(t => t.value === 'Math');
  assert.equal(globalReferenceCheck(tokens, pairs, ['Math'], true)(at, 'Math'), false);
  assert.equal(globalReferenceCheck(tokens, pairs, ['Math'])(at, 'Math'), true);
  assert.equal(globalReferenceCheck(tokens, pairs, ['JSON'], true)(at, 'Math'), true);
});

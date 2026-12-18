import assert from 'node:assert/strict';
import { it } from 'node:test';
import { tokenizeSource } from '../src/scanner/source-tokens.js';
import { secretSyntax } from '../src/scanner/secret-flow-syntax.js';
import { objectFields, PRIVATE_MATERIAL, secretValue } from '../src/scanner/secret-flow-value.js';

// Count visits instead of imposing a machine-dependent wall clock limit.
function counted(init: string, levels: number, shape: (name: string) => string) {
  let source = 'const x0=' + init + ';';
  for (let i = 0; i < levels; i++) source += 'const x' + (i + 1) + '=' + shape('x' + i) + ';';
  source += 'x' + levels;
  const tokens = tokenizeSource(source), syntax = secretSyntax(source, tokens);
  let visits = 0;
  const s = { ...syntax, binding(name: string, i: number) {
    assert(++visits < 4096, 'unbounded repeated lookup');
    return syntax.binding(name, i);
  } };
  return { s, range:{start:tokens.length - 1, end:tokens.length}, count:()=>visits };
}

it('keeps a bounded number of visits across repeated alias paths', () => {
  const {s,range,count} = counted('privateKey', 5, name => '['+ Array(24).fill(name).join(',') +']');
  assert.equal(secretValue(s, range.start, range.end),PRIVATE_MATERIAL);
  assert(count()<500);
});

it('resolves repeated spreads in order while respecting explicit caller budgets', () => {
  const {s,range,count} = counted('{x:0,y:1}', 3, name => '{'+'...'+Array(48).fill(name).join(',...')+',x:2}');
  const obj = objectFields(s,range);
  assert.equal(obj?.unknown,false);
  assert.equal(s.v(obj!.fields.get('x')!.start),'2');
  assert.equal(s.v(obj!.fields.get('y')!.start),'1');
  assert(count()<500);
  const budget = {remaining:32};
  assert.equal(objectFields(s,range,0,budget),undefined);
  assert(budget.remaining < 0);
});

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { constantExpression, type ConstantContext } from '../src/scanner/concealed-expression.js';
import { tokenizeSource } from '../src/scanner/source-tokens.js';
import { delimiterPairs } from '../src/scanner/network-flow-expression.js';

function evaluate(text: string, fuel = 100_000) {
  const tokens = tokenizeSource(text);
  const ctx: ConstantContext = {
    remaining: fuel, tokens, pairs: delimiterPairs(tokens),
    call(name, args, depth) {
      if (name === 'again' && !args.length) return constantExpression(ctx, 0, tokens.length, new Map(), depth + 1);
    },
  };
  const result = constantExpression(ctx, 0, tokens.length);
  return { result, remaining: ctx.remaining };
}

test('long unary prefixes inside nested numeric wrappers are bounded by interpreter depth', () => {
  const { result, remaining } = evaluate('- '.repeat(1000) + 'again()');
  assert.equal(result, undefined);
  assert.ok(remaining > 0 && remaining < 90000);
  assert.equal(evaluate('+ '.repeat(1000) + '3', 100).result, undefined);
  assert.equal(evaluate('+ '.repeat(1024) + '3').result, undefined);
});

test('unary conversions, signed zero, precedence and operand budgets survive folding', () => {
  assert.deepEqual(evaluate('- + - "3"'), { result: 3, remaining: 99995 });
  assert.ok(Object.is(evaluate('- + "0"').result, -0));
  assert.equal(evaluate('- + "2" + 4 * (3 - 1)').result, 6);
  assert.equal(evaluate('"ab" + - - 3').result, 'ab3');
  assert.equal(evaluate('+"not-a-number"').result, NaN);
  assert.equal(evaluate('parseInt("72px") % 5').result, 2);
  assert.equal(evaluate('1 + -').result, undefined);
  assert.equal(evaluate('1 * unknown()').result, undefined);
});

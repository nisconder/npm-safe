import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { SourceReviewBudget, reviewPackageSource } from '../src/index.js';
import { createReviewBudget, parseReviewLimit } from '../src/cli/review-options.js';
import { makeTarball } from './helpers/package-tarball.js';

describe('shared source review reservations', () => {
  it('checks independent vectors, including boundaries near Number.MAX_SAFE_INTEGER', () => {
    const rows = readFileSync(new URL('fixtures/behavior/budget.jsonl', import.meta.url), 'utf8').trim().split('\n');
    assert.equal(rows.length, 40);
    const seen = new Set<string>();
    for (const line of rows) {
      const row = JSON.parse(line);
      assert.ok(!seen.has(row.id));
      seen.add(row.id);
      const budget = new SourceReviewBudget(row);
      assert.deepEqual(row.requests.map((n: number) => budget.reserve(n)), row.allow, row.id);
      assert.equal(budget.usedCalls, row.usedCalls, row.id);
      assert.equal(budget.usedPromptChars, row.usedChars, row.id);
    }
  });

  it('rejects invalid input before checking any package', () => {
    assert.equal(parseReviewLimit('0'), 0);
    for (const value of ['01', '-1', '0.1', '+1', '1e3', '8calls', '', '9007199254740992']) {
      assert.throws(() => parseReviewLimit(value));
    }
    for (const maxCalls of [-1, NaN, 0.1, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
      assert.throws(() => new SourceReviewBudget({maxCalls}), RangeError);
      assert.throws(() => new SourceReviewBudget({maxCalls: 1, maxPromptChars: maxCalls}), RangeError);
    }
    assert.throws(() => createReviewBudget({reviewCalls: 0}));
    assert.throws(() => createReviewBudget({localFirst: true, reviewChars: 20}));
    assert.equal(createReviewBudget({localFirst: true}), undefined);
  });

  const archive = makeTarball([{path: 'package/index.js', content: 'export const answer = 42;'}]);
  function transport(onCall: (chars: number) => void) {
    return {
      async scan(): Promise<never> { throw new Error('unexpected metadata scan'); },
      async testConnection() { return true; },
      async reviewSource({prompt, systemPrompt}: {prompt: string; systemPrompt: string}) {
        onCall(prompt.length + systemPrompt.length);
        return JSON.stringify({ schemaVersion: 1, caseId: JSON.parse(prompt).caseId,
          requests: [{ path: 'package/index.js', startOffset: 0, endOffset: 4, reason: 'Check spelling' }] });
      },
    };
  }

  it('does not dispatch an unfunded supplement or overbook concurrent calls', async () => {
    let chars = 0, calls = 0;
    const provider = transport(n => { chars += n; calls++; });
    const budget = new SourceReviewBudget({maxCalls: 1});
    const results = await Promise.all(Array.from({length: 5}, () =>
      reviewPackageSource(archive, {}, provider, undefined, budget)));
    assert.equal(calls, 1);
    assert.ok(chars > 0);
    assert.equal(chars, budget.usedPromptChars);
    assert.equal(results.reduce((sum, r) => sum + r.promptCharsSent, 0), chars);
    assert.ok(results.every(r => r.budgetExhausted && r.verdict === 'unknown'));
    assert.equal(results.filter(r => r.status === 'skipped').length, 4);
    assert.equal(results.filter(r => r.status === 'failed' && r.calls === 1).length, 1);
    const capped = new SourceReviewBudget({maxCalls: 3, maxPromptChars: chars - 1});
    const over = await reviewPackageSource(archive, {}, provider, undefined, capped);
    assert.equal(over.budgetExhausted, true);
    assert.equal(over.calls, 0);
    assert.equal(capped.usedPromptChars, 0);
    assert.equal(calls, 1);
  });

  it('charges an attempted request even if the provider throws', async () => {
    const budget = new SourceReviewBudget({maxCalls: 1});
    const provider = transport(() => { throw new Error('fixture failure'); });
    const result = await reviewPackageSource(archive, {}, provider, undefined, budget);
    assert.equal(result.calls, 1);
    assert.equal(result.status, 'failed');
    assert.equal(result.budgetExhausted, undefined);
    assert.equal(budget.usedCalls, 1);
    assert.equal((await reviewPackageSource(archive, {}, provider, undefined, budget)).calls, 0);
  });
});

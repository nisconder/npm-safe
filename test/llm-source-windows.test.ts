import { it } from 'node:test';
import assert from 'node:assert/strict';
import { excerptsFor } from '../src/llm/source/source-excerpts.js';
import { signalPositions } from '../src/llm/source/source-selection.js';

it('redistributes overlapping windows with one common share per round', () => {
  const { excerpts } = excerptsFor('0123456789'.repeat(8), 23, [3, 4, 5, 6]);
  assert.deepEqual(excerpts.map(e => [e.startOffset, e.endOffset]), [[0, 15], [72, 80]]);
});

it('preserves UTF-16 coordinates through line breaks and an empty character budget', () => {
  const text = 'a🐬\r\n\rxy\u2028a\u2029';
  assert.deepEqual(excerptsFor(text, 0), { excerpts: [], totalLines: 5 });
  assert.deepEqual(excerptsFor(text, 4).excerpts.map(e => [e.startLine, e.endLine, e.text]),
    [[1, 1, 'a'], [1, 3, '\n\rx']]);
});

it('keeps only the first and last eight positions per signal even with a dense middle', () => {
  const n = 25_000, { positions, priorityPositions } = signalPositions('eval('.repeat(n));
  const expected = Array.from({ length: 16 }, (_, i) => (i < 8 ? i : n - 16 + i) * 5);
  assert.deepEqual(positions, expected);
  assert.deepEqual(priorityPositions, expected);
});

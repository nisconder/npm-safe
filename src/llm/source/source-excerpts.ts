import type { SourceExcerpt } from './types.js';
export type Interval = [number, number];
/** One pass, retaining only the requested UTF-16 boundaries, even for multi-megabyte runs of line breaks. */
export function excerpts(text: string, ranges: Interval[]) {
  const lines = new Map<number, number>(), eol = /\r\n|[\r\n\u2028\u2029]/g;
  let line = 1, next = eol.test(text) ? eol.lastIndex : Infinity;
  const offsets = ranges.flatMap(([a, b]) => [a, b - 1]);
  for (const offset of offsets.sort((a, b) => a - b).concat(text.length)) {
    while (next <= offset && next !== Infinity) {
      line++;
      next = eol.test(text) ? eol.lastIndex : Infinity;
    }
    lines.set(offset, line);
  }
  return { totalLines: line, excerpts: ranges.map(([startOffset, endOffset]) => ({
    startOffset, endOffset, startLine: lines.get(startOffset)!, endLine: lines.get(endOffset - 1)!,
    text: text.slice(startOffset, endOffset),
  })) };
}

function mergeIntervals(intervals: Interval[]): Interval[] {
  intervals.sort((a, b) => a[0] - b[0]);
  const merged: Interval[] = [];
  for (const interval of intervals) {
    const prev = merged.at(-1);
    if (prev && interval[0] <= prev[1]) prev[1] = Math.max(prev[1], interval[1]);
    else merged.push([...interval]);
  }
  return merged;
}
const points = (values: number[], head: number, end: number): number[] =>
  [...new Set(values.filter(v => Number.isSafeInteger(v) && v >= head && v < end))].sort((a, b) => a - b);
function seedWindows(intervals: Interval[], candidates: number[], budget: number, length: number): void {
  const count = Math.min(6, candidates.length, budget);
  let remaining = budget;
  for (let i = 0; i < count; i++) {
    const pos = candidates[Math.floor(i * (candidates.length - 1) / Math.max(1, count - 1))];
    const width = Math.floor(remaining / (count - i));
    const start = Math.max(0, Math.min(length - width, pos - Math.floor(width / 3)));
    intervals.push([start, start + width]);
    remaining -= width;
  }
}
/** Grow existing evidence windows using only uncovered characters. */
function refill(intervals: Interval[], target: number, length: number): Interval[] {
  let merged = mergeIntervals(intervals);
  let remaining = target - merged.reduce((sum, [s, e]) => sum + e - s, 0);
  while (remaining > 0) {
    // Freeze the share for both sides of every span in a round.
    const share = Math.max(1, Math.floor(remaining / (merged.length * 2)));
    for (let i = 0; i < merged.length && remaining; i++) {
      const current = merged[i];
      const left = Math.min(share, remaining, current[0] - (merged[i - 1]?.[1] ?? 0));
      const right = Math.min(share, remaining - left, (merged[i + 1]?.[0] ?? length) - current[1]);
      current[0] -= left;
      current[1] += right;
      remaining -= left + right;
    }
    merged = mergeIntervals(merged);
  }
  return merged;
}
export function excerptsFor(
  text: string, budget: number, positions: number[] = [], priorityPositions: number[] = [],
): { totalLines: number; excerpts: SourceExcerpt[] } {
  if (!Number.isSafeInteger(budget) || budget < 0) throw new Error('Source excerpt budget must be a nonnegative safe integer');
  const length = text.length, target = Math.min(length, budget);
  if (!target) return excerpts(text, []);
  let merged: Interval[] = [[0, length]];
  if (length > target) {
    const head = Math.max(1, Math.floor(target / 4)), tail = Math.floor(target / 5);
    const intervals: Interval[] = tail ? [[0, head], [length - tail, length]] : [[0, head]];
    const priority = points(priorityPositions, head, length - tail);
    const ordinary = points(positions, head, length - tail).filter(p => !priority.includes(p));
    if (!priority.length && !ordinary.length) ordinary.push(Math.floor(length / 2));
    const body = target - head - tail;
    const priorityBudget = priority.length ? (ordinary.length ? Math.ceil(body * 2 / 3) : body) : 0;
    seedWindows(intervals, priority, priorityBudget, length);
    seedWindows(intervals, ordinary, body - priorityBudget, length);
    merged = refill(intervals, target, length);
  }
  return excerpts(text, merged);
}

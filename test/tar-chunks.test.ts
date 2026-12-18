import assert from 'node:assert/strict';
import { it } from 'node:test';
import { TarScanInput, type TarRead } from '../src/scanner/tar-scan-input.js';

const reads = [[5, 3], [7, 0], [4, 4], [3, 1], [32, 18], [14, 1]] as const;
const length = reads.reduce<number>((sum, [n]) => sum + n, 0);
function* reader(): Generator<TarRead, (string | Buffer)[], Buffer> {
  const result: (string | Buffer)[] = [];
  try {
    for (const [bytes, retain] of reads) result.push(yield { bytes, retain });
    yield { trailer: true };
  } catch (e) {
    result.push((e as Error).message);
  }
  return result;
}

it('retains each requested prefix across every pair of chunk boundaries and skips the rest', () => {
  const data = Buffer.from(Array.from({ length: length + 3 }, (_, i) => i < length ? i + 1 : 0));
  let start = 0;
  const expected = reads.map(([bytes, retain]) => {
    const part = data.subarray(start, start + retain);
    start += bytes;
    return part;
  });
  for (const bad of [false, true]) {
    if (bad) data[length + 1] = 1;
    const result = bad ? [...expected, 'tar archive has non-zero trailing data'] : expected;
    for (let a = 0; a <= data.length; a++) for (let b = a; b <= data.length; b++) {
      const input = new TarScanInput(reader());
      input.push(data.subarray(0, a));
      input.push(data.subarray(a, b));
      input.push(data.subarray(b));
      assert.deepEqual(input.finish(), result, `split ${a}/${b}, bad=${bad}`);
    }
  }
});

it('never returns unfilled bytes when a header is truncated or a member ends early', () => {
  function* header(): Generator<TarRead, Buffer, Buffer> {
    return yield { bytes: 512, retain: 512, allowShort: true };
  }
  for (let i = 0; i < 512; i++) {
    const input = new TarScanInput(header());
    input.push(Buffer.alloc(i, 0x61));
    assert.deepEqual(input.finish(), Buffer.alloc(i, 0x61));
    if (i < length) {
      const cut = new TarScanInput(reader());
      cut.push(Buffer.alloc(i));
      assert.equal(cut.finish().at(-1), 'tar entry exceeds archive bounds');
    }
  }
});

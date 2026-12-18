import { it } from 'node:test';
import assert from 'node:assert/strict';
import { peerRangeIncludes } from '../src/dsh/plugin-risk.js';

it('preserves the DSH host range contract for explicit prerelease builds and narrow ranges', () => {
  for (const range of ['*', 'x', '0.1.x', '>=0.1.0 <0.2.0', '^0.1.0', '~0.1.0']) {
    assert.equal(peerRangeIncludes(range, '0.1.1-rc.8'), true, range);
  }
  for (const range of ['', '||', '0.1', '0', '^0.0.8', '0.1.1', '>0.1.1']) {
    assert.equal(peerRangeIncludes(range, '0.1.1-rc.8'), false, range);
  }
  assert.equal(peerRangeIncludes('0.1', '0.1.0'), false);
  assert.equal(peerRangeIncludes('*', '0.1'), false);
});

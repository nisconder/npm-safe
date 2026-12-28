import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { hasDynamicExecutionCandidate as candidate } from '../src/scanner/content-dynamic-signals.js';
import { analyzePackageTarball } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

describe('dynamic execution candidate boundaries', () => {
  it('requires a case-sensitive sink and keeps each independent literal hint', () => {
    for (const hint of ['+', '\\', '%', 'Buffer', 'atob', 'fromCharCode']) {
      assert.equal(candidate('eval ' + hint), true, hint);
      assert.equal(candidate(hint + ' Function'), true, hint);
      assert.equal(candidate('Eval function ' + hint), false, hint);
    }
    assert.equal(candidate('evaluate()'), false);
    assert.equal(candidate('evaluate() + 1'), true);
  });

  it('accepts alphabet runs starting at 160 characters, including at offset zero', () => {
    const run = 'aZ7/'.repeat(40);
    assert.equal(candidate(run + ' eval'), true);
    assert.equal(candidate(run + 'Z eval'), true);
    assert.equal(candidate('Function ' + run), true);
    assert.equal(candidate('eval' + run.slice(4)), true);
    assert.equal(candidate('eval' + run.slice(5)), false);
    for (const gap of ['_', '-', '=', '\n', '\u017f', '\u{1F4C4}']) {
      assert.equal(candidate('eval ' + run.slice(1) + gap + run.slice(1)), false);
      assert.equal(candidate('eval ' + run.slice(1) + gap + run), true);
    }
  });

  it('counts contiguous BMP and supplementary variation selectors as code points', () => {
    const pair = '\ufe0f\u{e0100}';
    assert.equal(candidate('Function ' + pair.repeat(16)), true);
    assert.equal(candidate('eval ' + pair.repeat(15) + '\u{e01ef}'), false);
    assert.equal(candidate('eval ' + pair.repeat(15) + 'X' + pair), false);
  });

  it('retains encoded evidence across JavaScript, inline HTML and non-JavaScript members', () => {
    for (const ext of ['js', 'html', 'py']) {
      for (const length of [159, 160, 161]) {
        for (const last of ['A', '+']) {
          const call = "eval('" + 'A'.repeat(length - 1) + last + "')";
          const content = ext === 'html' ? '<script>\n' + call + '\n</script>' : '\n' + call;
          const data = makeTarball([{ path: 'package/example.' + ext, content }]);
          const result = analyzePackageTarball(data);
          const finding = result.findings.find(f => f.ruleId === 'content-obfuscated-exec');
          assert.equal(result.summary.status, 'complete');
          assert.equal(finding?.lineNumber, length >= 160 ? 2 : undefined, ext);
        }
      }
    }
  });
});

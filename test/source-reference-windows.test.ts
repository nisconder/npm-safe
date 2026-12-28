import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, it } from 'node:test';
import { REFERENCE_MAX_TOKENS, REFERENCE_WINDOW, referenceTokens, sha256, visitReferenceWindows } from '../src/scanner/source-reference-tokens.js';
import { tokenizeSource } from '../src/scanner/source-tokens.js';

describe('source reference normalization', () => {
  it('preserves UTF-8 and byte-slice digests', () => {
    const bytes = Buffer.from('prefix\0测试界suffix');
    for (const input of ['', '测试\0text', bytes.subarray(3, 13), new Uint8Array([0, 128, 255])]) {
      assert.equal(sha256(input), createHash('sha256').update(input).digest('hex'));
    }
  });

  it('retains atom identities, API precedence and source offsets across semicolons and folded strings', () => {
    const text = String.raw`const item = from("node:fs"); ; Buffer.from("UT" + "F-8"); "https://example.invalid"; "\x68ex";`;
    const tokens = tokenizeSource(text);
    const view = referenceTokens(tokens)!;
    assert.deepEqual(view.atoms, ['kconst', 'i', '=', 'afrom', '(', 'sfs', ')',
      'aBuffer', '.', 'afrom', '(', 'eutf-8', ')', 'url', 'ehex']);
    assert.deepEqual(view.offsets, tokens.filter(t => t.value !== ';').map(t => t.start));
  });

  it('keeps sparse references and literal semicolons at the raw token ceiling', () => {
    const text = 'Buffer.from("fs"); Buffer.from(";");';
    const padding = ';'.repeat(REFERENCE_MAX_TOKENS - tokenizeSource(text).length);
    const call = ['aBuffer', '.', 'afrom', '(', 'sfs', ')'];
    for (const source of [text + padding, padding + text, text.replace('; ', ';' + padding)]) {
      const tokens = tokenizeSource(source), view = referenceTokens(tokens)!;
      assert.equal(tokens.length, REFERENCE_MAX_TOKENS);
      assert.deepEqual(view.atoms, [...call, 'aBuffer', '.', 'afrom', '(', 's', ')']);
      assert.deepEqual(view.offsets, tokens.filter(t => t.kind !== 'punctuation' || t.value !== ';').map(t => t.start));
    }
    assert.equal(referenceTokens(tokenizeSource(';'.repeat(REFERENCE_MAX_TOKENS))), undefined);
  });

  it('requires three distinct retained atoms, even at the token ceiling', () => {
    const prefix = tokenizeSource('Buffer.from(x);');
    const padded = Array.from({ length: REFERENCE_MAX_TOKENS - 1 }, (_, i) => prefix[i % prefix.length]);
    assert.equal(referenceTokens(padded), undefined);
    const atLimit = [...padded, ...tokenizeSource('"buffer"')];
    assert.equal(referenceTokens(atLimit), undefined);
    atLimit[atLimit.length - 1] = tokenizeSource('"Buffer"')[0];
    assert.equal(referenceTokens(atLimit)?.atoms.at(-1), 'sBuffer');
    assert.equal(referenceTokens([...atLimit, ...prefix]), undefined);
  });

  it('visits each supported window exactly once as old cues expire and new cues enter', () => {
    const atoms = Array<string>(REFERENCE_WINDOW * 8).fill('i');
    const cues = [0, 2, 2 * REFERENCE_WINDOW, 3 * REFERENCE_WINDOW, atoms.length - 1];
    cues.forEach((position, i) => { atoms[position] = ['sos', 'url', 'eutf8', 'afs', 'aJSON'][i]; });
    const positions: number[] = [];
    visitReferenceWindows(atoms, (key, position) => {
      let expected = 0;
      for (const value of atoms.slice(position, position + REFERENCE_WINDOW)) {
        let code = 0;
        for (let i = 0; i < value.length; i++) code = Math.imul(code, 33) + value.charCodeAt(i) | 0;
        expected = Math.imul(expected, 31) + code >>> 0;
      }
      assert.equal(key, expected);
      positions.push(position);
      return true;
    });
    const expected = atoms.map((_, i) => i).filter(start => start + REFERENCE_WINDOW <= atoms.length &&
      cues.some(cue => cue >= start && cue < start + REFERENCE_WINDOW));
    assert.deepEqual(positions, expected);
  });
});

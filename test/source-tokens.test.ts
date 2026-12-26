import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { tokenizeSource, tokenizeSourceDetailed } from '../src/scanner/source-tokens.js';

describe('bounded source tokens', () => {
  it('keeps ASCII word and numeric boundaries and UTF-16 offsets across Unicode whitespace', () => {
    const source = '$x09_\u00a0\u00e9\u2007\u017f\u212a\ufeff0xAf_o.Oxy\u0661.';
    assert.deepEqual(tokenizeSource(source), [
      { kind: 'identifier', value: '$x09_', start: 0, end: 5 },
      { kind: 'punctuation', value: '\u00e9', start: 6, end: 7 },
      { kind: 'punctuation', value: '\u017f', start: 8, end: 9 },
      { kind: 'punctuation', value: '\u212a', start: 9, end: 10 },
      { kind: 'number', value: '0xAf_o.Ox', start: 11, end: 20 },
      { kind: 'identifier', value: 'y', start: 20, end: 21 },
      { kind: 'punctuation', value: '\u0661', start: 21, end: 22 },
      { kind: 'punctuation', value: '.', start: 22, end: 23 },
    ]);
  });

  it('preserves short and long identifiers at separators and character limits', () => {
    for (const length of [1, 7, 8, 9, 16, 256]) {
      const id = '$' + 'abcZ_09$'.repeat(length).slice(0, length - 1);
      const identifier = { kind: 'identifier', value: id, start: 0, end: length };
      assert.deepEqual(tokenizeSource(id + '\u3000$'), [
        identifier, { kind: 'identifier', value: '$', start: length + 1, end: length + 2 },
      ]);
      assert.deepEqual(tokenizeSourceDetailed(id + '$', { maxSourceChars: length }), {
        tokens: [identifier], rawTokenCount: 1, truncated: true,
      });
    }
  });

  it('distinguishes division after a method call from a regexp after a control head', () => {
    const source = 'if(a) /a/; obj.if(c)/n/2; for await(j) /r/;';
    assert.deepEqual(tokenizeSource(source).filter(t => t.value.startsWith('/')), [
      { kind: 'regexp', value: '/a/', start: 6, end: 9 },
      { kind: 'punctuation', value: '/', start: 20, end: 21 },
      { kind: 'punctuation', value: '/', start: 22, end: 23 },
      { kind: 'regexp', value: '/r/', start: 39, end: 42 },
    ]);
  });

  it('stops at the raw-token boundary after a fold, before trailing whitespace', () => {
    assert.deepEqual(tokenizeSourceDetailed("'A' + /* b */ 'B'+'C' ;", { maxTokens: 5 }), {
      tokens: [{ kind: 'string', value: 'ABC', start: 0, end: 21, concealed: true }],
      rawTokenCount: 5, truncated: true,
    });
  });

  it('folds quoted constant chains across comments and preserves source offsets', () => {
    const source = "/* heading */ require('chi' /* note */ + 'ld_' + 'process')";
    const module = tokenizeSource(source).find((token) => token.kind === 'string');
    assert.equal(module?.value, 'child_process');
    assert.equal(module?.concealed, true);
    assert.equal(source.slice(module!.start, module!.end), "'chi' /* note */ + 'ld_' + 'process'");
  });

  it('decodes literal hexadecimal and Unicode escapes without evaluating expressions', () => {
    const source = String.raw`require('\x63hild_\u0070rocess')['sp'+'awn']('rundll32')`;
    const strings = tokenizeSource(source).filter((token) => token.kind === 'string');
    assert.deepEqual(strings.map((token) => token.value), ['child_process', 'spawn', 'rundll32']);
    assert.equal(strings[0].concealed, true);
  });

  it('keeps normal Windows path escapes distinct from concealed literals', () => {
    const token = tokenizeSource(String.raw`'C:\\Windows\\System32\\rundll32.exe'`)[0];
    assert.equal(token.value, 'C:\\Windows\\System32\\rundll32.exe');
    assert.equal(token.concealed, false);
  });

  it('keeps regex contents opaque to executable-token matching', () => {
    const source = String.raw`const example = /require\(['"]child_process['"]\)\/[a-z]/gi; real();`;
    const tokens = tokenizeSource(source);
    assert.equal(tokens.filter((token) => token.kind === 'regexp').length, 1);
    assert.equal(tokens.filter((token) => token.kind === 'identifier' && token.value === 'require').length, 0);
    assert.ok(tokens.some((token) => token.value === 'real'));
  });

  it('skips entire dynamic/nested templates and resumes executable tokens afterward', () => {
    const source = "const doc = `text ${`require('child_process')`} tail`; actual();";
    const tokens = tokenizeSource(source);
    assert.equal(tokens.filter((token) => token.kind === 'identifier' && token.value === 'require').length, 0);
    assert.ok(tokens.some((token) => token.value === 'actual'));
  });

  it('keeps division, regexes and nested expressions inside the template boundary', () => {
    for (const expression of [
      'elapsed / total', '(now() - then) / 1000', 'items[0] / 2', '12 / 3 / 2',
      'amount /* } */ / rate', 'value / /[}]/.test(text)', '`nested ${count / 2}` / scale',
      'enabled ? /}/.test(text) : fallback', '(() => { return /[}]/; })()',
      '(() => { if (enabled) /[}]/.test(text); return value / scale; })()',
    ]) {
      const text = '`unit ${' + expression + '} more`';
      const tokens = tokenizeSource(text + '; after();');
      assert.deepEqual(tokens.map(t => t.value), ['', ';', 'after', '(', ')', ';'], expression);
      assert.equal(tokens[0].kind, 'opaque');
      assert.equal(tokens[0].end, text.length);
    }
  });

  it('resumes after a shebang instead of skipping executable code', () => {
    const tokens = tokenizeSource('#!/usr/bin/env node\nrequire("child_process");');
    assert.equal(tokens[0].value, 'require');
    assert.equal(tokens[0].start, 20);
  });

  it('recognizes every JavaScript line-comment and shebang terminator', () => {
    for (const newline of ['\n', '\r', '\r\n', '\u2028', '\u2029']) {
      for (const prefix of ['// guidance', '#!/usr/bin/env node']) {
        assert.equal(tokenizeSource(`${prefix}${newline}actual();`)[0].value, 'actual');
      }
    }
  });

  it('recognizes regex expression statements after control-flow heads and arrow operators', () => {
    for (const head of ['if (ready)', 'while (ready)', 'for (;;)', 'for await (const x of source)', 'with (object)', 'catch (error)', 'switch (value)', '() =>', 'else', 'do', 'await', 'x instanceof', 'x in']) {
      const tokens = tokenizeSource(`${head} /fetch = function(x){new Response(1)};/.test(text);`);
      assert.equal(tokens.filter((token) => token.kind === 'regexp').length, 1, head);
      assert.equal(tokens.filter((token) => token.kind === 'identifier' && token.value === 'fetch').length, 0, head);
    }
  });

  it('exposes character and token budget exhaustion', () => {
    assert.equal(tokenizeSourceDetailed(' '.repeat(129), { maxSourceChars: 128 }).truncated, true);
    const budget = tokenizeSourceDetailed(';'.repeat(33), { maxTokens: 32 });
    assert.equal(budget.truncated, true);
    assert.equal(budget.tokens.length, 32);
    assert.equal(tokenizeSourceDetailed('const x = 1;').truncated, false);
    const foldedBudget = tokenizeSourceDetailed("'a'+".repeat(33), { maxTokens: 32 });
    assert.equal(foldedBudget.truncated, true, 'Folding must not increase the raw token budget.');
    assert.equal(foldedBudget.rawTokenCount, 32);
    assert.ok(foldedBudget.tokens.length < 32);
    const folded = tokenizeSourceDetailed("'a'+'b'+'c'", { maxTokens: Number.NaN });
    assert.equal(folded.truncated, false);
    assert.equal(folded.tokens.length, 1);
    assert.equal(folded.rawTokenCount, 5);
  });

  it('does not fold dynamic values or run string-producing expressions', () => {
    const tokens = tokenizeSource("require('child_' + globalThis.moduleName)");
    assert.ok(tokens.some((token) => token.value === '+'));
    assert.ok(!tokens.some((token) => token.value === 'child_process'));
  });

  it('does not let caller overrides raise the hard source budget', () => {
    const source = ' '.repeat(4 * 1024 * 1024 + 1);
    assert.equal(tokenizeSourceDetailed(source, { maxSourceChars: 8 * 1024 * 1024 }).truncated, true);
  });

  it('keeps malformed regex and oversized escaped literals opaque within limits', () => {
    assert.equal(tokenizeSource('const x = /unterminated')[3].kind, 'opaque');
    const source = `"${String.raw`\u0061`.repeat(10_000)}"; after();`;
    const tokens = tokenizeSource(source);
    assert.equal(tokens[0].kind, 'opaque');
    assert.equal(tokens[0].value, '');
    assert.ok(tokens.some((token) => token.value === 'after'));
    const escapedQuote = `"${'a'.repeat(4_100)}${String.raw`\"`}tail"; after();`;
    const opaque = tokenizeSource(escapedQuote);
    assert.equal(opaque[0].kind, 'opaque');
    assert.equal(escapedQuote.slice(opaque[0].end).trim(), '; after();');
  });
});

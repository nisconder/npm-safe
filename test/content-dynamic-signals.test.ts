import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzePackageTarball } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

const asset = `const asset = '${'A'.repeat(200)}';\n`;
const escaped = String.raw`\x63\x6f\x6e\x73\x6f\x6c\x65\x2e\x6c\x6f\x67\x28\x31\x29`;
const selectors = '\u{E0100}'.repeat(32);
function scan(source: string) {
  return analyzePackageTarball(makeTarball([{ path: 'package/index.js', content: source }]));
}
function dynamic(source: string) {
  return scan(source).findings.find(finding => finding.ruleId === 'content-obfuscated-exec');
}

describe('argument-local obfuscated execution', () => {
  it('connects an immutable decoded text value to the actual code-body argument', () => {
    const declaration = "const text = Buffer.from('NDI=', 'base64').toString('utf8');\n";
    assert.equal(dynamic(declaration + 'eval(text);')?.lineNumber, 2);
    assert.equal(dynamic(declaration + 'console.log(text.length); eval(text);')?.severity, 'high');
    assert.equal(dynamic(declaration + 'for (const text of values) render(text); eval(text);')?.severity, 'high');
    assert.equal(dynamic(declaration + "new Function('unused', text);")?.severity, 'high');
    assert.equal(dynamic("const text = Buffer.from(input, 'hex').toString(); eval(text);")?.severity, 'high');
    for (const source of [
      declaration + 'console.log(text);',
      declaration + "Function(text, 'return 42');",
      declaration + 'function render(text) { eval(text); }',
      declaration + "{ const text = '42'; eval(text); }",
      declaration + 'function show(eval) { eval(text); }',
      declaration + 'try {} catch (text) { eval(text); }',
      declaration + 'for (const text of values) eval(text);',
      declaration + 'eval = print; eval(text);',
      'function show(Buffer) { ' + declaration + 'eval(text); }',
      'Buffer.from = format; ' + declaration + 'eval(text);',
      'const mutable = Buffer; ' + declaration + 'eval(text);',
      declaration.replace('const ', 'let ') + "text = '42'; eval(text);",
      declaration.replace(".toString('utf8')", ".toString('hex')") + 'eval(text);',
      declaration.replace(".toString('utf8')", ".toString('utf8').length") + 'eval(text);',
      "const text = Buffer.from('NDI=', 'base64').toString() ? '42' : '0'; eval(text);",
      "const text = Buffer.from('NDI=', 'base64'); eval(text);",
      "const text = '42'; Buffer.from(input, 'base64').toString(); eval(text);",
      declaration + 'function readLater() { eval(text); }',
    ]) assert.equal(dynamic(source), undefined);
  });

  it('recognizes dense percent escapes only in a global code-body literal', () => {
    const packed = '%20'.repeat(128);
    assert.equal(dynamic(`eval('${packed}')`)?.severity, 'high');
    assert.equal(dynamic(`Function('param', '${packed}')`)?.severity, 'high');
    for (const source of [
      `eval('1'); const example = '${packed}';`,
      `eval(format('${packed}'));`,
      `function local(eval) { eval('${packed}'); }`,
      `const local = (Function) => Function('${packed}');`,
      `Function('${packed}', 'return 0');`,
      `eval('${'%20'.repeat(10)}');`,
      `eval('${'let a; '.repeat(100)}${packed}');`,
    ]) assert.equal(dynamic(source), undefined);
  });

  it('recognizes a contiguous variation-selector run in a dynamic code argument', () => {
    for (const literal of [selectors, '\uFE0F'.repeat(32), selectors.repeat(100)]) {
      const finding = dynamic(`// inert marker\neval(format('${literal}'));`);
      assert.equal(finding?.severity, 'high');
      assert.equal(finding?.lineNumber, 2);
    }
  });

  it('keeps ordinary presentation selectors and irrelevant literals out of dynamic code findings', () => {
    for (const source of [
      `eval(format('${'☀\uFE0F'.repeat(64)}'));`,
      `eval(format('${'\uFE0F'.repeat(31)}'));`,
      `const reference = '${selectors}'; eval('0');`,
      `eval(/* ${selectors} */ '0');`,
      `Function('${selectors}', 'return 0');`,
      `function display(Function) { Function('${selectors}'); }`,
    ]) assert.equal(dynamic(source), undefined);
  });

  it('inspects a template made solely of selectors without interpreting interpolation', () => {
    assert.equal(dynamic('eval(format(`' + selectors + '`));')?.severity, 'high');
    assert.equal(dynamic('eval(format(`' + selectors + '${label}`));'), undefined);
    assert.equal(dynamic('eval(format(`example: ' + selectors + '`));'), undefined);
    assert.equal(dynamic('const inventory = `' + selectors + '`; eval("0");'), undefined);
  });

  it('confines named class expressions and loop bindings to their own scopes', () => {
    const call = `Function('${selectors}');`;
    const classExpression = `const formatter = class Function { render() { ${call} } };`;
    const loop = `for (const Function of formatters) { ${call} }`;
    for (const block of [classExpression, loop, `for (let Function of formatters) ${call}`,
      `for (let Function of formatters) ${call.slice(0, -1)}`]) {
      assert.equal(dynamic(block), undefined);
      assert.equal(dynamic(block + '\n' + call)?.lineNumber, 2);
    }
    assert.equal(dynamic('class Function {}\n' + call), undefined);
  });

  it('preserves existing decoder evidence even when selector text is also present', () => {
    assert.ok(dynamic(`function render(Function) { Function(format('${selectors}', atob(input))); }`));
  });

  it('handles a file of semicolonless declarations before a selector-bearing call', () => {
    const declarations = Array.from({ length: 6000 }, (_, i) => `const label${i} = ${i}`).join('\n');
    const call = `Function('${selectors}');`;
    assert.equal(dynamic(declarations + '\n' + call)?.lineNumber, 6001);
    assert.equal(dynamic(declarations + '\nconst value = 0, Function = render\n' + call), undefined);
  });

  it('retains long literals interrupted by sparse escapes through the archive prefilter', () => {
    const payload = ('A'.repeat(24) + String.raw`\u0041`).repeat(7);
    assert.ok(dynamic(`eval('${payload}');`));
  });

  for (const [name, source] of [
    ['global-object probe', `${asset}const root = freeGlobal || Function('return this')();`],
    ['template compiler', `${asset}String.fromCharCode(code); Function(importsKeys, sourceURL + 'return ' + source);`],
    ['plain eval', `${asset}eval('1 + 1');`],
    ['decoder in a comment', `Function('return this'); /* String.fromCharCode(code) */`],
    ['decoder example in an argument', `Function('return "String.fromCharCode(code)"');`],
    ['decoder comment inside an argument', `eval(/* String.fromCharCode(code) */ '1 + 1');`],
    ['encoded regex inside an argument', `eval(/${'A'.repeat(200)}/.source);`],
    ['comment between folded strings', `eval('1' /* ${'A'.repeat(200)} ${escaped} */ + '+1');`],
    ['ordinary methods', `${asset}obj.Function(String.fromCharCode(49)); obj.eval(atob(input));`],
    ['method declaration', `${asset}const obj = { Function(code = atob(input)) {} };`],
    ['non-body Function parameter', `Function('${'A'.repeat(200)}', 'return 1');`],
    ['ignored eval argument', `eval('1 + 1', atob(input));`],
    ['unrelated base64 label', `eval(format(input, 'base64')); Buffer.from(data);`],
  ]) {
    it(`does not infer obfuscation from ${name}`, () => {
      assert.equal(dynamic(source), undefined);
    });
  }

  for (const [name, source] of [
    ['base64 decoding with a variable', `${asset}eval(Buffer.from(asset, 'base64').toString());`],
    ['short base64 decoding', `eval(Buffer.from('MQ==', 'base64').toString());`],
    ['atob', `Function(atob(input))();`],
    ['decoder calls split by comments', `eval(Buffer /* comment */ .from(input, 'base64').toString());`],
    ['atob call split by a comment', `eval(atob /* comment */ (input));`],
    ['call before an independent block', `eval(atob(input))\n{ console.log(1); }`],
    ['character-code construction', `new Function(String.fromCharCode(114,101,116,117,114,110,32,49))();`],
    ['escaped source', `eval('${escaped}');`],
    ['Unicode escapes', `Function('${String.raw`\u0061`.repeat(8)}');`],
    ['long literal', `eval('${'A'.repeat(200)}');`],
    ['opaque long literal', `Function('${'A'.repeat(5000)}');`],
    ['folded long literal', `Function('${'A'.repeat(100)}' + '${'B'.repeat(100)}');`],
    ['Function body with trailing comma', `Function('arg', atob(input),)();`],
  ]) {
    it(`retains dynamic-execution evidence for ${name}`, () => {
      const finding = dynamic(source);
      assert.ok(finding);
      assert.equal(finding.severity, 'high');
    });
  }

  it('continues past a benign call and locates the later encoded execution', () => {
    const finding = dynamic(`${asset}const root = Function('return this')();\neval(Buffer.from(asset, 'base64').toString());`);
    assert.ok(finding);
    assert.equal(finding.lineNumber, 3);
    assert.equal(finding.codeSnippet, "eval(Buffer.from(asset, 'base64').toString());");
  });

  it('inspects a large opaque literal without exhausting the call stack or archive parser', () => {
    const result = scan(`eval('${'A'.repeat(900_000)}');`);
    assert.equal(result.summary.status, 'complete');
    assert.ok(result.findings.some(finding => finding.ruleId === 'content-obfuscated-exec'));
  });
});

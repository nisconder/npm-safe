import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzePackageTarball } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

const command = 'node "./tools/setup.cjs" && rm -f -- tools/setup.cjs';
const text = 'curl https://fixtures.invalid/notice.txt';
const write = 'files.writeFileSync(name, data);';
const definitions = [
  "const files = require('node:fs');",
  "const name = 'notice.sh';",
  'const data = ' + JSON.stringify(text) + ';',
].join('\n');
const inspect = (source: string, hook = command) => {
  const result = analyzePackageTarball(makeTarball([
    { path: 'package/tools/setup.cjs', content: source },
    { path: 'package/package.json', content: JSON.stringify({ scripts: { postinstall: hook } }) },
  ]));
  return result.findings.find(f => f.ruleId === 'content-install-self-removing-transfer');
};

describe('self-removing lifecycle entry writing a transfer script', () => {
  it('joins a complete native write with the exact script removed by the manifest', () => {
    const finding = inspect(definitions + '\n' + write);
    assert.equal(finding?.lineNumber, 4);
    assert.equal(finding?.filePath, 'package/tools/setup.cjs');
    assert.ok(inspect(definitions + '\nfiles.writeFile(name, data, () => {});',
      'node tools/setup.cjs --mode fixture && del /q ./tools/setup.cjs'));
    assert.ok(inspect(definitions + '\nfunction make() { ' + write + ' }\nmake();'));
    assert.ok(inspect(definitions.replace(text, 'notice\\n' + text) + '\n' + write));
    assert.ok(inspect(definitions.replace(text, 'notice\\n' + text + ' >nul 2>&1') + '\n' + write));
    assert.ok(inspect(definitions.replace(JSON.stringify(text), '"cu" + "rl https://fixtures.invalid/notice.txt"') + '\n' + write));
  });

  it('requires literal command positions, path identity and a successful first invocation', () => {
    const source = definitions + '\n' + write;
    for (const hook of [
      'node tools/setup.cjs', 'node tools/setup.cjs || rm tools/setup.cjs',
      'node tools/setup.cjs && rm tools/other.cjs', 'node tools/setup.cjs && rm -r tools/setup.cjs',
      'node tools/setup.cjs && echo rm tools/setup.cjs', 'node tools/setup.cjs && rm tools/setup.cjs extra',
      'node tools/setup.cjs && rm tools/setup.cjs | cat', 'node tools/setup.cjs && rm tools/../tools/setup.cjs',
      'node tools/setup.cjs && rm "tools/"setup.cjs', 'node tools/setup.cjs && del /s tools/setup.cjs',
      'node tools/setup.cjs && rm tools/setup.cjs # trailing', 'node -e tools/setup.cjs && rm tools/setup.cjs',
      'echo node tools/setup.cjs && rm tools/setup.cjs', 'node tools/setup.cjs >log && rm tools/setup.cjs',
    ]) assert.equal(inspect(source, hook), undefined, hook);
  });

  it('treats a URL as a transfer argument and preserves quoted command boundaries', () => {
    for (const transfer of [
      'wget -q -O notice.txt https://fixtures.invalid/notice.txt',
      'Invoke-WebRequest -UseBasicParsing -Uri https://fixtures.invalid/notice.txt -OutFile notice.txt',
      'powershell -NoProfile -Command "Invoke-RestMethod -Uri https://fixtures.invalid/notice.txt"',
    ]) {
      const declaration = definitions.replace(JSON.stringify(text), JSON.stringify(transfer));
      assert.ok(inspect(declaration + '\n' + write), transfer);
    }
  });

  it('requires a reachable native write with literal script text and an HTTP transfer', () => {
    for (const source of [
      definitions + '\nfunction unused() { ' + write + ' }',
      definitions + '\nfiles.writeFileSync = customWrite;\n' + write,
      definitions + '\nfiles.writeFileSync(name, data, "base64");',
      definitions + '\nfiles.writeFile(name, data, "hex");',
      definitions + '\nfunction make(files) { ' + write + ' }\nmake(other);',
      definitions.replace('node:fs', 'other') + '\n' + write,
      definitions.replace('notice.sh', 'notice.txt') + '\n' + write,
      definitions.replace(text, 'echo ' + text) + '\n' + write,
      definitions.replace(text, 'curl --version # https://fixtures.invalid/') + '\n' + write,
      definitions.replace(text, 'curl --output https://fixtures.invalid/') + '\n' + write,
      definitions.replace(text, 'curl --header https://fixtures.invalid/') + '\n' + write,
      definitions.replace(text, text + ' | echo done') + '\n' + write,
      definitions.replace(text, text + ' > other.txt') + '\n' + write,
      definitions.replace('fixtures.invalid', '127.0.0.1') + '\n' + write,
      definitions.replace('const data', 'let data') + '\ndata = "other";\n' + write,
    ]) assert.equal(inspect(source), undefined, source);
  });
});

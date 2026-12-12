import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzePackageTarball } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

function scan(file: string, source: string, tokens?: number) {
  const bytes = makeTarball([{ path: 'package/' + file, content: source }]);
  return analyzePackageTarball(bytes, tokens === undefined ? undefined : { maxTokensPerFile: tokens });
}
const marker = "eval(atob('MA=='))";
const dynamic = (html: string) => scan('report.html', html).findings.find(f => f.ruleId === 'content-obfuscated-exec');
const sensitive = (js: string) => scan('fixture.js', js).findings.find(f => f.ruleId === 'content-sensitive-network');

describe('executable source evidence', () => {
  it('preserves original HTML line numbers for executable scripts and event handlers', () => {
    assert.equal(dynamic('<h1>Report</h1>\n<script type="module">\n' + marker + ';</script>')?.lineNumber, 3);
    assert.equal(dynamic('<button\nonclick="' + marker + '">Show</button>')?.lineNumber, 2);
    assert.equal(scan('report.html', '<script>let a; let b; ' + marker + ';</script>', 3).summary.status, 'partial');
  });
  it('shares the raw token budget across scripts before folding adjacent strings', () => {
    const scripts = "<script>Function('return ' + '42');</script>".repeat(2);
    assert.equal(scan('report.html', scripts, 13).summary.status, 'partial');
    assert.equal(scan('report.html', scripts, 14).summary.status, 'complete');
  });
  it('ignores inert script text, attributes, unrelated assets and prose', () => {
    for (const html of [
      '<!-- <script>' + marker + '</script> -->', '<script type="application/json">' + marker + '</script>',
      '<script src="fixture.js">' + marker + '</script>', '<textarea><script>' + marker + '</script></textarea>',
      '<div title="<script>' + marker + '</script>"></div>',
      "<script>Function('return 1');</script><img src='" + 'A'.repeat(200) + "'>",
    ]) assert.equal(dynamic(html), undefined);
  });
  it('requires a lexical read of a Node environment property in JavaScript', () => {
    const request = "fetch('https://example.invalid/fixture');";
    for (const code of [
      '// process.env.GITHUB_TOKEN\n', "'process.env.GITHUB_TOKEN';\n",
      'function render(process) { return process.env.GITHUB_TOKEN; }', 'const config = object.process.env.GITHUB_TOKEN;',
      'const opt = process.env.GITHUB_TOKEN_EXAMPLE;',
    ]) assert.equal(sensitive(code + '\n' + request), undefined);
    assert.equal(sensitive(request + '\nconst token = process.env["GITHUB_TOKEN"];')?.lineNumber, 2);
  });
});

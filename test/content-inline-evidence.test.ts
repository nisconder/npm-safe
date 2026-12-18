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
  it('distinguishes a missing-credential error path from a use of the credential value', () => {
    const condition = '!process.env.AWS_ACCESS_KEY_ID || !process.env.AWS_SECRET_ACCESS_KEY';
    const failure = "const err = new Error('configuration missing'); err.statusCode = 403; return cb(err);";
    const check = 'if (' + condition + ') { ' + failure + ' }';
    const network = "fetch('https://unit.invalid/data');";
    const render = (body: string) => 'function download(cb) {' + body + network + '}';
    const code = render(check);
    assert.equal(sensitive(code), undefined);
    const presence = scan('fixture.js', code).findings.find(f => f.ruleId === 'content-credential-check');
    assert.equal(presence?.severity, 'low');
    assert.equal(presence?.codeSnippet, undefined);
    assert.equal(sensitive(render("if (!process.env.GH_TOKEN) { throw new Error('missing'); }")), undefined);
    for (const fixture of [
      check + 'use(process.env.AWS_SECRET_ACCESS_KEY);', 'const copy = process.env.GH_TOKEN;' + check,
      check.replace('return cb(err);', 'report(err);'), check.replace(failure, 'return cb(process.env.GH_TOKEN);'),
      check.replace(failure, "fetch('/missing'); return;"), check.replace('!', ''), check.replace('||', '&&'),
      check + 'const vars = process.env;', check + 'const state = process.env[variable];',
      check + 'const token = process.env.CUSTOM_ACCESS_TOKEN;', check + 'const user = process.env.PASSWORD;',
      check + 'const env = process["env"];', check + 'const token = process.env.SESSION_COOKIE;',
      check + 'const key = process.env.PUBLISH_KEY;', check + 'const cfg = process.env.MY_CREDENTIALS;',
      check + 'const home = process.env.HOME;', check + 'const other = process.env["GH_TOKEN"];',
      check.replace('!process.env.AWS_ACCESS_KEY_ID', 'call(process.env.AWS_ACCESS_KEY_ID)'),
      check.replace("new Error('configuration missing')", "new Error(detail)"),
    ]) assert.ok(sensitive(render(fixture)), fixture);
    assert.ok(sensitive("if (!process.env.HOME) { throw new Error('missing'); }" + network));
    const incomplete = scan('fixture.js', code, 41);
    assert.equal(incomplete.summary.status, 'partial');
    assert.ok(!incomplete.findings.some(f => f.ruleId === 'content-credential-check'));
    const multiple = analyzePackageTarball(makeTarball([
      { path: 'package/a.js', content: code },
      { path: 'package/b.js', content: 'const value = process.env.GH_TOKEN;' + network },
    ]));
    assert.equal(multiple.findings.find(f => f.ruleId === 'content-sensitive-network')?.filePath, 'package/b.js');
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

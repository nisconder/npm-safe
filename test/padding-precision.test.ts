import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzePackageTarball } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

// Static fixture text only. A file name alone does not establish its role.
const unit = (name: string, content: string) => ({ path: 'package/' + name, content });
const prose = 'Lorem ipsum dolor sit amet consectetur adipiscing elit sed eiusmod tempor incididunt labore ' +
  'dolore magna aliqua enim minim veniam quis nostrud exercitation ullamco laboris nisi aliquip commodo consequat';
const print = 'console.log(' + JSON.stringify(prose) + ');';
const calculator = { keywords: ['tea', 'package manager'], description: 'This function formats multiple lists.' };
const implementation = "const format = require('format-pages'); module.exports = { label: () => format([]) };";
const spec = (subject: string) => unit('test/page.js', [
  "const checks = require('node:assert');",
  'const { label } = require(' + JSON.stringify(subject) + ');',
  "describe('layout', () => { describe('caption', () => {",
  "  it('formats a blank page', () => { checks.equal(label(), 'empty'); });",
  '}); });',
].join('\n'));
const manifest = (extra: object = {}) => unit('package.json', JSON.stringify({
  name: 'paper-printer', version: '1.0.0', main: 'preview.js',
  repository: 'https://example.invalid/paper', dependencies: { 'format-pages': '1.0.0' },
  scripts: { test: 'test' }, ...extra,
}));
const absent = (...entries: ReturnType<typeof unit>[]) => {
  const report = analyzePackageTarball(makeTarball(entries));
  assert.equal(report.summary.status, 'complete');
  assert.equal(report.findings.find(f => f.ruleId === 'content-dependency-padding'), undefined);
};

describe('dependency padding requires independent documentation and complete entry evidence', () => {
  it('does not count README.js twice as both the only program and its documentation', () => {
    absent(manifest({ main: 'README.js' }), unit('README.js', '// npm publish\n' + print));
  });

  it('rejects file and directory collisions before resolving an index fallback', () => {
    absent(manifest({ main: 'README' }), unit('README', 'npm publish\n' + prose), unit('README/index.js', print));
    absent(unit('readme/index.js', print), manifest({ main: 'readme' }), unit('README', 'npm publish\n' + prose));
  });

  it('does not discard an executable README as ordinary prose', () => {
    const program = "#!/usr/bin/env node\nconst format = require('format-pages');\n" +
      'format(' + JSON.stringify('npm publish -- ' + prose) + ');';
    absent(manifest(), unit('preview.js', print), unit('README', program));
  });

  it('respects an extensionless CommonJS main that is also the local test subject', () => {
    absent(manifest({ ...calculator, main: 'README' }), unit('README', implementation), spec('../README'));
  });

  it('checks the actual test import even when the declared main is missing', () => {
    absent(manifest(calculator), unit('README.md', implementation), spec('../README.md'));
  });

  it('does not claim an implementation outside the archive is absent', () => {
    absent(manifest(calculator), spec('../../shared/captions'));
  });

  for (const title of ['Publishing tutorials', 'Learning to publish on npm', '发布练习教程']) {
    it('honors explicit teaching intent in ' + title, () => {
      absent(manifest(), unit('preview.js', print), unit('README.md', title + '\nnpm publish\n' + prose));
    });
  }
});

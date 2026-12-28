import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzePackageTarball, scanPackageTarball, CONTENT_SCAN_RULES } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

// Synthetic shapes only. Never read credentials from the host or a real account.
const pattern = 'A9zB3yC1xD7wE2vF6uG8tH4sJ5rK0qL9pM3n'.repeat(4);
const token = 'npm_' + pattern.slice(0, 36), gh = 'ghp_' + pattern.slice(0, 36);
const id = 'AKIA' + pattern.slice(0, 16).toUpperCase(), secret = pattern.slice(0, 40);
const registry = '//registry.private.invalid:4873/scope/:_authToken=';
const pair = 'aws_access_key_id = ' + id + '\naws_secret_access_key = ' + secret;
const pem = ['-----BEGIN OPENSSH PRIVATE KEY-----', pattern.slice(0, 64), pattern.slice(64, 128),
  '-----END OPENSSH PRIVATE KEY-----'].join('\n');
const rule = 'content-config-credential';
const file = (name: string, content: string | Buffer) => ({ path: 'package/' + name, content });
const bytes = (name: string, content: string | Buffer) => makeTarball([file(name, content)]);
const has = (content: Buffer) => analyzePackageTarball(content).findings.some(f => f.ruleId === rule);

describe('credential material in a packaged configuration', () => {
  it('emits a category and a one-based line with no literal, assignment, recipient or profile', async () => {
    assert.equal(CONTENT_SCAN_RULES.filter(r => r.id === rule).length, 1);
    for (const [name, text, label, line] of [
      ['.npmrc', '\uFEFF# note\r\n' + registry + token, 'npm token', 2],
      ['client/.npmrc', '_authToken = "' + gh + '"  ; local', 'GitHub token', 1],
      ['.env.local', 'export NODE_AUTH_TOKEN=\'' + token + '\'', 'npm token', 1],
      ['lib/.env.production.local', '\rGITHUB_TOKEN=github_pat_' + pattern.slice(0, 82), 'GitHub token', 2],
      ['.aws/credentials', '[unused-profile]\n' + pair, 'AWS access key pair', 3],
      ['.env', 'AWS_SECRET_ACCESS_KEY=' + secret + '\nAWS_ACCESS_KEY_ID=' + id, 'AWS access key pair', 1],
      ['.ssh/id_ed25519', '\n' + pem, 'private key block', 2],
      ['certs/server.key', pem.replaceAll('OPENSSH ', ''), 'private key block', 1],
      ['keys/client.pem', pem.replaceAll('OPENSSH ', 'EC '), 'private key block', 1],
    ] as const) {
      const archive = bytes(name, text), result = analyzePackageTarball(archive);
      assert.deepEqual(await scanPackageTarball(archive), result);
      assert.equal(result.summary.status, 'complete');
      assert.equal(result.summary.filesScanned, 1);
      assert.equal(result.summary.filesSkipped, 0);
      const f = result.findings.find(f => f.ruleId === rule)!;
      assert.ok(f.message.includes(label));
      assert.equal(f.lineNumber, line);
      assert.equal(f.filePath, 'package/' + name);
      assert.equal(f.category, 'sensitive-exposure');
      assert.equal(f.severity, 'high');
      assert.equal(f.codeSnippet, undefined);
      assert.doesNotMatch(JSON.stringify(result), /A9zB3|AKIA|registry\.private|authToken|unused-profile|BEGIN OPENSSH/);
    }
  });

  it('leaves placeholders, sample files, unrelated settings, public keys and partial credentials alone', () => {
    for (const path of ['.env.example', 'examples/.env', 'fixtures/.npmrc', 'scripts/__tests__/.env',
      'test-app/.env', '.env.template', '.env.test', 'README.md', 'staging/example.npmrc', '.env.example.local'])
      assert.equal(has(bytes(path, registry + token + '\nNPM_TOKEN=' + token)), false);
    for (const value of ['$' + '{NPM_TOKEN}', '$NODE_AUTH_TOKEN', token.slice(0, 15), 'npm_' + 'x'.repeat(40),
      'npm_' + 'Example' + pattern.slice(0, 36), token + '/extra', token + ' trailing', '"' + token + "'"])
      assert.equal(has(bytes('.npmrc', registry + value)), false);
    for (const text of ['; ' + registry + token, '#' + registry + token, 'note=' + token, 'URL=https://private.invalid/' + token])
      assert.equal(has(bytes('.npmrc', text)), false);
    for (const text of [pair.split('\n')[0], pair.split('\n')[1], pair.replace('\n', '\n[next]\n'),
      pair.replace(id, 'AKIA' + 'A'.repeat(16)), pair.replace(secret, secret.slice(1))])
      assert.equal(has(bytes('.aws/credentials', text)), false);
    for (const text of [pem.replaceAll('PRIVATE KEY', 'PUBLIC KEY'), pem.replace('END OPENSSH', 'END RSA'),
      pem.replace(pattern.slice(0, 64), '...'), pem.split('\n').slice(0, 3).join('\n'),
      pem.replaceAll('OPENSSH PRIVATE KEY', 'CERTIFICATE')]) assert.equal(has(bytes('key.pem', text)), false);
    assert.equal(has(bytes('test-data/private.key', pem)), false);
  });

  it('uses the shared text budget and never interprets a prefix or a symlink as credential evidence', async () => {
    const text = 'NPM_TOKEN=' + token;
    const archive = makeTarball([file('index.js', '// ok\n'), file('.env', text)]);
    for (const options of [{ maxFileBytes: text.length - 1 }, { maxScannedBytes: text.length + 1 }]) {
      const skipped: string[] = [];
      const result = analyzePackageTarball(archive, { ...options, onSkippedText: path => skipped.push(path) });
      assert.deepEqual(await scanPackageTarball(archive, options), result);
      assert.deepEqual(skipped, ['package/.env']);
      assert.equal(result.summary.status, 'partial');
      assert.ok(!result.findings.some(f => f.ruleId === rule));
    }
    assert.equal(has(makeTarball([{ ...file('.env', text), type: '2', linkPath: 'settings' }])), false);
    for (const text of [Buffer.from([255]), 'NPM_TOKEN=' + token + '\n\0']) {
      const result = analyzePackageTarball(bytes('.env', text));
      assert.equal(result.summary.status, 'partial');
      assert.ok(!result.findings.some(f => f.ruleId === rule));
    }
  });

  it('keeps independent script findings but redacts excerpts from executable configurations', () => {
    const text = '#!/bin/sh\nNPM_TOKEN=' + token + '\n# child_process ' + token;
    const result = analyzePackageTarball(makeTarball([file('.env', text), file('.npmrc', registry + token)]));
    assert.equal(result.findings.filter(f => f.ruleId === rule).length, 1);
    assert.ok(result.findings.every(f => !f.codeSnippet));
    assert.equal(JSON.stringify(result).includes(token), false);
  });
});

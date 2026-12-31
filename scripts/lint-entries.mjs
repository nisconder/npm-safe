// Check source-to-dist mapping before building. Stale dist files must not mask a missing entry.
import assert from 'node:assert/strict';
import { readFileSync, statSync } from 'node:fs';
import { test } from 'node:test';

const read = name => JSON.parse(readFileSync(new URL('../' + name, import.meta.url), 'utf8'));
const exists = name => statSync(new URL('../' + name, import.meta.url), { throwIfNoEntry: false })?.isFile();

function check(pkg, options, present) {
  assert.equal(pkg.exports?.['.']?.import, pkg.main, 'exports["."].import and main disagree');
  assert.equal(pkg.exports?.['.']?.types, pkg.types, 'exports["."].types and types disagree');
  assert.equal(options.declaration, true, 'tsconfig must emit the advertised declarations');
  assert.ok(pkg.files.includes(options.outDir), 'the TypeScript output directory must ship');
  for (const [key, entry, suffix] of [
    ['main', pkg.main, '.js'], ['types', pkg.types, '.d.ts'], ['bin.npm-safe', pkg.bin?.['npm-safe'], '.js'],
  ]) {
    const file = entry?.replace(/^\.\//, '');
    assert.ok(file?.startsWith(options.outDir + '/') && file.endsWith(suffix) && !file.split('/').includes('..'),
      'package.json: unexpected output for ' + key);
    const source = options.rootDir + file.slice(options.outDir.length, -suffix.length) + '.ts';
    assert.ok(present(source), 'package.json: ' + key + ' has no source ' + source);
  }
}

test('published SDK and CLI targets map to TypeScript sources', () => {
  check(read('package.json'), read('tsconfig.json').compilerOptions, exists);
});

test('a missing CLI or inconsistent declaration mapping fails even with a stale dist', () => {
  const opts = { declaration: true, rootDir: 'src', outDir: 'dist' };
  const pkg = { main: './dist/index.js', types: './dist/index.d.ts',
    bin: { 'npm-safe': 'dist/cli/start.js' }, files: ['dist'] };
  pkg.exports = { '.': { import: pkg.main, types: pkg.types } };
  const present = file => ['src/index.ts', 'src/cli/start.ts'].includes(file);
  check(pkg, opts, present);
  assert.throws(() => check(pkg, opts, file => file !== 'src/cli/start.ts'), /bin.npm-safe has no source/);
  assert.throws(() => check({ ...pkg, types: './dist/missing.d.ts' }, opts, present), /types disagree/);
});

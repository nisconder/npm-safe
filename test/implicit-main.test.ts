import { it } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { mkdirSync, mkdtempSync, writeFileSync, unlinkSync, rmdirSync } from 'node:fs';
import { join, relative } from 'node:path';
import { tmpdir } from 'node:os';
import { InstallHookEntries } from '../src/scanner/install-hook-entries.js';
import { importExample } from './helpers/embedded-fixture.js';

type Member = readonly [path: string, type: string];
function inspect(manifest: object, members: Member[], marked: string, last = false) {
  const graph = new InstallHookEntries();
  const addManifest = () => {
    graph.observeEntry('package/package.json', '0');
    graph.readManifest('package/package.json', JSON.stringify(manifest));
  };
  if (!last) addManifest();
  for (const [path, type] of members) {
    const file = 'package/' + path;
    graph.observeEntry(file, type);
    if (type === '0') graph.observeSource(file, path === marked ? importExample : 'const unused = 0;');
  }
  if (last) addManifest();
  return Array.from(graph.analyzeBehavior()?.findings ?? []).some(f => f.ruleId === 'content-startup-embedded-code');
}

it('matches Node resolution for unambiguous legacy main entries in either archive order', t => {
  const dir = mkdtempSync(join(tmpdir(), 'npm-safe-main-')), req = createRequire(join(dir, 'fixture.cjs'));
  const cleanup: Array<() => void> = [() => rmdirSync(dir)];
  t.after(() => { for (const remove of cleanup.reverse()) remove(); });
  let id = 0;
  for (const root of ['lib', 'assets/lib-test']) {
    for (const main of [root, './' + root, root + '/', './' + root + '/']) {
      for (const alternatives of [['.js'], ['/index.js'], ['.js', '/index.js'], ['.json', '/index.js'], ['.node', '/index.js']]) {
        const name = 'p' + ++id, pkg = join(dir, name), manifest = { main };
        const files = alternatives.map(s => root + s);
        for (const part of ['', ...(root.includes('/') ? ['assets'] : []), root]) {
          const path = join(pkg, part);
          mkdirSync(path);
          cleanup.push(() => rmdirSync(path));
        }
        // Only ask the resolver for the path. Every stub is empty, including .node files.
        for (const file of [...files, 'package.json']) {
          const path = join(pkg, file);
          writeFileSync(path, file === 'package.json' ? JSON.stringify(manifest) : '');
          cleanup.push(() => unlinkSync(path));
        }
        const expected = relative(pkg, req.resolve('./' + name)).replaceAll('\\', '/');
        const members = files.map(path => [path, '0'] as const);
        for (const marked of files.filter(path => path.endsWith('.js'))) {
          for (const last of [true, false])
            assert.equal(inspect(manifest, members, marked, last), marked === expected, [main, marked, expected].join(' '));
        }
      }
    }
  }
});

it('does not turn an exact export, ambiguous entry, private subtree or escaping path into an implicit main', () => {
  const file: Member = ['lib.js', '0'];
  for (const manifest of [{ exports: './lib' }, { main: 'lib', exports: null }, { main: '../lib' }, { main: '/lib' },
    { main: 'node_modules/lib' }, { main: 'lib//x' }, { main: 1 }]) assert.equal(inspect(manifest, [file], file[0]), false);
  for (const main of ['node_modules/lib', 'lib/node_modules/boot', '.hidden/lib', 'pkg/../lib', 'pkg//lib']) {
    const path = main.includes('node_modules') || main.startsWith('.') ? main + '.js' : (main.includes('..') ? 'lib.js' : 'pkg/lib.js');
    assert.equal(inspect({ main }, [[path, '0']], path), false, main);
  }
  for (const other of [['lib.js', '0'], ['LIB.js', '0'], ['lib', '2'], ['lib', '0']] as const)
    assert.equal(inspect({ main: 'lib' }, [file, other], file[0]), false);
  assert.equal(inspect({ main: 'lib' }, [['lib/index.js', '0'], ['lib/package.json', '0']], 'lib/index.js'), false);
});

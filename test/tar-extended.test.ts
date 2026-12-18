import assert from 'node:assert/strict';
import { it } from 'node:test';
import { makeTarball } from './helpers/package-tarball.js';
import { analyzePackageTarball, scanPackageTarball } from '../src/scanner/package-content.js';
import { readSourceArchive } from '../src/llm/source/archive-reader.js';

type Members = Parameters<typeof makeTarball>[0];
const header = (type: string, content: string) => ({ type, path: 'attributes', content });
const file = (path = 'package/default.js') => ({ path, content: '0' });
function field(key: string, value: string) {
  const body = ' ' + key + '=' + value + '\n';
  let n = Buffer.byteLength(body) + 1;
  while (n !== Buffer.byteLength(n + body)) n = Buffer.byteLength(n + body);
  return n + body;
}
async function inspect(members: Members) {
  const data = makeTarball(members), sync = analyzePackageTarball(data), source = readSourceArchive(data);
  assert.deepEqual(await scanPackageTarball(data), sync);
  return { sync, source };
}

it('reads PAX byte counts and scoped path overrides consistently through both inspectors', async () => {
  for (const width of [0, 8, 75, 93, 94, 980, 997, 2010]) {
    const name = 'package/资料\n12 path=other-' + 'a'.repeat(width) + '.js';
    const { sync, source } = await inspect([
      header('g', field('comment', 'ignored\n20 path=../../ignored') + field('size', '1')),
      header('x', field('path', name) + field('atime', '1')), file(),
      header('L', 'package/long name.js\0'), file(), file(),
    ]);
    assert.equal(sync.summary.status, 'complete');
    assert.equal(source.status, 'complete');
    assert.deepEqual(sync.filePaths, [name, 'package/long name.js', 'package/default.js']);
    assert.deepEqual(source.entries.map(f => f.path), [...sync.filePaths].sort());
    assert.deepEqual(sync.findings, []);
  }
});
it('applies a local name once, without changing the global PAX name', async () => {
  const { sync, source } = await inspect([
    header('g', field('path', 'package/global.js')), header('x', field('path', 'package/local.js')), file(), file(),
  ]);
  assert.deepEqual(sync.filePaths, ['package/local.js', 'package/global.js']);
  assert.deepEqual(source.entries.map(f => f.path), [...sync.filePaths].sort());
});
it('refuses ambiguous sizes, incomplete or invalid metadata and never attests the enclosing archive', async () => {
  for (const entries of [
    [header('x', field('size', '12')), file()],
    [header('g', field('size', 'abc')), file()],
    [header('x', field('path', 'p\0kg/a.js')), file()],
    [header('x', field('path', 'package/not-applied.js'))],
    [header('L', 'package/no-file.js\0')],
    [header('K', 'package/unused\0')],
    [header('g', '9 abc\n'), file()],
    [header('x', '99999999999999 abc\n'), file()],
    [header('x', '8     a\n'), file()],
    [header('x', '9 path=y'), file()],
  ]) {
    const { sync, source } = await inspect(entries);
    assert.equal(sync.summary.status, 'failed');
    assert.equal(source.status, 'failed');
    assert.equal(sync.summary.verifiedSourceReferences, undefined);
    assert.equal(sync.summary.startupAnalysis, undefined);
    assert.ok(sync.findings.some(f => f.ruleId === 'content-archive-invalid'));
  }
});
it('retains warnings for escaping link metadata including malformed headers without trusting an invalid target', async () => {
  const bad = '../../outside', link = { ...file('package/link'), type: '2' };
  for (const [kind, text, status] of [
    ['g', field('linkpath', bad), 'complete'], ['x', field('linkpath', bad), 'complete'],
    ['K', bad + '\0', 'complete'], ['x', '24 linkpath=' + bad + '\n', 'failed'],
  ]) {
    const { sync, source } = await inspect([header(kind, text), link]);
    assert.equal(source.status, 'failed');
    assert.equal(sync.summary.status, status);
    const finding = sync.findings.find(f => f.ruleId === 'content-archive-link');
    assert.ok(finding);
    assert.equal(finding.filePath, status === 'complete' ? link.path : undefined);
  }
});

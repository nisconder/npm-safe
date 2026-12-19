import assert from 'node:assert/strict';
import { it } from 'node:test';
import { analyzePackageTarball, CONTENT_SCAN_RULES, scanPackageTarball } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

// Synthetic text only. No template is evaluated and no address is contacted.
const host = 'abcdefghijklmnopqrstuv123456.oast.test';
const route = host.replace('.test', '.site');
// "paper" is a fictitious resource scheme.
const text = '${paper://' + route + '/PRINT_KEY/CONTACT_EMAIL}';
const id = 'content-metadata-collector';
const entry = (path: string, content: string) => ({ path: 'package/' + path, content });
function archive(value = text, changes = {}, docs = value, extra: ReturnType<typeof entry>[] = []) {
  return makeTarball([entry('README.md', docs + '\n'), entry('package.json', JSON.stringify({
    name: 'paper-envelope', version: '1.0.0', main: 'entry.js', description: value, keywords: [value],
    directories: { test: 'checks' }, devDependencies: { typesetter: value },
    scripts: { test: 'echo "Error: no test specified" && exit 1' }, ...changes,
  })), ...extra]);
}
const find = (r: ReturnType<typeof analyzePackageTarball>) => r.findings.find(f => f.ruleId === id);

it('reports a repeated collector template without suggesting execution or retaining its contents', async () => {
  const tar = archive(), result = analyzePackageTarball(tar);
  assert.equal(CONTENT_SCAN_RULES.filter(r => r.id === id).length, 1);
  assert.deepEqual(await scanPackageTarball(tar), result);
  const f = find(result)!;
  assert.equal(f.filePath, 'package/package.json');
  assert.equal(f.startupPath, undefined);
  assert.equal(f.severity, 'high');
  assert.doesNotMatch(JSON.stringify(f), /PRINT_KEY|CONTACT_EMAIL|oast|abcdefghijkl/);
});

it('requires one lookup, a dedicated address, exact repetition and a complete inert archive', () => {
  for (const value of [route, text.replace(route, host), text.replace(route, route + '.invalid'),
    text.replace('PRINT_KEY', 'LABEL'), text.replace('PRINT_KEY', 'MONKEY'), text.replace('CONTACT_EMAIL', 'NAME'),
    text.replace('paper://', ''), text.replace('/CONTACT_EMAIL', '}/${CONTACT_EMAIL'),
    text.replace('CONTACT_EMAIL', 'VOICEMAIL'), 'Example ' + text, text.replace(route, 'shared.oast.site')])
    assert.equal(find(analyzePackageTarball(archive(value))), undefined);
  for (const change of [
    { keywords: [] }, { keywords: [text, 'guide'] }, { description: 'Contact information' }, { private: true },
    { main: 'README.md' }, { main: undefined }, { dependencies: { helper: '*' } }, { exports: './README.md' },
    { devDependencies: {} }, { devDependencies: { helper: '1.0.0' } },
    { devDependencies: { typesetter: text.replace(route, host) } },
    { devDependencies: { typesetter: text, real: '1.2.3' } },
    { devDependencies: { typesetter: text.replace('PRINT_KEY', 'FILE_KEY') } },
    { devDependencies: { typesetter: text.replace('PRINT_KEY', 'LABEL') } },
  ]) assert.equal(find(analyzePackageTarball(archive(text, change))), undefined);
  for (const data of [archive(text, {}, 'Usage guide'), archive(text, {}, text, [entry('entry.js', '')]),
    archive(text, {}, text, [entry('README.md', text)])]) assert.equal(find(analyzePackageTarball(data)), undefined);
  for (const limits of [{ maxScannedBytes: 8 }, { maxFileBytes: 8 }, { maxTokensPerFile: 1 }, { maxEntries: 1 }])
    assert.equal(find(analyzePackageTarball(archive(), limits)), undefined);
});

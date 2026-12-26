import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzePackageTarball, scanPackageTarball, type PackageContentScanOptions } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

// Inert manifest text. Neither npm nor a shell is invoked.
const id = 'content-install-elevation';
const installer = { path: 'package/tools/check.cjs', content: 'module.exports = 42;' };
const nested = { path: 'package/helper/package.json', content: JSON.stringify({
  name: 'local-helper', version: '1.0.0', scripts: { postinstall: 'sudo /usr/bin/true' },
}) };
const root = (scripts: Record<string, string>) => ({ path: 'package/package.json',
  content: JSON.stringify({ name: 'local-fixture', version: '1.0.0', scripts }, null, 2) });
const direct = 'sudo node ./tools/check.cjs';
const delegated = 'cd helper && sudo npm install --unsafe-perm';
const files = [installer, nested];
type Files = Parameters<typeof makeTarball>[0];
function match(script: string, members: Files = files, options: PackageContentScanOptions = {}) {
  const archive = makeTarball([root({ postinstall: script }), ...members]);
  return analyzePackageTarball(archive, options).findings.find(f => f.ruleId === id);
}

describe('privilege requests in package lifecycle scripts', () => {
  it('identifies a direct request to launch a published script with sudo in either archive order', async () => {
    for (const phase of ['preinstall', 'install', 'postinstall']) {
      for (const cmd of [direct, 'sudo -n -- node tools/check.cjs', '/usr/bin/sudo -u root /usr/bin/node "./tools/check.cjs"']) {
        const archive = makeTarball([installer, root({ [phase]: cmd })]);
        const result = analyzePackageTarball(archive);
        assert.deepEqual(await scanPackageTarball(archive), result);
        const found = result.findings.find(f => f.ruleId === id);
        assert.ok(found, cmd);
        assert.equal(found.severity, 'high');
        assert.equal(found.lineNumber, 5);
        assert.equal(found.filePath, 'package/package.json');
        assert.deepEqual(found.startupPath, [found.filePath, installer.path]);
        assert.equal(found.codeSnippet, undefined);
        assert.match(found.message, /sudo/);
        assert.ok(found.message.includes(phase));
      }
    }
  });

  it('requires a bundled child manifest with its own explicit privilege request', () => {
    for (const cmd of [delegated, 'cd ./helper/ && sudo npm i', 'sudo npm --prefix ./helper install --no-fund']) {
      const found = match(cmd);
      assert.ok(found, cmd);
      assert.deepEqual(found.startupPath, ['package/package.json', nested.path]);
      assert.match(found.message, /subpackage/);
    }
    for (const scripts of [{}, { test: 'sudo /usr/bin/true' }, { postinstall: 'echo sudo' },
      { postinstall: 'node setup.js' }, { postinstall: 'sudo -V' }, { postinstall: 'sudo -u nobody true' },
      { install: 'echo prepare', postinstall: 'sudo /usr/bin/true' }]) {
      assert.equal(match(delegated, [{ ...nested, content: JSON.stringify({ scripts }) }]), undefined);
    }
  });

  it('accepts complete literal command groups and rejects partial or dynamic child invocations', () => {
    const withChild = (postinstall: string) =>
      match(delegated, [{ ...nested, content: JSON.stringify({ scripts: { postinstall } }) }]);
    assert.ok(withChild('sudo true || (true; echo "test") | cat'));
    assert.ok(withChild('sudo true && echo "literal (parentheses)"'));
    for (const input of ['sudo true &&', 'sudo true >', 'sudo true |', 'sudo true )', 'sudo true ; (',
      'sudo true || ()', 'sudo true || (true; echo "test"', 'sudo true || (true) echo',
      'sudo true $(unfinished', 'sudo true $(pwd)', 'sudo true \x60pwd\x60', 'sudo true || && true',
      'sudo "tr"ue', 'sudo true || if', 'sudo true || (echo test) &&', 'sudo true || echo "bad']) {
      assert.equal(withChild(input), undefined, input);
    }
    for (const path of ['helper/node_modules/.bin/sudo', 'helper/node_modules/.bin', 'helper/binding.gyp',
      'node_modules/.bin/sudo', 'helper/package.json/child', 'helper./package.json']) {
      assert.equal(match(delegated, [nested, { path: 'package/' + path, content: '' }]), undefined, path);
    }
    const other = { ...nested, path: 'package/node_modules-helper/sub/package.json' };
    const cmd = 'cd node_modules-helper/sub && sudo npm install';
    assert.ok(match(cmd, [other]));
    assert.equal(match(cmd, [other, { path: 'package/node_modules-helper/node_modules/.bin/sudo', content: '' }]), undefined);
  });

  it('locates an escaped script property even when the command is also in the description', () => {
    const manifest = { path: 'package/package.json', content:
      '{\n"description":"sudo node ./tools/check.cjs",\n"scripts":{"\\u0069nstall":"\\u0073udo node ./tools/check.cjs"}\n}' };
    const report = analyzePackageTarball(makeTarball([manifest, installer]));
    assert.equal(report.findings.find(f => f.ruleId === id)?.lineNumber, 3);
  });

  it('ignores ordinary tasks, user choices, unresolved paths and alternate npm operations', () => {
    for (const cmd of [
      'echo ' + direct, 'false && ' + direct, 'node tools/check.cjs', 'sudo -u nobody node tools/check.cjs',
      'sudo -l node tools/check.cjs', 'sudo -D /tmp node tools/check.cjs', 'sudo node ../tools/check.cjs',
      'sudo node ./tools/../tools/check.cjs', 'sudo node "$ENTRY"', 'sudo node -e "42"',
      'sudo node tools/check.cjs --help', 'sudo node tools/check.cjs\necho done',
      '\u00a0' + direct, direct + '\u3000', 'sudo node "tools/"check.cjs', 'sudo node "./tools/check.cjs',
      'sudo node tools/check.cjs # comment', 'sudo node tools/check.cjs && echo done',
      'cd helper || sudo npm install', 'cd helper && sudo npm install other',
      'cd helper && sudo npm install --ignore-scripts', 'cd helper && sudo npm install -g',
      'sudo npm --prefix .. install', 'cd helper && npm install', 'sudo npm install',
    ]) assert.equal(match(cmd), undefined, cmd);
    for (const scripts of [{ test: direct }, { prepare: direct }, { preinstall: 'echo first', install: direct }]) {
      const result = analyzePackageTarball(makeTarball([root(scripts), ...files]));
      assert.ok(!result.findings.some(f => f.ruleId === id));
    }
    for (const dir of ['fixtures', 'docs', 'TEST', 'node_modules', 'examples']) {
      assert.equal(match('sudo node ' + dir + '/setup.js', [{ ...installer, path: 'package/' + dir + '/setup.js' }]), undefined);
    }
  });

  it('requires unambiguous ownership and complete, budgeted input', () => {
    assert.ok(match(direct, [{ ...installer, content: '' }]));
    for (const [cmd, target] of [[direct, installer], [delegated, nested]] as const) {
      assert.equal(match(cmd, []), undefined);
      assert.equal(match(cmd, [target, target]), undefined);
      assert.equal(match(cmd, [target, { ...target, path: target.path.toUpperCase() }]), undefined);
      assert.equal(match(cmd, [target, { ...target, path: target.path.replace('package/', 'package/./') }]), undefined);
      assert.equal(match(cmd, [target, { path: 'package/package.json', content: '{}' }]), undefined);
      assert.equal(match(cmd, [target, { path: 'package/binding.gyp', content: '{}' }]), undefined);
      assert.equal(match(cmd, [{ ...target, type: '2', linkPath: 'other.js' }]), undefined);
      assert.equal(match(cmd, [target], { maxTokensPerFile: 1 }), undefined);
      assert.equal(match(cmd, [target], { maxEntries: 1 }), undefined);
      assert.equal(match(cmd, [target], { maxScannedBytes: 1 }), undefined);
      assert.equal(match(cmd, [{ ...target, content: Buffer.from([0xff]) }]), undefined);
      const short = makeTarball([root({ postinstall: cmd }), target]);
      assert.ok(!analyzePackageTarball(short, { integrity: 'sha512-AAAA' }).findings.some(f => f.ruleId === id));
    }
  });
});

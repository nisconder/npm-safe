import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzePackageTarball, scanPackageTarball, type PackageContentScanOptions } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

// The scanner reads these sources as data. The bundled target is empty.
const rule = 'content-install-background-worker';
const manifest = { path: 'package/package.json', content: '{"scripts":{"install":"node tools/setup.cjs"}}' };
const launcher = { path: 'package/tools/setup.cjs', content: '' };
const target = { path: 'package/tools/lib/tasks/empty.cjs', content: '' };
const imports = "const cp=require('node:child_process'); const paths=require('node:path');";
const location = "const file=paths.join(__dirname,'lib','tasks','empty.cjs');";
const start = "cp.spawn(process.execPath,[file,'--example'],{detached:true,stdio:'ignore'})";
const launch = 'const child=' + start + '; child.unref();';
const body = (code = launch) => [imports, location, code].join('\n');
const setup = (code = launch) => body('function setup(){\n' + code + '\n}\nsetup();');
const scan = (source: string, options?: PackageContentScanOptions) =>
  analyzePackageTarball(makeTarball([manifest, { ...launcher, content: source }, target]), options);
const hit = (source: string) => scan(source).findings.find(f => f.ruleId === rule);

describe('bundled worker activation through local bindings', () => {
  it('follows direct calls and local path arguments to the exact child handle', () => {
    for (const [source, line] of [
      [body(), 3],
      [setup(), 4],
      [body('run(); function run(){\n' + launch + '\n}'), 4],
      [body('const run=()=>{\n' + launch + '\n}; run();'), 4],
      [body('(function(){ try {\n' + launch + '\n} catch {} })();'), 4],
      [body('function run(input){\n' + launch.replace('[file,', '[input,') + '\n} run(file);'), 4],
      [body('let child; try {\nchild=' + start + '; child.unref(); } catch {}'), 4],
      [body(start + '.unref();'), 3],
      [setup().replace("paths.join(__dirname,'lib','tasks'", "paths.join(base,'tasks'")
        .replace('const file=', "const base = paths.join(__dirname,'lib'); const file="), 4],
      [setup().replace("cp=require('node:child_process')", "run=require('node:child_process').spawn")
        .replace('cp.spawn(', 'run('), 4],
      [setup().replace('cp=require', '{spawn: run}=require').replace('cp.spawn', 'run')
        .replace('paths=require', '{join}=require').replace('paths.join', 'join'), 4],
      [setup().replace('function setup(){', 'function setup(){\r\nconst info = 1;'), 5],
      [setup().replace("const file=", "const name='empty.cjs'; const file=").replace("'tasks','empty.cjs'", "'tasks',name"), 4],
    ] as const) {
      const finding = hit(source);
      assert.equal(finding?.lineNumber, line, source);
      assert.equal(finding.filePath, launcher.path);
      assert.equal(finding.severity, 'high');
      assert.ok(finding.message.includes(target.path));
      assert.equal(finding.codeSnippet, undefined);
    }
  });

  it('follows a first-use guard only for a directly called helper and a known empty handle', () => {
    const inner = 'try { child=' + start + '; child.unref(); } catch {}';
    const script = (pre: string, test: string, invoke: string) => body([
      '(()=>{', pre, 'function run(){', 'if (!' + test + '){', inner, '}', '}', invoke, '})();',
    ].join('\n'));
    for (const declaration of ['let child;', 'let child=null;']) {
      assert.equal(hit(script(declaration, 'child', 'run();'))?.lineNumber, 7);
      assert.equal(hit(script(declaration, 'child', 'register(run);')), undefined);
      assert.equal(hit(script(declaration, 'enabled', 'run();')), undefined);
      assert.equal(hit(script(declaration, 'process.argv[2]', 'run();')), undefined);
      assert.equal(hit(script(declaration, 'child', 'child=other; run();')), undefined);
    }
    assert.equal(hit(script('let child=external;', 'child', 'run();')), undefined);
  });

  it('requires a proved synchronous invocation on the installation path', () => {
    const source = setup();
    for (const other of [
      source.replace('setup();', ''),
      source.replace('setup();', 'listen(setup);'),
      source.replace('setup();', 'if(enabled) setup();'),
      source.replace('setup();', 'if(false) setup();'),
      source.replace('setup();', 'process.argv[2] && setup();'),
      source.replace('setup();', 'setup.bind(null);'),
      source.replace('setup();', 'throw 0; setup();'),
      source.replace('setup();', 'process.exit(1); setup();'),
      source.replace('function setup', 'function* setup'),
      source.replace('function setup(){', 'async function setup(){ await task;'),
      setup('if(enabled){' + launch + '}'),
      setup('if(process.env.OPTION) return; ' + launch),
      setup('return; ' + launch),
      setup('try { void 0; } catch { ' + launch + ' }'),
      body('const run=()=>{' + launch + '}; const call=()=>{}; call(run);'),
      body('function run(){run();' + launch + '}run();'),
    ]) assert.equal(hit(other), undefined, other);
  });

  it('rejects shadowed, overwritten, optional and ambiguous values', () => {
    const source = setup();
    for (const other of [
      source.replace('node:child_process', './child_process'),
      source.replace('node:path', 'not-path'),
      source.replace('function setup(){', 'function setup(process){'),
      source.replace('function setup(){', 'function setup(){ const cp=stub;'),
      source.replace('function setup(){', 'function setup(){ const file=other;'),
      source.replace('function setup(){', 'function setup(){ const require=mock;'),
      source + 'function require(){}',
      source + 'var __dirname;',
      source + 'if (false) {function process(){}}',
      setup(launch + 'if(false){function cp(){}}'),
      setup(launch + 'if(false){var cp=null;}'),
      setup(launch + 'for(var file of rest){}'),
      "const broken=require('node:node:os');" + source,
      source + 'const process={};',
      source.replace('setup();', 'setup=other; setup();'),
      source.replace('setup();', 'cp.spawn=other; setup();'),
      source.replace('setup();', 'const copy=cp; copy.spawn=other; setup();'),
      source.replace('setup();', 'patch(cp); setup();'),
      source.replace('setup();', 'process.execPath="alt"; setup();'),
      source.replace('const file=', 'paths.join=other; const file='),
      source.replace('const file=', 'let file=').replace('setup();', 'file=alt; setup();'),
      source.replace('cp.spawn(', 'cp.spawn?.('),
      source.replace('child.unref()', 'other.unref()'),
      source.replace('child.unref()', 'child.unref=other; child.unref()'),
      source.replace('child.unref()', 'if(enabled) child.unref()'),
      source.replace('child.unref()', 'child.unref(1)'),
      source.replace('child.unref()', 'child.unref?.()'),
      source.replace('detached:true', 'detached:enabled'),
      source.replace('stdio:', 'stdio:"pipe",stdio:'),
      source.replace('stdio:', '...extra,stdio:'),
      source.replace('stdio:', 'shell:true,stdio:'),
      source.replace('stdio:', 'cwd:other,stdio:'),
      source.replace('stdio:', 'windowsHide:false,stdio:'),
      source.replace("'--example'", 'process.argv[2]'),
      source.replace("'--example'", '...args'),
      source.replace("'--example'", "'\\0'"),
      source.replace('const child=', 'using child='),
      source.replace('__dirname', 'process.cwd()'),
      source.replace("'lib'", "'../tools/lib'"),
      source.replace("'lib'", 'process.env.FOLDER'),
      source.replace("'lib'", "'lib/.'"),
      source.replace("'tasks'", "'node_modules/../tasks'"),
      source + ' if(',
    ]) assert.equal(hit(other), undefined, other);
  });

  it('preserves direct detections even with unrelated irregular members', () => {
    const original = imports + "\nconst task=cp.spawn(process.execPath,['tools/lib/tasks/empty.cjs']," +
      "{detached:true,stdio:'ignore'});task.unref();";
    const file = { ...launcher, content: original };
    const unrelated = { path: 'package/documentation', type: '2', content: '', linkPath: 'notes' };
    const result = analyzePackageTarball(makeTarball([manifest, file, target, unrelated]));
    assert.equal(result.findings.find(f => f.ruleId === rule)?.lineNumber, 2);
  });

  it('checks archive identity, nearest module scope and parent directories after the final member', async () => {
    const file = { ...launcher, content: setup() };
    const js = { ...file, path: 'package/tools/setup.js' };
    const root = { ...manifest, content: manifest.content.replace('setup.cjs', 'setup.js') };
    const good = makeTarball([{ path: 'package/tools/', type: '5', content: '' }, target, file, manifest]);
    const independent = makeTarball([target, file, manifest,
      { path: 'package/documentation', type: '2', content: '', linkPath: 'notes' }]);
    assert.ok(analyzePackageTarball(independent).findings.some(f => f.ruleId === rule));
    const large = makeTarball([manifest, file, { ...target, content: ' '.repeat(98305) }]);
    assert.ok(analyzePackageTarball(large).findings.some(f => f.ruleId === rule));
    const report = analyzePackageTarball(good);
    assert.ok(report.findings.some(f => f.ruleId === rule));
    assert.deepEqual(await scanPackageTarball(good), report);
    for (const entries of [
      [file, target, { ...manifest, content: '{"main":"tools/setup.cjs"}' }],
      [file, target, { ...manifest, content: manifest.content.replace('node ', '\u00a0node ') }],
      [file, target, { ...manifest, content: manifest.content.replace('setup.cjs', 'setup.cjs\u3000') }],
      [file, target, manifest, { path: target.path + '/nested', content: '' }],
      [file, target, manifest, { path: 'package/package.json/nested', content: '' }],
      [file, target, manifest, { path: '../outside.js', content: '' }],
      [file, target, manifest, { path: 'package/tools/Package.json/sub', content: '' }],
      [file, target, manifest, { path: 'package/node_modules/.bin', type: '2', linkPath: 'bin', content: '' }],
      [file, target, manifest, { path: 'package/node_modules', type: '2', linkPath: 'modules', content: '' }],
      [file, manifest],
      [file, manifest, target, { ...target, path: target.path + '.' }],
      [file, manifest, target, { ...target, path: target.path + ':notes' }],
      [file, manifest, target, { ...target, path: target.path.replace('lib/', 'lib. /') }],
      [file, target, { ...manifest, content: '{"scripts":{"postinstall":"node tools/setup.cjs"}}' },
        { path: 'package/binding.gyp', content: '' }],
      [js, target, { ...root, content: '{"type":"invalid","scripts":{"install":"node tools/setup.js"}}' }],
      [file, manifest, { ...target, content: Buffer.from([0xff, 0]) }],
      [file, target, { ...manifest, content: '{"scripts":{"preinstall":"node before.cjs","install":"node tools/setup.cjs"}}' }],
      [file, target, { ...manifest, content: '{"scripts":{"install":"node bootstrap.cjs"}}' },
        { path: 'package/bootstrap.cjs', content: "process.exit(0);require('./tools/setup.cjs');" }],
      [file, manifest, { ...target, path: 'package/lib/tasks/empty.cjs' }],
      [file, manifest, { ...target, type: '2', linkPath: 'elsewhere' }],
      [file, manifest, { ...target, path: 'package/tools/lib/./tasks/empty.cjs' }],
      [file, manifest, target, { ...target, path: 'package/tools/LIB', type: '5' }],
      [file, manifest, target, { ...target, path: 'package/tools/lib/TASKS/empty.cjs' }],
      [file, manifest, target, { ...target, path: 'package/tools/lib', type: '2', linkPath: 'x' }],
      [file, manifest, target, { ...file, path: 'package/TOOLS/SETUP.CJS' }],
      [file, manifest, target, { ...manifest, path: 'package/Package.json' }],
      [file, manifest, target, { ...manifest, path: 'other/package.json' }],
      [js, root, target, { path: 'package/tools/package.json', content: '{"type":"module"}' }],
      [js, root, target, { path: 'package/tools/Package.json', content: '{"type":"module"}' }],
      [js, root, target, { path: 'package/tools/package.json', content: '{' }],
    ]) assert.equal(analyzePackageTarball(makeTarball(entries)).findings.some(f => f.ruleId === rule), false);
  });

  it('requires a complete bounded parse including nested template tokens', () => {
    const source = setup();
    for (const options of [{ maxEntries: 2 }, { maxTokensPerFile: 32 }, { maxFileBytes: 60 }, { maxScannedBytes: 80 }]) {
      const result = scan(source, options);
      assert.equal(result.summary.status, 'partial');
      assert.ok(!result.findings.some(f => f.ruleId === rule));
    }
    const padding = (n: number) => source + 'function unused(){return `' + '${1}'.repeat(n) + '`;}';
    const padded = padding(201);
    assert.equal(hit(padding(1300)), undefined);
    assert.ok(hit(padded));
    assert.ok(!scan(padded, { maxTokensPerFile: 160 }).findings.some(f => f.ruleId === rule));
    const nested = (n: number) => body(Array.from({ length: n }).reduce<string>(
      (code, _, i) => 'function run' + i + '(){' + code + '}run' + i + '();', launch));
    assert.ok(hit(nested(6)));
    assert.equal(hit(nested(7)), undefined);
    assert.ok(hit(';'.repeat(123) + body()));
    assert.equal(hit(';'.repeat(124) + body()), undefined);
    assert.ok(hit(source.padEnd(16384)));
    assert.equal(hit(source.padEnd(16385)), undefined);
  });
});

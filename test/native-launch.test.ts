import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { executableHeader } from '../src/scanner/executable-header.js';
import { analyzePackageTarball, scanPackageTarball } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

// Inert, mostly zero-filled header fragments. No instructions or real segments.
function elf(wide = true, little = true) {
  const b = Buffer.alloc(160);
  const u16 = (i: number, n: number) => little ? b.writeUInt16LE(n, i) : b.writeUInt16BE(n, i);
  const u32 = (i: number, n: number) => little ? b.writeUInt32LE(n, i) : b.writeUInt32BE(n, i);
  b.set([127, 69, 76, 70, wide ? 2 : 1, little ? 1 : 2, 1]);
  u16(16, wide ? 3 : 2); u16(18, 62); u32(20, 1); u32(24, 1);
  u32(wide ? little ? 32 : 36 : 28, wide ? 64 : 52);
  u16(wide ? 52 : 40, wide ? 64 : 52); u16(wide ? 54 : 42, wide ? 56 : 32);
  u16(wide ? 56 : 44, 1);
  return b;
}
function mach(wide = true, little = true) {
  const b = Buffer.alloc(128);
  const write = (i: number, n: number) => little ? b.writeUInt32LE(n, i) : b.writeUInt32BE(n, i);
  write(0, wide ? 0xfeedfacf : 0xfeedface);
  write(4, 7); write(12, 2); write(16, 1); write(20, 16);
  return b;
}
function pe() {
  const b = Buffer.alloc(512);
  b.set([77, 90]); b.writeUInt32LE(128, 60); b.writeUInt32LE(0x4550, 128);
  b.writeUInt16LE(0x8664, 132); b.writeUInt16LE(1, 134); b.writeUInt16LE(240, 148);
  b.writeUInt16LE(2, 150); b.writeUInt16LE(0x20b, 152); b.writeUInt32LE(1, 168);
  return b;
}

const item = (name: string, content: string | Buffer) => ({ path: 'package/' + name, content });
const code = 'const { execFile: start } = require("node:child_process");\nstart("./assets/viewer", []);';
const setup = (source = code) => item('setup.js', source);
const manifest = (scripts: object = { install: 'node setup.js' }, extra: object = {}) =>
  item('package.json', JSON.stringify({ name: 'viewer-fixture', version: '1.0.0', scripts, ...extra }));
const viewer = (header = elf()) => item('assets/viewer', header);
const install = 'content-install-native-launch', native = 'content-native-binary';
const find = (bytes: Buffer, rule = install, limits = {}) =>
  analyzePackageTarball(bytes, limits).findings.find(f => f.ruleId === rule);

describe('native executable headers', () => {
  it('checks architecture widths, byte order and declared bounds without reading beyond a retained prefix', () => {
    for (const wide of [true, false]) for (const little of [true, false]) {
      assert.equal(executableHeader(elf(wide, little), 160), 'ELF');
      assert.equal(executableHeader(mach(wide, little), 128), 'Mach-O');
    }
    assert.equal(executableHeader(pe(), 512), 'PE');
    for (const [b, end] of [[elf(), 64], [mach(), 32], [pe(), 172]] as const) {
      for (let n = 0; n < end; n++) assert.equal(executableHeader(b.subarray(0, n), b.length), undefined);
      assert.equal(executableHeader(b.subarray(0, end), end), undefined);
      assert.ok(executableHeader(b.subarray(0, end), b.length));
    }
  });

  it('rejects shared libraries, zero entry points, invalid offsets and standalone magic numbers', () => {
    const object = mach(), dll = pe(), shared = elf(), bad = pe(), outside = elf(), classes = Buffer.alloc(512);
    object.writeUInt32LE(6, 12); dll.writeUInt16LE(0x2002, 150); shared.writeUInt32LE(0, 24);
    bad.writeUInt32LE(0xfffffffe, 60); outside.writeUInt32LE(0xffffffff, 32);
    classes.writeUInt32BE(0xcafebabe);
    for (const b of [object, dll, shared, bad, outside, classes, Buffer.alloc(100), Buffer.from('MZ'.repeat(500))]) {
      assert.equal(executableHeader(b, b.length), undefined);
      assert.equal(find(makeTarball([viewer(b)]), native), undefined);
    }
  });

  it('separates presence from installation and preserves an existing filename-based finding', async () => {
    const bytes = makeTarball([viewer(), manifest({}), setup()]);
    const low = find(bytes, native)!;
    assert.equal(low.severity, 'low');
    assert.equal(low.filePath, 'package/assets/viewer');
    assert.match(low.message, /ELF/);
    assert.equal(find(bytes), undefined);
    assert.deepEqual(await scanPackageTarball(bytes), analyzePackageTarball(bytes));
    const known = item('original.node', 'fixture');
    assert.deepEqual(find(makeTarball([viewer(), known]), native), find(makeTarball([known]), native));
  });
});

describe('installation request for a bundled executable without a conventional suffix', () => {
  it('links the exact literal target across archive order, direct scripts and built-in bindings', async () => {
    for (const [source, header, format] of [
      [code, elf(), 'ELF'],
      ["require('node:child_process').spawn('./assets/viewer');", pe(), 'PE'],
      ["'use strict'; const c = require('child_process'); c.execSync('./assets/viewer');", mach(), 'Mach-O'],
      ["const run = require('child_process').exec; run('./assets/viewer', () => {});", elf(), 'ELF'],
    ] as const) {
      const entries = [setup(source), viewer(header), manifest()];
      for (const files of [entries, [...entries].reverse()]) {
        const bytes = makeTarball(files);
        const finding = find(bytes)!;
        assert.equal(finding.severity, 'high');
        assert.equal(finding.filePath, 'package/setup.js');
        assert.equal(finding.lineNumber, source === code ? 2 : 1);
        assert.ok(finding.message.includes(format) && finding.message.includes('package/assets/viewer'));
        assert.deepEqual(await scanPackageTarball(bytes), analyzePackageTarball(bytes));
      }
    }
    const direct = makeTarball([manifest({ preinstall: './assets/viewer' }), viewer()]);
    assert.equal(find(direct)?.filePath, 'package/package.json');
    assert.equal(find(direct)?.lineNumber, undefined);
  });

  it('rejects arguments, substitutions, alternate execution contexts, ambiguous ownership and unrelated calls', () => {
    const absent = (...entries: Parameters<typeof makeTarball>[0]) => assert.equal(find(makeTarball(entries)), undefined);
    for (const source of [code.replace('[]', '["--version"]'), code.replace('[]', '{ cwd: "assets" }'),
      code.replace('node:child_process', './mock'), 'const require = mock;\n' + code, 'function unused(){' + code + '}',
      code.replace('start("', 'other("'), code.replace('start("', 'if (false) start("'),
      ...['viewer', 'assets/viewer', './assets/other', './ASSETS/viewer', './assets/../assets/viewer',
        './assets/viewer && echo demo', './assets/viewer ', './assets/viewer.exe'].map(v => code.replace('./assets/viewer', v))])
      absent(setup(source), manifest(), viewer());
    for (const extra of [viewer(), item('assets/VIEWER', 'alt'), item('assets', ''), item('assets/viewer/other', ''),
      item('package.json', '{}'), item('binding.gyp', '{}'), item('other.', ''), item('assets/viewer.', ''),
      { ...item('linked', ''), type: '2', linkPath: 'assets/viewer' }]) absent(setup(), manifest(), viewer(), extra);
    for (const pkg of [manifest({ test: 'node setup.js' }), manifest({ preinstall: 'echo before', install: 'node setup.js' }),
      manifest({ install: 'node setup.js' }, { type: 'module' }), manifest({ install: './assets/viewer --version' })])
      absent(setup(), pkg, viewer());
    absent(setup(), manifest(), viewer(Buffer.alloc(1024)));
    absent(setup(), manifest(), { ...viewer(), type: '2', linkPath: 'other' });
    const archive = makeTarball([manifest(), setup(), viewer()]);
    for (const limits of [{ maxEntries: 2 }, { maxTokensPerFile: 5 }, { maxScannedBytes: 5 }, { maxFileBytes: 8 }])
      assert.equal(find(archive, install, limits), undefined);
  });
});

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { findHookSocket, HOOK_SOCKET_RULE, hookSocketTokens } from '../src/scanner/content-hook-socket.js';
import { shellTokens } from '../src/scanner/readme-shell-signals.js';
import { analyzePackageTarball, scanPackageTarball } from '../src/scanner/package-content.js';
import { makeTarball } from './helpers/package-tarball.js';

// Use a symbolic command and device. Only parser tokens are substituted,
// never assembled into an executable command or sent to a system shell.
const diagram = 'MOCK -i >& DEVICE 0>&1';
const device = '/dev/tcp/peer.socketfixture/12000';
function evidence(text: string, path = device, interpreter = 'sh') {
  return hookSocketTokens(shellTokens(text).map(t => t.value === 'MOCK' ? { ...t, value: interpreter } :
    t.value === 'DEVICE' ? { ...t, value: path } : t));
}

describe('interactive install hook socket redirections', () => {
  it('requires both outputs to open one TCP device before input copies it', () => {
    assert.equal(HOOK_SOCKET_RULE.id, 'content-hook-socket');
    assert.equal(HOOK_SOCKET_RULE.category, 'install-script');
    assert.equal(HOOK_SOCKET_RULE.severity, 'high');
    for (const shell of ['sh', 'bash', '/bin/sh', '/usr/bin/bash']) {
      assert.equal(evidence(diagram, device, shell), true);
      assert.equal(evidence('  MOCK\t-i &>DEVICE   0<&2  ', device, shell), true);
    }
    for (const n of ['1', '443', '65535']) assert.equal(evidence(diagram, device.replace('12000', n)), true);
  });

  it('rejects unbound standard input, stale or different descriptors, and extra commands', () => {
    for (const pattern of [
      'MOCK -i >& DEVICE', 'MOCK -i 0>&1', 'MOCK -i > DEVICE 2>&1',
      'MOCK -i >& DEVICE 2>&1', 'MOCK -i >& DEVICE 0>&0', 'MOCK -i >& DEVICE 0>&3',
      'MOCK -i >& DEVICE 0>&-', 'MOCK -i >& DEVICE 0<DEVICE', 'MOCK -i 0>&1 >& DEVICE',
      'MOCK -i > & DEVICE 0>&1', 'MOCK -i >& DEVICE 0 >&1', 'MOCK -i >& DEVICE 0> &1',
      'MOCK -i >& DEVICE 0>&1 >other', 'MOCK -i >& DEVICE "0">&1',
      'MOCK -i ">&" DEVICE 0>&1', 'MOCK -i >& DEVICE 0>&"1"', 'MOCK -c >& DEVICE 0>&1',
      'MOCK -i >& DEVICE 0>&1;', 'false && ' + diagram, 'echo ' + diagram, 'notes: ' + diagram,
      'MOCK -c "' + diagram + '"', 'printf "' + diagram + '"', diagram + ' || true',
    ]) assert.equal(evidence(pattern), false, pattern);
    for (const name of ['echo', 'printf', 'tool', 'powershell', './sh', '/tmp/sh', 'sh.exe', 'SH'])
      assert.equal(evidence(diagram, device, name), false, name);
  });

  it('rejects loopback, private, placeholder, nonliteral and malformed endpoints', () => {
    for (const peer of [
      'localhost', 'sub.LOCALHOST', '0.0.0.0', '127.1', '127.0.0.1', '2130706433', '::1', '[::1]',
      '10.2.3.4', '169.254.0.1', '192.168.1.2', 'x.local', '192.0.2.7', '198.51.100.2', '203.0.113.1',
      'example.com', 'sub.example.org', 'peer.invalid', 'mock.test', 'host.example', 'singlelabel',
      '$HOST', '$(input)', 'a/b', 'host:443', 'a..org', '.org', 'a@b.org', 'a'.repeat(64) + '.org',
    ]) assert.equal(evidence(diagram, device.replace('peer.socketfixture', peer)), false, peer);
    for (const n of ['0', '65536', '0123', '1e3', '0x50', '-1', '+1', '$PORT', 'https', '', '80/80'])
      assert.equal(evidence(diagram, device.replace('12000', n)), false, n);
    for (const target of ['/dev/null', 'DEVICE', device.replace('tcp', 'udp'), 'file:' + device])
      assert.equal(evidence(diagram, target), false, target);
  });

  it('does not interpret documentation, quoted examples, trailing data, or partial commands', () => {
    for (const cmd of [
      '', diagram, 'echo ' + device, 'printf "%s" "' + device + '"',
      '# placeholder: ' + device, 'false && cat ' + device, 'MOCK -i >& ' + device, 'read ' + device,
      device + '\0', device + '\n' + diagram, ' '.repeat(1024) + device,
    ]) assert.equal(findHookSocket(cmd, 'package/package.json', 3), undefined);
  });

  it('leaves illustrative commands alone across archive boundaries and both TAR readers', async () => {
    const example = diagram.replace('DEVICE', device);
    const manifest = (phase: string, path = 'package/package.json', cmd = example) => ({
      path, content: JSON.stringify({ name: 'mock-guide', version: '1.0.0', scripts: { [phase]: cmd } }),
    });
    const guide = { path: 'package/README.md', content: example };
    for (const entries of [
      [manifest('test'), guide], [manifest('prepare')], [manifest('preinstall', undefined, 'echo "' + example + '"')],
      [manifest('test'), manifest('install', 'package/docs/package.json')],
      [manifest('postinstall'), manifest('test')], [manifest('preinstall'), guide],
    ]) {
      const input = makeTarball(entries);
      for (const limits of [{}, { maxEntries: 1 }]) {
        const r = analyzePackageTarball(input, limits);
        assert.equal(r.findings.some(f => f.ruleId === HOOK_SOCKET_RULE.id), false);
        assert.deepEqual(await scanPackageTarball(input, limits), r);
        if (limits.maxEntries && entries.length > 1) assert.equal(r.summary.status, 'partial');
      }
    }
  });
});

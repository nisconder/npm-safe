import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { makeTarball } from './helpers/package-tarball.js';
import { analyzePackageTarball, scanPackageTarball, CONTENT_SCAN_RULES } from '../src/scanner/package-content.js';
import { COMPANION_CHANNEL_RULE, linkedCompanion } from '../src/scanner/content-companion-channel.js';
import { duplexChannel, hasCompanionStreams, type CompanionEvent } from '../src/scanner/companion-channel-streams.js';
import { companionLaunch } from '../src/scanner/companion-channel-entry.js';

// The proof is exercised as abstract events, without a remote endpoint,
// executable helper, interpreter invocation or code that opens a socket.
const events: CompanionEvent[] = [
  { kind: 'open', receiver: 'A' },
  { kind: 'connect', receiver: 'A', argumentsFromLauncher: true },
  { kind: 'map', receiver: 'A', descriptor: 0 },
  { kind: 'map', receiver: 'A', descriptor: 1 },
  { kind: 'shell' },
];

const labels = '# socket subprocess dup2 fileno connect os\nprint("documentation")';
const fixture = (path: string, content: string) => ({ path: 'package/' + path, content });
const record = (code: string) => fixture('entry.js', code);
const config = fixture('package.json', JSON.stringify({ main: 'entry.js' }));
const inert = [
  "const path=require('node:path');",
  "const {exec}=require('node:child_process');",
  "const {platform}=require('node:os');",
  'class Example {',
  '  start() { setTimeout(() => { this.observe(); }, 10) }',
  '  observe() { const data = {}; this.log(data.host, data.port) }',
  "  log(a,b) { const file=path.join(__dirname,'helpers','report.py'); console.log('python3',file,a,b) }",
  '}',
  'new Example().start()',
].join('\n');

describe('linked companion stream evidence', () => {
  it('requires both directions on a single connected handle with launcher-supplied arguments', () => {
    assert.equal(duplexChannel(events), true);
    const error: CompanionEvent = { kind: 'map', receiver: 'A', descriptor: 2 };
    assert.equal(duplexChannel([...events.slice(0,4), error, events[4]]), true);
    for (let i = 0; i < events.length; ++i) {
      assert.equal(duplexChannel(events.filter((_, j) => i !== j)), false);
    }
    for (const [index, change] of [
      [1, { kind: 'connect', receiver: 'B', argumentsFromLauncher: true }],
      [1, { kind: 'connect', receiver: 'A', argumentsFromLauncher: false }],
      [2, { kind: 'map', receiver: 'B', descriptor: 0 }],
      [3, { kind: 'map', receiver: 'A', descriptor: 0 }],
      [3, error], [3, { kind: 'map', receiver: 'B', descriptor: 1 }],
    ] as const) assert.equal(duplexChannel(events.map((e,i) => index === i ? change : e)), false);
    assert.equal(duplexChannel([...events.slice(0,4), events[2], events[4]]), false);
    assert.equal(duplexChannel([...events, error]), false);
  });

  it('rejects embedded documentation, ambiguous syntax, unrelated operations and exhausted budgets', () => {
    for (const code of [labels, '"""socket \nos.dup2\nsubprocess\n"""', '# comment\npass',
      'import socket as net\nimport subprocess\n', 'import socket\nimport socket',
      'if False:\n    import os\n    import sys\n    import socket\n    import subprocess',
      'import sys\nimport os\nimport subprocess\nimport socket\ndef example():\n    pass',
      ' '.repeat(10000), 'print("socket # dup2 subprocess")', 'import os; import subprocess',
      'name = "unterminated', 'x'.repeat(1000), 'x\n'.repeat(200)]) {
      for (const limit of [0, 4, 1024]) assert.equal(hasCompanionStreams(code, limit), false);
    }
  });

  it('reports only conditional linkage for matching, owned, unshadowed archive members', () => {
    const main = 'package/lib/entry.js', helper = 'lib/helpers/report.py', target = 'package/' + helper;
    const launch = { path: 'helpers/report.py', line: 8 };
    const evidence = new Set([target]);
    const names = new Map([[helper, helper], ['lib/entry.js', 'lib/entry.js']]);
    const own = (p: string) => p === main || p === target;
    const result = linkedCompanion(main, launch, evidence, own, names)!;
    assert.equal(result.ruleId, COMPANION_CHANNEL_RULE.id);
    assert.equal(result.filePath, main);
    assert.equal(result.lineNumber, launch.line);
    assert.equal(result.severity, 'high');
    assert.deepEqual(result.companionChannel, { activation: 'conditional', target });
    assert.equal(result.startupPath, undefined);
    assert.equal(result.startupFlow, undefined);
    assert.equal(result.codeSnippet, undefined);
    assert.match(result.message, /If the launch branch is taken/);
    assert.equal(linkedCompanion(main, launch, evidence, p => p === main, names), undefined);
    assert.equal(linkedCompanion(main, launch, evidence, p => p === target, names), undefined);
    assert.equal(linkedCompanion(main, launch, new Set(), own, names), undefined);
    assert.equal(linkedCompanion(main, launch, evidence, own, new Map()), undefined);
    assert.equal(linkedCompanion(main, launch, evidence, own, new Map([[helper, 'lib/helpers/Report.py']])), undefined);
    for (const name of ['socket.py', 'os.pyc', 'threading', 'sys', 'subprocess/__init__.py', 'time.py']) {
      const path = 'lib/helpers/' + name;
      assert.equal(linkedCompanion(main, launch, evidence, own, new Map(names).set(path, path)), undefined);
    }
  });

  it('does not infer launching from an import, non-command, uncalled class, or adjacent string', () => {
    for (const sample of [inert, '/*' + inert + '*/', inert.replace('new Example().start()', ''),
      inert.replace('this.observe();', 'return; this.observe();'),
      inert.replace('console.log', 'exec'), inert.replace('this.log(', 'void('),
      inert.replace('node:child_process','mock'), inert.replace('platform','platform: exec'),
      inert.replace('  start()', '  static start()'), inert.replace('log(a,b)', 'log(path,b)'),
      inert.replace('  start()', '  start() { throw null; } start()'),
      inert.replace('helpers','..'), inert + '; Object.assign(Example,{})']) {
      for (const limit of [0, 3, 2048]) assert.equal(companionLaunch(sample, limit), undefined);
    }
  });

  it('leaves ordinary JS and Python bundles unchanged, regardless of packaging order', async () => {
    assert.equal(CONTENT_SCAN_RULES.filter(r => r.id === COMPANION_CHANNEL_RULE.id).length, 1);
    const program = record(inert), helper = fixture('helpers/report.py', labels);
    for (const files of [
      [program, config, helper], [helper, config, program], [config, helper], [config, program],
      [program, config, helper, helper], [program, config, helper, fixture('helpers/socket.py', 'pass')],
      [program, config, helper, fixture('helpers/Socket.py', '')],
      [program, helper, fixture('package.json', '{"main":"entry.js","type":"module"}')],
    ]) {
      const bundle = makeTarball(files);
      for (const options of [{}, { maxEntries: 1 }, { maxTokensPerFile: 3 }]) {
        const result = analyzePackageTarball(bundle, options);
        assert.deepEqual(await scanPackageTarball(bundle, options), result);
        assert.equal(result.findings.some(f => f.ruleId === COMPANION_CHANNEL_RULE.id), false);
      }
    }
  });
});

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { StartupSources } from '../src/scanner/behavior/archive.js';
import { importExample } from './helpers/embedded-fixture.js';

const file = 'package/index.mjs';
function inspect(text: string) {
  const sources = new StartupSources();
  sources.observe(file, text);
  const files = new Map([[file, 'file'], ['package/package.json', 'file']]);
  const { summary, findings } = sources.analyze('package', files, [['module', file]], () => 'module');
  assert.equal(summary.parsedFiles, 1);
  return { deferred: summary.deferredRuntimePaths, hit: [...findings].find(f => f.ruleId === 'content-startup-embedded-code') };
}

describe('lexical scope traversal', () => {
  it('charges the full syntax depth even in a disabled branch, stopping at nested scopes', () => {
    const nested = (size: number) => '!'.repeat(size) + 'true;';
    assert.equal(inspect('if(false){' + nested(68) + '}').deferred, 0);
    assert.equal(inspect('if(false){' + nested(69) + '}').deferred, 1);
    const deep = nested(80);
    for (const source of [
      'function f(){' + deep + '}',
      'const f = () => {' + deep + '}',
      'class T { static f(){' + deep + '} }',
    ]) assert.equal(inspect(source).deferred, 0);
  });

  it('charges repeated uncertain writes at the shared step boundary', () => {
    const repeated = (size: number) =>
      'for(let i=0;i<32;i++){if(external){' + 'a.b=1;'.repeat(size) + '}}';
    assert.equal(inspect(repeated(240)).deferred, 0);
    assert.equal(inspect(repeated(241)).deferred, 1);
  });

  it('invalidates computed targets and callback arguments without entering declarations', () => {
    const before = 'function mark(){\n' + importExample + '\n}\nlet cb=mark; const bag={cb};';
    for (const [branch, live] of [
      ['const list=[, { [bag.cb=null]: 0 }];', false],
      ['outer: for (const x of [bag.cb=null]) break outer;', false],
      ['let ignored; fn(ignored, {x: (bag.cb=null)});', false],
      ['const p = true ? 1 : (bag.cb=null);', false],
      ['const p = ({key}) => {bag.cb=null};', true],
      ['class T { run(){bag.cb=null} }', true],
      ['function change(){bag.cb=null}', true],
    ] as const) {
      const result = inspect(before + 'if(unknown){' + branch + '}bag.cb?.();');
      assert.equal(result.deferred, 0, branch);
      assert.equal(!!result.hit, live, branch);
    }
  });
});

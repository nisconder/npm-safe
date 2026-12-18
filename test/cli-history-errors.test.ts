import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { it } from 'node:test';
import { DatabaseManager } from '../src/index.js';
import { runOfflineCli } from './helpers/run-cli.js';

it('retains one report per package on history errors, including machine-readable CI failures', t => {
  const home = mkdtempSync(path.join(os.tmpdir(), 'npm-safe-failing-history-'));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  writeFileSync(path.join(home, 'package.json'), JSON.stringify({ dependencies: { lodash: '4.17.21', express: '4.21.2' } }));
  const file = path.join(home, 'history.db'), db = new DatabaseManager(file);
  try {
    db.getDb().exec(`CREATE TRIGGER deny_history BEFORE INSERT ON check_history BEGIN
        SELECT RAISE(ABORT, 'private storage diagnostic');
    END`);
  } finally { db.close(); }
  for (const args of [['ci', '--dir', home], ['check', 'lodash'], ['check', 'lodash', 'express']]) {
    const child = runOfflineCli(['--db', file, '--json', ...args], home);
    assert.notEqual(child.status, 0);
    assert.match(child.stderr, /could not save the check history/i);
    assert.doesNotMatch(child.stderr + child.stdout, /private storage diagnostic/);
    const result = JSON.parse(child.stdout);
    if (args[0] === 'ci') {
      assert.equal(child.status, 2);
      assert.equal(result.failed, true);
      assert.equal(result.summary.errors, 2);
      assert.equal(result.dependencyCount, 2);
      assert.deepEqual(result.packages.map((r: {name:string}) => r.name), ['lodash','express']);
      assert.ok(result.packages.every((r: {exists:boolean}) => r.exists));
    } else if (args.length === 2) assert.equal(result.packageName, 'lodash');
    else assert.deepEqual(result.map((r: {name:string}) => r.name), ['lodash','express']);
  }
});

import assert from 'node:assert/strict';
import { it } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runOfflineCli } from './helpers/run-cli.js';

it('loads the saved locale before formatting LLM configuration confirmations', t => {
  const home = mkdtempSync(path.join(os.tmpdir(), 'npm-safe-localized-'));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const run = (...args: string[]) => {
    const result = runOfflineCli(args, home);
    assert.equal(result.status, 0, result.stderr);
    return result.stdout.trim();
  };
  run('lang', 'zh');
  assert.equal(run('llm', 'disable'), 'LLM 扫描已禁用。');
  assert.equal(run('llm', 'set-max-tokens', '384'), '最大响应 token 数已设为 384');
  assert.match(run('llm', 'set-model', 'local-example'), /模型.*local-example/);
  run('lang', 'en');
  assert.equal(run('llm', 'disable'), 'LLM scanning disabled.');
});

import assert from 'node:assert/strict';
import { it } from 'node:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { LlmConfigManager } from '../src/llm/llm-config.js';

it('recovers a null or damaged profile without enabling paid features or overwriting it', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npm-safe-profile-'));
  const file = path.join(dir, 'llm.json');
  t.after(() => { fs.rmSync(dir, { recursive: true, force: true }); });
  const initial = new LlmConfigManager(file).getConfig();
  assert.equal(initial.enabled, false);
  for (const raw of ['null', '{', '42', '[]', 'false', '{"provider":"invalid"}']) {
    fs.writeFileSync(file, raw);
    const config = new LlmConfigManager(file);
    assert.deepEqual(config.getConfig(), initial);
    assert.equal(config.createProvider(), undefined);
    assert.equal(fs.readFileSync(file, 'utf8'), raw);
  }
});

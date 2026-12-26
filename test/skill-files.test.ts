import { it } from 'node:test';
import assert from 'node:assert/strict';
import { dirname, isAbsolute, join, relative } from 'node:path';
import os from 'node:os';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { CANCEL_SYMBOL } from '@clack/prompts';
import { guard } from '../src/cli/skill-tui.js';
import { getSkillPaths, installSkill, uninstallSkill, isSkillInstalled, confirmInstall } from '../src/cli/skill-install.js';
import { installToAgent, uninstallFromAgent } from '../src/cli/agent-installer.js';
import { AGENTS, BLOCK_START, agentTargetPath, isAgentInstalled, parseAgentIds } from '../src/cli/agent-registry.js';

it('keeps skill prompt answers and exits only on Clack cancellation', t => {
  const exit = t.mock.method(process, 'exit', () => { throw new Error('exit requested'); });
  const picked = ['codex'];
  const symbol = Symbol('other');
  assert.equal(guard('install'), 'install');
  assert.equal(guard(picked), picked);
  assert.equal(guard(false), false);
  assert.equal(guard(symbol), symbol);
  t.mock.method(process.stdout, 'write', () => true);
  assert.throws(() => guard(CANCEL_SYMBOL), /exit requested/);
  assert.equal(exit.mock.callCount(), 1);
  assert.deepEqual(exit.mock.calls[0].arguments, [0]);
});

it('installs and uninstalls only the managed file or bounded block in a temporary home', async t => {
  const root = mkdtempSync(join(os.tmpdir(), 'npm-safe-skill-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  t.mock.method(os, 'homedir', () => root);
  const fileInHome = (path: string) => {
    const rel = relative(root, path);
    assert.ok(rel.length && !rel.startsWith('..') && !isAbsolute(rel));
  };
  fileInHome(getSkillPaths().target);
  const note = '原有用户笔记\n';
  const target = installSkill().path;
  assert.ok(isSkillInstalled());
  const sibling = join(dirname(target), 'notes.md');
  writeFileSync(sibling, note);
  uninstallSkill();
  assert.equal(isSkillInstalled(), false);
  assert.equal(readFileSync(sibling, 'utf8'), note);
  uninstallSkill();
  if (!process.stdin.isTTY) assert.equal(await confirmInstall('interactive'), false);

  const fixture = join(root, 'source.md');
  writeFileSync(fixture, '---\r\nname: example\r\n---\r\nSample instructions\n');
  assert.deepEqual(parseAgentIds(AGENTS.map(a => a.id).join(', ')), AGENTS);
  assert.throws(() => parseAgentIds('unknown'), /unknown agent/);
  for (const agent of AGENTS) {
    const path = agentTargetPath(agent), dir = dirname(path), notes = join(dir, 'notes.md');
    fileInHome(path);
    mkdirSync(dir, { recursive: true });
    writeFileSync(notes, note);
    if (agent.type === 'instructions') writeFileSync(path, note);
    for (let round = 0; round < 2; round++) {
      assert.equal(installToAgent(agent, { source: fixture }), path);
      assert.equal(isAgentInstalled(agent), true);
      const text = readFileSync(path, 'utf8');
      assert.equal(text.split('Sample instructions').length, 2);
      if (agent.type === 'instructions') {
        assert.ok(text.startsWith(note));
        assert.ok(!text.includes('name: example'));
        assert.equal(text.split(BLOCK_START).length, 2);
      } else assert.equal(text, readFileSync(fixture, 'utf8'));
    }
    const wrong = { ...agent, type: agent.type === 'skill' ? 'instructions' as const : 'skill' as const };
    assert.throws(() => uninstallFromAgent(wrong), /unknown agent/);
    assert.ok(uninstallFromAgent(agent));
    assert.equal(isAgentInstalled(agent), false);
    assert.equal(uninstallFromAgent(agent), false);
    if (agent.type === 'instructions') assert.equal(readFileSync(path, 'utf8'), note);
    else assert.equal(existsSync(path), false);
    assert.equal(readFileSync(notes, 'utf8'), note);
  }
});

// Typecheck a consumer of the production-only deployment. The development
// dependency tree can otherwise hide a missing public declaration.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const pnpm = process.env.npm_execpath;
assert.match(pnpm ?? '', /pnpm\.(?:c?js|mjs)$/i, 'Run with pnpm run check:sdk-types');
const consumer = mkdtempSync(join(tmpdir(), 'npm-safe-sdk-'));
const installed = join(consumer, 'node_modules', '@npm-safe', 'core');

try {
  execFileSync(process.execPath, [pnpm, '--config.node-linker=hoisted', '--config.inject-workspace-packages=true',
    '--filter', '@npm-safe/core', 'deploy', '--prod', '--frozen-lockfile', '--offline', '--ignore-scripts', installed],
    { cwd: root, stdio: 'inherit', windowsHide: true });
  const manifest = JSON.parse(readFileSync(join(installed, 'package.json'), 'utf8'));
  assert.equal(manifest.name, '@npm-safe/core');
  writeFileSync(join(consumer, 'consumer.mts'), `
    import { DatabaseManager, NpmSafeEngine, type HistoryOrigin, type InstallRiskCoverage } from '@npm-safe/core';
    async function checks(engine: NpmSafeEngine) {
      const origin: HistoryOrigin | undefined = (await engine.getCheckHistory(1))[0]?.origin;
      const version: string = await engine.resolveReleaseVersion('fixture', 'next');
      const coverage: InstallRiskCoverage = (await engine.assessInstallRisk('fixture@' + version)).coverage;
    }
    const db = new DatabaseManager(':memory:').getDb();
    const count: number | undefined = db.prepare<[], { n: number }>('SELECT 1 AS n').get()?.n;
    // @ts-expect-error The public database handle must retain its method types.
    db.notAnSqliteOperation();
    const enabled: boolean = new NpmSafeEngine().listRules()[0].enabled;
  `);
  for (const [module, moduleResolution] of [['NodeNext', 'NodeNext'], ['ESNext', 'Bundler']]) {
    writeFileSync(join(consumer, 'tsconfig.json'), JSON.stringify({
      compilerOptions: { target: 'ESNext', module, moduleResolution, strict: true, skipLibCheck: false,
        noEmit: true, types: [] },
      files: ['consumer.mts'],
    }));
    const files = execFileSync(process.execPath, [join(root, 'node_modules/typescript/bin/tsc'),
      '-p', 'tsconfig.json', '--pretty', 'false', '--listFiles'],
      { cwd: consumer, encoding: 'utf8', windowsHide: true, stdio: ['ignore', 'pipe', 'inherit'] });
    const entries = files.split(/\r?\n/).filter(file => /[/\\]@types[/\\]better-sqlite3[/\\]index\.d\.ts$/i.test(file));
    assert.equal(entries.length, 1, 'Expected exactly one set of SQLite declarations');
    const subpath = relative(realpathSync.native(installed), realpathSync.native(resolve(consumer, entries[0])));
    assert.ok(!isAbsolute(subpath) && !subpath.startsWith('..' + sep), 'SQLite types must come from production dependencies');
    console.log(moduleResolution + ' consumer verified for ' + manifest.version);
  }
} finally {
  assert.equal(dirname(realpathSync(consumer)), realpathSync(tmpdir()));
  await rm(consumer, { recursive: true, force: true, maxRetries: 3 });
}

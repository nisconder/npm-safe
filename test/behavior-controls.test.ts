import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { analyzePackageTarball } from '../src/scanner/package-content.js';
import { StaticAnalyzer } from '../src/scanner/static-rules.js';
import { makeTarball } from './helpers/package-tarball.js';

describe('independent inert controls', () => {
  for (const [group, count] of [['install', 36], ['scopes', 24], ['entries', 24]] as const) {
    it('does not alarm on ' + group + ' controls', () => {
      const lines = readFileSync(new URL('fixtures/behavior/' + group + '.jsonl', import.meta.url), 'utf8').trim().split('\n');
      assert.equal(lines.length, count);
      const seen = new Set<string>();
      const analyzer = new StaticAnalyzer();
      const alerts = [];
      for (const line of lines) {
        const row = JSON.parse(line) as {id: string; files: Record<string, string>; reason: string; manifest?: Record<string, unknown>};
        assert.ok(row.reason && !seen.has(row.id) && (group === 'entries' ? row.manifest : row.files['index.cjs']));
        seen.add(row.id);
        const manifest = {name: 'inert-fixture', version: '1.0.0', ...(row.manifest ?? {scripts: {install: 'node index.cjs'}})};
        const files = Object.entries(row.files).map(([path, content]) => ({ path: 'package/' + path, content }));
        files.push({ path: 'package/package.json', content: JSON.stringify(manifest) });
        const { findings, summary } = analyzePackageTarball(makeTarball(files));
        const scan = analyzer.analyze('', manifest, findings, summary);
        assert.equal(summary.status, 'complete', row.id);
        if (group !== 'entries') assert.ok(summary.startupAnalysis?.parsedFiles, row.id);
        if (scan.overallLevel === 'suspicious' || scan.overallLevel === 'dangerous') {
          alerts.push([row.id, scan.findings.map(f => f.ruleId)]);
        }
      }
      assert.deepEqual(alerts, []);
    });
  }
});

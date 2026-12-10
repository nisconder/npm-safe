import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, it } from 'node:test';
import catalog from '../src/scanner/data/sdk-subscription-references.json' with { type: 'json' };
import { findSdkSubscriptionReference, matchSdkSubscription } from '../src/scanner/content-sdk-subscription.js';
import { isSdkReferencePath, sdkReferenceView, sdkWindows } from '../src/scanner/sdk-reference-windows.js';
import { tokenizeSourceDetailed } from '../src/scanner/source-tokens.js';
import { classifySecurity } from '../src/scanner/security-policy.js';
import { SecurityLevel, Severity } from '../src/scanner/types.js';
import { analyzePackageTarball, scanPackageTarball } from '../src/scanner/package-content.js';
import { StaticAnalyzer } from '../src/scanner/static-rules.js';
import { makeTarball } from './helpers/package-tarball.js';

// The fixture only reads display properties. No account or network operation is invoked.
const sample = [
  "const layout = { font: 'plain', lineHeight: 12, indent: 2 };",
  "const preview = display.makePreview(layout.font, layout.lineHeight, layout.indent);",
  "const label = preview.format(layout.font, 'base64', layout.indent);",
  'const section = preview.section(label, preview.width, layout.lineHeight);',
  'const title = preview.newsletterFollow;',
  "const detail = section.renderTitle(title, 'base64', preview.width);",
  'const result = preview.finalize(detail, section.caption, layout.indent);',
  'const height = result.configure(preview.height, layout.lineHeight, detail.length);',
].join('\n');
const tokens = (text: string) => tokenizeSourceDetailed(text).tokens;
const view = sdkReferenceView(tokens(sample))!;
const center = view.markers[0];
const core = [...new Set(sdkWindows(view, center.index, true, new Map()).map(w => w.digest))];
const sides = sdkWindows(view, center.index, false, new Map()).filter(w => !core.includes(w.digest));
const ref = { sha256:'1'.repeat(64),release:'display-fixture@1',advisory:'fixture',marker:center.kind,core,
  surround:[...new Set(sides.map(w => w.digest))],secondary:[...new Set(sides.filter(w => w.cue).map(w => w.digest))] };

describe('advisory-backed SDK modification references', () => {
  it('matches the operation and independently supported context despite local name and formatting changes', () => {
    const changed = sample.replaceAll('preview', 'previewCard').replaceAll('layout', 'panel').replaceAll(';','');
    const hit = matchSdkSubscription(tokens(changed), [ref]);
    assert.ok(hit && hit.atOperation === ref.core.length && hit.nearby === ref.surround.length);
    assert.equal(changed.slice(hit.offset,hit.offset + 16),'newsletterFollow');
  });
  it('rejects a public API name alone, distant or repeated context, and inert documentation', () => {
    for (const text of ['const item = ui.newsletterFollow;', sample.replace('newsletterFollow','newsletterUnfollow'),
      JSON.stringify(sample), '/* ' + sample + ' */',
      'const t = preview.newsletterFollow;\n' + 'const x = row.value;'.repeat(100) + sample.replace('newsletterFollow','displayLabel')]) {
      assert.equal(matchSdkSubscription(tokens(text),[ref]),undefined);
    }
    assert.equal(matchSdkSubscription(tokens(sample),[{...ref,secondary:[]}]),undefined);
    assert.equal(matchSdkSubscription(tokens(sample),[{...ref,surround:[ref.surround[0]]}]),undefined);
  });
  it('restricts paths and observes the source-token budget', () => {
    for (const path of ['pkg/lib/Socket/socket.js','pkg/src/Socket/newsletter.ts','pkg/lib/Utils/channel-policy.cjs']) assert.ok(isSdkReferencePath(path));
    for (const path of ['pkg/node_modules/lib/Socket/socket.js','pkg/docs/Socket/newsletter.ts','pkg/fixtures/Socket/socket.js',
      'pkg/app/newsletter.ts','pkg/lib/Socket/newsletter.d.ts']) assert.equal(isSdkReferencePath(path),false);
    assert.equal(findSdkSubscriptionReference('pkg/lib/Socket/newsletter.js',Buffer.from(sample),sample,undefined,0),undefined);
  });
  it('retains verified whole-file evidence on partial scans and reports similar variants separately', () => {
    const exact = { ...ref, sha256: createHash('sha256').update(sample).digest('hex') };
    const scan = (source: string) => findSdkSubscriptionReference('pkg/lib/Socket/socket.js', Buffer.from(source),
      source, undefined, undefined, [ref, exact])!;
    const original = scan(sample);
    assert.equal(original.severity, Severity.Critical);
    assert.equal(original.sourceReference?.exactFile, true);
    assert.equal(original.sourceReference?.sha256, exact.sha256);
    assert.equal(classifySecurity(75, [original], false), SecurityLevel.Dangerous);
    const variant = scan(sample + '\n');
    assert.equal(variant.severity, Severity.High);
    assert.equal(variant.sourceReference?.exactFile, false);
    assert.equal(classifySecurity(85, [variant], false), SecurityLevel.Unknown);
  });
  it('binds the partial-scan alert to a verified archive member and preserves the strongest owned occurrence', async () => {
    // Add a harmless display reference only in this isolated test worker.
    const exact = { ...catalog.references[0], ...ref, sha256: createHash('sha256').update(sample).digest('hex') };
    catalog.references.unshift(exact);
    try {
      const member = { path: 'package/lib/Socket/socket.js', content: sample + '\n' };
      const files = [member, { path: 'package/package.json', content: '{"name":"display-fixture","version":"1.0.0"}' },
        { path: 'package/other.js', content: ' '.repeat(4096) }];
      const tar = makeTarball(files);
      const options = { maxFileBytes: 2048, integrity: 'sha512-' + createHash('sha512').update(tar).digest('base64') };
      const { findings, summary } = await scanPackageTarball(tar, options);
      assert.deepEqual(analyzePackageTarball(tar, options).summary, summary);
      assert.equal(summary.status, 'partial');
      assert.deepEqual(summary.verifiedSourceReferences, [{ ruleId: 'content-sdk-subscription-reference',
        filePath: member.path, fileSha256: createHash('sha256').update(member.content).digest('hex'), referenceSha256: exact.sha256 }]);
      assert.equal(new StaticAnalyzer([]).analyze('', undefined, findings, summary).overallLevel, SecurityLevel.Suspicious);
      for (const opts of [{}, { shasum: createHash('sha1').update(tar).digest('hex') }]) {
        const result = analyzePackageTarball(tar, { maxFileBytes: 2048, ...opts });
        assert.equal(result.summary.verifiedSourceReferences, undefined);
        assert.equal(classifySecurity(85, result.findings, result.summary), SecurityLevel.Unknown);
      }
      for (const entries of [[...files, member], [...files, { path: 'second/package.json', content: '{"name":"other"}' }]]) {
        const raw = makeTarball(entries);
        const result = analyzePackageTarball(raw, { maxFileBytes: 2048, integrity: 'sha256-' + createHash('sha256').update(raw).digest('base64') });
        assert.equal(result.summary.verifiedSourceReferences, undefined);
        assert.equal(classifySecurity(85, result.findings, result.summary), SecurityLevel.Unknown);
      }
      const both = makeTarball([...files, { path: 'package/src/Socket/newsletter.ts', content: sample }]);
      const strongest = analyzePackageTarball(both, { maxFileBytes: 2048,
        integrity: 'sha384-' + createHash('sha384').update(both).digest('base64') });
      assert.equal(strongest.findings.filter(f => f.ruleId === 'content-sdk-subscription-reference').length, 1);
      assert.equal(strongest.summary.verifiedSourceReferences?.[0].fileSha256, exact.sha256);
      assert.equal(classifySecurity(75, strongest.findings, strongest.summary), SecurityLevel.Dangerous);
    } finally { catalog.references.shift(); }
  });
  it('authenticates the catalog and separates operation windows from corroborating windows', () => {
    assert.equal(createHash('sha256').update(JSON.stringify(catalog.references)).digest('hex'),catalog.revision);
    for (const row of catalog.references) {
      assert.match(row.sha256,/^[0-9a-f]{64}$/);
      assert.match(row.advisory,/^MAL-\d{4}-\d+$/);
      const hashes=[...row.core,...row.surround];
      assert.equal(new Set(hashes).size,hashes.length);
      assert.ok(hashes.every(h=>/^[a-f0-9]{24}$/.test(h)));
      assert.ok(row.core.length>=4 && row.core.length<=12 && row.surround.length>=12 && row.surround.length<=32);
      assert.ok(row.secondary.length>=3 && row.secondary.every(h=>row.surround.includes(h)));
    }
  });
});

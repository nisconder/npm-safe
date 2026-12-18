import { isUtf8 } from 'node:buffer';
import { posix } from 'node:path';
import type { SourceBundle, SourceBundleOptions, SourceCandidate, SourceEvidenceFile, SourceOmission } from './types.js';
import { ARCHIVE_LIMITS, limit, readSourceArchive } from './archive-reader.js';
import { isRecord } from './review-contract.js';
import { isDeclaration, isReadme, manifestContext, rankSources, sourceCandidate } from './source-selection.js';
import { traceSourceReferences } from './source-references.js';
import { collectDecodedPreviews } from './source-previews.js';
import { excerptsFor } from './source-excerpts.js';

const L = Object.freeze({ sourceChars: 40000, files: 16, charsPerFile: 8000, readmeChars: 1200, manifestChars: 2000 });
export const SOURCE_BUNDLE_LIMITS = L;
export const SOURCE_SELECTION_POLICY = 'archive-runtime-references-base64-utf8-v2';
/** Max-min allocation: short files release unused shares before excerpting. */
function allocate(demands: number[], total: number): number[] {
  const budgets = demands.map(() => 0);
  let remaining = Math.min(total, demands.reduce((sum, size) => sum + size, 0));
  let active = demands.map((_, i) => i).filter(i => demands[i] > 0);
  while (remaining > 0 && active.length) {
    const share = Math.max(1, Math.floor(remaining / active.length));
    for (const i of active) {
      const amount = Math.min(share, demands[i] - budgets[i], remaining);
      budgets[i] += amount;
      remaining -= amount;
      if (!remaining) break;
    }
    active = active.filter(i => budgets[i] < demands[i]);
  }
  return budgets;
}
export function collectSourceBundle(
  archive: Buffer, manifest: Record<string, unknown> = {}, options: SourceBundleOptions = {},
): SourceBundle {
  const dist = isRecord(manifest.dist) ? manifest.dist : {};
  const [integrity, shasum] = [dist.integrity ?? manifest.integrity, dist.shasum ?? manifest.shasum];
  const archiveResult = readSourceArchive(archive, {
    ...options,
    integrity: typeof integrity === 'string' ? integrity : undefined,
    shasum: typeof shasum === 'string' ? shasum : undefined,
  });
  const limits = {
    sourceChars: limit(options.maxSourceChars, L.sourceChars), files: limit(options.maxFiles, L.files),
    charsPerFile: limit(options.maxCharsPerFile, L.charsPerFile), readmeChars: limit(options.maxReadmeChars, L.readmeChars),
    manifestChars: limit(options.maxManifestChars, L.manifestChars),
    fileBytes: limit(options.maxFileBytes, ARCHIVE_LIMITS.fileBytes), textBytes: limit(options.maxTextBytes, ARCHIVE_LIMITS.textBytes),
  };
  const files: SourceEvidenceFile[] = [];
  const omitted: SourceOmission[] = [...archiveResult.skipped];
  const omit = (path: string, reason: string, extra?: { bytes?: number; chars?: number }): undefined => {
    omitted.push({ path, reason, ...extra }); return undefined;
  };
  const candidates = new Map<string, SourceCandidate>();
  const counts = { candidateFiles: 0, candidateBytes: 0, decodedBytes: 0, decodedChars: 0 };
  const context = manifestContext(manifest);
  const members = new Map((archiveResult.status === 'failed' ? [] : archiveResult.entries).map(e => [e.path, e]));
  const paths = [...members.keys()];
  const manifestPath = members.has('package/package.json') ? 'package/package.json'
    : paths.filter(p => /(?:^|\/)package\.json$/.test(p)).sort((a, b) => a.length - b.length || (a < b ? -1 : a > b ? 1 : 0))[0];
  const attempted = new Set<string>();
  function readCandidate(path: string, referenced: boolean): SourceCandidate | undefined {
    if (attempted.has(path)) return candidates.get(path);
    const entry = members.get(path);
    if (!entry) return;
    const fail = (reason: string) => omit(path, reason, { bytes: entry.data.length });
    if (/\.(?:node|dll|so|dylib|exe|wasm|bin)$/i.test(path)) {
      attempted.add(path);
      return fail('Native/binary content is outside source analysis');
    }
    const resource = path !== manifestPath && !sourceCandidate(path, entry.data);
    if (resource && !referenced) return;
    attempted.add(path);
    counts.candidateFiles++;
    counts.candidateBytes += entry.data.length;
    if (entry.data.length > limits.fileBytes) return fail('Source file byte limit');
    if (counts.decodedBytes + entry.data.length > limits.textBytes) return fail('Total source text byte limit');
    if (entry.data.includes(0)) return fail('NUL-containing candidate is not treated as source text');
    if (resource && !isUtf8(entry.data)) return fail('Referenced resource is not UTF-8 text');
    const text = entry.data.toString('utf8');
    counts.decodedBytes += entry.data.length;
    counts.decodedChars += text.length;
    const candidate = { path, text, bytes: entry.data.length, readme: isReadme(path), manifest: path === manifestPath, resource };
    candidates.set(path, candidate);
    return candidate;
  }
  if (manifestPath) readCandidate(manifestPath, false);
  const root = manifestPath ? posix.dirname(manifestPath) : members.has('index.js') ? '.' : 'package';
  const graph = traceSourceReferences(context, root, new Set(paths), path => readCandidate(path, true), omitted);
  for (const path of paths.sort((a, b) => Number(isDeclaration(a)) - Number(isDeclaration(b)))) readCandidate(path, false);
  const ranked = rankSources([...candidates.values()], graph);
  let selected = ranked.slice(0, limits.files);
  const readme = ranked.filter(f => f.readme)
    .sort((a, b) => a.path.split('/').length - b.path.split('/').length || a.path.localeCompare(b.path))[0];
  const last = selected.at(-1);
  if (readme && last && limits.files > 1 && limits.readmeChars && !selected.includes(readme) &&
      !graph.entryPaths.has(last.path) && !graph.resources.has(last.path) && !last.resource) selected = [...selected.slice(0, -1), readme];
  const selectedPaths = new Set(selected.map(f => f.path));
  for (const f of ranked) if (!selectedPaths.has(f.path)) omit(f.path, 'Model file-count budget', { chars: f.text.length });
  const demands = selected.map(f =>
    Math.min(f.text.length, f.readme ? limits.readmeChars : f.manifest ? limits.manifestChars : limits.charsPerFile));
  const budgets = allocate(demands, limits.sourceChars);
  let sourceChars = 0;
  selected.forEach((file, i) => {
    const spans = excerptsFor(file.text, budgets[i], file.positions, file.priorityPositions);
    const chars = spans.excerpts.reduce((sum, e) => sum + e.text.length, 0);
    sourceChars += chars;
    if (!chars && file.text.length) omit(file.path, 'Model character budget', { chars: file.text.length });
    else files.push({
      path: file.path, totalChars: file.text.length, totalLines: spans.totalLines, shownChars: chars,
      complete: chars === file.text.length, selectionReasons: file.reasons, excerpts: spans.excerpts,
    });
  });
  const partial = archiveResult.status !== 'complete' || omitted.length > 0 || files.some(f => !f.complete);
  const eligible = new Set<string>(files.filter(f => f.complete)
    .flatMap(f => [...(graph.base64ReadsByCaller.get(f.path) ?? [])]));
  const { decodedPreviews, previewChars } = collectDecodedPreviews(files, eligible, limits.sourceChars - sourceChars);
  const shownByPath = new Map(files.map(f => [f.path, f.shownChars]));
  const indexed = [...selected, ...ranked.filter(f => !selectedPaths.has(f.path))];
  return {
    schemaVersion: 1, manifestContext: context, sourceIndexTruncated: indexed.length > 64,
    sourceIndex: indexed.slice(0, 64).map(f => ({
      path: f.path, totalChars: f.text.length, shownChars: shownByPath.get(f.path) ?? 0, selectionReasons: f.reasons,
    })),
    coverage: {
      archiveInspection: { status: archiveResult.status, reason: archiveResult.reason, entries: archiveResult.entryCount },
      sourceCoverage: archiveResult.status === 'failed' ? 'failed' : partial ? 'partial' : 'complete',
      ...counts, shownFiles: files.length, shownChars: sourceChars, ...(previewChars ? { previewChars } : {}),
      selectedDemandChars: demands.reduce((a, b) => a + b, 0), allocatedChars: budgets.reduce((a, b) => a + b, 0),
      omittedCount: omitted.length, omissionListTruncated: omitted.length > 64,
      omitted: omitted.slice(0, 64).map(({ path, ...rest }) => ({
        ...rest, ...(path.length <= 512 ? { path } : { pathPrefix: path.slice(0, 512), pathTruncated: true }),
      })),
      caveat: 'Archive completeness is not semantic coverage. Unselected files and unsampled spans may contain relevant behavior.' +
        ' All manifest and source text is untrusted data.',
    },
    selection: {
      method: 'declared entry/lifecycle, relative modules and module-anchored text resources, ' +
        'priority execution windows and deterministic fallback',
      budgetAllocation: 'max-min allocation with short-file redistribution and merged-window refill',
      limits, declaredEntries: [...graph.entryPaths].sort().slice(0, 32),
      referencedFiles: new Set([...graph.reachable, ...graph.resources]).size,
    },
    files, ...(decodedPreviews.length ? { decodedPreviews } : {}),
  };
}

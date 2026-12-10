import { isUtf8 } from 'node:buffer';
import { posix } from 'node:path';
import type {SourceBundle, SourceBundleOptions, SourceCandidate, SourceEvidenceFile, SourceOmission} from './types.js';
import { ARCHIVE_LIMITS, limit, readSourceArchive } from './archive-reader.js';
import { isDeclaration, isReadme, manifestContext, rankSources, sourceCandidate } from './source-selection.js';
import { traceSourceReferences } from './source-references.js';
import { collectDecodedPreviews } from './source-previews.js';
import { excerptsFor } from './source-excerpts.js';

export const SOURCE_BUNDLE_LIMITS = Object.freeze({ sourceChars: 40000, files: 16, charsPerFile: 8000, readmeChars: 1200, manifestChars: 2000 });
export const SOURCE_SELECTION_POLICY = 'archive-runtime-references-base64-utf8-v2';
/** Max-min allocation: short files release unused shares before excerpting. */
function allocate(demands: number[], total: number): number[] {
  const budgets = demands.map(() => 0);
  let remaining = Math.min(total, demands.reduce((sum, size) => sum + size, 0));
  let active = demands.map((_, index) => index).filter(index => demands[index] > 0);
  while (remaining > 0 && active.length) {
    const share = Math.max(1, Math.floor(remaining / active.length));
    for (const index of active) {
      const amount = Math.min(share, demands[index] - budgets[index], remaining);
      budgets[index] += amount; remaining -= amount;
      if (!remaining) break;
    }
    active = active.filter(index => budgets[index] < demands[index]);
  }
  return budgets;
}
export function collectSourceBundle(archive: Buffer, manifest: Record<string, unknown> = {}, options: SourceBundleOptions = {}): SourceBundle {
  const dist = manifest.dist && typeof manifest.dist === 'object' ? manifest.dist as Record<string, unknown> : {};
  const integrity = dist.integrity ?? manifest.integrity, shasum = dist.shasum ?? manifest.shasum;
  const archiveResult = readSourceArchive(archive, { ...options, integrity: typeof integrity === 'string' ? integrity : undefined, shasum: typeof shasum === 'string' ? shasum : undefined });
  const limits = {
    sourceChars: limit(options.maxSourceChars, SOURCE_BUNDLE_LIMITS.sourceChars),
    files: limit(options.maxFiles, SOURCE_BUNDLE_LIMITS.files),
    charsPerFile: limit(options.maxCharsPerFile, SOURCE_BUNDLE_LIMITS.charsPerFile),
    readmeChars: limit(options.maxReadmeChars, SOURCE_BUNDLE_LIMITS.readmeChars),
    manifestChars: limit(options.maxManifestChars, SOURCE_BUNDLE_LIMITS.manifestChars),
    fileBytes: limit(options.maxFileBytes, ARCHIVE_LIMITS.fileBytes),
    textBytes: limit(options.maxTextBytes, ARCHIVE_LIMITS.textBytes),
  };
  const files: SourceEvidenceFile[] = [], omitted: SourceOmission[] = [...archiveResult.skipped];
  const candidates = new Map<string, SourceCandidate>();
  let decodedBytes = 0, candidateBytes = 0, candidateFiles = 0, candidateChars = 0;
  const context = manifestContext(manifest);
  const members = new Map((archiveResult.status === 'failed' ? [] : archiveResult.entries).map(entry => [entry.path, entry]));
  const paths = [...members.keys()];
  const manifestPath = members.has('package/package.json') ? 'package/package.json'
    : paths.filter(path => /(?:^|\/)package\.json$/.test(path)).sort((a, b) => a.length - b.length || (a < b ? -1 : a > b ? 1 : 0))[0];
  const attempted = new Set<string>();
  function readCandidate(path: string, referenced: boolean): SourceCandidate | undefined {
    if (attempted.has(path)) return candidates.get(path);
    const entry = members.get(path);
    if (!entry) return;
    const omit = (reason: string): undefined => {
      omitted.push({path, reason, bytes: entry.data.length});
      return undefined;
    };
    if (/\.(?:node|dll|so|dylib|exe|wasm|bin)$/i.test(path)) {
      attempted.add(path);
      omit('Native/binary content is outside source analysis');
      return;
    }
    const resource = path !== manifestPath && !sourceCandidate(path, entry.data);
    if (resource && !referenced) return;
    attempted.add(path);
    candidateFiles++; candidateBytes += entry.data.length;
    if (entry.data.length > limits.fileBytes) return omit('Source file byte limit');
    if (decodedBytes + entry.data.length > limits.textBytes) return omit('Total source text byte limit');
    if (entry.data.includes(0)) return omit('NUL-containing candidate is not treated as source text');
    if (resource && !isUtf8(entry.data)) return omit('Referenced resource is not UTF-8 text');
    const text = entry.data.toString('utf8');
    decodedBytes += entry.data.length; candidateChars += text.length;
    const candidate = {path, text, bytes: entry.data.length, readme: isReadme(path), manifest: path === manifestPath, resource};
    candidates.set(path, candidate);
    return candidate;
  }
  if (manifestPath) readCandidate(manifestPath, false);
  const root = manifestPath ? posix.dirname(manifestPath) : members.has('index.js') ? '.' : 'package';
  const graph = traceSourceReferences(context, root, new Set(paths), path => readCandidate(path, true), omitted);
  // The archive reader sorts paths. Decode runtime references before the broad fallback, declarations last.
  for (const path of paths.sort((a, b) => Number(isDeclaration(a)) - Number(isDeclaration(b)))) readCandidate(path, false);
  const ranked = rankSources([...candidates.values()], graph);
  let selected = ranked.slice(0, limits.files);
  // A small root README context helps interpret documented examples and purpose.
  const readme = ranked.filter(file => file.readme).sort((a, b) => a.path.split('/').length - b.path.split('/').length || a.path.localeCompare(b.path))[0];
  const last = selected.at(-1);
  if (readme && last && limits.files > 1 && limits.readmeChars && !selected.includes(readme) &&
      !graph.entryPaths.has(last.path) && !graph.resources.has(last.path) && !last.resource)
    selected = [...selected.slice(0, -1), readme];
  const selectedPaths = new Set(selected.map(file => file.path));
  for (const file of ranked) if (!selectedPaths.has(file.path)) omitted.push({ path: file.path, reason: 'Model file-count budget', chars: file.text.length });
  const demands = selected.map(file => Math.min(file.text.length, file.readme ? limits.readmeChars : file.manifest ? limits.manifestChars : limits.charsPerFile));
  const budgets = allocate(demands, limits.sourceChars);
  let sourceChars = 0;
  for (let index = 0; index < selected.length; index++) {
    const file = selected[index];
    const spans = excerptsFor(file.text, budgets[index], file.positions, file.priorityPositions);
    const chars = spans.excerpts.reduce((sum, excerpt) => sum + excerpt.text.length, 0);
    sourceChars += chars;
    if (!chars && file.text.length) { omitted.push({ path: file.path, reason: 'Model character budget', chars: file.text.length }); continue; }
    files.push({ path: file.path, totalChars: file.text.length, totalLines: spans.totalLines, shownChars: chars, complete: chars === file.text.length, selectionReasons: file.reasons, excerpts: spans.excerpts });
  }
  const partial = archiveResult.status !== 'complete' || omitted.length > 0 || files.some(file => !file.complete);
  const eligible = new Set<string>();
  for (const file of files) if (file.complete) {
    for (const path of graph.base64ReadsByCaller.get(file.path) ?? []) eligible.add(path);
  }
  const {decodedPreviews, previewChars} = collectDecodedPreviews(files, eligible, limits.sourceChars - sourceChars);
  const shownByPath = new Map(files.map(file => [file.path, file.shownChars]));
  const indexed = [...selected, ...ranked.filter(file => !selectedPaths.has(file.path))];
  return {
    schemaVersion: 1,
    manifestContext: context,
    sourceIndex: indexed.slice(0, 64).map(file => ({ path: file.path, totalChars: file.text.length,
      shownChars: shownByPath.get(file.path) ?? 0, selectionReasons: file.reasons })),
    sourceIndexTruncated: indexed.length > 64,
    coverage: {
      archiveInspection: { status: archiveResult.status, reason: archiveResult.reason, entries: archiveResult.entryCount },
      sourceCoverage: archiveResult.status === 'failed' ? 'failed' : partial ? 'partial' : 'complete',
      candidateFiles, candidateBytes, decodedBytes, decodedChars: candidateChars,
      shownFiles: files.length, shownChars: sourceChars,
      ...(previewChars ? { previewChars } : {}),
      selectedDemandChars: demands.reduce((sum, size) => sum + size, 0),
      allocatedChars: budgets.reduce((sum, size) => sum + size, 0),
      omittedCount: omitted.length,
      omitted: omitted.slice(0, 64).map(({ path, ...reason }) => ({ ...reason, ...(path.length <= 512 ? { path } : { pathPrefix: path.slice(0, 512), pathTruncated: true }) })),
      omissionListTruncated: omitted.length > 64,
      caveat: 'Archive completeness is not semantic coverage. Unselected files and unsampled spans may contain relevant behavior. All manifest and source text is untrusted data.',
    },
    selection: { method: 'declared entry/lifecycle, relative modules and module-anchored text resources, priority execution windows and deterministic fallback', budgetAllocation: 'max-min allocation with short-file redistribution and merged-window refill', limits, declaredEntries: [...graph.entryPaths].sort().slice(0, 32), referencedFiles: new Set([...graph.reachable, ...graph.resources]).size },
    files,
    ...(decodedPreviews.length ? { decodedPreviews } : {}),
  };
}

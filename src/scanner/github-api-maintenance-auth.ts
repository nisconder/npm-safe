import { createHash } from 'node:crypto';

export interface ArchiveLifecycleFacts {
  hasRootManifest?: boolean; installHooks?: readonly string[]; hasInstallHooks?: boolean;
  lifecycleReferencedPaths?: readonly string[]; publicEntrypoints?: readonly string[];
}
export interface MaintenanceAuthAnalysisInput {
  content: string | Uint8Array; filePath?: string; javascript?: boolean; lifecycle?: ArchiveLifecycleFacts; maxSourceBytes?: number;
}
export interface AuditedMaintenanceSource { readonly sha256: string; readonly source: string; readonly description: string }
export interface MaintenanceAuthAnalysisResult {
  decision: 'narrow' | 'keep-alert'; shouldNarrow: boolean; reason: string;
  contentSha256: string | null; matchedSource: string | null; byteLength: number;
}

/** Audited public scripts eligible to narrow `content-sensitive-network` by exact raw-byte SHA-256. */
export const AUDITED_MAINTENANCE_SOURCES: readonly AuditedMaintenanceSource[] = Object.freeze([
  Object.freeze({
    sha256: 'b1d8089b962e5341a1e92cb25c135006ec08bbf4b1cb8781e74ff7abd3e9fbe3',
    source: 'https://registry.npmjs.org/fastify/-/fastify-5.12.8.tgz',
    description: 'Read-only GitHub API maintenance link check using GITHUB_TOKEN Authorization header only',
  }),
]);

function canonical(path: unknown): path is string {
  return typeof path === 'string' && path === path.trim() && !/^[a-z]:|[\0\\]/i.test(path) &&
    path.split('/').every(p => p && p !== '.' && p !== '..');
}

/** Require a complete root manifest, no installation hooks or entrypoint references and the exact audited bytes. */
export function evaluateGitHubApiMaintenanceAuth(input: MaintenanceAuthAnalysisInput): MaintenanceAuthAnalysisResult {
  let contentSha256: string | null = null, byteLength = 0;
  const keep = (reason: string): MaintenanceAuthAnalysisResult =>
    ({ decision: 'keep-alert', shouldNarrow: false, reason, contentSha256, matchedSource: null, byteLength });
  if (!input || typeof input.content !== 'string' && !(input.content instanceof Uint8Array)) return keep('missing-or-invalid-source');
  const { filePath, lifecycle: life, content } = input, max = input.maxSourceBytes ?? 256 * 1024;
  if (!Number.isInteger(max) || max <= 0) return keep('invalid-source-budget');
  const bytes = typeof content === 'string' ? new TextEncoder().encode(content) : content;
  byteLength = bytes.byteLength;
  if (!byteLength) return keep('empty-source');
  if (byteLength > max) return keep('source-exceeds-byte-budget');
  contentSha256 = createHash('sha256').update(bytes).digest('hex');
  if (!canonical(filePath)) return keep('missing-or-ambiguous-file-path');
  if (input.javascript !== true) return keep('non-javascript-or-unknown-language');
  if (life?.hasRootManifest !== true) return keep('missing-or-unknown-root-manifest');
  if (!Array.isArray(life.installHooks) || life.installHooks.length || life.hasInstallHooks === true)
    return keep('unknown-or-present-install-hooks');
  if (!Array.isArray(life.lifecycleReferencedPaths)) return keep('missing-lifecycle-referenced-paths');
  for (const path of life.lifecycleReferencedPaths) {
    if (!canonical(path)) return keep('ambiguous-lifecycle-referenced-path');
    if (path === filePath) return keep('file-referenced-by-lifecycle-or-entrypoint');
  }
  if (life.publicEntrypoints !== undefined && !Array.isArray(life.publicEntrypoints)) return keep('invalid-public-entrypoints');
  for (const path of life.publicEntrypoints ?? []) {
    if (!canonical(path)) return keep('ambiguous-public-entrypoint');
    if (path === filePath) return keep('file-matches-public-entrypoint');
  }
  const match = AUDITED_MAINTENANCE_SOURCES.find(entry => entry.sha256 === contentSha256);
  if (!match) return keep('unverified-source-sha256');
  return { decision: 'narrow', shouldNarrow: true, reason: 'matched-audited-public-maintenance-source',
    contentSha256, matchedSource: match.source, byteLength };
}

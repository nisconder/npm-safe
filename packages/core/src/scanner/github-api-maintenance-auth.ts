import { createHash } from 'node:crypto';

export interface ArchiveLifecycleFacts {
  hasRootManifest?: boolean;
  installHooks?: readonly string[];
  hasInstallHooks?: boolean;
  lifecycleReferencedPaths?: readonly string[];
  publicEntrypoints?: readonly string[];
}

export interface MaintenanceAuthAnalysisInput {
  content: string | Uint8Array;
  filePath?: string;
  javascript?: boolean;
  lifecycle?: ArchiveLifecycleFacts;
  maxSourceBytes?: number;
}

export interface AuditedMaintenanceSource {
  readonly sha256: string;
  readonly source: string;
  readonly description: string;
}

export interface MaintenanceAuthAnalysisResult {
  decision: 'narrow' | 'keep-alert';
  shouldNarrow: boolean;
  reason: string;
  contentSha256: string | null;
  matchedSource: string | null;
  byteLength: number;
}

/** Audited public scripts eligible to narrow `content-sensitive-network` by exact raw-byte SHA-256. */
export const AUDITED_MAINTENANCE_SOURCES: readonly AuditedMaintenanceSource[] = Object.freeze([
  Object.freeze({
    sha256: 'b1d8089b962e5341a1e92cb25c135006ec08bbf4b1cb8781e74ff7abd3e9fbe3',
    source: 'https://registry.npmjs.org/fastify/-/fastify-5.12.8.tgz',
    description: 'Read-only GitHub API maintenance link check using GITHUB_TOKEN Authorization header only',
  }),
]);

const DEFAULT_MAX_SOURCE_BYTES = 256 * 1024;
const AUDITED_BY_SHA256 = new Map(AUDITED_MAINTENANCE_SOURCES.map((entry) => [entry.sha256, entry]));

function isCanonicalRelativePosixPath(value: unknown): value is string {
  if (typeof value !== 'string' || value.length === 0 || value !== value.trim()) return false;
  if (value.includes('\0') || value.includes('\\') || value.startsWith('/') || value.endsWith('/')) return false;
  if (/^[a-zA-Z]:/.test(value)) return false;
  return value.split('/').every((seg) => seg.length > 0 && seg !== '.' && seg !== '..');
}

function keepAlert(
  reason: string,
  contentSha256: string | null = null,
  byteLength = 0,
): MaintenanceAuthAnalysisResult {
  return { decision: 'keep-alert', shouldNarrow: false, reason, contentSha256, matchedSource: null, byteLength };
}

/**
 * Conservatively narrows `content-sensitive-network` only when explicit root manifest,
 * lifecycle, path, and exact raw-byte SHA-256 checks all pass without ambiguity.
 */
export function evaluateGitHubApiMaintenanceAuth(input: MaintenanceAuthAnalysisInput): MaintenanceAuthAnalysisResult {
  if (!input || (typeof input.content !== 'string' && !(input.content instanceof Uint8Array))) {
    return keepAlert('missing-or-invalid-source');
  }
  const maxBytes = input.maxSourceBytes ?? DEFAULT_MAX_SOURCE_BYTES;
  if (!Number.isInteger(maxBytes) || maxBytes <= 0) return keepAlert('invalid-source-budget');

  const rawBytes = typeof input.content === 'string' ? new TextEncoder().encode(input.content) : input.content;
  if (rawBytes.byteLength === 0) return keepAlert('empty-source');
  if (rawBytes.byteLength > maxBytes) return keepAlert('source-exceeds-byte-budget', null, rawBytes.byteLength);

  const contentSha256 = createHash('sha256').update(rawBytes).digest('hex');

  if (!isCanonicalRelativePosixPath(input.filePath)) {
    return keepAlert('missing-or-ambiguous-file-path', contentSha256, rawBytes.byteLength);
  }
  if (input.javascript !== true) {
    return keepAlert('non-javascript-or-unknown-language', contentSha256, rawBytes.byteLength);
  }

  const lifecycle = input.lifecycle;
  if (!lifecycle || lifecycle.hasRootManifest !== true) {
    return keepAlert('missing-or-unknown-root-manifest', contentSha256, rawBytes.byteLength);
  }
  if (!Array.isArray(lifecycle.installHooks) || lifecycle.installHooks.length > 0 || lifecycle.hasInstallHooks === true) {
    return keepAlert('unknown-or-present-install-hooks', contentSha256, rawBytes.byteLength);
  }
  if (!Array.isArray(lifecycle.lifecycleReferencedPaths)) {
    return keepAlert('missing-lifecycle-referenced-paths', contentSha256, rawBytes.byteLength);
  }

  for (const refPath of lifecycle.lifecycleReferencedPaths) {
    if (!isCanonicalRelativePosixPath(refPath)) {
      return keepAlert('ambiguous-lifecycle-referenced-path', contentSha256, rawBytes.byteLength);
    }
    if (refPath === input.filePath) {
      return keepAlert('file-referenced-by-lifecycle-or-entrypoint', contentSha256, rawBytes.byteLength);
    }
  }

  if (lifecycle.publicEntrypoints !== undefined) {
    if (!Array.isArray(lifecycle.publicEntrypoints)) {
      return keepAlert('invalid-public-entrypoints', contentSha256, rawBytes.byteLength);
    }
    for (const entryPath of lifecycle.publicEntrypoints) {
      if (!isCanonicalRelativePosixPath(entryPath)) {
        return keepAlert('ambiguous-public-entrypoint', contentSha256, rawBytes.byteLength);
      }
      if (entryPath === input.filePath) {
        return keepAlert('file-matches-public-entrypoint', contentSha256, rawBytes.byteLength);
      }
    }
  }

  const matched = AUDITED_BY_SHA256.get(contentSha256);
  if (!matched) {
    return keepAlert('unverified-source-sha256', contentSha256, rawBytes.byteLength);
  }

  return {
    decision: 'narrow',
    shouldNarrow: true,
    reason: 'matched-audited-public-maintenance-source',
    contentSha256,
    matchedSource: matched.source,
    byteLength: rawBytes.byteLength,
  };
}

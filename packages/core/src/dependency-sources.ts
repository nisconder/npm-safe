import { createRequire } from 'node:module';

const npmSpec = createRequire(import.meta.url)('npm-package-arg') as {
  resolve(name: string, spec: string): { type: string; gitCommittish?: string | null; gitRange?: string };
};

export const MUTABLE_GIT_DEPENDENCY = 'mutable-git-dependency';
export const REMOTE_ARCHIVE_DEPENDENCY = 'remote-archive-dependency';

export function isUnverifiedDependencySource(ruleId: string): boolean {
  return ruleId === MUTABLE_GIT_DEPENDENCY || ruleId === REMOTE_ARCHIVE_DEPENDENCY;
}

type GitReference = 'commit' | 'unresolved';

/** Classify npm's source selection without fetching the dependency. */
function referenceType(spec: string): GitReference | 'remote-archive' | undefined {
  if (!spec.includes('/') && !spec.includes(':')) return;
  try {
    const parsed = npmSpec.resolve('dependency', spec);
    if (parsed.type === 'remote') return 'remote-archive';
    if (parsed.type === 'git') {
      return !parsed.gitRange && /^(?:[a-f\d]{40}|[a-f\d]{64})$/i.test(parsed.gitCommittish ?? '')
        ? 'commit' : 'unresolved';
    }
  } catch {
    // npm rejects an invalid spec before it selects a source.
  }
}

export function gitReference(spec: string): GitReference | undefined {
  const kind = referenceType(spec);
  return kind === 'remote-archive' ? undefined : kind;
}

export function runtimeDependencySources(manifest: Readonly<Record<string, unknown>> | undefined) {
  const effective = new Map<string, string>();
  for (const field of ['dependencies', 'optionalDependencies']) {
    const deps = manifest?.[field];
    if (!deps || typeof deps !== 'object' || Array.isArray(deps)) continue;
    for (const [name, spec] of Object.entries(deps)) {
      if (typeof spec === 'string') effective.set(name, spec);
    }
  }
  return Array.from(effective, ([name, spec]) => {
    const kind = referenceType(spec);
    return kind === 'remote-archive' ? { name, spec, git: undefined, remoteArchive: true as const } : { name, spec, git: kind };
  });
}

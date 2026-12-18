import { stringEntries } from './json.js';
import { createRequire } from 'node:module';

const npmSpec = createRequire(import.meta.url)('npm-package-arg') as {
  resolve(name: string, spec: string): { type: string; gitCommittish?: string | null; gitRange?: string };
};
export const MUTABLE_GIT_DEPENDENCY = 'mutable-git-dependency';
export const REMOTE_ARCHIVE_DEPENDENCY = 'remote-archive-dependency';
type GitReference = 'commit' | 'unresolved';

export const isUnverifiedDependencySource = (ruleId: string): boolean =>
  ruleId === MUTABLE_GIT_DEPENDENCY || ruleId === REMOTE_ARCHIVE_DEPENDENCY;

function referenceType(spec: string): GitReference | 'remote-archive' | undefined {
  if (!spec.includes('/') && !spec.includes(':')) return;
  try {
    const parsed = npmSpec.resolve('dependency', spec);
    if (parsed.type === 'remote') return 'remote-archive';
    if (parsed.type === 'git') {
      return !parsed.gitRange && /^(?:[a-f\d]{40}|[a-f\d]{64})$/i.test(parsed.gitCommittish ?? '')
        ? 'commit' : 'unresolved';
    }
  } catch { /* npm rejects invalid specs before selecting a source. */ }
}

export function gitReference(spec: string): GitReference | undefined {
  const kind = referenceType(spec);
  return kind === 'remote-archive' ? undefined : kind;
}

export function runtimeDependencySources(manifest: Readonly<Record<string, unknown>> | undefined) {
  const effective = new Map([...stringEntries(manifest?.dependencies), ...stringEntries(manifest?.optionalDependencies)]);
  return Array.from(effective, ([name, spec]) => {
    const kind = referenceType(spec);
    return kind === 'remote-archive'
      ? { name, spec, git: undefined, remoteArchive: true as const }
      : { name, spec, git: kind };
  });
}

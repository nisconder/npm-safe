import { createRequire } from 'node:module';
import type { AbbreviatedVersion, PackageMetadata } from './types.js';

export interface SemverParsed { readonly major: number; readonly minor: number; readonly patch: number }
export const semver = createRequire(import.meta.url)('semver') as {
  parse(version: string): SemverParsed | null;
  compare(a: SemverParsed | string, b: SemverParsed | string): -1 | 0 | 1;
  valid(value: string): string | null;
  validRange(value: string): string | null;
  satisfies(version: string, range: string): boolean;
  maxSatisfying(versions: string[], range: string): string | null;
};

/** Some historical manifests omit repeated fields. Explicit identities must match the selected registry keys. */
export function selectedManifest(meta: PackageMetadata, name: string, version: string): AbbreviatedVersion {
  const release = Object.hasOwn(meta.versions, version) ? meta.versions[version] : undefined;
  if (meta.name !== name || !release || typeof release !== 'object' || Array.isArray(release) ||
      release.name !== undefined && release.name !== name || release.version !== undefined && release.version !== version) {
    throw new Error(`No matching published manifest for ${name}@${version}.`);
  }
  return release.name === name && release.version === version ? release : { ...release, name, version };
}

/** Resolve the manifest actually requested, rather than always scanning latest. */
export function resolvePackageVersion(meta: PackageMetadata, requested = 'latest'): string {
  const has = (v: string): boolean => Object.hasOwn(meta.versions, v);
  if (Object.hasOwn(meta['dist-tags'], requested)) {
    const version = meta['dist-tags'][requested];
    if (has(version)) return version;
  } else if (semver.valid(requested)) {
    // semver.valid drops build metadata. Prefer the published literal when present.
    const version = has(requested) ? requested : semver.valid(requested)!;
    if (has(version)) return version;
  } else if (semver.validRange(requested)) {
    const latest = meta['dist-tags'].latest;
    if (latest && has(latest) && semver.satisfies(latest, requested)) return latest;
    const version = semver.maxSatisfying(Object.keys(meta.versions), requested);
    if (version) return version;
  }
  throw new Error(`Package "${meta.name}" has no published version matching "${requested}".`);
}

import { createRequire } from 'node:module';
import type { AbbreviatedVersion, PackageMetadata } from './types.js';
import { validatePackageName } from './validator.js';

export interface SemverParsed { readonly major: number; readonly minor: number; readonly patch: number }
export const semver = createRequire(import.meta.url)('semver') as {
  parse(version: string): SemverParsed | null;
  compare(a: SemverParsed | string, b: SemverParsed | string): -1 | 0 | 1;
  valid(value: string): string | null;
  validRange(value: string): string | null;
  satisfies(version: string, range: string): boolean;
  maxSatisfying(versions: string[], range: string): string | null;
};

export interface RegistryTarget { readonly name: string; readonly version?: string }
export const tagPattern = /^[A-Za-z][A-Za-z0-9._-]*$/;

/** Split only a registry selector, never a URL, local path or alias. Do not echo rejected input. */
export function parseRegistrySpec(spec: string): RegistryTarget {
  if (!spec || typeof spec !== 'string') throw new Error('A registry target must not be empty.');
  if (/\.(?:tgz|tar\.gz)$/i.test(spec)) throw new Error('Local archives cannot be checked as registry packages.');
  const at = spec.lastIndexOf('@'), name = at > 0 ? spec.slice(0, at) : spec;
  if (!validatePackageName(name).valid) throw new Error('Expected an npm package name or @scope/name with an optional registry selector.');
  if (at <= 0) return { name };
  return { name, version: registrySelector(spec.slice(at + 1)) };
}

export function registrySelector(version: string): string {
  if (!version || version.trim() !== version || /[\x00-\x1f\x7f]/.test(version) ||
      /\.(?:tgz|tar\.gz)$/i.test(version) || (!tagPattern.test(version) && semver.validRange(version) === null)) {
    throw new Error('Invalid registry version, range, or dist-tag. Non-registry sources cannot be checked.');
  }
  return version;
}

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
  // The default tag cannot be a version or range. Keep the shared tag checks below.
  const latestTag = requested === 'latest';
  if (!latestTag && semver.valid(requested)) {
    // A tag must never redirect an exact pin. semver.valid also strips build metadata.
    const version = has(requested) ? requested : requested.trim().replace(/^v/, '');
    if (has(version)) return version;
  } else if (!latestTag && semver.validRange(requested)) {
    const latest = meta['dist-tags'].latest;
    if (latest && has(latest) && semver.satisfies(latest, requested)) return latest;
    const version = semver.maxSatisfying(Object.keys(meta.versions), requested);
    if (version) return version;
  } else if (Object.hasOwn(meta['dist-tags'], requested)) {
    const version = meta['dist-tags'][requested];
    if (typeof version === 'string' && has(version)) return version;
  }
  throw new Error(`Package "${meta.name}" has no published version matching "${requested}".`);
}
